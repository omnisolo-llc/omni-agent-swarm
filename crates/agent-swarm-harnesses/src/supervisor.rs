//! Disconnect-resilient session supervision.
//!
//! [`SessionSupervisor`] owns one [`LiveSession`] and adds:
//!
//! * a bounded replay ring buffer (default 512 events) so clients that
//!   disconnect can re-subscribe with `after_seq` and miss nothing still buffered;
//! * graceful cancellation of the in-flight turn (the driver escalates
//!   cooperative cancel -> `SIGTERM` -> `SIGKILL` of the process group);
//! * an authoritative transcript used to export portable capsules;
//! * one-shot preambles (capsule prompt envelopes) prepended to the next prompt.

use crate::driver::{LiveSession, TurnOutcome};
use crate::redact::{scrub_capsule, scrub_error, scrub_event_kind};
use agent_swarm_core::{
    CapsuleTurn, FenceToken, HarnessKind, Result, SessionCapsule, SessionId, SwarmError, SwarmEventKind, TurnRole,
};
use agent_swarm_sandbox::LeakRedactor;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Default replay ring capacity.
pub const DEFAULT_REPLAY_CAPACITY: usize = 512;

/// An event with a supervisor-local, strictly increasing sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisedEvent {
    /// Sequence number (starts at 1).
    pub seq: u64,
    /// Payload.
    pub kind: SwarmEventKind,
}

/// Replay snapshot + live stream returned by [`SessionSupervisor::subscribe_with_gap`].
#[derive(Debug)]
pub struct ReplaySubscription {
    /// Buffered events with `seq > after_seq`.
    pub events: Vec<SupervisedEvent>,
    /// Number of events after `after_seq` that were evicted from the bounded
    /// replay ring prior to subscription (`0` means gapless replay).
    pub gap_dropped: u64,
    /// Sequence number of the oldest event still retained in the ring, if any.
    pub earliest_available_seq: Option<u64>,
    /// Live broadcast receiver created atomically under the ring lock.
    pub rx: broadcast::Receiver<SupervisedEvent>,
}

struct Ring {
    buf: VecDeque<SupervisedEvent>,
    capacity: usize,
    next_seq: u64,
}

struct Slot {
    session: Box<dyn LiveSession>,
    rx: broadcast::Receiver<SwarmEventKind>,
}

/// Supervises one live session.
pub struct SessionSupervisor {
    session_id: SessionId,
    kind: HarnessKind,
    exit: Option<tokio::sync::watch::Receiver<Option<agent_swarm_core::LivenessProof>>>,
    attention: Mutex<Option<tokio::sync::watch::Receiver<Option<crate::AttentionUpdate>>>>,
    slot: tokio::sync::Mutex<Option<Slot>>,
    ring: Mutex<Ring>,
    tx: broadcast::Sender<SupervisedEvent>,
    current_cancel: Mutex<Option<CancellationToken>>,
    transcript: Mutex<Vec<CapsuleTurn>>,
    preamble: Mutex<Option<String>>,
    redactor: LeakRedactor,
}

impl std::fmt::Debug for SessionSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSupervisor")
            .field("session_id", &self.session_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl SessionSupervisor {
    /// Supervise `session` with a replay ring of `replay_capacity` events.
    pub fn new(session: Box<dyn LiveSession>, replay_capacity: usize) -> Self {
        let session_id = session.session_id().clone();
        let kind = session.kind();
        let rx = session.events();
        let (tx, _) = broadcast::channel(replay_capacity.max(16));
        Self {
            session_id,
            kind,
            attention: Mutex::new(session.subscribe_attention()),
            exit: session.subscribe_exit(),
            slot: tokio::sync::Mutex::new(Some(Slot { session, rx })),
            ring: Mutex::new(Ring {
                buf: VecDeque::with_capacity(replay_capacity),
                capacity: replay_capacity.max(1),
                next_seq: 0,
            }),
            tx,
            current_cancel: Mutex::new(None),
            transcript: Mutex::new(Vec::new()),
            preamble: Mutex::new(None),
            redactor: LeakRedactor::default(),
        }
    }

    /// Attach a leak redactor for all supervised events, transcripts, errors, and capsules.
    #[must_use]
    pub fn with_redactor(mut self, redactor: LeakRedactor) -> Self {
        self.redactor = redactor;
        self
    }

    /// Session id.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Harness kind.
    pub fn kind(&self) -> HarnessKind {
        self.kind.clone()
    }

    /// Record an event into the replay ring and broadcast it.
    pub fn record(&self, kind: SwarmEventKind) -> u64 {
        let kind = scrub_event_kind(&self.redactor, kind);
        let mut ring = self.ring.lock();
        ring.next_seq += 1;
        let ev = SupervisedEvent { seq: ring.next_seq, kind };
        if ring.buf.len() == ring.capacity {
            ring.buf.pop_front();
        }
        if self.tx.receiver_count() > 0 {
            ring.buf.push_back(ev.clone());
            let _ = self.tx.send(ev);
        } else {
            ring.buf.push_back(ev);
        }
        ring.next_seq
    }

    /// Replay buffered events with `seq > after_seq`, then follow live events.
    ///
    /// The receiver is created under the ring lock, so there are no gaps or
    /// duplicates between the replayed batch and the live stream. Use
    /// [`Self::subscribe_with_gap`] when the caller needs to know whether
    /// events after `after_seq` were already evicted from the bounded ring.
    pub fn subscribe(&self, after_seq: u64) -> (Vec<SupervisedEvent>, broadcast::Receiver<SupervisedEvent>) {
        let sub = self.subscribe_with_gap(after_seq);
        (sub.events, sub.rx)
    }

    /// Replay buffered events with `seq > after_seq` along with explicit
    /// eviction-gap metadata, then follow live events.
    pub fn subscribe_with_gap(&self, after_seq: u64) -> ReplaySubscription {
        let ring = self.ring.lock();
        let earliest_available_seq = ring.buf.front().map(|e| e.seq);
        let expected_first = after_seq.saturating_add(1);
        let gap_dropped = match earliest_available_seq {
            Some(first) if first > expected_first => first.saturating_sub(expected_first),
            None if ring.next_seq > after_seq => ring.next_seq.saturating_sub(after_seq),
            _ => 0,
        };
        let events = ring.buf.iter().filter(|e| e.seq > after_seq).cloned().collect();
        let rx = self.tx.subscribe();
        ReplaySubscription { events, gap_dropped, earliest_available_seq, rx }
    }

    /// Last recorded sequence number.
    pub fn last_seq(&self) -> u64 {
        self.ring.lock().next_seq
    }

    /// Number of currently attached live event viewers (`subscribe*` receivers).
    #[must_use]
    pub fn active_subscribers(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Latest managed hook or terminal observation. No observation is
    /// available before the first recognized status or after session teardown.
    #[must_use]
    pub fn observed_attention(&self) -> Option<crate::AttentionUpdate> {
        self.attention.lock().as_ref()?.borrow().clone()
    }

    /// Native CLI/ACP resume handle if the session is currently idle and exposes one.
    #[must_use]
    pub fn try_native_handle(&self) -> Option<String> {
        self.slot.try_lock().ok().and_then(|g| g.as_ref().and_then(|s| s.session.native_handle()))
    }

    /// Seed the transcript (e.g. from an imported capsule).
    pub fn seed_transcript(&self, turns: Vec<CapsuleTurn>) {
        let mut t = self.transcript.lock();
        let mut seeded: Vec<CapsuleTurn> = turns
            .into_iter()
            .map(|mut turn| {
                turn.content = self.redactor.redact(&turn.content);
                turn
            })
            .collect();
        seeded.append(&mut t);
        *t = seeded;
    }

    /// Prepend `text` to the next prompt only (capsule envelopes).
    pub fn set_preamble(&self, text: String) {
        *self.preamble.lock() = Some(text);
    }

    /// Run one prompt turn. Returns `SessionBusy` if a turn is already running.
    pub async fn prompt(&self, text: &str) -> Result<TurnOutcome> {
        struct CancelSlotGuard<'a>(&'a Mutex<Option<CancellationToken>>);
        impl Drop for CancelSlotGuard<'_> {
            fn drop(&mut self) {
                *self.0.lock() = None;
            }
        }
        let mut guard = self.slot.try_lock().map_err(|_| SwarmError::SessionBusy(self.session_id.clone()))?;
        let Slot { session, rx } =
            guard.as_mut().ok_or_else(|| SwarmError::SessionNotFound(self.session_id.clone()))?;
        *self.current_cancel.lock() = Some(session.cancel_token());
        let _cancel_guard = CancelSlotGuard(&self.current_cancel);
        let preamble_snapshot = self.preamble.lock().clone();
        let full = match &preamble_snapshot {
            Some(pre) => format!("{pre}\n{text}"),
            None => text.to_owned(),
        };
        let result = {
            let fut = session.prompt(&full);
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    biased;
                    res = &mut fut => break res,
                    ev = rx.recv() => match ev {
                        Ok(kind) => { self.record(kind); }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            self.record(SwarmEventKind::Log { level: "warn".into(), message: format!("{n} event(s) lagged") });
                        }
                        Err(broadcast::error::RecvError::Closed) => break fut.await,
                    },
                }
            }
        };
        // Drain everything the driver emitted before the turn returned, including
        // recording a visible gap marker if the driver outran the turn channel.
        loop {
            match rx.try_recv() {
                Ok(kind) => {
                    self.record(kind);
                }
                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                    self.record(SwarmEventKind::Log {
                        level: "warn".into(),
                        message: format!("event_buffer_gap: skipped {n} event(s)"),
                    });
                }
                Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => break,
            }
        }
        drop(_cancel_guard);
        match result {
            Ok(mut outcome) => {
                if let Some(used) = preamble_snapshot {
                    let mut pre = self.preamble.lock();
                    if pre.as_deref() == Some(used.as_str()) {
                        *pre = None;
                    }
                }
                outcome.text = self.redactor.redact_owned(outcome.text);
                outcome.stop_reason = self.redactor.redact_owned(outcome.stop_reason);
                for name in &mut outcome.tool_names {
                    *name = self.redactor.redact(name);
                }
                let mut t = self.transcript.lock();
                if t.len() >= 4096 {
                    let drop_n = t.len() - 4094;
                    t.drain(..drop_n);
                }
                t.push(CapsuleTurn { role: TurnRole::User, content: self.redactor.redact(text) });
                t.push(CapsuleTurn { role: TurnRole::Assistant, content: outcome.text.clone() });
                Ok(outcome)
            }
            Err(err) => Err(scrub_error(&self.redactor, err)),
        }
    }

    /// Cancel the in-flight turn. Returns `true` if a turn was running.
    pub fn cancel(&self) -> bool {
        match self.current_cancel.lock().as_ref() {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// `true` while a turn is running.
    pub fn is_busy(&self) -> bool {
        self.current_cancel.lock().is_some()
    }

    /// Whether the agent process is alive (busy sessions count as alive).
    pub fn is_alive(&self) -> bool {
        match self.slot.try_lock() {
            Ok(mut guard) => guard.as_mut().is_some_and(|s| s.session.is_alive()),
            Err(_) => true,
        }
    }

    /// Export a capsule using the supervisor transcript as the authoritative history.
    pub async fn export_capsule(&self, fence: FenceToken) -> Result<SessionCapsule> {
        let guard = self.slot.lock().await;
        let mut capsule = match guard.as_ref() {
            Some(slot) => slot.session.export_capsule().await?,
            None => SessionCapsule::new(self.session_id.clone(), self.kind.clone(), fence),
        };
        capsule.session_id = self.session_id.clone();
        capsule.fence = fence;
        capsule.turns = self.transcript.lock().clone();
        Ok(scrub_capsule(&self.redactor, capsule))
    }

    /// Snapshot of the transcript.
    pub fn transcript(&self) -> Vec<CapsuleTurn> {
        self.transcript.lock().clone()
    }

    /// Last observed child exit. Remains readable after close, and resets on the next launch.
    #[must_use]
    pub fn confirmed_exit(&self) -> Option<agent_swarm_core::LivenessProof> {
        self.exit.as_ref()?.borrow().clone().filter(agent_swarm_core::LivenessProof::proves_destroyed)
    }

    /// Close the session (graceful, then forced) and reap its process group.
    pub async fn close(&self) -> Result<()> {
        self.cancel();
        let slot = self.slot.lock().await.take();
        self.attention.lock().take();
        match slot {
            Some(slot) => slot.session.close().await,
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom::CustomCliDriver;
    use crate::driver::{AgentHarnessDriver, SessionContext};
    use std::sync::Arc;
    use std::time::Duration;

    async fn supervisor(dir: &std::path::Path, cap: usize) -> SessionSupervisor {
        let script = CustomCliDriver::write_mock_script(dir).unwrap();
        let driver = CustomCliDriver::mock_agent("mock", &script);
        let ctx = SessionContext::new(SessionId::random(), dir).with_env("PATH", "/usr/bin:/bin");
        SessionSupervisor::new(driver.start_session(ctx).await.unwrap(), cap)
    }

    #[tokio::test]
    async fn replay_ring_is_bounded_and_gapless() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path(), 4).await;
        for i in 0..6 {
            sup.prompt(&format!("msg {i}")).await.unwrap();
        }
        let (replay, _rx) = sup.subscribe(0);
        assert_eq!(replay.len(), 4);
        assert_eq!(replay.last().unwrap().seq, sup.last_seq());
        let (after, mut rx) = sup.subscribe(sup.last_seq() - 1);
        assert_eq!(after.len(), 1);
        sup.prompt("live").await.unwrap();
        assert_eq!(rx.recv().await.unwrap().seq, sup.last_seq());
        let capsule = sup.export_capsule(FenceToken(9)).await.unwrap();
        assert_eq!(capsule.turns.len(), 14);
        assert_eq!(capsule.fence, FenceToken(9));
        sup.close().await.unwrap();
    }

    #[tokio::test]
    async fn cancel_and_busy() {
        let dir = tempfile::tempdir().unwrap();
        let sup = Arc::new(supervisor(dir.path(), 16).await);
        let s2 = Arc::clone(&sup);
        let turn = tokio::spawn(async move { s2.prompt("sleep 30").await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(sup.is_busy());
        assert!(matches!(sup.prompt("x").await, Err(SwarmError::SessionBusy(_))));
        assert!(sup.cancel());
        assert!(matches!(turn.await.unwrap(), Err(SwarmError::Cancelled)));
        assert!(!sup.is_alive());
    }

    #[tokio::test]
    async fn preamble_is_one_shot() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path(), 16).await;
        sup.set_preamble("PRE".into());
        let first = sup.prompt("hello").await.unwrap();
        assert!(first.text.contains("echo: PRE"));
        let second = sup.prompt("hello").await.unwrap();
        assert_eq!(second.text, "echo: hello");
    }

    #[tokio::test]
    async fn subscribe_with_gap_reports_evicted_events() {
        let dir = tempfile::tempdir().unwrap();
        let sup = supervisor(dir.path(), 3).await;
        for i in 1..=6 {
            sup.record(SwarmEventKind::Log { level: "info".into(), message: format!("ev-{i}") });
        }
        // Ring holds seqs 4, 5, 6.
        let sub0 = sup.subscribe_with_gap(0);
        assert_eq!(sub0.events.len(), 3);
        assert_eq!(sub0.earliest_available_seq, Some(4));
        assert_eq!(sub0.gap_dropped, 3);

        let sub2 = sup.subscribe_with_gap(2);
        assert_eq!(sub2.gap_dropped, 1);

        let sub3 = sup.subscribe_with_gap(3);
        assert_eq!(sub3.gap_dropped, 0);
        assert_eq!(sub3.events.len(), 3);

        let sub6 = sup.subscribe_with_gap(6);
        assert_eq!(sub6.gap_dropped, 0);
        assert!(sub6.events.is_empty());
        sup.close().await.unwrap();
    }

    #[tokio::test]
    async fn preamble_is_preserved_when_turn_is_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let driver = CustomCliDriver::new(crate::custom::CustomCliConfig::one_shot(
            "preamble-cancel",
            "/bin/sh",
            vec![
                "-c".into(),
                r#"case "$1" in *hang*) sleep 30 ;; *) printf '%s\n' "$1" ;; esac"#.into(),
                "sh".into(),
                "{prompt}".into(),
            ],
        ));
        let ctx = SessionContext::new(SessionId::random(), dir.path()).with_env("PATH", "/usr/bin:/bin");
        let sup = Arc::new(SessionSupervisor::new(driver.start_session(ctx).await.unwrap(), 16));
        sup.set_preamble("CAPSULE_PREAMBLE".into());
        let s2 = Arc::clone(&sup);
        let turn = tokio::spawn(async move { s2.prompt("hang").await });
        for _ in 0..200 {
            if sup.is_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sup.is_busy(), "turn should be in-flight before cancellation");
        assert!(sup.cancel());
        assert!(matches!(turn.await.unwrap(), Err(SwarmError::Cancelled)));
        // Preamble must still be queued since the cancelled turn did not succeed.
        assert_eq!(sup.preamble.lock().as_deref(), Some("CAPSULE_PREAMBLE"));

        // Next successful turn receives and then consumes the preserved preamble.
        let second = sup.prompt("proceed").await.unwrap();
        assert!(second.text.contains("CAPSULE_PREAMBLE"), "expected preamble in: {}", second.text);
        assert!(second.text.contains("proceed"));
        assert!(sup.preamble.lock().is_none());

        let third = sup.prompt("again").await.unwrap();
        assert_eq!(third.text, "again");
        sup.close().await.unwrap();
    }
}
