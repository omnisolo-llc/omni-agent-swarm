//! Task records, handles and snapshots.

use agent_swarm_core::{
    EventSequencer, LossReport, SessionId, SwarmError, SwarmEvent, SwarmEventKind, TaskId, TaskResult, TaskStatus,
};
use agent_swarm_harnesses::redact::{scrub_error, scrub_event_kind};
use agent_swarm_sandbox::LeakRedactor;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

/// Lifecycle state of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Waiting in the queue.
    Queued,
    /// Executing.
    Running,
    /// Finished successfully.
    Completed,
    /// Finished with an error.
    Failed,
    /// Cancelled.
    Cancelled,
}

impl TaskState {
    /// `true` for terminal states.
    pub fn is_terminal(self) -> bool {
        matches!(self, TaskState::Completed | TaskState::Failed | TaskState::Cancelled)
    }
}

/// Serializable task error (stable code + message + HTTP status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskError {
    /// Stable machine code (see `SwarmError::code`).
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Suggested HTTP status.
    #[serde(skip)]
    pub http_status: u16,
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TaskError {}

impl From<&SwarmError> for TaskError {
    fn from(e: &SwarmError) -> Self {
        Self { code: e.code().into(), message: e.to_string(), http_status: e.http_status() }
    }
}

impl From<SwarmError> for TaskError {
    fn from(e: SwarmError) -> Self {
        Self::from(&e)
    }
}

/// Point-in-time view of a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSnapshot {
    /// Task id.
    pub task_id: TaskId,
    /// State.
    pub state: TaskState,
    /// Result when finished.
    pub result: Option<TaskResult>,
    /// Error when failed / cancelled.
    pub error: Option<TaskError>,
    /// Session, once assigned.
    pub session_id: Option<SessionId>,
}

struct Inner {
    state: TaskState,
    events: VecDeque<(SwarmEvent, usize)>,
    total_bytes: usize,
    dropped_replay_count: u64,
    tx: Option<broadcast::Sender<SwarmEvent>>,
    result: Option<TaskResult>,
    error: Option<TaskError>,
    session_id: Option<SessionId>,
}

/// Shared per-task state (events, status, cancellation).
pub(crate) struct TaskRecord {
    pub id: TaskId,
    pub tenant_id: Option<String>,
    pub cancel: CancellationToken,
    seq: EventSequencer,
    inner: Mutex<Inner>,
    done_tx: watch::Sender<bool>,
    capacity: usize,
    max_event_bytes: usize,
    redactor: LeakRedactor,
}

fn estimate_event_bytes(ev: &SwarmEvent) -> usize {
    let base = 96usize
        .saturating_add(ev.task_id.as_str().len())
        .saturating_add(ev.session_id.as_ref().map_or(0, |s| s.as_str().len()));
    let payload = match &ev.kind {
        SwarmEventKind::Queued { .. } | SwarmEventKind::Heartbeat => 16,
        SwarmEventKind::Routed { slot_id, harness, policy, .. } => 48usize
            .saturating_add(slot_id.as_str().len())
            .saturating_add(harness.as_wire().len())
            .saturating_add(policy.len()),
        SwarmEventKind::SessionStarted { session_id, .. } => 24usize.saturating_add(session_id.as_str().len()),
        SwarmEventKind::AgentMessageChunk { text } | SwarmEventKind::AgentThoughtChunk { text } => text.len(),
        SwarmEventKind::ToolCall { id, title, status, kind, target } => 48usize
            .saturating_add(id.len())
            .saturating_add(title.len())
            .saturating_add(status.len())
            .saturating_add(kind.as_ref().map_or(0, String::len))
            .saturating_add(target.as_ref().map_or(0, String::len)),
        SwarmEventKind::PermissionDecision { tool, decision, tool_call_id } => 32usize
            .saturating_add(tool.len())
            .saturating_add(decision.len())
            .saturating_add(tool_call_id.as_ref().map_or(0, String::len)),
        SwarmEventKind::PermissionRequested { request_id, tool, input_digest, ui_nonce, command } => 48usize
            .saturating_add(request_id.len())
            .saturating_add(tool.len())
            .saturating_add(input_digest.len())
            .saturating_add(ui_nonce.len())
            .saturating_add(command.as_ref().map_or(0, String::len)),
        SwarmEventKind::QuestionAsked { question_id, prompt, options } => 32usize
            .saturating_add(question_id.len())
            .saturating_add(prompt.len())
            .saturating_add(options.iter().map(String::len).sum::<usize>()),
        SwarmEventKind::SessionSteered { message_id, delivery_mode } => {
            32usize.saturating_add(message_id.len()).saturating_add(delivery_mode.len())
        }
        SwarmEventKind::UsageUpdate { .. } => 64,
        SwarmEventKind::QuotaRotated { from_slot, to_slot, reason } => {
            32usize.saturating_add(from_slot.len()).saturating_add(to_slot.len()).saturating_add(reason.len())
        }
        SwarmEventKind::HarnessFallback { from, to, reason } => {
            32usize.saturating_add(from.as_wire().len()).saturating_add(to.as_wire().len()).saturating_add(reason.len())
        }
        SwarmEventKind::CapsuleImported { report } => {
            64usize.saturating_add(report.notes.iter().map(String::len).sum::<usize>())
        }
        SwarmEventKind::Log { level, message } => 24usize.saturating_add(level.len()).saturating_add(message.len()),
        SwarmEventKind::Finished { error, .. } => 32usize.saturating_add(error.as_ref().map_or(0, String::len)),
    };
    base.saturating_add(payload)
}

impl TaskRecord {
    #[cfg(test)]
    pub fn new(id: TaskId, capacity: usize, redactor: LeakRedactor) -> Self {
        Self::with_max_bytes(id, capacity, 4 * 1024 * 1024, redactor)
    }

    #[cfg(test)]
    pub fn with_max_bytes(id: TaskId, capacity: usize, max_event_bytes: usize, redactor: LeakRedactor) -> Self {
        Self::with_tenant_and_max_bytes(id, None, capacity, max_event_bytes, redactor)
    }

    pub fn with_tenant_and_max_bytes(
        id: TaskId,
        tenant_id: Option<String>,
        capacity: usize,
        max_event_bytes: usize,
        redactor: LeakRedactor,
    ) -> Self {
        let (done_tx, _) = watch::channel(false);
        Self {
            id,
            tenant_id,
            cancel: CancellationToken::new(),
            seq: EventSequencer::new(),
            inner: Mutex::new(Inner {
                state: TaskState::Queued,
                events: VecDeque::new(),
                total_bytes: 0,
                dropped_replay_count: 0,
                tx: None,
                result: None,
                error: None,
                session_id: None,
            }),
            done_tx,
            capacity: capacity.max(16),
            max_event_bytes: max_event_bytes.max(1024),
            redactor,
        }
    }

    pub fn retained_event_bytes(&self) -> usize {
        self.inner.lock().total_bytes
    }

    fn push_event_locked(&self, inner: &mut Inner, kind: SwarmEventKind) -> u64 {
        let kind = scrub_event_kind(&self.redactor, kind);
        let ev = self.seq.stamp(&self.id, inner.session_id.as_ref(), kind);
        let seq = ev.seq;
        let ev_bytes = estimate_event_bytes(&ev);
        if ev_bytes <= self.max_event_bytes || ev.kind.is_terminal() {
            while inner.events.len() >= self.capacity
                || (!inner.events.is_empty() && inner.total_bytes.saturating_add(ev_bytes) > self.max_event_bytes)
            {
                if let Some((_, dropped_bytes)) = inner.events.pop_front() {
                    inner.total_bytes = inner.total_bytes.saturating_sub(dropped_bytes);
                    inner.dropped_replay_count = inner.dropped_replay_count.saturating_add(1);
                }
            }
            inner.total_bytes = inner.total_bytes.saturating_add(ev_bytes);
            inner.events.push_back((ev.clone(), ev_bytes));
        } else {
            inner.dropped_replay_count = inner.dropped_replay_count.saturating_add(1);
        }
        if let Some(ref tx) = inner.tx {
            if tx.receiver_count() > 0 {
                let _ = tx.send(ev);
            }
        }
        seq
    }

    pub fn emit(&self, kind: SwarmEventKind) -> u64 {
        let mut inner = self.inner.lock();
        if inner.state.is_terminal() {
            return self.seq.last();
        }
        self.push_event_locked(&mut inner, kind)
    }

    fn collect_replay_locked(&self, inner: &Inner, after_seq: u64) -> Vec<SwarmEvent> {
        let mut replay = Vec::new();
        let mut cursor = after_seq;
        for (ev, _) in &inner.events {
            if ev.seq <= after_seq {
                continue;
            }
            if inner.dropped_replay_count > 0 && ev.seq > cursor.saturating_add(1) {
                let skipped = ev.seq.saturating_sub(cursor.saturating_add(1));
                replay.push(SwarmEvent {
                    seq: cursor.saturating_add(1),
                    task_id: self.id.clone(),
                    session_id: inner.session_id.clone(),
                    ts_ms: ev.ts_ms,
                    kind: SwarmEventKind::Log {
                        level: "warn".into(),
                        message: self.redactor.redact(&format!("event_buffer_gap: skipped {skipped} event(s)")),
                    },
                });
            }
            cursor = ev.seq;
            replay.push(ev.clone());
        }
        let latest_seq = self.seq.last();
        if inner.dropped_replay_count > 0 && latest_seq > cursor {
            let skipped = latest_seq.saturating_sub(cursor);
            replay.push(SwarmEvent {
                seq: cursor.saturating_add(1),
                task_id: self.id.clone(),
                session_id: inner.session_id.clone(),
                ts_ms: agent_swarm_core::now_ms(),
                kind: SwarmEventKind::Log {
                    level: "warn".into(),
                    message: self.redactor.redact(&format!("event_buffer_gap: skipped {skipped} event(s)")),
                },
            });
        }
        replay
    }

    /// Snapshot buffered replay events without allocating a live broadcast channel.
    pub fn replay(&self, after_seq: u64) -> Vec<SwarmEvent> {
        let inner = self.inner.lock();
        self.collect_replay_locked(&inner, after_seq)
    }

    pub fn subscribe(&self, after_seq: u64) -> (Vec<SwarmEvent>, broadcast::Receiver<SwarmEvent>) {
        let mut inner = self.inner.lock();
        let replay = self.collect_replay_locked(&inner, after_seq);
        let rx = if inner.state.is_terminal() {
            let (_closed_tx, rx) = broadcast::channel(1);
            rx
        } else {
            inner.tx.get_or_insert_with(|| broadcast::channel(1024).0).subscribe()
        };
        (replay, rx)
    }

    pub fn set_running(&self) {
        let mut inner = self.inner.lock();
        if inner.state == TaskState::Queued {
            inner.state = TaskState::Running;
        }
    }

    pub fn set_session(&self, session: &SessionId) {
        self.inner.lock().session_id = Some(session.clone());
    }

    pub fn state(&self) -> TaskState {
        self.inner.lock().state
    }

    pub fn last_seq(&self) -> u64 {
        self.seq.last()
    }

    /// Record the terminal outcome exactly once and atomically emit `Finished`.
    pub fn finish(&self, outcome: Result<TaskResult, SwarmError>) {
        {
            let mut inner = self.inner.lock();
            if inner.state.is_terminal() {
                return;
            }
            let (status, error_msg) = match outcome {
                Ok(mut result) => {
                    result.output = self.redactor.redact_owned(result.output);
                    result.error = result.error.map(|m| self.redactor.redact_owned(m));
                    result.loss_report = result.loss_report.map(|lr| LossReport {
                        notes: lr.notes.into_iter().map(|n| self.redactor.redact_owned(n)).collect(),
                        ..lr
                    });
                    result.last_event_seq = self.seq.last() + 1;
                    let status = result.status;
                    inner.state = match status {
                        TaskStatus::Completed => TaskState::Completed,
                        TaskStatus::Failed => TaskState::Failed,
                        TaskStatus::Cancelled => TaskState::Cancelled,
                    };
                    inner.error = result.error.clone().map(|m| TaskError {
                        code: "HARNESS_ERROR".into(),
                        message: m,
                        http_status: 502,
                    });
                    let err = result.error.clone();
                    inner.result = Some(result);
                    (status, err)
                }
                Err(e) => {
                    let e = scrub_error(&self.redactor, e);
                    let cancelled = matches!(e, SwarmError::Cancelled);
                    inner.state = if cancelled { TaskState::Cancelled } else { TaskState::Failed };
                    let te = TaskError::from(&e);
                    let msg = self.redactor.redact_owned(te.to_string());
                    inner.error = Some(te);
                    (if cancelled { TaskStatus::Cancelled } else { TaskStatus::Failed }, Some(msg))
                }
            };
            self.push_event_locked(&mut inner, SwarmEventKind::Finished { status, error: error_msg });
            inner.tx = None;
        }
        let _ = self.done_tx.send_replace(true);
    }

    pub fn snapshot(&self) -> TaskSnapshot {
        let inner = self.inner.lock();
        TaskSnapshot {
            task_id: self.id.clone(),
            state: inner.state,
            result: inner.result.clone(),
            error: inner.error.clone(),
            session_id: inner.session_id.clone(),
        }
    }

    pub fn done_rx(&self) -> watch::Receiver<bool> {
        self.done_tx.subscribe()
    }
}

/// Handle to a submitted task.
#[derive(Clone)]
pub struct TaskHandle {
    /// Task id.
    pub task_id: TaskId,
    pub(crate) record: std::sync::Arc<TaskRecord>,
}

impl std::fmt::Debug for TaskHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskHandle").field("task_id", &self.task_id).finish()
    }
}

impl TaskHandle {
    /// Wait for the terminal outcome.
    pub async fn wait(&self) -> Result<TaskResult, TaskError> {
        let mut rx = self.record.done_rx();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        let snap = self.record.snapshot();
        match (snap.state, snap.result, snap.error) {
            (TaskState::Completed, Some(r), _) => Ok(r),
            (_, _, Some(e)) => Err(e),
            (state, _, None) => Err(TaskError {
                code: "INTERNAL".into(),
                message: format!("task ended in state {state:?} without result"),
                http_status: 500,
            }),
        }
    }

    /// Current snapshot.
    pub fn snapshot(&self) -> TaskSnapshot {
        self.record.snapshot()
    }

    /// Replay events after `after_seq` and follow live ones.
    pub fn subscribe(&self, after_seq: u64) -> (Vec<SwarmEvent>, broadcast::Receiver<SwarmEvent>) {
        self.record.subscribe(after_seq)
    }

    /// Request cancellation.
    pub fn cancel(&self) {
        self.record.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_skips_broadcast_without_subscribers_and_delivers_gaplessly_once_subscribed() {
        let rec = TaskRecord::new(TaskId::new("t-emit"), 16, LeakRedactor::default());
        assert!(rec.inner.lock().tx.is_none(), "broadcast sender stays unallocated until subscribed");
        assert_eq!(rec.emit(SwarmEventKind::Log { level: "info".into(), message: "before-1".into() }), 1);
        assert_eq!(rec.emit(SwarmEventKind::Log { level: "info".into(), message: "before-2".into() }), 2);

        // Subscribe allocates the sender, replays buffered events, and receives subsequent live ones.
        let (replay, mut rx) = rec.subscribe(0);
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].seq, 1);
        assert_eq!(replay[1].seq, 2);
        assert_eq!(rec.inner.lock().tx.as_ref().map(|tx| tx.receiver_count()), Some(1));

        assert_eq!(rec.emit(SwarmEventKind::Log { level: "info".into(), message: "live-3".into() }), 3);
        let live = rx.try_recv().unwrap();
        assert_eq!(live.seq, 3);
        assert_eq!(live.kind, SwarmEventKind::Log { level: "info".into(), message: "live-3".into() });

        // Dropping receiver returns receiver_count to 0 while still buffering future events.
        drop(rx);
        assert_eq!(rec.inner.lock().tx.as_ref().map(|tx| tx.receiver_count()), Some(0));
        assert_eq!(rec.emit(SwarmEventKind::Log { level: "info".into(), message: "after-4".into() }), 4);
        let (replay2, _rx2) = rec.subscribe(2);
        assert_eq!(replay2.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4]);

        // Finishing drops the lazy broadcast sender so completed tasks do not retain channel buffers.
        rec.finish(Err(SwarmError::Cancelled));
        assert!(rec.inner.lock().tx.is_none());
    }

    #[test]
    fn event_buffer_enforces_max_event_bytes_budget() {
        let rec = TaskRecord::with_max_bytes(TaskId::new("t-bytes"), 64, 1200, LeakRedactor::default());
        for i in 0..12 {
            rec.emit(SwarmEventKind::Log {
                level: "info".into(),
                message: format!("payload-{i:02}-{}", "x".repeat(150)),
            });
        }
        let g = rec.inner.lock();
        assert!(g.total_bytes <= 1200, "total_bytes {} exceeded budget", g.total_bytes);
        assert!(g.events.len() < 12, "older events should have been evicted to stay within byte budget");
        assert_eq!(g.events.back().unwrap().0.seq, 12);
    }

    #[tokio::test]
    async fn wait_returns_immediately_when_task_finished_before_wait_subscribed() {
        let rec = std::sync::Arc::new(TaskRecord::new(TaskId::new("t-pre-finish"), 16, LeakRedactor::default()));
        // Finish BEFORE any TaskHandle::wait() subscribes (receiver_count == 0).
        rec.finish(Err(SwarmError::Cancelled));
        let handle = TaskHandle { task_id: TaskId::new("t-pre-finish"), record: rec };
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), handle.wait())
            .await
            .expect("wait() must not deadlock when finish() ran with zero watch receivers")
            .unwrap_err();
        assert_eq!(err.code, "CANCELLED");
    }

    #[tokio::test]
    async fn concurrent_finish_and_subscribe_never_drops_finished_event() {
        for iter in 0..200u64 {
            let rec = std::sync::Arc::new(TaskRecord::new(
                TaskId::new(format!("t-race-{iter}")),
                16,
                LeakRedactor::default(),
            ));
            rec.emit(SwarmEventKind::Queued { position: 0 });
            let rec_finish = std::sync::Arc::clone(&rec);
            let rec_sub = std::sync::Arc::clone(&rec);

            let finish_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                rec_finish.finish(Err(SwarmError::Cancelled));
            });
            let sub_task = tokio::spawn(async move {
                let (replay, mut rx) = rec_sub.subscribe(0);
                if replay.iter().any(|e| matches!(e.kind, SwarmEventKind::Finished { .. })) {
                    return true;
                }
                while let Ok(ev) = rx.recv().await {
                    if matches!(ev.kind, SwarmEventKind::Finished { .. }) {
                        return true;
                    }
                }
                false
            });

            let (f_res, seen_finished) = tokio::join!(finish_task, sub_task);
            f_res.unwrap();
            assert!(seen_finished.unwrap(), "iteration {iter}: subscriber missed terminal Finished event");
        }
    }

    #[test]
    fn event_buffer_emits_gap_marker_on_eviction_and_oversized_drop() {
        let rec = TaskRecord::with_max_bytes(TaskId::new("t-gap"), 16, 1024, LeakRedactor::default());
        rec.emit(SwarmEventKind::Log { level: "info".into(), message: "small-1".into() });
        rec.emit(SwarmEventKind::Log { level: "info".into(), message: "x".repeat(2048) });
        rec.emit(SwarmEventKind::Log { level: "info".into(), message: "small-3".into() });

        let (replay, _) = rec.subscribe(0);
        assert_eq!(replay.len(), 3);
        assert_eq!(replay[0].seq, 1);
        assert!(matches!(
            &replay[1].kind,
            SwarmEventKind::Log { level, message } if level == "warn" && message == "event_buffer_gap: skipped 1 event(s)"
        ));
        assert_eq!(replay[2].seq, 3);
    }
}
