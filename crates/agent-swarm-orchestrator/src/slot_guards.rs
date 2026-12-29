//! RAII slot reservation, eviction, and active-turn guards extracted from
//! [`crate::orchestrator`] so every early return, cancellation, timeout, or
//! task abort cleans up sandboxes and sessions deterministically.

use crate::orchestrator::{SessionEntry, SharedCreateKey, State, SwarmOrchestrator, record_retired_fence};
use crate::warm_pool::{SlotRecord, SlotState};
use agent_swarm_core::{HarnessKind, SandboxHandle, SessionId, SlotId, now_ms};
use agent_swarm_harnesses::SessionSupervisor;
use agent_swarm_sandbox::SandboxProvider;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::Notify;

pub(crate) enum SlotPlan {
    Picked { pick: crate::warm_pool::Pick, evicted_entry: Option<(SessionId, Box<SessionEntry>)> },
    Create,
    EvictThenCreate(Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>),
    Wait,
}

pub(crate) enum SharedSlotPlan {
    Picked(SlotId),
    EvictedSession {
        slot_id: SlotId,
        evicted_sid: SessionId,
        evicted_entry: Box<SessionEntry>,
        provider: Arc<dyn SandboxProvider>,
        base_handle: Box<SandboxHandle>,
    },
    Create,
    EvictThenCreate(Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>),
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscardOutcome {
    NotFound,
    Busy,
    Discarded,
}

/// Atomically remove a victim idle slot from the pool and extract any bound
/// sessions from `st.sessions` so no concurrent task can claim them while the
/// slot is being destroyed.
pub(crate) fn extract_victim_slot(
    st: &mut State,
    victim_id: &SlotId,
) -> (Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>) {
    let Some(mut slot) = st.pool.remove(victim_id) else {
        return (None, Vec::new());
    };
    let mut sids = Vec::new();
    if let Some(sid) = slot.session.take() {
        sids.push(sid);
    }
    for sid in std::mem::take(&mut slot.active_sessions) {
        sids.push(sid);
    }
    let mut entries = Vec::with_capacity(sids.len());
    for sid in sids {
        if let Some(entry) = st.sessions.remove(&sid) {
            entries.push((sid, entry));
        }
    }
    (Some(Box::new(slot)), entries)
}

/// RAII guard for `pending_creates` (and optional `pending_shared_creates`).
pub(crate) struct PendingCreateGuard<'a> {
    state: &'a Mutex<State>,
    slot_freed: &'a Notify,
    harness: HarnessKind,
    shared_key: Option<SharedCreateKey>,
}

impl<'a> PendingCreateGuard<'a> {
    pub(crate) fn new(
        state: &'a Mutex<State>,
        slot_freed: &'a Notify,
        harness: HarnessKind,
        shared_key: Option<SharedCreateKey>,
    ) -> Self {
        Self { state, slot_freed, harness, shared_key }
    }
}

impl Drop for PendingCreateGuard<'_> {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock();
            if let Some(n) = st.pending_creates.get_mut(&self.harness) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    st.pending_creates.remove(&self.harness);
                }
            }
            if let Some(ref key) = self.shared_key {
                if let Some(n) = st.pending_shared_creates.get_mut(key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        st.pending_shared_creates.remove(key);
                    }
                }
            }
        }
        self.slot_freed.notify_waiters();
    }
}

/// RAII guard tracking an in-flight dedicated sandbox slot creation.
pub(crate) struct PendingDedicatedGuard<'a> {
    pub(crate) state: &'a Mutex<State>,
    pub(crate) slot_freed: &'a Notify,
}

impl Drop for PendingDedicatedGuard<'_> {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock();
            st.pending_dedicated_creates = st.pending_dedicated_creates.saturating_sub(1);
        }
        self.slot_freed.notify_waiters();
    }
}

/// RAII guard preventing duplicate concurrent spawns for the same `SessionId`.
pub(crate) struct PendingSessionSpawnGuard<'a> {
    pub(crate) state: &'a Mutex<State>,
    pub(crate) session_id: SessionId,
}

impl Drop for PendingSessionSpawnGuard<'_> {
    fn drop(&mut self) {
        self.state.lock().pending_session_spawns.remove(&self.session_id);
    }
}

/// RAII guard ensuring a removed victim sandbox and all its evicted sessions
/// are closed and destroyed even if the evicting task is cancelled, aborted,
/// or panics before teardown completes.
pub(crate) struct VictimSlotGuard<'a> {
    orch: &'a SwarmOrchestrator,
    slot: Option<Box<SlotRecord>>,
    entries: Vec<(SessionId, SessionEntry)>,
}

impl<'a> VictimSlotGuard<'a> {
    pub(crate) fn new(
        orch: &'a SwarmOrchestrator,
        slot: Option<Box<SlotRecord>>,
        entries: Vec<(SessionId, SessionEntry)>,
    ) -> Self {
        Self { orch, slot, entries }
    }

    pub(crate) async fn finish(&mut self) {
        while let Some((sid, entry)) = self.entries.last() {
            self.orch.close_session_entry(sid, entry).await;
            self.entries.pop();
        }
        if let Some(slot) = self.slot.as_ref() {
            if let Err(e) = slot.provider.destroy(&slot.handle).await {
                tracing::warn!(slot = %slot.id, error = %e, "failed to destroy evicted sandbox");
            }
            self.slot = None;
        }
    }
}

impl Drop for VictimSlotGuard<'_> {
    fn drop(&mut self) {
        let slot = self.slot.take();
        let entries = std::mem::take(&mut self.entries);
        if slot.is_none() && entries.is_empty() {
            return;
        }
        let budget = self.orch.close_budget();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let handle = rt.spawn(async move {
                for (sid, entry) in entries {
                    if tokio::time::timeout(budget, entry.supervisor.close()).await.is_err() {
                        tracing::warn!(session = %sid, "closing evicted session on drop exceeded budget");
                    }
                }
                if let Some(slot) = slot {
                    if let Err(e) = slot.provider.destroy(&slot.handle).await {
                        tracing::warn!(slot = %slot.id, error = %e, "failed to destroy evicted sandbox on drop");
                    }
                }
            });
            self.orch.track_cleanup(handle);
        }
    }
}

/// RAII guard ensuring an evicted session (and optional shared-sandbox session
/// directory cleanup / exclusive-slot release) always finishes even if the
/// evicting caller is cancelled or aborted mid-close.
pub(crate) struct EvictedSessionGuard<'a> {
    orch: &'a SwarmOrchestrator,
    evicted: Option<(SessionId, Box<SessionEntry>)>,
    shared_cleanup: Option<(Arc<dyn SandboxProvider>, Box<SandboxHandle>)>,
    release_exclusive_slot: Option<SlotId>,
}

impl<'a> EvictedSessionGuard<'a> {
    pub(crate) fn shared(
        orch: &'a SwarmOrchestrator,
        evicted_sid: SessionId,
        evicted_entry: Box<SessionEntry>,
        provider: Arc<dyn SandboxProvider>,
        base_handle: Box<SandboxHandle>,
    ) -> Self {
        Self {
            orch,
            evicted: Some((evicted_sid, evicted_entry)),
            shared_cleanup: Some((provider, base_handle)),
            release_exclusive_slot: None,
        }
    }

    pub(crate) fn exclusive(
        orch: &'a SwarmOrchestrator,
        evicted_sid: SessionId,
        evicted_entry: Box<SessionEntry>,
    ) -> Self {
        Self { orch, evicted: Some((evicted_sid, evicted_entry)), shared_cleanup: None, release_exclusive_slot: None }
    }

    /// Hand off releasing `slot_id` to the background cleanup task so the
    /// exclusive slot is not reset/reused until the evicted session finishes closing.
    pub(crate) fn release_exclusive_on_drop(&mut self, slot_id: SlotId) {
        self.release_exclusive_slot = Some(slot_id);
    }

    pub(crate) async fn finish(&mut self) {
        if let Some((sid, entry)) = self.evicted.as_ref() {
            self.orch.close_session_entry(sid, entry).await;
        }
        if let (Some((provider, base_handle)), Some((sid, _))) = (self.shared_cleanup.as_ref(), self.evicted.as_ref()) {
            if let Err(e) = provider.cleanup_session(base_handle, sid.as_str()).await {
                tracing::warn!(session = %sid, error = %e, "evicted shared session cleanup failed");
            }
        }
        self.evicted = None;
        self.shared_cleanup = None;
    }
}

impl Drop for EvictedSessionGuard<'_> {
    fn drop(&mut self) {
        let evicted = self.evicted.take();
        let shared_cleanup = self.shared_cleanup.take();
        let release_slot = self.release_exclusive_slot.take();
        if evicted.is_none() && shared_cleanup.is_none() && release_slot.is_none() {
            return;
        }
        let budget = self.orch.close_budget();
        let state = Arc::clone(&self.orch.state);
        let slot_freed = Arc::clone(&self.orch.slot_freed);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let handle = rt.spawn(async move {
                let sid_for_cleanup = evicted.as_ref().map(|(sid, _)| sid.clone());
                if let Some((sid, entry)) = evicted {
                    if tokio::time::timeout(budget, entry.supervisor.close()).await.is_err() {
                        tracing::warn!(session = %sid, "closing evicted session on drop exceeded budget");
                    }
                }
                if let (Some((provider, base_handle)), Some(sid)) = (shared_cleanup, sid_for_cleanup) {
                    if let Err(e) = provider.cleanup_session(&base_handle, sid.as_str()).await {
                        tracing::warn!(session = %sid, error = %e, "evicted shared session cleanup on drop failed");
                    }
                }
                if let Some(slot_id) = release_slot {
                    {
                        let mut st = state.lock();
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                    }
                    slot_freed.notify_waiters();
                }
            });
            self.orch.track_cleanup(handle);
        } else if let Some(slot_id) = release_slot {
            {
                let mut st = self.orch.state.lock();
                if let Some(slot) = st.pool.get_mut(&slot_id) {
                    if slot.state == SlotState::Busy {
                        slot.state = SlotState::Idle;
                    }
                    slot.session = None;
                    slot.dirty = true;
                    slot.last_used_ms = now_ms();
                }
            }
            self.orch.slot_freed.notify_waiters();
        }
    }
}

enum SlotGuardKind {
    ExclusiveReserved {
        slot_id: SlotId,
        dedicated: bool,
    },
    SharedReserved {
        slot_id: SlotId,
        session_id: SessionId,
        cleanup: Option<Box<(Arc<dyn SandboxProvider>, SandboxHandle)>>,
    },
    Active {
        slot_id: SlotId,
        session_id: SessionId,
        shared: bool,
        dedicated_teardown: bool,
        supervisor: Option<Arc<SessionSupervisor>>,
        in_turn: bool,
    },
}

/// RAII guard covering slot reservations and active turns across every early
/// return, cancellation, panic, or task abort.
pub(crate) struct SlotTurnGuard<'a> {
    orch: &'a SwarmOrchestrator,
    kind: Option<SlotGuardKind>,
}

impl<'a> SlotTurnGuard<'a> {
    pub(crate) fn exclusive_pre_session(orch: &'a SwarmOrchestrator, slot_id: SlotId, dedicated: bool) -> Self {
        Self { orch, kind: Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated }) }
    }

    pub(crate) fn shared_pre_session(orch: &'a SwarmOrchestrator, slot_id: SlotId, session_id: SessionId) -> Self {
        Self { orch, kind: Some(SlotGuardKind::SharedReserved { slot_id, session_id, cleanup: None }) }
    }

    pub(crate) fn active_session(
        orch: &'a SwarmOrchestrator,
        slot_id: SlotId,
        session_id: SessionId,
        shared: bool,
        dedicated_teardown: bool,
        supervisor: Option<Arc<SessionSupervisor>>,
    ) -> Self {
        Self {
            orch,
            kind: Some(SlotGuardKind::Active {
                slot_id,
                session_id,
                shared,
                dedicated_teardown,
                supervisor,
                in_turn: false,
            }),
        }
    }

    pub(crate) fn attach_shared_cleanup(&mut self, provider: Arc<dyn SandboxProvider>, base_handle: SandboxHandle) {
        if let Some(SlotGuardKind::SharedReserved { cleanup, .. }) = self.kind.as_mut() {
            *cleanup = Some(Box::new((provider, base_handle)));
        }
    }

    pub(crate) fn promote_to_active(
        &mut self,
        session_id: SessionId,
        dedicated_teardown: bool,
        supervisor: Arc<SessionSupervisor>,
    ) {
        if let Some(prev) = self.kind.take() {
            let (slot_id, shared) = match prev {
                SlotGuardKind::ExclusiveReserved { slot_id, .. } => (slot_id, false),
                SlotGuardKind::SharedReserved { slot_id, .. } => (slot_id, true),
                SlotGuardKind::Active { slot_id, shared, .. } => (slot_id, shared),
            };
            self.kind = Some(SlotGuardKind::Active {
                slot_id,
                session_id,
                shared,
                dedicated_teardown,
                supervisor: Some(supervisor),
                in_turn: false,
            });
        }
    }

    pub(crate) fn mark_in_turn(&mut self) {
        if let Some(SlotGuardKind::Active { in_turn, .. }) = self.kind.as_mut() {
            *in_turn = true;
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.kind = None;
    }

    pub(crate) fn release_active(&mut self) {
        if let Some(SlotGuardKind::Active { slot_id, session_id, shared, .. }) = self.kind.take() {
            self.orch.finish_session_turn(&slot_id, &session_id, shared);
        }
    }

    /// Atomically remove and close an active session without exposing it as
    /// `Idle` to concurrent tasks before teardown completes.
    pub(crate) async fn discard_active(self) {
        let _ = self.discard_active_inner(false).await;
    }

    /// Like [`Self::discard_active`], and atomically registers `session_id` in
    /// `pending_session_spawns` under the same lock that removes it from
    /// `sessions`, preventing a duplicate concurrent spawn during failover.
    pub(crate) async fn discard_active_and_reserve_spawn(self) -> Option<PendingSessionSpawnGuard<'a>> {
        self.discard_active_inner(true).await
    }

    async fn discard_active_inner(mut self, reserve_spawn: bool) -> Option<PendingSessionSpawnGuard<'a>> {
        let Some(SlotGuardKind::Active { slot_id, session_id, shared, dedicated_teardown, .. }) = self.kind.take()
        else {
            return None;
        };
        let (entry, shared_cleanup, spawn_guard) = {
            let mut st = self.orch.state.lock();
            let entry = st.sessions.remove(&session_id);
            let owner = entry.as_ref().and_then(|e| e.tenant_id.clone());
            if let Some(ref e) = entry {
                record_retired_fence(&mut st, &session_id, e.fence, self.orch.cfg.capsule_retention);
            }
            let spawn_guard = if reserve_spawn {
                st.pending_session_spawns.insert(session_id.clone(), owner);
                Some(PendingSessionSpawnGuard { state: &self.orch.state, session_id: session_id.clone() })
            } else {
                None
            };
            let cleanup = if shared {
                st.pool.get(&slot_id).map(|slot| Box::new((Arc::clone(&slot.provider), slot.handle.clone())))
            } else {
                if let Some(slot) = st.pool.get_mut(&slot_id) {
                    if slot.session.as_ref() == Some(&session_id) {
                        slot.session = None;
                    }
                }
                None
            };
            (entry, cleanup, spawn_guard)
        };
        self.kind = if shared {
            Some(SlotGuardKind::SharedReserved { slot_id, session_id: session_id.clone(), cleanup: shared_cleanup })
        } else {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated: dedicated_teardown })
        };
        if let Some(entry) = entry {
            self.orch.close_session_entry(&session_id, &entry).await;
        }
        self.abort_pre_session().await;
        spawn_guard
    }

    pub(crate) async fn destroy_pre_session(mut self) {
        match self.kind.take() {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, .. }) => {
                self.orch.retire_slot(&slot_id, true).await;
            }
            other => {
                self.kind = other;
                self.abort_pre_session().await;
            }
        }
    }

    pub(crate) async fn abort_pre_session(mut self) {
        match self.kind.take() {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated }) => {
                self.orch.retire_slot(&slot_id, dedicated).await;
            }
            Some(SlotGuardKind::SharedReserved { slot_id, session_id, cleanup }) => {
                struct ReleaseSharedOnDrop<'b> {
                    orch: &'b SwarmOrchestrator,
                    slot_id: SlotId,
                    session_id: SessionId,
                }
                impl Drop for ReleaseSharedOnDrop<'_> {
                    fn drop(&mut self) {
                        self.orch.release_shared_reservation(&self.slot_id, &self.session_id);
                    }
                }
                let _release = ReleaseSharedOnDrop { orch: self.orch, slot_id, session_id: session_id.clone() };
                if let Some(boxed) = cleanup {
                    let (provider, base_handle) = *boxed;
                    let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                }
            }
            Some(SlotGuardKind::Active { slot_id, session_id, shared, .. }) => {
                self.orch.finish_session_turn(&slot_id, &session_id, shared);
            }
            None => {}
        }
    }
}

impl Drop for SlotTurnGuard<'_> {
    fn drop(&mut self) {
        let Some(kind) = self.kind.take() else { return };
        match kind {
            SlotGuardKind::ExclusiveReserved { slot_id, dedicated } => {
                let removed = {
                    let mut st = self.orch.state.lock();
                    if dedicated {
                        st.pool.remove(&slot_id)
                    } else {
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                        None
                    }
                };
                self.orch.slot_freed.notify_waiters();
                if let Some(slot) = removed {
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        let handle = rt.spawn(async move {
                            let _ = slot.provider.destroy(&slot.handle).await;
                        });
                        self.orch.track_cleanup(handle);
                    }
                }
            }
            SlotGuardKind::SharedReserved { slot_id, session_id, cleanup } => {
                if let Some(boxed) = cleanup {
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        let (provider, base_handle) = *boxed;
                        let state = Arc::clone(&self.orch.state);
                        let slot_freed = Arc::clone(&self.orch.slot_freed);
                        let handle = rt.spawn(async move {
                            let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                            if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                                slot.active_sessions.remove(&session_id);
                                slot.last_used_ms = now_ms();
                            }
                            slot_freed.notify_waiters();
                        });
                        self.orch.track_cleanup(handle);
                        return;
                    }
                }
                self.orch.release_shared_reservation(&slot_id, &session_id);
            }
            SlotGuardKind::Active { slot_id, session_id, shared, dedicated_teardown, supervisor, in_turn } => {
                if !in_turn && !dedicated_teardown {
                    self.orch.finish_session_turn(&slot_id, &session_id, shared);
                    return;
                }
                if let Some(ref sup) = supervisor {
                    sup.cancel();
                }
                let (removed_entry, removed_slot, shared_cleanup) = {
                    let mut st = self.orch.state.lock();
                    let entry = st.sessions.remove(&session_id);
                    if dedicated_teardown {
                        let slot = st.pool.remove(&slot_id);
                        (entry, slot, None)
                    } else if shared {
                        let cleanup =
                            st.pool.get(&slot_id).map(|slot| (Arc::clone(&slot.provider), slot.handle.clone()));
                        (entry, None, cleanup)
                    } else {
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.session.as_ref() == Some(&session_id) {
                                slot.session = None;
                            }
                            slot.dirty = true;
                        }
                        (entry, None, None)
                    }
                };
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let budget = self.orch.close_budget();
                    let state = Arc::clone(&self.orch.state);
                    let slot_freed = Arc::clone(&self.orch.slot_freed);
                    let handle = rt.spawn(async move {
                        if let Some(entry) = removed_entry {
                            let _ = tokio::time::timeout(budget, entry.supervisor.close()).await;
                        } else if let Some(sup) = supervisor {
                            let _ = tokio::time::timeout(budget, sup.close()).await;
                        }
                        if let Some(slot) = removed_slot {
                            let _ = slot.provider.destroy(&slot.handle).await;
                        } else if shared {
                            if let Some((provider, base_handle)) = shared_cleanup {
                                let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                            }
                            if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                                slot.active_sessions.remove(&session_id);
                                slot.last_used_ms = now_ms();
                            }
                        } else if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                        slot_freed.notify_waiters();
                    });
                    self.orch.track_cleanup(handle);
                } else {
                    {
                        let mut st = self.orch.state.lock();
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if shared {
                                slot.active_sessions.remove(&session_id);
                            } else {
                                if slot.state == SlotState::Busy {
                                    slot.state = SlotState::Idle;
                                }
                                slot.session = None;
                                slot.dirty = true;
                            }
                            slot.last_used_ms = now_ms();
                        }
                    }
                    self.orch.slot_freed.notify_waiters();
                }
            }
        }
    }
}
