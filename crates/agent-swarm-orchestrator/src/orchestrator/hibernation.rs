//! Combine durable state with the live supervisor snapshot before evicting an idle session.

use super::{SessionEntry, SlotState, SwarmOrchestrator};
use agent_swarm_core::{HarnessKind, SessionAttentionState, SessionId, SlotLifecyclePhase};
use agent_swarm_harnesses::observability::SessionAttentionState as HarnessAttentionState;
use agent_swarm_harnesses::{
    AttentionUpdate, HibernationBlockReason, HibernationCandidate, HibernationDecision, HibernationPolicy,
    evaluate_hibernation,
};

pub(super) struct HibernationProbe {
    pub(super) session_id: SessionId,
    harness: HarnessKind,
    busy: bool,
    observed: Option<AttentionUpdate>,
    last_used_ms: u64,
    awaiting_permission: bool,
    awaiting_question_answer: bool,
    has_active_task: bool,
    active_viewers: usize,
    native_handle: Option<String>,
}

impl HibernationProbe {
    pub(super) fn snapshot(session_id: &SessionId, e: &SessionEntry, slot_busy: bool) -> Self {
        Self {
            session_id: session_id.clone(),
            harness: e.harness.clone(),
            observed: e.supervisor.observed_attention(),
            busy: e.busy || slot_busy,
            last_used_ms: e.last_used_ms,
            awaiting_permission: e.awaiting_permission,
            awaiting_question_answer: e.awaiting_question_answer,
            has_active_task: e.active_task_id.is_some(),
            active_viewers: e.supervisor.active_subscribers(),
            native_handle: e.supervisor.try_native_handle(),
        }
    }
}

impl SwarmOrchestrator {
    /// Evaluate conservative idle-hibernation eligibility for a live session at `now`.
    ///
    /// Returns `None` when `session_id` is not currently a live session.
    #[must_use]
    pub fn evaluate_session_hibernation(&self, session_id: &SessionId, now: u64) -> Option<HibernationDecision> {
        let snap = {
            let st = self.state.lock();
            let e = st.sessions.get(session_id)?;
            let slot_busy = !e.shared_session && st.pool.get(&e.slot_id).is_some_and(|s| s.state == SlotState::Busy);
            HibernationProbe::snapshot(session_id, e, slot_busy)
        };
        Some(self.evaluate_hibernation_probe(&snap, now))
    }

    pub(super) fn evaluate_hibernation_probe(&self, probe: &HibernationProbe, now: u64) -> HibernationDecision {
        let pending_permissions = self
            .hitl_broker
            .list_pending_permissions(Some(probe.session_id.as_str()))
            .len()
            .max(usize::from(probe.awaiting_permission));
        let core_attention = self.hitl_broker.attention_state(&probe.session_id);
        let attention_state = if probe.busy {
            HarnessAttentionState::Working
        } else if pending_permissions > 0 || core_attention == SessionAttentionState::NeedsPermission {
            HarnessAttentionState::WaitingForApproval
        } else if probe.awaiting_question_answer
            || self.hitl_broker.has_open_questions(&probe.session_id)
            || core_attention == SessionAttentionState::WaitingForAnswer
        {
            HarnessAttentionState::WaitingForInput
        } else if matches!(
            core_attention,
            SessionAttentionState::Thinking | SessionAttentionState::RunningTool | SessionAttentionState::Stalled
        ) {
            HarnessAttentionState::Working
        } else {
            probe.observed.as_ref().map_or(HarnessAttentionState::IdleDone, |update| update.state)
        };

        let unavailable =
            || HibernationDecision::Ineligible { reasons: vec![HibernationBlockReason::StateUnavailable] };
        let Ok(dispatches) = self.state_store.list_dispatches_for_session(probe.session_id.as_str()) else {
            return unavailable();
        };
        let Ok(runs) = self.state_store.list_runs(None) else {
            return unavailable();
        };
        let persisted_unsettled = dispatches
            .into_iter()
            .filter(|d| matches!(d.lifecycle_phase, SlotLifecyclePhase::Active | SlotLifecyclePhase::StopUnknown))
            .count();
        let unsettled_dispatches = persisted_unsettled.max(usize::from(probe.has_active_task));

        let live_child_workers = runs
            .into_iter()
            .filter(|r| {
                r.coordinator_session_id.as_deref() == Some(probe.session_id.as_str())
                    && !matches!(r.status.as_str(), "completed" | "failed" | "cancelled")
            })
            .count();

        let candidate = HibernationCandidate {
            session_id: probe.session_id.clone(),
            harness: probe.harness.clone(),
            attention_state,
            idle_since_ms: probe.last_used_ms,
            active_viewers: probe.active_viewers,
            unsettled_dispatches,
            live_child_workers: live_child_workers.max(probe.observed.as_ref().map_or(0, |u| u.active_subagents)),
            pending_permissions,
            native_handle: probe.native_handle.clone(),
            // `discard_session_if_idle` exports and persists a SessionCapsule prior to close.
            has_capsule: true,
        };
        let policy = HibernationPolicy {
            idle_ttl_ms: self.cfg.session_idle_ttl_ms,
            require_resume_handle: true,
            allow_capsule_fallback: true,
        };
        evaluate_hibernation(&policy, &candidate, now)
    }
}
