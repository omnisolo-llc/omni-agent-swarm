//! Proof-based dispatch/slot teardown lifecycle (`Settled` / `Ended` / `StopUnknown` / `Destroyed`),
//! `AbandonDispatch` fence advancement, `ReleaseSlot` trajectory-archival guard,
//! nested spawn depth cap (`4`), and 3-failure per-task circuit breaker.
//!
//! Core safety invariant: silence, timeout, or an `Unverifiable` liveness probe
//! NEVER proves `Destroyed` and NEVER authorizes automatic worktree deletion or
//! blind retry.

use crate::ids::FenceToken;
use crate::lifecycle::{LifecycleError, LifecycleFamily, LifecycleState, VersionedState};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Default maximum nested worker/subagent spawn depth (`0` = root, `4` = deepest child).
pub const DEFAULT_MAX_NESTED_SPAWN_DEPTH: u32 = 4;

/// Default consecutive per-task failure count that trips the circuit breaker.
pub const DEFAULT_CIRCUIT_BREAKER_FAILURES: u32 = 3;

/// Proof of underlying OS process / container / MicroVM liveness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "proof", rename_all = "snake_case")]
pub enum LivenessProof {
    /// Handle was explicitly observed alive.
    RunningConfirmed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handle_id: Option<String>,
        observed_at_ms: u64,
    },
    /// Underlying process/container/MicroVM exit was explicitly confirmed (e.g. `waitpid`, Docker inspect, K8s status).
    ExitConfirmed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
        source: String,
        observed_at_ms: u64,
    },
    /// Dispatch went silent or timed out without proving process termination.
    SilentTimeout { elapsed_ms: u64 },
    /// Daemon could not verify process liveness (e.g. after daemon restart or remote link loss).
    Unverifiable { reason: String },
}

impl LivenessProof {
    /// Returns `true` ONLY when termination has been explicitly confirmed by the
    /// OS/container/MicroVM runtime. Silence, timeout, or `Unverifiable` NEVER
    /// prove destruction.
    #[must_use]
    pub const fn proves_destroyed(&self) -> bool {
        matches!(self, Self::ExitConfirmed { .. })
    }
}

/// Proof-based 3+1 lifecycle phase separating logical outcome, dormant slot
/// reuse, unconfirmed stop, and proven destruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLifecyclePhase {
    /// Actively executing a dispatch.
    Active,
    /// Task/attempt outcome has been recorded; underlying process may still be live.
    Settled,
    /// Slot is dormant and safely reopenable via a follow-up dispatch.
    Ended,
    /// Stop/abandon was requested, or silence/timeout/restart prevented proving exit.
    /// Automatic worktree deletion and blind retry are forbidden in this phase.
    StopUnknown,
    /// Underlying process/container/MicroVM exit has been proven via [`LivenessProof::ExitConfirmed`].
    Destroyed,
}

impl fmt::Display for SlotLifecyclePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Active => "active",
            Self::Settled => "settled",
            Self::Ended => "ended",
            Self::StopUnknown => "stop_unknown",
            Self::Destroyed => "destroyed",
        })
    }
}

impl SlotLifecyclePhase {
    /// Parse a persisted wire/SQLite phase label.
    #[must_use]
    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "settled" => Some(Self::Settled),
            "ended" => Some(Self::Ended),
            "stop_unknown" => Some(Self::StopUnknown),
            "destroyed" => Some(Self::Destroyed),
            _ => None,
        }
    }
}

impl LifecycleState for SlotLifecyclePhase {
    const FAMILY: LifecycleFamily = LifecycleFamily::Dispatch;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Destroyed)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use SlotLifecyclePhase::*;
        matches!(
            (self, next),
            (Active, Settled | StopUnknown | Destroyed)
                | (Settled, Ended | StopUnknown | Destroyed)
                | (Ended, Active | StopUnknown | Destroyed)
                | (StopUnknown, Destroyed)
        )
    }
}

/// Recorded logical outcome once a dispatch is `Settled` or abandoned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DispatchOutcome {
    Succeeded,
    Failed { reason: String },
    Cancelled,
    Abandoned { new_fence: FenceToken, reason: String },
    CircuitBroken { failures: u32, reason: String },
}

/// Outcome of recording a task failure against the per-task circuit breaker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CircuitBreakerDecision {
    /// Retry is permitted (`failures < limit`).
    AllowRetry { failures: u32, remaining: u32 },
    /// Circuit breaker tripped (`failures >= limit`); further automatic retries are refused.
    Tripped { failures: u32, limit: u32, reason: String },
}

/// Errors produced by [`DispatchSafetyState`] and nested spawn / teardown guards.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum DispatchSafetyError {
    /// Illegal phase transition.
    #[error("lifecycle transition rejected: {0}")]
    InvalidTransition(String),
    /// Caller attempted to mark `Destroyed` without `LivenessProof::ExitConfirmed`.
    #[error("cannot mark slot destroyed without confirmed exit proof (got {proof_kind})")]
    UnprovenDestruction { proof_kind: String },
    /// Abandoning a dispatch requires advancing the fence token strictly upward.
    #[error("abandon_dispatch must advance fence token beyond {current} (got {proposed})")]
    FenceDidNotAdvance { current: u64, proposed: u64 },
    /// Releasing a slot requires trajectory/output archival first.
    #[error("release_slot refused: trajectory/output must be archived before teardown")]
    TrajectoryNotArchived,
    /// Worktree deletion was refused because process exit is not proven.
    #[error("worktree deletion refused in phase `{phase}`: process exit is not proven")]
    WorktreeDeletionRefused { phase: String },
    /// Nested spawn depth exceeded the configured cap.
    #[error("nested spawn depth {requested_depth} exceeds maximum allowed depth {max_depth}")]
    NestedDepthCapExceeded { requested_depth: u32, max_depth: u32 },
    /// Per-task circuit breaker already tripped.
    #[error("task circuit breaker tripped after {failures} consecutive failures")]
    CircuitBreakerTripped { failures: u32 },
}

impl From<LifecycleError> for DispatchSafetyError {
    fn from(e: LifecycleError) -> Self {
        Self::InvalidTransition(e.to_string())
    }
}

/// Validate a nested worker spawn depth against `max_depth` (defaults to
/// [`DEFAULT_MAX_NESTED_SPAWN_DEPTH`] = `4` when `max_depth == 0`).
pub fn check_nested_spawn_depth(parent_depth: u32, max_depth: u32) -> Result<u32, DispatchSafetyError> {
    let cap = if max_depth == 0 { DEFAULT_MAX_NESTED_SPAWN_DEPTH } else { max_depth };
    let next = parent_depth
        .checked_add(1)
        .ok_or(DispatchSafetyError::NestedDepthCapExceeded { requested_depth: u32::MAX, max_depth: cap })?;
    if next > cap {
        return Err(DispatchSafetyError::NestedDepthCapExceeded { requested_depth: next, max_depth: cap });
    }
    Ok(next)
}

/// Proof-based dispatch & slot safety state machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchSafetyState {
    pub dispatch_id: String,
    pub task_id: String,
    pub session_id: String,
    pub fence: FenceToken,
    pub phase: VersionedState<SlotLifecyclePhase>,
    pub outcome: Option<DispatchOutcome>,
    pub liveness: LivenessProof,
    pub spawn_depth: u32,
    pub max_spawn_depth: u32,
    pub consecutive_failures: u32,
    pub circuit_breaker_limit: u32,
    pub trajectory_archived: bool,
}

impl DispatchSafetyState {
    /// Initialize a new active dispatch state with depth validation.
    pub fn new(
        dispatch_id: impl Into<String>,
        task_id: impl Into<String>,
        session_id: impl Into<String>,
        fence: FenceToken,
        spawn_depth: u32,
        observed_at_ms: u64,
    ) -> Result<Self, DispatchSafetyError> {
        if spawn_depth > DEFAULT_MAX_NESTED_SPAWN_DEPTH {
            return Err(DispatchSafetyError::NestedDepthCapExceeded {
                requested_depth: spawn_depth,
                max_depth: DEFAULT_MAX_NESTED_SPAWN_DEPTH,
            });
        }
        Ok(Self {
            dispatch_id: dispatch_id.into(),
            task_id: task_id.into(),
            session_id: session_id.into(),
            fence,
            phase: VersionedState::new(SlotLifecyclePhase::Active),
            outcome: None,
            liveness: LivenessProof::RunningConfirmed { pid: None, handle_id: None, observed_at_ms },
            spawn_depth,
            max_spawn_depth: DEFAULT_MAX_NESTED_SPAWN_DEPTH,
            consecutive_failures: 0,
            circuit_breaker_limit: DEFAULT_CIRCUIT_BREAKER_FAILURES,
            trajectory_archived: false,
        })
    }

    /// Record the logical outcome of the active dispatch (`Active -> Settled`).
    pub fn settle(&mut self, outcome: DispatchOutcome) -> Result<(), DispatchSafetyError> {
        self.phase.transition(SlotLifecyclePhase::Settled)?;
        if matches!(outcome, DispatchOutcome::Succeeded) {
            self.consecutive_failures = 0;
        }
        self.outcome = Some(outcome);
        Ok(())
    }

    /// Transition a settled dispatch into the dormant reopenable `Ended` phase
    /// (`Settled -> Ended`).
    pub fn end_reopenable(&mut self) -> Result<(), DispatchSafetyError> {
        self.phase.transition(SlotLifecyclePhase::Ended)?;
        Ok(())
    }

    /// Reopen a dormant `Ended` slot for a follow-up dispatch (`Ended -> Active`).
    /// Refuses `StopUnknown`, `Destroyed`, or tripped circuit breakers.
    pub fn reopen_for_followup(&mut self, next_dispatch_id: impl Into<String>) -> Result<(), DispatchSafetyError> {
        if self.is_circuit_broken() {
            return Err(DispatchSafetyError::CircuitBreakerTripped { failures: self.consecutive_failures });
        }
        self.phase.transition(SlotLifecyclePhase::Active)?;
        self.dispatch_id = next_dispatch_id.into();
        self.outcome = None;
        self.trajectory_archived = false;
        Ok(())
    }

    /// Abandon an in-flight or silent dispatch without claiming the process
    /// exited: strictly advances [`FenceToken`] so stale holders cannot commit
    /// results and transitions to [`SlotLifecyclePhase::StopUnknown`].
    pub fn abandon_dispatch(
        &mut self,
        next_fence: FenceToken,
        reason: impl Into<String>,
        proof: LivenessProof,
    ) -> Result<FenceToken, DispatchSafetyError> {
        if next_fence.0 <= self.fence.0 {
            return Err(DispatchSafetyError::FenceDidNotAdvance { current: self.fence.0, proposed: next_fence.0 });
        }
        if proof.proves_destroyed() {
            return Err(DispatchSafetyError::InvalidTransition(
                "abandon_dispatch must not claim Destroyed; call mark_destroyed with ExitConfirmed instead".into(),
            ));
        }
        if self.phase.state != SlotLifecyclePhase::StopUnknown {
            self.phase.transition(SlotLifecyclePhase::StopUnknown)?;
        }
        let reason = reason.into();
        self.fence = next_fence;
        self.liveness = proof;
        self.outcome = Some(DispatchOutcome::Abandoned { new_fence: next_fence, reason });
        Ok(next_fence)
    }

    /// Record a silence/timeout/unverifiable stop without claiming `Destroyed`.
    pub fn record_stop_unknown(&mut self, proof: LivenessProof) -> Result<(), DispatchSafetyError> {
        if proof.proves_destroyed() {
            return Err(DispatchSafetyError::InvalidTransition(
                "record_stop_unknown expects a non-exit proof; use mark_destroyed for ExitConfirmed".into(),
            ));
        }
        if self.phase.state != SlotLifecyclePhase::StopUnknown {
            self.phase.transition(SlotLifecyclePhase::StopUnknown)?;
        }
        self.liveness = proof;
        Ok(())
    }

    /// Mark the underlying process/container/MicroVM as `Destroyed`.
    /// Fails closed unless `proof` is [`LivenessProof::ExitConfirmed`].
    pub fn mark_destroyed(&mut self, proof: LivenessProof) -> Result<(), DispatchSafetyError> {
        if !proof.proves_destroyed() {
            let proof_kind = match proof {
                LivenessProof::RunningConfirmed { .. } => "running_confirmed",
                LivenessProof::SilentTimeout { .. } => "silent_timeout",
                LivenessProof::Unverifiable { .. } => "unverifiable",
                LivenessProof::ExitConfirmed { .. } => "exit_confirmed",
            };
            return Err(DispatchSafetyError::UnprovenDestruction { proof_kind: proof_kind.into() });
        }
        if self.phase.state != SlotLifecyclePhase::Destroyed {
            self.phase.transition(SlotLifecyclePhase::Destroyed)?;
        }
        self.liveness = proof;
        Ok(())
    }

    /// Record that trajectory/output has been durably archived prior to slot teardown.
    pub fn mark_trajectory_archived(&mut self) {
        self.trajectory_archived = true;
    }

    /// Returns `true` ONLY when automatic worktree deletion is strictly safe:
    /// process exit is proven (`Destroyed` + `ExitConfirmed`) AND trajectory
    /// has been archived.
    #[must_use]
    pub fn can_delete_worktree(&self) -> bool {
        self.phase.state == SlotLifecyclePhase::Destroyed
            && self.liveness.proves_destroyed()
            && self.trajectory_archived
    }

    /// Verify pre-conditions for `ReleaseSlot` (archives trajectory before
    /// teardown and indicates whether the associated worktree may be removed).
    pub fn verify_release_slot(&self, delete_worktree: bool) -> Result<(), DispatchSafetyError> {
        if !self.trajectory_archived {
            return Err(DispatchSafetyError::TrajectoryNotArchived);
        }
        if delete_worktree && !self.can_delete_worktree() {
            return Err(DispatchSafetyError::WorktreeDeletionRefused { phase: self.phase.state.to_string() });
        }
        Ok(())
    }

    /// Record one failure against the per-task circuit breaker (default 3 failures).
    pub fn record_failure(&mut self, reason: impl Into<String>) -> CircuitBreakerDecision {
        let reason = reason.into();
        let limit = self.circuit_breaker_limit.max(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= limit {
            self.outcome =
                Some(DispatchOutcome::CircuitBroken { failures: self.consecutive_failures, reason: reason.clone() });
            CircuitBreakerDecision::Tripped { failures: self.consecutive_failures, limit, reason }
        } else {
            CircuitBreakerDecision::AllowRetry {
                failures: self.consecutive_failures,
                remaining: limit.saturating_sub(self.consecutive_failures),
            }
        }
    }

    /// Returns `true` once the per-task failure circuit breaker has tripped.
    #[must_use]
    pub fn is_circuit_broken(&self) -> bool {
        self.consecutive_failures >= self.circuit_breaker_limit.max(1)
    }

    /// Validate spawning a child worker from this dispatch's `spawn_depth`.
    pub fn next_child_depth(&self) -> Result<u32, DispatchSafetyError> {
        check_nested_spawn_depth(self.spawn_depth, self.max_spawn_depth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_and_unverifiable_never_prove_destroyed_or_allow_worktree_deletion() {
        let mut st = DispatchSafetyState::new("d1", "t1", "s1", FenceToken(1), 0, 100).unwrap();
        st.mark_trajectory_archived();
        assert!(!st.can_delete_worktree());

        for bad_proof in [
            LivenessProof::SilentTimeout { elapsed_ms: 30_000 },
            LivenessProof::Unverifiable { reason: "daemon restarted".into() },
            LivenessProof::RunningConfirmed { pid: Some(42), handle_id: None, observed_at_ms: 200 },
        ] {
            assert!(!bad_proof.proves_destroyed());
            assert!(matches!(
                st.mark_destroyed(bad_proof.clone()),
                Err(DispatchSafetyError::UnprovenDestruction { .. })
            ));
            assert!(!st.can_delete_worktree());
        }

        // Abandon advances fence into StopUnknown without claiming Destroyed.
        assert!(matches!(
            st.abandon_dispatch(FenceToken(1), "stale", LivenessProof::SilentTimeout { elapsed_ms: 5_000 }),
            Err(DispatchSafetyError::FenceDidNotAdvance { current: 1, proposed: 1 })
        ));
        let new_fence =
            st.abandon_dispatch(FenceToken(2), "timeout", LivenessProof::SilentTimeout { elapsed_ms: 5_000 }).unwrap();
        assert_eq!(new_fence, FenceToken(2));
        assert_eq!(st.phase.state, SlotLifecyclePhase::StopUnknown);
        assert!(!st.can_delete_worktree());
        assert!(matches!(st.verify_release_slot(true), Err(DispatchSafetyError::WorktreeDeletionRefused { .. })));
        // ReleaseSlot WITHOUT deleting worktree is permitted once trajectory is archived.
        assert!(st.verify_release_slot(false).is_ok());

        // Only confirmed OS/container exit unlocks Destroyed + worktree deletion.
        st.mark_destroyed(LivenessProof::ExitConfirmed {
            exit_code: Some(0),
            signal: None,
            source: "waitpid".into(),
            observed_at_ms: 500,
        })
        .unwrap();
        assert_eq!(st.phase.state, SlotLifecyclePhase::Destroyed);
        assert!(st.can_delete_worktree());
        assert!(st.verify_release_slot(true).is_ok());
    }

    #[test]
    fn settled_ended_reopen_and_release_slot_archive_guard() {
        let mut st = DispatchSafetyState::new("d1", "t1", "s1", FenceToken(1), 0, 100).unwrap();
        st.settle(DispatchOutcome::Succeeded).unwrap();
        assert_eq!(st.phase.state, SlotLifecyclePhase::Settled);
        st.end_reopenable().unwrap();
        assert_eq!(st.phase.state, SlotLifecyclePhase::Ended);
        // Reopening Ended slot succeeds for follow-up dispatches.
        st.reopen_for_followup("d2").unwrap();
        assert_eq!(st.phase.state, SlotLifecyclePhase::Active);
        assert_eq!(st.dispatch_id, "d2");
        assert!(!st.trajectory_archived);
        // ReleaseSlot refuses teardown before trajectory is archived.
        assert_eq!(st.verify_release_slot(false), Err(DispatchSafetyError::TrajectoryNotArchived));
    }

    #[test]
    fn nested_depth_cap_enforces_four_and_circuit_breaker_trips_at_three() {
        assert_eq!(check_nested_spawn_depth(0, 0).unwrap(), 1);
        assert_eq!(check_nested_spawn_depth(3, 0).unwrap(), 4);
        assert!(matches!(
            check_nested_spawn_depth(4, 0),
            Err(DispatchSafetyError::NestedDepthCapExceeded { requested_depth: 5, max_depth: 4 })
        ));
        assert!(DispatchSafetyState::new("d", "t", "s", FenceToken(1), 5, 0).is_err());

        let mut st = DispatchSafetyState::new("d1", "t1", "s1", FenceToken(1), 0, 100).unwrap();
        assert_eq!(st.record_failure("err1"), CircuitBreakerDecision::AllowRetry { failures: 1, remaining: 2 });
        assert_eq!(st.record_failure("err2"), CircuitBreakerDecision::AllowRetry { failures: 2, remaining: 1 });
        assert!(matches!(st.record_failure("err3"), CircuitBreakerDecision::Tripped { failures: 3, limit: 3, .. }));
        assert!(st.is_circuit_broken());
    }
}
