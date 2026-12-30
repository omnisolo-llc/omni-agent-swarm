//! Session checkpointing, fork lineage, rewind, `AbandonDispatch`, and
//! `ReleaseSlot` coordination backed by [`agent_swarm_core::SessionCheckpointStore`]
//! and [`crate::state_store::OrchestratorStateStore`].

use crate::state_store::{OrchestratorStateStore, PersistedDispatchRow};
use crate::worktree_provisioner::WorktreeProvisioner;
use agent_swarm_core::{
    CheckpointState, DEFAULT_MAX_NESTED_SPAWN_DEPTH, DispatchOutcome, DispatchSafetyState, FenceToken, ForkOptions,
    LivenessProof, ReleasePolicy, Result, SessionCheckpoint, SessionCheckpointStore, SessionId, SlotLifecyclePhase,
    SwarmError, now_ms, plan_fork_checkpoint, trace_ancestry,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

/// Parameters for [`SessionCoordinator::register_dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRegistration {
    pub dispatch_id: String,
    pub run_id: Option<String>,
    pub task_id: String,
    pub session_id: String,
    pub slot_id: String,
    pub fence: FenceToken,
    pub spawn_depth: u32,
}

/// Outcome returned by [`SessionCoordinator::abandon_dispatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbandonDispatchOutcome {
    pub dispatch_id: String,
    pub session_id: String,
    pub previous_fence: u64,
    pub new_fence: u64,
    pub lifecycle_phase: SlotLifecyclePhase,
}

/// Outcome returned by [`SessionCoordinator::release_slot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSlotOutcome {
    pub dispatch_id: String,
    pub session_id: String,
    pub lifecycle_phase: SlotLifecyclePhase,
    pub trajectory_archived: bool,
    pub worktree_deleted: bool,
}

/// Coordinates durable `0600` atomic CAS session checkpoints, fork/rewind
/// operations, and proof-based `AbandonDispatch` / `ReleaseSlot` transitions.
pub struct SessionCoordinator {
    checkpoints: SessionCheckpointStore,
    store: Arc<OrchestratorStateStore>,
    worktrees: Option<Arc<WorktreeProvisioner>>,
    dispatches: Mutex<HashMap<String, DispatchSafetyState>>,
    ephemeral_dir: Option<PathBuf>,
}

impl Drop for SessionCoordinator {
    fn drop(&mut self) {
        if let Some(ref dir) = self.ephemeral_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl std::fmt::Debug for SessionCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCoordinator")
            .field("tracked_dispatches", &self.dispatches.lock().len())
            .finish_non_exhaustive()
    }
}

impl SessionCoordinator {
    /// Open or create a checkpoint-backed coordinator rooted at `checkpoint_dir`.
    pub fn new(
        checkpoint_dir: impl AsRef<Path>,
        store: Arc<OrchestratorStateStore>,
        worktrees: Option<Arc<WorktreeProvisioner>>,
    ) -> Result<Self> {
        let checkpoints = SessionCheckpointStore::new(checkpoint_dir.as_ref())
            .map_err(|e| SwarmError::Io(std::io::Error::other(format!("checkpoint store init failed: {e}"))))?;
        Ok(Self { checkpoints, store, worktrees, dispatches: Mutex::new(HashMap::new()), ephemeral_dir: None })
    }

    /// Create an ephemeral checkpoint coordinator backed by a temporary directory
    /// that is cleaned up automatically on drop.
    pub fn new_ephemeral(
        store: Arc<OrchestratorStateStore>,
        worktrees: Option<Arc<WorktreeProvisioner>>,
    ) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("agent-swarm-cp-{}", Uuid::new_v4().simple()));
        let checkpoints = SessionCheckpointStore::new(&dir)
            .map_err(|e| SwarmError::Io(std::io::Error::other(format!("checkpoint store init failed: {e}"))))?
            .with_sync_on_write(false);
        Ok(Self { checkpoints, store, worktrees, dispatches: Mutex::new(HashMap::new()), ephemeral_dir: Some(dir) })
    }

    /// Access the underlying atomic `0600` CAS [`SessionCheckpointStore`].
    #[must_use]
    pub fn checkpoint_store(&self) -> &SessionCheckpointStore {
        &self.checkpoints
    }

    /// Persist or update a session checkpoint atomically.
    pub fn save_checkpoint(&self, mut cp: SessionCheckpoint) -> Result<SessionCheckpoint> {
        self.checkpoints
            .save(&mut cp)
            .map_err(|e| SwarmError::InvalidRequest(format!("checkpoint save failed: {e}")))?;
        Ok(cp)
    }

    /// Load a persisted session checkpoint.
    pub fn load_checkpoint(&self, session_id: &str) -> Result<Option<SessionCheckpoint>> {
        self.checkpoints
            .load(session_id)
            .map_err(|e| SwarmError::InvalidRequest(format!("checkpoint load failed: {e}")))
    }

    /// Fork an existing session checkpoint into a child session enforcing the
    /// nested lineage cap (default `4` when `max_lineage_depth == 0`).
    pub fn fork_session(
        &self,
        parent_session_id: &str,
        child_session_id: Option<String>,
        child_working_dir: Option<String>,
        child_worktree_path: Option<String>,
        max_lineage_depth: u32,
    ) -> Result<SessionCheckpoint> {
        let parent = self
            .load_checkpoint(parent_session_id)?
            .ok_or_else(|| SwarmError::SessionNotFound(SessionId::new(parent_session_id)))?;
        let effective_cap = if max_lineage_depth == 0 {
            DEFAULT_MAX_NESTED_SPAWN_DEPTH
        } else {
            max_lineage_depth.min(DEFAULT_MAX_NESTED_SPAWN_DEPTH)
        };
        let plan = plan_fork_checkpoint(
            &parent,
            &ForkOptions { child_session_id, child_working_dir, child_worktree_path, max_lineage_depth: effective_cap },
            Some(now_ms() / 1000),
        )
        .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let mut child = plan.child;
        self.checkpoints
            .compare_and_save(&mut child, None)
            .map_err(|e| SwarmError::InvalidRequest(format!("fork checkpoint save failed: {e}")))?;
        Ok(child)
    }

    /// Rewind a session checkpoint to a prior target checkpoint or turn index,
    /// recording the rewind marker in metadata with optimistic CAS persistence.
    pub fn rewind_session(
        &self,
        session_id: &str,
        target_turn: Option<u64>,
        restore_workspace_ref: Option<String>,
    ) -> Result<SessionCheckpoint> {
        let updated = self
            .checkpoints
            .mutate(session_id, |cp| {
                cp.status = CheckpointState::Paused;
                cp.updated_at_epoch = now_ms() / 1000;
                if let Some(turn) = target_turn {
                    cp.metadata.insert("rewound_to_turn".into(), turn.to_string());
                }
                if let Some(ref wref) = restore_workspace_ref {
                    cp.metadata.insert("rewound_workspace_ref".into(), wref.clone());
                }
            })
            .map_err(|e| SwarmError::InvalidRequest(format!("rewind checkpoint failed: {e}")))?
            .ok_or_else(|| SwarmError::SessionNotFound(SessionId::new(session_id)))?;
        Ok(updated)
    }

    /// Trace fork ancestry from `session_id` back to its root.
    pub fn ancestry(&self, session_id: &str) -> Result<Vec<String>> {
        let all = self
            .checkpoints
            .list_all()
            .map_err(|e| SwarmError::Io(std::io::Error::other(format!("list checkpoints failed: {e}"))))?;
        Ok(trace_ancestry(session_id, &all))
    }

    /// Register and persist a new active dispatch safety state.
    pub fn register_dispatch(&self, reg: DispatchRegistration) -> Result<DispatchSafetyState> {
        let ts = now_ms();
        let st =
            DispatchSafetyState::new(&reg.dispatch_id, &reg.task_id, &reg.session_id, reg.fence, reg.spawn_depth, ts)
                .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let mut row = PersistedDispatchRow::from(&st);
        row.run_id = reg.run_id;
        row.slot_id = reg.slot_id;
        self.store.upsert_dispatch(&row)?;
        self.dispatches.lock().insert(reg.dispatch_id, st.clone());
        Ok(st)
    }

    /// Load a tracked dispatch safety state (hydrating from SQLite if needed).
    pub fn get_dispatch(&self, dispatch_id: &str) -> Result<Option<DispatchSafetyState>> {
        if let Some(st) = self.dispatches.lock().get(dispatch_id).cloned() {
            return Ok(Some(st));
        }
        let Some(row) = self.store.get_dispatch(dispatch_id)? else {
            return Ok(None);
        };
        let mut st = DispatchSafetyState::new(
            row.dispatch_id,
            row.task_id,
            row.session_id,
            FenceToken(row.fence_token),
            row.spawn_depth.min(DEFAULT_MAX_NESTED_SPAWN_DEPTH),
            row.created_at_ms,
        )
        .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        st.phase = agent_swarm_core::VersionedState::new(row.lifecycle_phase);
        st.liveness = row.liveness_proof;
        st.consecutive_failures = row.failure_count;
        st.trajectory_archived = row.trajectory_archived;
        self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        Ok(Some(st))
    }

    /// Abandon an active/silent dispatch: advances [`FenceToken`] strictly upward,
    /// transitions to `StopUnknown` without claiming `Destroyed`, persists both
    /// the dispatch row and retired fence in SQLite.
    pub fn abandon_dispatch(
        &self,
        dispatch_id: &str,
        next_fence: FenceToken,
        reason: &str,
        proof: LivenessProof,
    ) -> Result<AbandonDispatchOutcome> {
        let mut st = self
            .get_dispatch(dispatch_id)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown dispatch `{dispatch_id}`")))?;
        let previous_fence = st.fence.0;
        let advanced =
            st.abandon_dispatch(next_fence, reason, proof).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let sid = SessionId::new(st.session_id.clone());
        self.store.save_retired_fence(&sid, FenceToken(previous_fence))?;
        let row = PersistedDispatchRow::from(&st);
        self.store.upsert_dispatch(&row)?;
        self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        Ok(AbandonDispatchOutcome {
            dispatch_id: dispatch_id.to_owned(),
            session_id: st.session_id,
            previous_fence,
            new_fence: advanced.0,
            lifecycle_phase: st.phase.state,
        })
    }

    /// Bind exit evidence to the exact slot and generation that provided it.
    pub(crate) fn record_session_close(
        &self,
        session_id: &SessionId,
        slot_id: &str,
        fence: FenceToken,
        proof: Option<LivenessProof>,
    ) -> Result<()> {
        let phase = if proof.is_some() { SlotLifecyclePhase::Destroyed } else { SlotLifecyclePhase::StopUnknown };
        for row in self.store.list_dispatches_for_session(session_id.as_str())? {
            if row.lifecycle_phase == SlotLifecyclePhase::Destroyed
                || row.slot_id != slot_id
                || row.fence_token != fence.0
            {
                continue;
            }
            if let Some(exit) = &proof {
                self.confirm_destroyed(&row.dispatch_id, exit.clone())?;
            } else {
                self.mark_stop_unknown(
                    &row.dispatch_id,
                    LivenessProof::Unverifiable { reason: "session closed without verified process exit".into() },
                )?;
            }
        }
        self.store.record_session_close(session_id.as_str(), slot_id, fence, phase)
    }

    /// Confirm destruction of a dispatch's OS/container/MicroVM exit (`Destroyed`).
    /// Fails closed on silence, timeout, or `Unverifiable`.
    pub fn confirm_destroyed(&self, dispatch_id: &str, proof: LivenessProof) -> Result<DispatchSafetyState> {
        let mut st = self
            .get_dispatch(dispatch_id)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown dispatch `{dispatch_id}`")))?;
        st.mark_destroyed(proof).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        self.store.upsert_dispatch(&PersistedDispatchRow::from(&st))?;
        self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        Ok(st)
    }

    /// Transition an active dispatch `Active -> Settled -> Ended` (dormant and
    /// safely reopenable for follow-up dispatches on the same session).
    pub fn settle_and_end_dispatch(
        &self,
        dispatch_id: &str,
        outcome: DispatchOutcome,
    ) -> Result<Option<DispatchSafetyState>> {
        let Some(mut st) = self.get_dispatch(dispatch_id)? else {
            return Ok(None);
        };
        if st.phase.state == SlotLifecyclePhase::Active {
            st.settle(outcome).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
            let _ = st.end_reopenable();
            self.store.upsert_dispatch(&PersistedDispatchRow::from(&st))?;
            self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        }
        Ok(Some(st))
    }

    /// Record `StopUnknown` on an active/settled dispatch after silence or timeout
    /// without claiming process destruction.
    pub fn mark_stop_unknown(&self, dispatch_id: &str, proof: LivenessProof) -> Result<Option<DispatchSafetyState>> {
        let Some(mut st) = self.get_dispatch(dispatch_id)? else {
            return Ok(None);
        };
        if st.phase.state != SlotLifecyclePhase::Destroyed {
            st.record_stop_unknown(proof).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
            self.store.upsert_dispatch(&PersistedDispatchRow::from(&st))?;
            self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        }
        Ok(Some(st))
    }

    /// `ReleaseSlot`: archives trajectory/output before teardown and deletes an
    /// attached worktree ONLY when `delete_worktree == true` AND the dispatch has
    /// proven `Destroyed` via `ExitConfirmed`.
    pub fn release_slot(
        &self,
        dispatch_id: &str,
        archive_trajectory: bool,
        delete_worktree: bool,
        worktree_policy: ReleasePolicy,
    ) -> Result<ReleaseSlotOutcome> {
        let mut st = self
            .get_dispatch(dispatch_id)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown dispatch `{dispatch_id}`")))?;
        if archive_trajectory {
            st.mark_trajectory_archived();
        }
        st.verify_release_slot(delete_worktree).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let mut worktree_deleted = false;
        if delete_worktree {
            if let Some(ref wt) = self.worktrees {
                let sid = SessionId::new(st.session_id.clone());
                worktree_deleted = wt.release_for_session_with_proof(&sid, &st, worktree_policy)?;
            }
        }
        self.store.upsert_dispatch(&PersistedDispatchRow::from(&st))?;
        self.dispatches.lock().insert(dispatch_id.to_owned(), st.clone());
        Ok(ReleaseSlotOutcome {
            dispatch_id: dispatch_id.to_owned(),
            session_id: st.session_id,
            lifecycle_phase: st.phase.state,
            trajectory_archived: st.trajectory_archived,
            worktree_deleted,
        })
    }

    /// Construct a fresh [`SessionCheckpoint`] helper for a newly started session.
    #[must_use]
    pub fn build_checkpoint(
        session_id: &SessionId,
        harness_id: &str,
        working_dir: &str,
        initial_prompt: Option<String>,
        worktree_path: Option<String>,
    ) -> SessionCheckpoint {
        let ts = now_ms() / 1000;
        SessionCheckpoint {
            session_id: session_id.as_str().to_owned(),
            harness_id: harness_id.to_owned(),
            command: harness_id.to_owned(),
            args: Vec::new(),
            working_dir: working_dir.to_owned(),
            initial_prompt,
            current_retry_count: 0,
            status: CheckpointState::Running,
            exit_code: None,
            last_error_summary: None,
            created_at_epoch: ts,
            updated_at_epoch: ts,
            storage_generation: None,
            parent_session_id: None,
            lineage_depth: 0,
            forked_at_epoch: None,
            worktree_path,
            metadata: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_fork_rewind_abandon_and_release_slot_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let coord = SessionCoordinator::new(dir.path().join("cp"), Arc::clone(&store), None).unwrap();

        let root = SessionCoordinator::build_checkpoint(
            &SessionId::new("ses-root"),
            "codex",
            "/tmp/work",
            Some("start".into()),
            None,
        );
        coord.save_checkpoint(root).unwrap();

        // Fork up to depth 4; depth 5 fails closed.
        let mut parent_id = "ses-root".to_owned();
        for depth in 1..=4 {
            let child_id = format!("ses-d{depth}");
            let child = coord.fork_session(&parent_id, Some(child_id.clone()), None, None, 0).unwrap();
            assert_eq!(child.lineage_depth, depth);
            parent_id = child_id;
        }
        assert!(coord.fork_session(&parent_id, Some("ses-d5".into()), None, None, 0).is_err());
        assert_eq!(coord.ancestry("ses-d2").unwrap(), vec!["ses-d2", "ses-d1", "ses-root"]);

        // Rewind marks target turn and workspace ref.
        let rewound = coord.rewind_session("ses-root", Some(2), Some("git:abc123".into())).unwrap();
        assert_eq!(rewound.status, CheckpointState::Paused);
        assert_eq!(rewound.metadata.get("rewound_to_turn").map(String::as_str), Some("2"));

        // Register dispatch -> AbandonDispatch advances fence -> ReleaseSlot requires archive + Destroyed for worktree delete.
        coord
            .register_dispatch(DispatchRegistration {
                dispatch_id: "disp-1".into(),
                run_id: Some("run-1".into()),
                task_id: "tsk-1".into(),
                session_id: "ses-root".into(),
                slot_id: "slot-1".into(),
                fence: FenceToken(1),
                spawn_depth: 0,
            })
            .unwrap();
        let ab = coord
            .abandon_dispatch("disp-1", FenceToken(2), "timeout", LivenessProof::SilentTimeout { elapsed_ms: 5_000 })
            .unwrap();
        assert_eq!((ab.previous_fence, ab.new_fence, ab.lifecycle_phase), (1, 2, SlotLifecyclePhase::StopUnknown));

        // ReleaseSlot without archiving fails; ReleaseSlot with delete_worktree=true in StopUnknown fails.
        assert!(coord.release_slot("disp-1", false, false, ReleasePolicy::SafeOnly).is_err());
        assert!(coord.release_slot("disp-1", true, true, ReleasePolicy::SafeOnly).is_err());
        // Archiving without deleting worktree is allowed in StopUnknown.
        let rel = coord.release_slot("disp-1", true, false, ReleasePolicy::SafeOnly).unwrap();
        assert!(rel.trajectory_archived && !rel.worktree_deleted);
    }
}
