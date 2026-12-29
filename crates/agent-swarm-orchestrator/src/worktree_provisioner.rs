//! Session-scoped worktree provisioning backed by
//! [`agent_swarm_core::WorktreeBatchManager`] with proof-based teardown safety.
//!
//! Worktrees are only automatically removed when the associated dispatch has
//! proven [`agent_swarm_core::SlotLifecyclePhase::Destroyed`] via
//! [`agent_swarm_core::LivenessProof::ExitConfirmed`] AND archived its
//! trajectory, AND the worktree passes the clean-worktree guard (unless an
//! operator supplies [`ReleasePolicy::ForceOverride`]).

use agent_swarm_core::{
    DispatchSafetyState, LivenessProof, ReleasePolicy, Result, SessionId, SlotLifecyclePhase, SwarmError,
    WorktreeBatchConfig, WorktreeBatchManager, WorktreeSlot, WorktreeSlotRequest,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::PathBuf;

/// Coordinates isolated git/jj worktrees for live orchestrator sessions.
#[derive(Debug)]
pub struct WorktreeProvisioner {
    batch: WorktreeBatchManager,
    session_slots: Mutex<HashMap<SessionId, WorktreeSlot>>,
}

impl WorktreeProvisioner {
    /// Create a provisioner with the given bounded [`WorktreeBatchConfig`].
    pub fn new(config: WorktreeBatchConfig) -> Result<Self> {
        Ok(Self { batch: WorktreeBatchManager::new(config)?, session_slots: Mutex::new(HashMap::new()) })
    }

    /// Provision an isolated worktree for `session_id` from `repo_root`.
    pub fn provision_for_session(
        &self,
        session_id: &SessionId,
        repo_root: PathBuf,
        base_ref: Option<String>,
        branch_name: Option<String>,
    ) -> Result<WorktreeSlot> {
        if let Some(existing) = self.session_slots.lock().get(session_id).cloned() {
            return Ok(existing);
        }
        let slot = self.batch.acquire_slot(WorktreeSlotRequest {
            repo_root,
            session_id: session_id.as_str().to_owned(),
            base_ref,
            branch_name,
        })?;
        self.session_slots.lock().insert(session_id.clone(), slot.clone());
        Ok(slot)
    }

    /// Look up the worktree slot bound to `session_id`, if any.
    #[must_use]
    pub fn slot_for_session(&self, session_id: &SessionId) -> Option<WorktreeSlot> {
        self.session_slots.lock().get(session_id).cloned()
    }

    /// Number of active worktree slots.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.batch.active_slot_count()
    }

    /// List all active provisioned worktree slots.
    #[must_use]
    pub fn list_slots(&self) -> Vec<WorktreeSlot> {
        self.batch.list_slots()
    }

    /// Release a session's worktree ONLY when `safety` proves destruction
    /// (`Destroyed` + `ExitConfirmed` + trajectory archived).
    ///
    /// Silence, timeout, or `StopUnknown` NEVER deletes a worktree; this method
    /// returns `Ok(false)` (preserved) or an error if deletion was explicitly
    /// demanded without proof.
    pub fn release_for_session_with_proof(
        &self,
        session_id: &SessionId,
        safety: &DispatchSafetyState,
        policy: ReleasePolicy,
    ) -> Result<bool> {
        let Some(slot) = self.session_slots.lock().get(session_id).cloned() else {
            return Ok(false);
        };
        if !safety.can_delete_worktree() {
            return Err(SwarmError::InvalidRequest(format!(
                "refusing to delete worktree `{}` for session `{}` in phase `{}`: process exit is not proven or trajectory is not archived",
                slot.provisioned.worktree_path.display(),
                session_id,
                safety.phase.state
            )));
        }
        self.batch.release_slot(&slot.slot_id, policy)?;
        self.session_slots.lock().remove(session_id);
        Ok(true)
    }

    /// Convenience release check using an explicit `(phase, liveness, archived)` triple.
    pub fn release_if_proven_destroyed(
        &self,
        session_id: &SessionId,
        phase: SlotLifecyclePhase,
        liveness: &LivenessProof,
        trajectory_archived: bool,
        policy: ReleasePolicy,
    ) -> Result<bool> {
        let Some(slot) = self.session_slots.lock().get(session_id).cloned() else {
            return Ok(false);
        };
        if phase != SlotLifecyclePhase::Destroyed || !liveness.proves_destroyed() || !trajectory_archived {
            return Err(SwarmError::InvalidRequest(format!(
                "refusing worktree deletion for session `{session_id}`: requires Destroyed + ExitConfirmed + archived trajectory (got phase `{phase}`)"
            )));
        }
        self.batch.release_slot(&slot.slot_id, policy)?;
        self.session_slots.lock().remove(session_id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::{FenceToken, WorktreeConfig, WorktreeLocationMode};
    use std::process::Command;

    fn init_repo(dir: &std::path::Path) {
        std::fs::create_dir_all(dir).unwrap();
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.name", "Swarm Test"],
            &["config", "user.email", "test@example.com"],
        ] {
            assert!(Command::new("git").current_dir(dir).args(args).status().unwrap().success());
        }
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        assert!(Command::new("git").current_dir(dir).args(["add", "README.md"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(dir).args(["commit", "-m", "init"]).status().unwrap().success());
    }

    #[test]
    fn refuses_worktree_deletion_on_stop_unknown_and_allows_after_exit_confirmed() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        init_repo(&repo);

        let prov = WorktreeProvisioner::new(WorktreeBatchConfig {
            max_total_slots: 4,
            max_slots_per_repo: 2,
            worktree: WorktreeConfig {
                location_mode: WorktreeLocationMode::DedicatedRoot,
                dedicated_root: Some(tmp.path().join("wts")),
                ..WorktreeConfig::default()
            },
            ..WorktreeBatchConfig::default()
        })
        .unwrap();

        let sid = SessionId::new("ses-wt-1");
        let slot = prov.provision_for_session(&sid, repo, None, None).unwrap();
        assert!(slot.provisioned.worktree_path.is_dir());

        let mut safety = DispatchSafetyState::new("d1", "t1", sid.as_str(), FenceToken(1), 0, 100).unwrap();
        safety.abandon_dispatch(FenceToken(2), "timeout", LivenessProof::SilentTimeout { elapsed_ms: 10_000 }).unwrap();
        safety.mark_trajectory_archived();

        // StopUnknown MUST refuse worktree deletion and preserve files on disk.
        assert!(prov.release_for_session_with_proof(&sid, &safety, ReleasePolicy::SafeOnly).is_err());
        assert!(slot.provisioned.worktree_path.is_dir());

        // Confirmed exit unlocks clean SafeOnly removal.
        safety
            .mark_destroyed(LivenessProof::ExitConfirmed {
                exit_code: Some(0),
                signal: None,
                source: "waitpid".into(),
                observed_at_ms: 200,
            })
            .unwrap();
        assert!(prov.release_for_session_with_proof(&sid, &safety, ReleasePolicy::SafeOnly).unwrap());
        assert!(!slot.provisioned.worktree_path.exists());
        assert_eq!(prov.active_count(), 0);
    }
}
