use super::*;
use agent_swarm_core::{
    FenceToken, HarnessKind, LivenessProof, PayerMode, PendingPermissionRequest, SessionCapsule, SessionId,
    SlotLifecyclePhase, canonical_tool_input_digest,
};
use agent_swarm_quota::{BudgetScope, ScopeSnapshot, SlotStatus};
use serde_json::json;
use std::collections::HashSet;

#[test]
fn sqlite_wal_persists_all_orchestrator_tables_and_reconciles_to_stop_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("orchestrator.db");
    {
        let store = OrchestratorStateStore::open(&db_path).unwrap();
        store
            .upsert_run(&RunRecord {
                run_id: "run-1".into(),
                tenant_id: Some("acme".into()),
                plan_id: Some("plan-1".into()),
                coordinator_session_id: Some("ses-coord".into()),
                status: "running".into(),
                metadata: serde_json::Map::new(),
                created_at_ms: 100,
                updated_at_ms: 100,
            })
            .unwrap();
        store
            .upsert_dispatch(&PersistedDispatchRow {
                dispatch_id: "disp-1".into(),
                run_id: Some("run-1".into()),
                task_id: "tsk-1".into(),
                session_id: "ses-1".into(),
                slot_id: "slot-1".into(),
                fence_token: 3,
                lifecycle_phase: SlotLifecyclePhase::Active,
                liveness_proof: LivenessProof::RunningConfirmed {
                    pid: Some(1234),
                    handle_id: None,
                    observed_at_ms: 100,
                },
                spawn_depth: 1,
                failure_count: 0,
                circuit_broken: false,
                trajectory_archived: false,
                created_at_ms: 100,
                updated_at_ms: 100,
            })
            .unwrap();
        store
            .upsert_session(&PersistedSessionRow {
                session_id: "ses-1".into(),
                slot_id: "slot-1".into(),
                harness: "codex".into(),
                tenant_id: Some("acme".into()),
                fence: 3,
                auth_slot: Some("auth-a".into()),
                payer: Some(PayerMode::ManagedApi),
                workdir: Some("/tmp/wt".into()),
                worktree_slot_id: Some("wt-1".into()),
                lifecycle_phase: SlotLifecyclePhase::Active,
                last_used_ms: 100,
                created_at_ms: 100,
            })
            .unwrap();
        store
            .save_capsule(
                Some("acme"),
                &SessionCapsule::new(SessionId::new("ses-1"), HarnessKind::Codex, FenceToken(3)),
            )
            .unwrap();
        store.save_retired_fence(&SessionId::new("ses-old"), FenceToken(7)).unwrap();
        store
            .insert_permission_request(
                Some("tsk-1"),
                &PendingPermissionRequest {
                    request_id: "perm-1".into(),
                    session_id: "ses-1".into(),
                    tool_name: "shell".into(),
                    input_digest: canonical_tool_input_digest(&json!({"cmd": "cargo test"})),
                    command: Some("cargo test".into()),
                    ui_nonce: "nonce-abc".into(),
                    created_at_ms: 105,
                },
            )
            .unwrap();
        store
            .upsert_decision_gate(&DecisionGateRecord {
                gate_id: "gate-1".into(),
                run_id: Some("run-1".into()),
                session_id: "ses-1".into(),
                kind: "question".into(),
                prompt: "Deploy to staging?".into(),
                options: vec!["yes".into(), "no".into()],
                status: "pending".into(),
                answer: None,
                actor: None,
                created_at_ms: 110,
                resolved_at_ms: None,
            })
            .unwrap();
        store
            .insert_queued_message(&PersistedQueuedMessageRow {
                message_id: "msg-1".into(),
                session_id: "ses-1".into(),
                content: "follow up after test".into(),
                delivery_mode: "deliver_when_idle".into(),
                paused_on_failure: false,
                created_at_ms: 115,
            })
            .unwrap();
        store
            .save_usage_ledger(&[ScopeSnapshot {
                scope: BudgetScope { tenant: "acme".into(), payer: PayerMode::ManagedApi },
                budget_micro_usd: Some(500_000),
                remaining_micro_usd: Some(450_000),
                reserved_micro_usd: 0,
                spent_micro_usd: 50_000,
                input_tokens: 1000,
                output_tokens: 500,
                cached_input_tokens: 200,
                tasks: 2,
            }])
            .unwrap();
        store
            .save_auth_cooldowns(&[SlotStatus {
                slot_id: "auth-a".into(),
                provider: "codex".into(),
                account: "acct".into(),
                payer: PayerMode::NativeSubscription,
                used_pct: 99.0,
                cooldown_until_ms: Some(9_999_999_999_999),
                reset_at_ms: Some(9_999_999_999_999),
                in_flight: 0,
                total_leases: 5,
                exhaustions: 1,
                healthy: false,
                probed_at_ms: None,
                quota_snapshot: None,
            }])
            .unwrap();
        store
            .upsert_federated_dispatch(&FederatedDispatchRecord {
                federated_id: "fed-1".into(),
                local_task_id: "tsk-1".into(),
                target_endpoint: "http://127.0.0.1:7879".into(),
                remote_task_id: Some("tsk-remote-1".into()),
                status: "offloaded".into(),
                seq: 1,
                redactions_applied: 2,
                result_json: None,
                error_text: None,
                created_at_ms: 120,
                updated_at_ms: 120,
            })
            .unwrap();
        store
            .add_remote_dispatch_attachment(&RemoteDispatchAttachmentRecord {
                attachment_id: "att-1".into(),
                federated_id: "fed-1".into(),
                seq: 1,
                kind: "git_bundle".into(),
                name: "repo.bundle".into(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                metadata: serde_json::Map::new(),
                created_at_ms: 121,
            })
            .unwrap();
    }

    // Reopen database after simulated daemon restart with zero confirmed live handles.
    let reopened = OrchestratorStateStore::open(&db_path).unwrap();
    let report = reopened.reconcile_on_startup(&HashSet::new()).unwrap();
    assert_eq!(report.capsules_loaded, 1);
    assert_eq!(report.retired_fences_loaded, 1);
    assert_eq!(report.pending_permissions_loaded, 1);
    assert_eq!(report.open_decision_gates_loaded, 1);
    assert_eq!(report.dispatches_marked_stop_unknown, 1);
    assert_eq!(report.sessions_marked_stop_unknown, 1);
    assert_eq!(report.ledger_scopes_loaded, 1);
    assert_eq!(report.auth_cooldowns_loaded, 1);
    assert_eq!(reopened.load_queued_messages().unwrap().len(), 1);
    assert_eq!(reopened.get_session("ses-1").unwrap().unwrap().tenant_id.as_deref(), Some("acme"));

    // Unverified active dispatch became StopUnknown — NEVER Destroyed.
    let disp = reopened.get_dispatch("disp-1").unwrap().unwrap();
    assert_eq!(disp.lifecycle_phase, SlotLifecyclePhase::StopUnknown);
    assert!(!disp.liveness_proof.proves_destroyed());
    assert_eq!(reopened.list_federated_dispatches().unwrap().len(), 1);
    assert_eq!(reopened.list_remote_attachments("fed-1").unwrap().len(), 1);
}
