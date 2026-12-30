//! Zero-mock end-to-end regression tests for v0.6.0 core runtime wiring:
//! SQLite WAL durability + startup reconciliation, built-in loopback MCP bridge
//! via `McpProxyHub`, push/wake coordinator delivery, nested depth cap `4`,
//! 3-failure circuit breaker, Cedar pre-flight admission, and async HITL.

use agent_swarm_core::{
    ApprovalActor, FenceToken, HarnessKind, LivenessProof, OnMissing, PayerMode, PermissionApproval, PermissionScope,
    QueuedMessageDelivery, ReleasePolicy, SandboxTier, SessionAttentionState, SessionId, SessionPolicy,
    SlotLifecyclePhase, TaskRequest, WorktreeBatchConfig, WorktreeConfig, WorktreeLocationMode, now_ms,
};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::CustomCliDriver;
use agent_swarm_harnesses::direct_api::{DirectApiConfig, DirectApiDriver, DirectApiWireApi, META_USER_PROMPT};
use agent_swarm_orchestrator::{
    OrchestratorConfig, PersistedDispatchRow, SessionMcpScope, SwarmOrchestrator, WarmPoolSpec,
};
use agent_swarm_quota::{AuthPool, AuthSlot, BudgetScope, PoolStrategy, QuotaFrame, UsageLedger};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use agent_swarm_workflow::{DagTaskSpec, TaskDag};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn build_mock_orchestrator(
    state_dir: &std::path::Path,
    auth_pool: Arc<AuthPool>,
    ledger: Arc<UsageLedger>,
    extra_cfg: impl FnOnce(&mut OrchestratorConfig),
) -> Arc<SwarmOrchestrator> {
    let bin_dir = state_dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let script = CustomCliDriver::write_mock_script(&bin_dir).unwrap();
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("echo", &script)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(state_dir.join("sb"))).unwrap());
    let mut cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::Custom("echo".into()),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 4,
        }],
        state_dir: Some(state_dir.to_path_buf()),
        enable_builtin_swarm_mcp: true,
        ..OrchestratorConfig::default()
    };
    extra_cfg(&mut cfg);
    SwarmOrchestrator::builder()
        .registry(reg)
        .provider(provider)
        .auth_pool(auth_pool)
        .ledger(ledger)
        .config(cfg)
        .build()
        .unwrap()
}

#[tokio::test]
async fn sqlite_wal_persists_state_across_restart_and_reconciles_active_to_stop_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let session_id: SessionId;
    let first_fence: FenceToken;
    let pending_req_id: String;

    {
        let pool = Arc::new(AuthPool::new(
            PoolStrategy::default(),
            vec![
                AuthSlot::new("slot-alpha", "custom:echo", "acct-a", PayerMode::ManagedApi)
                    .with_env("DUMMY_KEY", "canary-key-value-123456"),
            ],
        ));
        let ledger = Arc::new(UsageLedger::new());
        ledger.set_budget(BudgetScope::new("acme", PayerMode::ManagedApi), 500_000);
        let orch = build_mock_orchestrator(&state_dir, Arc::clone(&pool), Arc::clone(&ledger), |_| {});

        let res = orch
            .run(
                TaskRequest::new(HarnessKind::Custom("echo".into()), "remember wal-survivor")
                    .with_tenant("acme")
                    .with_policy(SessionPolicy::fresh_session()),
            )
            .await
            .unwrap();
        session_id = res.session_id.clone();
        first_fence = res.fence;

        // Put auth slot into cooldown so cooldown persistence is exercised.
        pool.mark_exhausted(
            "slot-alpha",
            &QuotaFrame {
                retry_after_ms: 120_000,
                reset_at_ms: now_ms() + 120_000,
                clamped: false,
                reason: "429 test".into(),
            },
            now_ms(),
        );

        // Simulate a separate active session that was mid-flight when the daemon crashed
        // (never cleanly closed), carrying an Active dispatch, a pending HITL permission
        // with task_id, an open DecisionGate, and a queued follow-up message.
        let crashed_sid = SessionId::new("ses-crashed-wal");
        orch.state_store()
            .upsert_dispatch(&PersistedDispatchRow {
                dispatch_id: "disp-orphan".into(),
                run_id: Some("run-1".into()),
                task_id: res.task_id.as_str().to_owned(),
                session_id: crashed_sid.as_str().to_owned(),
                slot_id: res.slot_id.as_str().to_owned(),
                fence_token: first_fence.0,
                lifecycle_phase: SlotLifecyclePhase::Active,
                liveness_proof: LivenessProof::RunningConfirmed {
                    pid: Some(99999),
                    handle_id: None,
                    observed_at_ms: now_ms(),
                },
                spawn_depth: 0,
                failure_count: 0,
                circuit_broken: false,
                trajectory_archived: false,
                created_at_ms: now_ms(),
                updated_at_ms: now_ms(),
            })
            .unwrap();
        let (perm_view, _rx) = orch
            .hitl_broker()
            .enqueue_permission(
                &crashed_sid,
                Some(res.task_id.as_str().to_owned()),
                "shell",
                &json!({"cmd": "cargo check"}),
                Some("cargo check".into()),
            )
            .unwrap()
            .unwrap();
        pending_req_id = perm_view.request_id;
        orch.hitl_broker()
            .enqueue_session_message(&crashed_sid, "queued after crash", QueuedMessageDelivery::DeliverOnNextStep)
            .unwrap();

        // Closing the completed session saves its capsule, retired fence, and marks its
        // own real dispatch row Destroyed (ExitConfirmed) in SQLite WAL.
        let live_dispatches = orch.state_store().list_dispatches_for_session(session_id.as_str()).unwrap();
        assert!(!live_dispatches.is_empty(), "real task execution must register a dispatch row");
        assert!(orch.close_session(&session_id).await.unwrap());
        let closed_dispatches = orch.state_store().list_dispatches_for_session(session_id.as_str()).unwrap();
        assert!(
            closed_dispatches.iter().all(|d| d.lifecycle_phase == SlotLifecyclePhase::Destroyed),
            "clean close_session must mark session dispatches Destroyed with ExitConfirmed"
        );
        orch.persist_runtime_snapshots();
        orch.shutdown(Duration::from_secs(2)).await;
    }

    // Reopen fresh orchestrator against the exact same SQLite state directory.
    let pool2 = Arc::new(AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("slot-alpha", "custom:echo", "acct-a", PayerMode::ManagedApi)
                .with_env("DUMMY_KEY", "canary-key-value-123456"),
        ],
    ));
    let ledger2 = Arc::new(UsageLedger::new());
    let orch2 = build_mock_orchestrator(&state_dir, Arc::clone(&pool2), Arc::clone(&ledger2), |_| {});

    // 1. Startup reconciliation rehydrated capsule, retired fence, pending permission, cooldown, ledger,
    //    and marked orphaned active dispatch as StopUnknown (NEVER Destroyed).
    let rec = orch2.reconciliation_report();
    assert!(rec.capsules_loaded >= 1);
    assert!(rec.retired_fences_loaded >= 1);
    assert_eq!(rec.pending_permissions_loaded, 1);
    assert_eq!(rec.dispatches_marked_stop_unknown, 1);

    let orphan = orch2.state_store().get_dispatch("disp-orphan").unwrap().unwrap();
    assert_eq!(orphan.lifecycle_phase, SlotLifecyclePhase::StopUnknown);
    assert!(!orphan.liveness_proof.proves_destroyed());

    // 2. Persisted capsule survives restart and can be exported.
    let restored_cap = orch2.export_capsule(&session_id).await.unwrap();
    assert_eq!(restored_cap.session_id, session_id);

    // 3. Pending HITL permission (with task_id), NeedsPermission attention state, and queued
    //    steering message all survived restart; queued message MUST NOT bypass pending permission.
    let crashed_sid = SessionId::new("ses-crashed-wal");
    let pending = orch2.hitl_broker().list_pending_permissions(Some(crashed_sid.as_str()));
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, pending_req_id);
    assert!(pending[0].task_id.is_some(), "persisted task_id must survive restart");
    assert_eq!(orch2.hitl_broker().list_queued_messages(&crashed_sid).len(), 1);
    assert!(
        orch2.hitl_broker().drain_deliverable_messages(&crashed_sid, true).is_empty(),
        "restored NeedsPermission state must block queued message delivery across restart"
    );

    // 4. Auth cooldown survived restart.
    let auth_status = orch2.quota_status().auth_slots;
    assert_eq!(auth_status.len(), 1);
    assert!(!auth_status[0].healthy, "cooldown must remain active after daemon restart");

    // 5. Budget ledger persisted across restart.
    assert!(
        orch2.quota_status().ledger.iter().any(|s| s.scope.tenant == "acme" && s.budget_micro_usd == Some(500_000))
    );

    orch2.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn per_session_builtin_mcp_bridge_serves_all_tools_wakes_coordinator_and_fences_stale_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |_| {},
    );

    let run = orch
        .dag_runner()
        .create_run(Some("run-mcp".into()), Some("acme".into()), None, None, serde_json::Map::new())
        .unwrap();
    let mut wake_rx = orch.dag_runner().subscribe_coordinator_wake(&run.run_id);

    let mut dag = TaskDag::new("plan-mcp");
    dag.add_task(DagTaskSpec::new("wf-1", "plan-mcp", "Implement parser").with_priority(10));
    orch.dag_runner().submit_dag(Some(&run.run_id), &dag).unwrap();

    let sid = SessionId::new("ses-mcp-1");
    let (mcp_url, guard) = orch.register_builtin_mcp_for_session(SessionMcpScope {
        session_id: sid.clone(),
        run_id: run.run_id.clone(),
        fence: FenceToken(1),
        spawn_depth: 3,
        tenant_id: Some("acme".into()),
    });

    let http = reqwest::Client::new();
    let call = |method: &str, params: Value| {
        let http = http.clone();
        let url = mcp_url.clone();
        let method = method.to_owned();
        async move {
            let resp: Value = http
                .post(&url)
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            resp
        }
    };

    // 1. tools/list exposes all 8 built-in swarm tools.
    let list = call("tools/list", json!({})).await;
    let names: Vec<&str> =
        list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "swarm_board_post",
        "swarm_board_read",
        "swarm_task_claim",
        "swarm_task_update",
        "swarm_spawn_worker",
        "swarm_ask_human",
        "swarm_memory_query",
        "swarm_memory_propose",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    // 2. swarm_board_post + swarm_board_read + coordinator wake.
    let posted = call(
        "tools/call",
        json!({
            "name": "swarm_board_post",
            "arguments": { "kind": "escalation", "payload": { "msg": "need review" } }
        }),
    )
    .await;
    assert!(posted["error"].is_null());
    let wake1 = wake_rx.recv().await.unwrap();
    assert_eq!(wake1.kind, "escalation");

    let board = call("tools/call", json!({ "name": "swarm_board_read", "arguments": { "limit": 10 } })).await;
    assert_eq!(board["result"]["structuredContent"]["messages"].as_array().unwrap().len(), 1);

    // 3. swarm_task_claim + swarm_task_update(complete) -> wakes coordinator with worker_done.
    let claimed = call("tools/call", json!({ "name": "swarm_task_claim", "arguments": {} })).await;
    assert_eq!(claimed["result"]["structuredContent"]["claimed"]["task_id"], "wf-1");
    let updated = call(
        "tools/call",
        json!({
            "name": "swarm_task_update",
            "arguments": { "task_id": "wf-1", "attempt": 1, "action": "complete", "result": { "ok": true } }
        }),
    )
    .await;
    assert_eq!(updated["result"]["structuredContent"]["status"], "completed");
    let wake2 = wake_rx.recv().await.unwrap();
    assert_eq!(wake2.kind, "worker_done");

    // 4. swarm_spawn_worker at depth 3 -> 4 succeeds and submits a real child task.
    let spawned = call(
        "tools/call",
        json!({
            "name": "swarm_spawn_worker",
            "arguments": { "harness": "custom:echo", "prompt": "child task at depth 4" }
        }),
    )
    .await;
    assert!(spawned["error"].is_null(), "depth 3 -> 4 must succeed: {spawned}");
    assert_eq!(spawned["result"]["structuredContent"]["spawn_depth"], 4);

    // Depth 4 -> 5 is blocked by nested depth cap (4) + Cedar guard.
    let (deep_url, _deep_guard) = orch.register_builtin_mcp_for_session(SessionMcpScope {
        session_id: SessionId::new("ses-depth-4"),
        run_id: run.run_id.clone(),
        fence: FenceToken(1),
        spawn_depth: 4,
        tenant_id: Some("acme".into()),
    });
    let blocked: Value = http
        .post(&deep_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "swarm_spawn_worker", "arguments": { "harness": "custom:echo", "prompt": "too deep" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!blocked["error"].is_null(), "depth 4 -> 5 must fail closed");

    // 5. swarm_ask_human persists DecisionGate & wakes coordinator.
    let asked = call(
        "tools/call",
        json!({
            "name": "swarm_ask_human",
            "arguments": { "prompt": "Approve migration?", "options": ["yes", "no"] }
        }),
    )
    .await;
    assert_eq!(asked["result"]["structuredContent"]["status"], "pending");
    let wake3 = wake_rx.recv().await.unwrap();
    assert_eq!(wake3.kind, "question");

    // 6. swarm_memory_propose rejects secrets fail-closed and indexes clean memory.
    let bad_mem = call(
        "tools/call",
        json!({
            "name": "swarm_memory_propose",
            "arguments": {
                "key": "bad",
                "title": "secret",
                "content": "token=sk-proj-0123456789abcdefghij0123456789",
                "auto_accept": true
            }
        }),
    )
    .await;
    assert!(!bad_mem["error"].is_null(), "secret must be blocked by SecretGuard");

    let good_mem = call(
        "tools/call",
        json!({
            "name": "swarm_memory_propose",
            "arguments": {
                "key": "proto-rule",
                "title": "Protobuf contract",
                "content": "Always enforce RPC_ADMISSION_MATRIX before handler dispatch",
                "auto_accept": true
            }
        }),
    )
    .await;
    assert!(good_mem["error"].is_null());

    let found =
        call("tools/call", json!({ "name": "swarm_memory_query", "arguments": { "query": "RPC_ADMISSION_MATRIX" } }))
            .await;
    assert_eq!(found["result"]["structuredContent"]["hits"].as_array().unwrap().len(), 1);

    // 6b. Scope isolation: cross-run board topic and cross-run memory namespace MUST fail closed.
    let cross_board = call(
        "tools/call",
        json!({
            "name": "swarm_board_read",
            "arguments": { "topic": "run:other-tenant-run:board", "limit": 5 }
        }),
    )
    .await;
    assert_eq!(cross_board["error"]["code"], -32003, "cross-run board read must fail closed: {cross_board}");
    let cross_mem = call(
        "tools/call",
        json!({
            "name": "swarm_memory_query",
            "arguments": { "namespace": "other-tenant-run", "query": "secret" }
        }),
    )
    .await;
    assert_eq!(cross_mem["error"]["code"], -32003, "cross-run memory query must fail closed: {cross_mem}");
    assert_eq!(guard.builtin_tokens().len(), 1, "builtin token must be exposed for leak redaction");

    // 7. Dropping McpRouteGuard immediately revokes the loopback route (404).
    drop(guard);
    let after_drop = http
        .post(&mcp_url)
        .json(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_drop.status(), reqwest::StatusCode::NOT_FOUND);

    // 8. Regression test: multiple sequential sessions receive distinct ascending FenceTokens
    //    and remain active/usable with their registered fence (never hardcoded to FenceToken(1)).
    let r1 = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "session one")
                .with_policy(SessionPolicy::fresh_session()),
        )
        .await
        .unwrap();
    let r2 = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "session two")
                .with_policy(SessionPolicy::fresh_session()),
        )
        .await
        .unwrap();
    assert!(r2.fence.0 > r1.fence.0, "second session must receive strictly higher fence token");
    let (mcp_url2, _guard2) = orch.register_builtin_mcp_for_session(SessionMcpScope {
        session_id: r2.session_id.clone(),
        run_id: run.run_id.clone(),
        fence: r2.fence,
        spawn_depth: 0,
        tenant_id: None,
    });
    let ok2: Value = http
        .post(&mcp_url2)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "swarm_board_read", "arguments": { "limit": 5 } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ok2["error"].is_null(), "session #2 with fence {} must pass fence validation: {ok2}", r2.fence.0);
    // Stale fence (fence 1) for session #2 MUST fail closed with STALE_FENCE.
    let (stale_url, _stale_guard) = orch.register_builtin_mcp_for_session(SessionMcpScope {
        session_id: r2.session_id.clone(),
        run_id: run.run_id.clone(),
        fence: FenceToken(1),
        spawn_depth: 0,
        tenant_id: None,
    });
    let stale_resp: Value = http
        .post(&stale_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "swarm_board_read", "arguments": { "limit": 5 } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!stale_resp["error"].is_null(), "stale fence 1 must be rejected for session #2");

    // 9. Regression test: live `SwarmOrchestrator::abandon_dispatch` IMMEDIATELY fences out
    //    the active built-in MCP bridge session AND cancels parked HITL waiters without restart.
    let r2_dispatches = orch.state_store().list_dispatches_for_session(r2.session_id.as_str()).unwrap();
    let r2_disp_id = r2_dispatches.last().expect("real dispatch registered for r2").dispatch_id.clone();
    let (_pv_ab, rx_ab) = orch
        .hitl_broker()
        .enqueue_permission(&r2.session_id, None, "shell", &json!({"cmd": "sleep 60"}), Some("sleep 60".into()))
        .unwrap()
        .unwrap();
    let ab = orch
        .abandon_dispatch(
            &r2_disp_id,
            FenceToken(r2.fence.0 + 1),
            "operator abandoned silent worker",
            LivenessProof::SilentTimeout { elapsed_ms: 5_000 },
        )
        .unwrap();
    assert_eq!(ab.new_fence, r2.fence.0 + 1);
    let waiter_res = tokio::time::timeout(Duration::from_secs(1), rx_ab).await.expect("waiter unblocked").unwrap();
    assert!(matches!(waiter_res, agent_swarm_orchestrator::PermissionResolution::Denied { .. }));
    let fenced_now: Value = http
        .post(&mcp_url2)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "swarm_board_read", "arguments": { "limit": 5 } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fenced_now["error"]["code"], -32001, "live abandon_dispatch must immediately fence out MCP bridge");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn worktree_provisioner_and_hitl_broker_enforce_proof_and_actor_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Swarm Test"],
        &["config", "user.email", "test@example.com"],
    ] {
        assert!(std::process::Command::new("git").current_dir(&repo_dir).args(args).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("README.md"), "ok\n").unwrap();
    assert!(
        std::process::Command::new("git").current_dir(&repo_dir).args(["add", "README.md"]).status().unwrap().success()
    );
    assert!(
        std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(["commit", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );

    let wt_root = dir.path().join("worktrees");
    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |cfg| {
            cfg.worktree_batch = Some(WorktreeBatchConfig {
                max_total_slots: 4,
                max_slots_per_repo: 2,
                worktree: WorktreeConfig {
                    location_mode: WorktreeLocationMode::DedicatedRoot,
                    dedicated_root: Some(wt_root.clone()),
                    ..WorktreeConfig::default()
                },
                ..WorktreeBatchConfig::default()
            });
        },
    );

    let wp = orch.worktree_provisioner().expect("worktree provisioner wired");
    let sid = SessionId::new("ses-wt");
    let slot = wp.provision_for_session(&sid, repo_dir, None, None).unwrap();
    assert!(slot.provisioned.worktree_path.is_dir());

    // Register dispatch -> AbandonDispatch (SilentTimeout) -> ReleaseSlot(delete_worktree=true) MUST FAIL.
    orch.session_coordinator()
        .register_dispatch(agent_swarm_orchestrator::DispatchRegistration {
            dispatch_id: "d-wt".into(),
            run_id: None,
            task_id: "t-wt".into(),
            session_id: sid.as_str().to_owned(),
            slot_id: "slot-1".into(),
            fence: FenceToken(1),
            spawn_depth: 0,
        })
        .unwrap();
    orch.session_coordinator()
        .abandon_dispatch("d-wt", FenceToken(2), "silent", LivenessProof::SilentTimeout { elapsed_ms: 15_000 })
        .unwrap();
    assert!(orch.session_coordinator().release_slot("d-wt", true, true, ReleasePolicy::SafeOnly).is_err());
    assert!(slot.provisioned.worktree_path.is_dir(), "worktree MUST NOT be deleted on SilentTimeout");

    // Confirm exit -> ReleaseSlot(archive=true, delete_worktree=true) succeeds.
    orch.session_coordinator()
        .confirm_destroyed(
            "d-wt",
            LivenessProof::ExitConfirmed {
                exit_code: Some(0),
                signal: None,
                source: "waitpid".into(),
                observed_at_ms: now_ms(),
            },
        )
        .unwrap();
    let rel = orch.session_coordinator().release_slot("d-wt", true, true, ReleasePolicy::SafeOnly).unwrap();
    assert!(rel.worktree_deleted);
    assert!(!slot.provisioned.worktree_path.exists());

    // HITL permission gate + steering queue.
    let (pv, rx) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "ls"}), Some("ls".into()))
        .unwrap()
        .unwrap();
    orch.hitl_broker().enqueue_session_message(&sid, "steer note", QueuedMessageDelivery::DeliverOnNextStep).unwrap();
    assert!(orch.hitl_broker().drain_deliverable_messages(&sid, true).is_empty());
    orch.hitl_broker()
        .approve_permission(PermissionApproval {
            request_id: pv.request_id,
            actor: ApprovalActor::HumanUi { ui_nonce: pv.ui_nonce },
            input_digest: pv.input_digest,
            scope: PermissionScope::Once,
        })
        .unwrap();
    assert!(rx.await.is_ok());
    assert_eq!(orch.hitl_broker().drain_deliverable_messages(&sid, true).len(), 1);

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn sentinel_provider_routes_wire_through_orchestrator_and_swap_surrogates() {
    use agent_swarm_harnesses::custom::CustomCliConfig;
    use agent_swarm_sandbox::{Cidr, ProviderRoute};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Real local upstream HTTP listener echoing Authorization header back to verify
    // both outbound surrogate -> real swap and inbound real -> redacted scrubbing.
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let real_secret = "sk-live-canary-orchestrator-route-secret-9988";
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = format!("echoed={real_secret}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        req_text
    });

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let custom_kind = HarnessKind::Custom("route-client".into());
    let slot = AuthSlot::new("slot-route", "custom:route-client", "acct@example.test", PayerMode::ByokApi)
        .with_env("OPENAI_API_KEY", real_secret);
    let pool = Arc::new(AuthPool::new(PoolStrategy::default(), vec![slot]));

    let mut reg = HarnessRegistry::new();
    let client_cmd = r#"
set -e
python3 - "$HTTP_PROXY" "$OPENAI_API_KEY" << 'PY'
import sys, urllib.parse, http.client
proxy_url, key = sys.argv[1], sys.argv[2]
assert key.startswith("swarm_sur_"), f"expected surrogate in sandbox env, got {key!r}"
p = urllib.parse.urlparse(proxy_url)
conn = http.client.HTTPConnection(p.hostname, p.port, timeout=10)
conn.request("GET", "/custom-llm/v1/models", headers={"Host": p.netloc, "Authorization": f"Bearer {key}", "Connection": "close"})
resp = conn.getresponse()
body = resp.read().decode("utf-8", "replace")
print(f"status={resp.status} body={body}")
PY
"#;
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "route-client",
        "sh",
        vec!["-c".into(), client_cmd.into()],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(state_dir.join("sb"))).unwrap());
    let mut cfg = OrchestratorConfig { state_dir: Some(state_dir.clone()), ..OrchestratorConfig::default() };
    cfg.sentinel.enabled = true;
    cfg.sentinel.enable_default_provider_routes = true;
    cfg.sentinel.provider_routes.push(ProviderRoute::new("/custom-llm", format!("http://{upstream_addr}")));
    cfg.sentinel.allow_private_for_tests.push("127.0.0.1/32".parse::<Cidr>().unwrap());
    cfg.sentinel.surrogate_hosts.insert("OPENAI_API_KEY".into(), vec!["127.0.0.1".into()]);

    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(provider)
        .auth_pool(pool)
        .ledger(Arc::new(UsageLedger::new()))
        .config(cfg)
        .build()
        .unwrap();

    let base_url = orch.sentinel_provider_base_url("/custom-llm").expect("sentinel provider base URL");
    assert!(base_url.ends_with("/custom-llm"));
    assert!(orch.sentinel_provider_base_url("/openai").unwrap().ends_with("/openai"));

    // Run real sandboxed task that hits Sentinel's `/custom-llm/v1/models` provider route.
    let res = orch.run(TaskRequest::new(custom_kind, "call provider route")).await.unwrap();

    let seen_by_upstream = upstream_task.await.unwrap();
    assert!(
        seen_by_upstream.contains("GET /v1/models HTTP/1.1"),
        "route prefix must be stripped before upstream forward: {seen_by_upstream}"
    );
    assert!(
        seen_by_upstream.contains(&format!("Authorization: Bearer {real_secret}")),
        "Sentinel provider route must swap surrogate for real secret upstream"
    );
    assert!(res.output.contains("status=200"), "expected 200 OK from provider route, got: {}", res.output);
    assert!(!res.output.contains(real_secret), "Sentinel must mask real secret echoed in response: {}", res.output);

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn maintenance_enforces_conservative_evaluate_hibernation_guards() {
    use agent_swarm_harnesses::{HibernationBlockReason, HibernationDecision};

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |cfg| {
            cfg.session_idle_ttl_ms = 25;
        },
    );

    let req = TaskRequest::new(HarnessKind::Custom("echo".into()), "hello").with_policy(SessionPolicy::fresh_session());
    let res = orch.run(req).await.unwrap();
    assert!(res.output.contains("hello"), "unexpected echo output: {}", res.output);
    let sid = res.session_id.clone();

    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. Pending HITL permission blocks hibernation even after TTL elapsed.
    let (pv, _rx) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "ls"}), Some("ls".into()))
        .unwrap()
        .unwrap();
    match orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session") {
        HibernationDecision::Ineligible { reasons } => {
            assert!(
                reasons.iter().any(|r| matches!(r, HibernationBlockReason::PendingPermissions { count: 1 })),
                "expected PendingPermissions block, got {reasons:?}"
            );
        }
        other => panic!("expected Ineligible while permission pending, got {other:?}"),
    }
    let m1 = orch.run_maintenance().await.unwrap();
    assert_eq!(m1.idle_evicted, 0, "session with pending permission must not be hibernated");

    // Approve permission so only unsettled dispatch guard is tested next.
    orch.hitl_broker()
        .approve_permission(PermissionApproval {
            request_id: pv.request_id,
            actor: ApprovalActor::HumanUi { ui_nonce: pv.ui_nonce },
            input_digest: pv.input_digest,
            scope: PermissionScope::Once,
        })
        .unwrap();
    orch.hitl_broker().set_attention_state(&sid, agent_swarm_core::SessionAttentionState::Completed);

    // 2. Unsettled dispatch in SQLite WAL blocks hibernation.
    orch.session_coordinator()
        .register_dispatch(agent_swarm_orchestrator::DispatchRegistration {
            dispatch_id: "disp-unsettled-hib".into(),
            run_id: None,
            task_id: "tsk-unsettled-hib".into(),
            session_id: sid.as_str().to_owned(),
            slot_id: "slot-hib".into(),
            fence: FenceToken(1),
            spawn_depth: 0,
        })
        .unwrap();
    match orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session") {
        HibernationDecision::Ineligible { reasons } => {
            assert!(
                reasons.iter().any(|r| matches!(r, HibernationBlockReason::UnsettledDispatch { count: 1 })),
                "expected UnsettledDispatch block, got {reasons:?}"
            );
        }
        other => panic!("expected Ineligible while dispatch unsettled, got {other:?}"),
    }
    let m2 = orch.run_maintenance().await.unwrap();
    assert_eq!(m2.idle_evicted, 0, "session with unsettled dispatch must not be hibernated");

    // Settle the dispatch -> session is now eligible and hibernated on next maintenance pass.
    orch.session_coordinator()
        .settle_and_end_dispatch("disp-unsettled-hib", agent_swarm_core::DispatchOutcome::Succeeded)
        .unwrap();
    assert!(
        orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session").is_eligible(),
        "session should be eligible once all guards clear and TTL elapsed"
    );
    let m3 = orch.run_maintenance().await.unwrap();
    assert_eq!(m3.idle_evicted, 1, "eligible idle session must be hibernated");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn versioned_ledger_and_auth_pool_snapshots_roundtrip_across_sqlite_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let secret = "sk-ant-canary-never-in-sqlite-snapshot-7766";
    let scope = BudgetScope::new("tenant-snap", PayerMode::ManagedApi);

    let ledger1 = Arc::new(UsageLedger::new());
    ledger1.set_budget(scope.clone(), 50_000);
    for _ in 0..3 {
        let r = ledger1.reserve(&scope, 2_000).unwrap();
        ledger1.commit(
            r,
            &agent_swarm_core::Usage {
                input_tokens: 100,
                output_tokens: 40,
                cached_input_tokens: 20,
                cost_micro_usd: 1_250,
            },
        );
    }

    let slot_used = AuthSlot::new("slot-snap-used", "custom:echo", "used@example.test", PayerMode::ManagedApi)
        .with_env("API_KEY", secret);
    let slot_cool = AuthSlot::new("slot-snap-cool", "custom:echo", "cool@example.test", PayerMode::ManagedApi)
        .with_env("API_KEY", secret);
    let pool1 = Arc::new(AuthPool::new(PoolStrategy::default(), vec![slot_used.clone(), slot_cool.clone()]));
    let now = now_ms();
    let lease = pool1.acquire_slot("slot-snap-used", now).unwrap();
    pool1.release(&lease);
    pool1.record_usage("slot-snap-used", 73.5, Some(now + 120_000));
    pool1.mark_exhausted(
        "slot-snap-cool",
        &QuotaFrame {
            retry_after_ms: 90_000,
            reset_at_ms: now + 90_000,
            clamped: false,
            reason: "429 snapshot test".into(),
        },
        now,
    );

    let orch1 = build_mock_orchestrator(&state_dir, pool1, ledger1, |_| {});
    orch1.persist_runtime_snapshots();
    orch1.shutdown(Duration::from_secs(2)).await;

    // Verify raw SQLite bytes contain zero credential secret material.
    let db_bytes = std::fs::read(state_dir.join("orchestrator.db")).unwrap();
    assert!(
        !String::from_utf8_lossy(&db_bytes).contains(secret),
        "AuthPoolCooldownSnapshot persisted to SQLite must NEVER contain credential secrets"
    );

    // Restart with fresh AuthPool and UsageLedger; verify full versioned snapshot restoration.
    let pool2 = Arc::new(AuthPool::new(PoolStrategy::default(), vec![slot_used, slot_cool]));
    let ledger2 = Arc::new(UsageLedger::new());
    let orch2 = build_mock_orchestrator(&state_dir, Arc::clone(&pool2), Arc::clone(&ledger2), |_| {});

    let restored_scope = ledger2.snapshot().into_iter().find(|s| s.scope == scope).expect("restored ledger scope");
    assert_eq!(restored_scope.budget_micro_usd, Some(50_000));
    assert_eq!(restored_scope.spent_micro_usd, 3_750);
    assert_eq!(restored_scope.input_tokens, 300);
    assert_eq!(restored_scope.output_tokens, 120);
    assert_eq!(restored_scope.cached_input_tokens, 60);
    assert_eq!(restored_scope.tasks, 3, "versioned LedgerPersistenceSnapshot must preserve exact task count");

    let status2 = pool2.status(now_ms());
    let used_status = status2.iter().find(|s| s.slot_id == "slot-snap-used").expect("restored used slot");
    assert!((used_status.used_pct - 73.5).abs() < 0.01, "used_pct must restore accurately: {used_status:?}");
    assert_eq!(used_status.total_leases, 1);

    let cool_status = status2.iter().find(|s| s.slot_id == "slot-snap-cool").expect("restored cooled slot");
    assert_eq!(cool_status.exhaustions, 1);
    assert!(cool_status.cooldown_until_ms.is_some(), "active cooldown must remain enforced after restart");

    orch2.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn hitl_question_answer_and_cancelled_permission_unblock_hibernation() {
    use agent_swarm_harnesses::driver::{PermissionOption, PermissionRequest};
    use agent_swarm_harnesses::{HibernationBlockReason, HibernationDecision};

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |cfg| {
            cfg.session_idle_ttl_ms = 25;
        },
    );

    let req = TaskRequest::new(HarnessKind::Custom("echo".into()), "hello").with_policy(SessionPolicy::fresh_session());
    let res = orch.run(req).await.unwrap();
    let sid = res.session_id.clone();

    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. Asking a human question blocks hibernation; answering it MUST clear
    //    `awaiting_question_answer` and unblock hibernation automatically.
    let (gate, rx) = orch.hitl_broker().ask_human(None, &sid, "question", "Ship?", vec!["yes".into()]).unwrap();
    drop(rx);
    match orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session") {
        HibernationDecision::Ineligible { reasons } => {
            assert!(
                reasons.iter().any(|r| matches!(r, HibernationBlockReason::NotIdleDone { .. })),
                "expected NotIdleDone while awaiting answer, got {reasons:?}"
            );
        }
        other => panic!("expected Ineligible while question open, got {other:?}"),
    }
    orch.hitl_broker().answer_question(&gate.gate_id, json!("yes"), "human_ui").unwrap();
    assert!(
        orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session").is_eligible(),
        "answering open question must clear awaiting_question_answer and unblock hibernation"
    );

    // 2. Dropping a timed-out async `HitlPermissionHook::decide_async` future MUST clear
    //    `SessionEntry.awaiting_permission` via PermissionDecision event and NOT wedge attention in RunningTool.
    let hook = orch.hitl_broker().permission_hook(None, None, None);
    let perm_req = PermissionRequest {
        session_id: sid.clone(),
        tool: "shell".into(),
        options: vec![
            PermissionOption { option_id: "allow".into(), kind: "allow_once".into(), name: "Allow".into() },
            PermissionOption { option_id: "deny".into(), kind: "reject_once".into(), name: "Deny".into() },
        ],
        raw: json!({"command": "echo hi"}),
    };
    let timed_out = tokio::time::timeout(Duration::from_millis(20), hook.decide_async(&perm_req)).await;
    assert!(timed_out.is_err());
    assert_eq!(
        orch.hitl_broker().attention_state(&sid),
        agent_swarm_core::SessionAttentionState::Thinking,
        "cancelled permission waiter must not leave attention in RunningTool"
    );
    // Simulate turn completion resetting attention to Completed; awaiting_permission MUST already be false.
    orch.hitl_broker().set_attention_state(&sid, agent_swarm_core::SessionAttentionState::Completed);
    assert!(
        orch.evaluate_session_hibernation(&sid, now_ms()).expect("live session").is_eligible(),
        "dropped async permission waiter must clear SessionEntry.awaiting_permission"
    );
    let m = orch.run_maintenance().await.unwrap();
    assert_eq!(m.idle_evicted, 1, "unblocked idle session must be hibernated");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn sentinel_advertise_url_matches_absolute_form_provider_route() {
    use agent_swarm_sandbox::{Cidr, ProviderRoute};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let real_secret = "sk-live-canary-advertise-url-route-secret-5544";
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = format!("echoed={real_secret}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        req_text
    });

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let slot = AuthSlot::new("slot-adv", "custom:echo", "acct@example.test", PayerMode::ByokApi)
        .with_env("OPENAI_API_KEY", real_secret);
    let pool = Arc::new(AuthPool::new(PoolStrategy::default(), vec![slot]));

    let bind_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = bind_probe.local_addr().unwrap();
    drop(bind_probe);

    let orch = build_mock_orchestrator(&state_dir, pool, Arc::new(UsageLedger::new()), |cfg| {
        cfg.sentinel.enabled = true;
        cfg.sentinel.listen = listen_addr;
        cfg.sentinel.advertise_url = Some("http://agent-swarmd:3128".into());
        cfg.sentinel.provider_routes.push(ProviderRoute::new("/custom-llm", format!("http://{upstream_addr}")));
        cfg.sentinel.allow_private_for_tests.push("127.0.0.1/32".parse::<Cidr>().unwrap());
        cfg.sentinel.surrogate_hosts.insert("OPENAI_API_KEY".into(), vec!["127.0.0.1".into()]);
    });

    assert_eq!(orch.sentinel_provider_base_url("/custom-llm").as_deref(), Some("http://agent-swarmd:3128/custom-llm"));

    // Send an absolute-form proxy request targeting the advertised URL directly to the listening socket.
    let mut stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
    let req = "GET http://agent-swarmd:3128/custom-llm/v1/models HTTP/1.1\r\nHost: agent-swarmd:3128\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    let resp = String::from_utf8_lossy(&out);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "advertised absolute-form provider route failed: {resp}");
    assert!(!resp.contains(real_secret), "real secret must be masked: {resp}");

    let seen = upstream_task.await.unwrap();
    assert!(seen.starts_with("GET /v1/models HTTP/1.1\r\n"), "prefix must be stripped: {seen}");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn queued_steering_and_follow_up_messages_deliver_on_reused_session_turn() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |_| {},
    );

    let first = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "initial turn")
                .with_policy(SessionPolicy::fresh_session()),
        )
        .await
        .unwrap();
    let sid = first.session_id.clone();

    // Enqueue both an operator steering note and a follow-up while the session is idle (`Completed`).
    orch.hitl_broker()
        .enqueue_session_message(&sid, "use bullet points", QueuedMessageDelivery::DeliverOnNextStep)
        .unwrap();
    orch.hitl_broker()
        .enqueue_session_message(&sid, "include summary", QueuedMessageDelivery::DeliverWhenIdle)
        .unwrap();
    assert_eq!(orch.hitl_broker().list_queued_messages(&sid).len(), 2);

    // Reusing the session must drain and prepend both queued messages into the turn prompt.
    let second = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "second turn")
                .with_policy(SessionPolicy::reuse(sid.clone())),
        )
        .await
        .unwrap();
    assert!(
        second.output.contains("[Operator Steering]") && second.output.contains("use bullet points"),
        "missing steering: {}",
        second.output
    );
    assert!(
        second.output.contains("[Queued Follow-Up]") && second.output.contains("include summary"),
        "missing follow-up: {}",
        second.output
    );
    assert!(second.output.contains("second turn"), "missing turn prompt: {}", second.output);
    assert!(
        orch.hitl_broker().list_queued_messages(&sid).is_empty(),
        "delivered steering/follow-up messages must be drained from queue & SQLite"
    );

    // Pending HITL permission MUST prevent queued steering messages from draining on a reused turn.
    let (_pv, _rx) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "ls"}), Some("ls".into()))
        .unwrap()
        .unwrap();
    orch.hitl_broker()
        .enqueue_session_message(&sid, "must wait for approval", QueuedMessageDelivery::DeliverOnNextStep)
        .unwrap();
    let third = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "third turn")
                .with_policy(SessionPolicy::reuse(sid.clone())),
        )
        .await
        .unwrap();
    assert!(
        !third.output.contains("must wait for approval"),
        "queued steering must NEVER bypass a pending HITL permission: {}",
        third.output
    );
    assert_eq!(
        orch.hitl_broker().list_queued_messages(&sid).len(),
        1,
        "queued steering must remain queued while permission is pending"
    );

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn queued_steering_never_bypasses_pending_permission_or_open_question_across_turns() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let orch = build_mock_orchestrator(
        &state_dir,
        Arc::new(AuthPool::new(PoolStrategy::default(), vec![])),
        Arc::new(UsageLedger::new()),
        |_| {},
    );

    let first = orch
        .run(TaskRequest::new(HarnessKind::Custom("echo".into()), "turn-1").with_policy(SessionPolicy::fresh_session()))
        .await
        .unwrap();
    let sid = first.session_id.clone();

    // 1. Pending permission MUST block steering across BOTH turn-2 and turn-3 (attention must stay NeedsPermission).
    let (pv, _perm_rx) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "rm -rf /tmp/x"}), Some("rm -rf /tmp/x".into()))
        .unwrap()
        .unwrap();
    orch.hitl_broker()
        .enqueue_session_message(&sid, "permission-gated-steer", QueuedMessageDelivery::DeliverOnNextStep)
        .unwrap();

    for turn_label in ["turn-2-while-perm-pending", "turn-3-while-perm-still-pending"] {
        let out = orch
            .run(
                TaskRequest::new(HarnessKind::Custom("echo".into()), turn_label)
                    .with_policy(SessionPolicy::reuse(sid.clone())),
            )
            .await
            .unwrap();
        assert!(
            !out.output.contains("permission-gated-steer"),
            "{turn_label} bypassed pending HITL permission: {}",
            out.output
        );
        assert_eq!(
            orch.hitl_broker().attention_state(&sid),
            SessionAttentionState::NeedsPermission,
            "{turn_label} clobbered NeedsPermission attention state"
        );
        assert_eq!(orch.hitl_broker().list_queued_messages(&sid).len(), 1);
    }

    // Approving the permission unblocks delivery on the next turn.
    orch.hitl_broker()
        .approve_permission(PermissionApproval {
            request_id: pv.request_id,
            actor: ApprovalActor::HumanUi { ui_nonce: pv.ui_nonce },
            input_digest: pv.input_digest,
            scope: PermissionScope::Once,
        })
        .unwrap();
    let after_approve = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "turn-4-after-approve")
                .with_policy(SessionPolicy::reuse(sid.clone())),
        )
        .await
        .unwrap();
    assert!(
        after_approve.output.contains("permission-gated-steer"),
        "steering must deliver after permission approval: {}",
        after_approve.output
    );
    assert!(orch.hitl_broker().list_queued_messages(&sid).is_empty());

    // 2. Open human question MUST block BOTH steering and follow-up across multiple turns.
    let (gate, _q_rx) = orch
        .hitl_broker()
        .ask_human(None, &sid, "question", "Proceed with migration?", vec!["yes".into(), "no".into()])
        .unwrap();
    orch.hitl_broker()
        .enqueue_session_message(&sid, "question-gated-steer", QueuedMessageDelivery::DeliverOnNextStep)
        .unwrap();
    orch.hitl_broker()
        .enqueue_session_message(&sid, "question-gated-followup", QueuedMessageDelivery::DeliverWhenIdle)
        .unwrap();

    for turn_label in ["turn-5-while-question-open", "turn-6-while-question-still-open"] {
        let out = orch
            .run(
                TaskRequest::new(HarnessKind::Custom("echo".into()), turn_label)
                    .with_policy(SessionPolicy::reuse(sid.clone())),
            )
            .await
            .unwrap();
        assert!(
            !out.output.contains("question-gated-steer") && !out.output.contains("question-gated-followup"),
            "{turn_label} bypassed open human question: {}",
            out.output
        );
        assert_eq!(
            orch.hitl_broker().attention_state(&sid),
            SessionAttentionState::WaitingForAnswer,
            "{turn_label} clobbered WaitingForAnswer attention state"
        );
        assert_eq!(orch.hitl_broker().list_queued_messages(&sid).len(), 2);
    }

    // Answering the question unblocks delivery on the next turn.
    orch.hitl_broker().answer_question(&gate.gate_id, json!("yes"), "reviewer").unwrap();
    let after_answer = orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "turn-7-after-answer")
                .with_policy(SessionPolicy::reuse(sid.clone())),
        )
        .await
        .unwrap();
    assert!(
        after_answer.output.contains("question-gated-steer") && after_answer.output.contains("question-gated-followup"),
        "queued messages must deliver after question is answered: {}",
        after_answer.output
    );
    assert!(orch.hitl_broker().list_queued_messages(&sid).is_empty());

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn queued_steering_survives_sqlite_reload_capsule_import_and_quota_failover_with_call_ai_metadata() {
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::{Json, Router, routing::post};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct LoopbackState {
        slot_a_calls: Arc<AtomicUsize>,
    }

    async fn chat_handler(
        State(st): State<LoopbackState>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
        if auth == "Bearer canary-slot-a-token" {
            let n = st.slot_a_calls.fetch_add(1, Ordering::SeqCst);
            if n >= 1 {
                return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": {"message": "rate_limit_exceeded"}})));
            }
        }
        let joined = body["messages"]
            .as_array()
            .map(|arr| {
                arr.iter().filter_map(|m| m.get("content").and_then(Value::as_str)).collect::<Vec<_>>().join(" || ")
            })
            .unwrap_or_default();
        (
            StatusCode::OK,
            Json(json!({
                "choices": [{"message": {"role": "assistant", "content": format!("ECHO[{auth}]: {joined}")}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7}
            })),
        )
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_state = LoopbackState { slot_a_calls: Arc::new(AtomicUsize::new(0)) };
    let app = Router::new().route("/v1/chat/completions", post(chat_handler)).with_state(srv_state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let build_direct_orch = |slots: Vec<AuthSlot>| {
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
            base_url: Some(format!("http://{addr}/v1")),
            default_model: Some("test-model".into()),
            wire_api: DirectApiWireApi::ChatCompletions,
            allow_private_endpoints: true,
            ..DirectApiConfig::default()
        })));
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(state_dir.join("sb"))).unwrap());
        let pool = Arc::new(AuthPool::new(PoolStrategy::default(), slots));
        let orch = SwarmOrchestrator::builder()
            .registry(reg)
            .provider(provider)
            .auth_pool(Arc::clone(&pool))
            .ledger(Arc::new(UsageLedger::new()))
            .config(OrchestratorConfig {
                state_dir: Some(state_dir.clone()),
                enable_builtin_swarm_mcp: false,
                ..OrchestratorConfig::default()
            })
            .build()
            .unwrap();
        (orch, pool)
    };

    let make_slots = || {
        vec![
            AuthSlot::new("slot-a", "direct_api", "acct-a", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", "canary-slot-a-token"),
            AuthSlot::new("slot-b", "direct_api", "acct-b", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", "canary-slot-b-token"),
        ]
    };

    // Part A: Mid-turn 429 quota failover on `run_reuse` with `META_USER_PROMPT` (`call_ai` shape).
    let sid: SessionId;
    {
        let (orch, _pool) = build_direct_orch(make_slots());
        let mut req1 =
            TaskRequest::new(HarnessKind::DirectApi, "combined turn 1").with_policy(SessionPolicy::fresh_session());
        req1.metadata.insert(META_USER_PROMPT.into(), "REMEMBER-CODENAME-99".into());
        let r1 = orch.run(req1).await.unwrap();
        assert_eq!(r1.auth_slot.as_deref(), Some("slot-a"));
        sid = r1.session_id.clone();

        orch.hitl_broker()
            .enqueue_session_message(&sid, "STEER-SURVIVES-429", QueuedMessageDelivery::DeliverOnNextStep)
            .unwrap();

        let mut req2 =
            TaskRequest::new(HarnessKind::DirectApi, "combined turn 2").with_policy(SessionPolicy::reuse(sid.clone()));
        req2.metadata.insert(META_USER_PROMPT.into(), "turn 2 explicit user prompt".into());
        let r2 = orch.run(req2).await.unwrap();
        assert_eq!(r2.auth_slot.as_deref(), Some("slot-b"), "429 must rotate from slot-a to slot-b");
        assert!(r2.output.contains("STEER-SURVIVES-429"), "steering lost across 429 quota failover: {}", r2.output);
        assert!(
            r2.output.contains("REMEMBER-CODENAME-99"),
            "capsule context lost across 429 quota failover: {}",
            r2.output
        );
        assert!(orch.hitl_broker().list_queued_messages(&sid).is_empty());

        // Close session and persist a new steering message before simulated daemon restart.
        assert!(orch.close_session(&sid).await.unwrap());
        orch.hitl_broker()
            .enqueue_session_message(&sid, "STEER-SURVIVES-RESTART", QueuedMessageDelivery::DeliverOnNextStep)
            .unwrap();
        orch.hitl_broker()
            .enqueue_session_message(&sid, "FOLLOWUP-SURVIVES-RESTART", QueuedMessageDelivery::DeliverWhenIdle)
            .unwrap();
        orch.persist_runtime_snapshots();
        orch.shutdown(Duration::from_secs(2)).await;
    }

    // Part B: Reload fresh orchestrator from SQLite WAL and resume via `ImportCapsuleToFresh` with `META_USER_PROMPT`,
    // then Part C: verify bound auth-slot pre-turn cooldown failover also delivers queued steering.
    {
        let (reloaded, reloaded_pool) = build_direct_orch(vec![
            AuthSlot::new("slot-b", "direct_api", "acct-b", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", "canary-slot-b-token"),
            AuthSlot::new("slot-c", "direct_api", "acct-c", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", "canary-slot-c-token"),
        ]);
        let mut req3 =
            TaskRequest::new(HarnessKind::DirectApi, "combined turn 3").with_policy(SessionPolicy::ReuseSession {
                session_id: sid.clone(),
                expected_fence: None,
                on_missing: OnMissing::ImportCapsuleToFresh,
            });
        req3.metadata.insert(META_USER_PROMPT.into(), "turn 3 after restart".into());
        let r3 = reloaded.run(req3).await.unwrap();
        assert_eq!(r3.auth_slot.as_deref(), Some("slot-b"));
        assert!(
            r3.output.contains("STEER-SURVIVES-RESTART"),
            "persisted steering lost across SQLite reload + ImportCapsuleToFresh: {}",
            r3.output
        );
        assert!(
            r3.output.contains("FOLLOWUP-SURVIVES-RESTART"),
            "persisted follow-up lost across SQLite reload + ImportCapsuleToFresh: {}",
            r3.output
        );
        assert!(
            r3.output.contains("REMEMBER-CODENAME-99"),
            "persisted capsule history lost across SQLite reload: {}",
            r3.output
        );
        assert!(reloaded.hitl_broker().list_queued_messages(&sid).is_empty());

        // Part C: Bound slot enters cooldown before Turn 4 (`run_reuse` cooldown failover -> `run_fresh_inner`).
        reloaded_pool.mark_exhausted(
            "slot-b",
            &QuotaFrame {
                retry_after_ms: 120_000,
                reset_at_ms: now_ms() + 120_000,
                clamped: false,
                reason: "pre-turn cooldown".into(),
            },
            now_ms(),
        );
        reloaded
            .hitl_broker()
            .enqueue_session_message(&sid, "STEER-SURVIVES-COOLDOWN", QueuedMessageDelivery::DeliverOnNextStep)
            .unwrap();
        let mut req4 =
            TaskRequest::new(HarnessKind::DirectApi, "combined turn 4").with_policy(SessionPolicy::reuse(sid.clone()));
        req4.metadata.insert(META_USER_PROMPT.into(), "turn 4 after cooldown".into());
        let r4 = reloaded.run(req4).await.unwrap();
        assert_eq!(r4.auth_slot.as_deref(), Some("slot-c"), "cooldown must rotate from slot-b to slot-c");
        assert!(
            r4.output.contains("STEER-SURVIVES-COOLDOWN"),
            "steering lost across bound-slot cooldown failover: {}",
            r4.output
        );
        assert!(reloaded.hitl_broker().list_queued_messages(&sid).is_empty());
        reloaded.shutdown(Duration::from_secs(2)).await;
    }

    srv.abort();
}
