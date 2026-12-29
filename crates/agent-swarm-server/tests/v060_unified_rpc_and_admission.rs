//! End-to-end zero-mock regression tests for v0.6.0 unified Protobuf RPCs,
//! compile-time declarative caller-admission matrix (`Admin`/`DataPlane`/`Tenant`/
//! `HumanUi`/`SandboxedAgent`), async HITL, workflow, checkpoints, memory, and
//! `DaemonConfig` burst federation.

use agent_swarm_client::{AgentSwarmClient, SwarmClientConfig};
use agent_swarm_core::{FenceToken, HarnessKind, SandboxTier, SessionId, SessionPolicy, TaskRequest};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::CustomCliDriver;
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_proto::pb;
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use agent_swarm_server::config::DaemonConfig;
use agent_swarm_server::{AppState, RouterOptions, router_with_options};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

async fn spawn_test_server(
    dir: &std::path::Path,
) -> (std::net::SocketAddr, Arc<SwarmOrchestrator>, tokio::task::JoinHandle<()>) {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = CustomCliDriver::write_mock_script(&bin).unwrap();
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("echo", &script)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::Custom("echo".into()),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 2,
        }],
        state_dir: Some(dir.join("state")),
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
    orch.warm_up().await.unwrap();

    let mut tenant_tokens = HashMap::new();
    tenant_tokens.insert("tenant-alpha-token-0123456789".into(), "alpha".into());
    tenant_tokens.insert("tenant-beta-token-01234567890".into(), "beta".into());
    let mut agent_tokens = HashMap::new();
    agent_tokens.insert("sandboxed-agent-token-0123456789".into(), "ses-agent-1".into());

    let app = router_with_options(
        AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from("dataplane-token-0123456789")) },
        RouterOptions {
            admin_token: Some(Arc::from("admin-secret-token-0123456789")),
            human_ui_token: Some(Arc::from("human-ui-token-0123456789")),
            tenant_tokens,
            agent_tokens,
            require_explicit_admin_token: true,
            ..RouterOptions::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, orch, srv)
}

#[tokio::test]
async fn declarative_admission_matrix_and_unified_protobuf_rpcs_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, orch, srv) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");

    let mk_client = |tok: &str| {
        AgentSwarmClient::new(
            SwarmClientConfig::new(base.clone()).with_bearer_token(tok).with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap()
    };

    let admin = mk_client("admin-secret-token-0123456789");
    let human_ui = mk_client("human-ui-token-0123456789");
    let dataplane = mk_client("dataplane-token-0123456789");
    let tenant = mk_client("tenant-alpha-token-0123456789");
    let tenant_beta = mk_client("tenant-beta-token-01234567890");
    let agent = mk_client("sandboxed-agent-token-0123456789");

    // 1. Admission matrix blocks SandboxedAgent BEFORE handler dispatch on privileged routes.
    assert!(agent.get_pool_status().await.is_err());
    assert!(agent.get_quota_status().await.is_err());
    assert!(agent.list_federated_dispatches().await.is_err());
    assert!(agent.list_pending_permissions(None).await.is_err());
    assert!(tenant.get_pool_status().await.is_err());
    assert!(tenant.list_federated_dispatches().await.is_err());
    assert!(
        dataplane
            .call_rpc::<_, pb::JsonPayloadResponse>(
                agent_swarm_proto::rpc_paths::SCHEDULER_TICK,
                &pb::SchedulerTickRequest {}
            )
            .await
            .is_err()
    );

    // 2. Unified Protobuf RPCs for task execution, trajectory, and model tiering.
    let sub = admin
        .submit_task(
            &TaskRequest::new(HarnessKind::Custom("echo".into()), "hello unified proto")
                .with_policy(SessionPolicy::fresh_session()),
            true,
        )
        .await
        .unwrap();
    let result = sub.result.expect("wait=true returns TaskResult");
    let traj = admin.get_task_trajectory(&agent_swarm_core::TaskId::new(sub.task_id.clone())).await.unwrap();
    assert_eq!(traj.task_id, sub.task_id);
    assert!(traj.document_json.contains("\"schema_version\":1"));

    let tiers = admin.get_model_tiers().await.unwrap();
    assert!(tiers.payload_json.contains("\"tiers\""));
    let plan = admin.plan_workflow(2).await.unwrap();
    assert!(plan.payload_json.contains("\"executors\""));
    let tick = admin
        .call_rpc::<_, pb::JsonPayloadResponse>(
            agent_swarm_proto::rpc_paths::SCHEDULER_TICK,
            &pb::SchedulerTickRequest {},
        )
        .await
        .unwrap();
    assert!(tick.payload_json.contains("\"actions\""));

    // 3. Workflow RPCs: CreateRun -> SubmitDag -> SandboxedAgent ClaimTask & UpdateWorkflowTask & Board.
    let run = tenant
        .create_run(&pb::CreateRunRequest {
            run_id: Some("run-rpc-1".into()),
            plan_id: None,
            coordinator_session_id: None,
            metadata: Default::default(),
        })
        .await
        .unwrap();
    assert_eq!(run.run_id, "run-rpc-1");
    assert_eq!(run.tenant_id.as_deref(), Some("alpha"));

    let prog = tenant
        .submit_dag(&pb::SubmitDagRequest {
            run_id: Some("run-rpc-1".into()),
            plan_id: "plan-rpc-1".into(),
            tasks: vec![pb::DagTaskSpec {
                task_id: "wf-rpc-1".into(),
                title: "Step 1".into(),
                description: "Do step 1".into(),
                priority: 10,
                dependencies: vec![],
                payload_json: "{}".into(),
                required_role: None,
                spawn_depth: 1,
            }],
        })
        .await
        .unwrap();
    assert_eq!(prog.total, 1);

    let claimed = agent
        .claim_task(&pb::ClaimTaskRequest { agent_id: "ses-agent-1".into(), role: None, lease_ttl_ms: 30_000 })
        .await
        .unwrap()
        .task
        .expect("agent claims ready task");
    assert_eq!(claimed.task_id, "wf-rpc-1");

    let completed = agent
        .update_workflow_task(&pb::UpdateWorkflowTaskRequest {
            run_id: Some("run-rpc-1".into()),
            task_id: "wf-rpc-1".into(),
            agent_id: "ses-agent-1".into(),
            attempt: claimed.attempt,
            action: "complete".into(),
            result_json: Some(r#"{"done":true}"#.into()),
            error_text: None,
            retryable: false,
        })
        .await
        .unwrap();
    assert_eq!(completed.status, "completed");

    agent
        .post_message(&pb::PostMessageRequest {
            topic: "run:run-rpc-1:board".into(),
            sender_id: "ses-agent-1".into(),
            kind: "worker_done".into(),
            payload_json: r#"{"task":"wf-rpc-1"}"#.into(),
            run_id: Some("run-rpc-1".into()),
        })
        .await
        .unwrap();
    let board = agent.read_board("run:run-rpc-1:board", 10).await.unwrap();
    assert_eq!(board.messages.len(), 1);

    // 4. Async HITL PermissionGate + Coordinator deny-only + HumanUi approve + Questions + Steer/FollowUp.
    let sid = SessionId::new(result.session_id.clone());
    let (pv1, _rx1) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "cargo test"}), Some("cargo test".into()))
        .unwrap()
        .unwrap();
    let (pv2, _rx2) = orch
        .hitl_broker()
        .enqueue_permission(&sid, None, "shell", &json!({"cmd": "rm -rf build"}), Some("rm -rf build".into()))
        .unwrap()
        .unwrap();

    let listed = human_ui.list_pending_permissions(Some(sid.as_str().to_owned())).await.unwrap();
    assert_eq!(listed.requests.len(), 2);

    // Coordinator CANNOT approve, and DataPlane CANNOT impersonate human_ui or read ui_nonce.
    let dp_listed = dataplane.list_pending_permissions(Some(sid.as_str().to_owned())).await.unwrap();
    assert_eq!(dp_listed.requests.len(), 2);
    assert!(
        dp_listed.requests.iter().all(|r| r.ui_nonce.is_empty()),
        "DataPlane must never receive raw ui_nonce values"
    );
    assert!(
        dataplane
            .resolve_permission(&pb::ResolvePermissionRequest {
                request_id: pv1.request_id.clone(),
                approve: true,
                actor_kind: "human_ui".into(),
                ui_nonce: Some(pv1.ui_nonce.clone()),
                coordinator_id: None,
                input_digest: Some(pv1.input_digest.clone()),
                scope: Some("once".into()),
                pattern: None,
                reason: None,
            })
            .await
            .is_err(),
        "DataPlane must not impersonate HumanUi to approve a permission"
    );
    assert!(
        dataplane
            .resolve_permission(&pb::ResolvePermissionRequest {
                request_id: pv1.request_id.clone(),
                approve: true,
                actor_kind: "coordinator".into(),
                ui_nonce: None,
                coordinator_id: Some("coord-1".into()),
                input_digest: Some(pv1.input_digest.clone()),
                scope: Some("once".into()),
                pattern: None,
                reason: None,
            })
            .await
            .is_err()
    );

    // HumanUi approves pv1 with matching ui_nonce + digest.
    let approved = human_ui
        .resolve_permission(&pb::ResolvePermissionRequest {
            request_id: pv1.request_id.clone(),
            approve: true,
            actor_kind: "human_ui".into(),
            ui_nonce: Some(pv1.ui_nonce.clone()),
            coordinator_id: None,
            input_digest: Some(pv1.input_digest.clone()),
            scope: Some("once".into()),
            pattern: None,
            reason: None,
        })
        .await
        .unwrap();
    assert!(approved.approved);

    // Coordinator CAN deny pv2 with non-empty reason.
    let denied = dataplane
        .resolve_permission(&pb::ResolvePermissionRequest {
            request_id: pv2.request_id.clone(),
            approve: false,
            actor_kind: "coordinator".into(),
            ui_nonce: None,
            coordinator_id: Some("coord-1".into()),
            input_digest: None,
            scope: None,
            pattern: None,
            reason: Some("avoid destructive rm".into()),
        })
        .await
        .unwrap();
    assert!(!denied.approved);
    assert_eq!(denied.detail, "avoid destructive rm");

    // DecisionGate + AnswerQuestion + SteerSession + QueueFollowUp.
    let gate = agent
        .create_decision_gate(&pb::CreateDecisionGateRequest {
            run_id: Some("run-rpc-1".into()),
            session_id: sid.as_str().to_owned(),
            kind: "question".into(),
            prompt: "Ship release?".into(),
            options: vec!["yes".into(), "no".into()],
        })
        .await
        .unwrap();
    let answered = human_ui
        .answer_question(&pb::AnswerQuestionRequest {
            gate_id: gate.gate_id,
            answer_json: r#""yes""#.into(),
            actor: "human_ui".into(),
        })
        .await
        .unwrap();
    assert_eq!(answered.status, "resolved");

    let steered = human_ui.steer_session(&sid, "focus on tests").await.unwrap();
    assert_eq!(steered.delivery_mode, "deliver_on_next_step");
    let follow = human_ui.queue_follow_up(&sid, "then run clippy").await.unwrap();
    assert_eq!(follow.delivery_mode, "deliver_when_idle");

    // 5. Checkpoints: ForkSession + RewindSession + AbandonDispatch + ReleaseSlot.
    let forked = human_ui
        .fork_session(&pb::ForkSessionRequest {
            parent_session_id: sid.as_str().to_owned(),
            child_session_id: Some("ses-fork-1".into()),
            child_working_dir: None,
            child_worktree_path: None,
            max_lineage_depth: 4,
        })
        .await
        .unwrap();
    assert_eq!(forked.session_id, "ses-fork-1");
    assert_eq!(forked.lineage_depth, 1);

    let rewound = human_ui
        .rewind_session(&pb::RewindSessionRequest {
            session_id: sid.as_str().to_owned(),
            target_turn: Some(1),
            restore_workspace_ref: Some("stash:0".into()),
        })
        .await
        .unwrap();
    assert_eq!(rewound.metadata.get("rewound_to_turn").map(String::as_str), Some("1"));

    orch.session_coordinator()
        .register_dispatch(agent_swarm_orchestrator::DispatchRegistration {
            dispatch_id: "disp-rpc-1".into(),
            run_id: Some("run-rpc-1".into()),
            task_id: sub.task_id.clone(),
            session_id: sid.as_str().to_owned(),
            slot_id: "slot-1".into(),
            fence: FenceToken(1),
            spawn_depth: 0,
        })
        .unwrap();
    let ab = dataplane
        .abandon_dispatch(&pb::AbandonDispatchRequest {
            dispatch_id: "disp-rpc-1".into(),
            next_fence: 2,
            reason: "timed out".into(),
            proof_kind: "silent_timeout".into(),
            elapsed_ms: 10_000,
        })
        .await
        .unwrap();
    assert_eq!((ab.previous_fence, ab.new_fence, ab.lifecycle_phase.as_str()), (1, 2, "stop_unknown"));
    let rel = dataplane
        .release_slot(&pb::ReleaseSlotRequest {
            dispatch_id: "disp-rpc-1".into(),
            archive_trajectory: true,
            delete_worktree: false,
            force_reason: None,
        })
        .await
        .unwrap();
    assert!(rel.trajectory_archived && !rel.worktree_deleted);

    // 6. Memory RPCs: secret blocked, clean indexed & searchable.
    assert!(
        agent
            .propose_memory(&pb::ProposeMemoryRequest {
                namespace: "run-rpc-1".into(),
                key: "bad".into(),
                title: "leak".into(),
                content: "sk-proj-0123456789abcdefghij0123456789".into(),
                tags: vec![],
                auto_accept: true,
            })
            .await
            .is_err()
    );
    let prop = agent
        .propose_memory(&pb::ProposeMemoryRequest {
            namespace: "run-rpc-1".into(),
            key: "clean".into(),
            title: "Architecture".into(),
            content: "Declarative admission matrix runs before handler dispatch".into(),
            tags: vec!["security".into()],
            auto_accept: true,
        })
        .await
        .unwrap();
    assert!(prop.accepted_memory_id.is_some());
    let hits = agent
        .query_memory(&pb::QueryMemoryRequest {
            namespace: "run-rpc-1".into(),
            query: "admission matrix".into(),
            limit: 5,
        })
        .await
        .unwrap();
    assert_eq!(hits.hits.len(), 1);

    // 7. Deliberation RPCs: Start -> Propose -> cross-family critic enforcement -> Execute -> Claim.
    assert!(
        agent
            .start_deliberation(&pb::StartDeliberationRequest {
                deliberation_id: Some("delib-denied".into()),
                min_approvals: 1,
                max_rounds: 3,
                require_cross_family_critic: true,
            })
            .await
            .is_err(),
        "SandboxedAgent must not start deliberations"
    );
    let delib = tenant
        .start_deliberation(&pb::StartDeliberationRequest {
            deliberation_id: Some("delib-rpc-1".into()),
            min_approvals: 1,
            max_rounds: 3,
            require_cross_family_critic: true,
        })
        .await
        .unwrap();
    assert_eq!(delib.deliberation_id, "delib-rpc-1");
    assert_eq!(delib.phase, "propose");

    let proposed = agent
        .propose_deliberation(&pb::ProposeDeliberationRequest {
            deliberation_id: "delib-rpc-1".into(),
            agent_id: "ses-agent-1".into(),
            proposer_family: Some("family-a".into()),
            plan_id: "plan-delib-1".into(),
            tasks: vec![pb::DagTaskSpec {
                task_id: "wf-delib-1".into(),
                title: "Deliberated task".into(),
                description: "Run verified step".into(),
                priority: 20,
                dependencies: vec![],
                payload_json: "{}".into(),
                required_role: None,
                spawn_depth: 1,
            }],
            rationale: "proposed plan".into(),
        })
        .await
        .unwrap();
    assert_eq!(proposed.phase, "critique");

    // Same-family critic MUST be rejected; cross-family critic approves.
    assert!(
        agent
            .critique_deliberation(&pb::CritiqueDeliberationRequest {
                deliberation_id: "delib-rpc-1".into(),
                critic_id: "critic-same".into(),
                critic_family: Some("family-a".into()),
                verdict: "approve".into(),
                comments: "self-approval must fail".into(),
            })
            .await
            .is_err()
    );
    let approved_delib = agent
        .critique_deliberation(&pb::CritiqueDeliberationRequest {
            deliberation_id: "delib-rpc-1".into(),
            critic_id: "critic-cross".into(),
            critic_family: Some("family-b".into()),
            verdict: "approve".into(),
            comments: "cross-family lgtm".into(),
        })
        .await
        .unwrap();
    assert_eq!(approved_delib.phase, "approved");

    assert!(agent.execute_deliberation("delib-rpc-1").await.is_err(), "SandboxedAgent must not execute deliberations");
    let executed_delib = tenant.execute_deliberation("delib-rpc-1").await.unwrap();
    assert_eq!(executed_delib.phase, "execute");

    let claimed_delib = agent
        .claim_task(&pb::ClaimTaskRequest { agent_id: "ses-agent-1".into(), role: None, lease_ttl_ms: 30_000 })
        .await
        .unwrap()
        .task
        .expect("executed deliberation task should be claimable");
    assert_eq!(claimed_delib.task_id, "wf-delib-1");

    // 8. Cross-tenant & SandboxedAgent identity isolation regression checks.
    let alpha_sub = admin
        .submit_task(
            &TaskRequest::new(HarnessKind::Custom("echo".into()), "alpha private session")
                .with_tenant("alpha")
                .with_policy(SessionPolicy::fresh_session()),
            true,
        )
        .await
        .unwrap();
    let alpha_sid = SessionId::new(alpha_sub.result.unwrap().session_id);
    let (_alpha_pv, _alpha_rx) = orch
        .hitl_broker()
        .enqueue_permission(&alpha_sid, None, "shell", &json!({"cmd": "ls"}), Some("ls".into()))
        .unwrap()
        .unwrap();
    let alpha_gate = tenant
        .create_decision_gate(&pb::CreateDecisionGateRequest {
            run_id: Some("run-rpc-1".into()),
            session_id: alpha_sid.as_str().to_owned(),
            kind: "question".into(),
            prompt: "Alpha only?".into(),
            options: vec!["yes".into()],
        })
        .await
        .unwrap();
    // Tenant beta CANNOT see alpha's permissions, steer/fork/rewind alpha's session, or answer alpha's gate.
    assert!(tenant_beta.list_pending_permissions(None).await.unwrap().requests.is_empty());
    assert!(tenant_beta.steer_session(&alpha_sid, "cross-tenant inject").await.is_err());
    assert!(
        tenant_beta
            .fork_session(&pb::ForkSessionRequest {
                parent_session_id: alpha_sid.as_str().to_owned(),
                child_session_id: None,
                child_working_dir: None,
                child_worktree_path: None,
                max_lineage_depth: 4,
            })
            .await
            .is_err()
    );
    assert!(
        tenant_beta
            .answer_question(&pb::AnswerQuestionRequest {
                gate_id: alpha_gate.gate_id,
                answer_json: r#""yes""#.into(),
                actor: "human_ui".into(),
            })
            .await
            .is_err()
    );
    // SandboxedAgent bound to `ses-agent-1` CANNOT spoof another agent_id/sender_id.
    assert!(
        agent
            .claim_task(&pb::ClaimTaskRequest { agent_id: "spoofed-agent".into(), role: None, lease_ttl_ms: 10_000 })
            .await
            .is_err()
    );
    assert!(
        agent
            .post_message(&pb::PostMessageRequest {
                topic: "run:run-rpc-1:board".into(),
                sender_id: "admin-coordinator".into(),
                kind: "worker_done".into(),
                payload_json: "{}".into(),
                run_id: Some("run-rpc-1".into()),
            })
            .await
            .is_err()
    );

    // 9. Federation list RPC accessible to Admin/DataPlane.
    let feds = admin.list_federated_dispatches().await.unwrap();
    assert!(feds.dispatches.is_empty());

    srv.abort();
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn daemon_config_wires_elastic_burst_controller_and_records_federated_dispatches() {
    // Remote target daemon.
    let remote_dir = tempfile::tempdir().unwrap();
    let (remote_addr, remote_orch, remote_srv) = spawn_test_server(remote_dir.path()).await;

    // Local daemon configured via DaemonConfig JSON with `burst` pointing to remote daemon.
    let local_dir = tempfile::tempdir().unwrap();
    let raw = serde_json::json!({
        "state_dir": local_dir.path(),
        "harnesses": [{ "type": "mock", "name": "echo" }],
        "enable_builtin_swarm_mcp": true,
        "enable_hitl_permissions": false,
        "burst": {
            "policy": {
                "enabled": true,
                "queue_depth_threshold": 0,
                "utilization_threshold_pct": 0,
                "max_local_queue_depth": 16,
                "remote_timeout_ms": 15000
            },
            "target_endpoint": format!("http://{remote_addr}"),
            "allow_public_hosts": false
        }
    });
    // Set token env for local -> remote burst auth via a separate unauthenticated remote server:
    // Spin up an unauthenticated loopback remote for hermetic test (no process-wide env mutation).
    remote_srv.abort();
    let app_unauth = agent_swarm_server::router(AppState { orchestrator: Arc::clone(&remote_orch), token: None });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unauth_addr = listener.local_addr().unwrap();
    let unauth_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app_unauth).await;
    });

    let mut cfg_json = raw;
    cfg_json["burst"]["target_endpoint"] = json!(format!("http://{unauth_addr}"));
    let cfg: DaemonConfig = serde_json::from_value(cfg_json).expect("valid DaemonConfig with burst");
    let local_orch = cfg.build().await.expect("builds local orchestrator with ElasticBurstController");

    let res = local_orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "burst hello world")
                .with_policy(SessionPolicy::fresh_session()),
        )
        .await
        .expect("offloaded burst task completes");
    assert_eq!(res.output, "echo: burst hello world");

    let feds = local_orch.state_store().list_federated_dispatches().unwrap();
    assert_eq!(feds.len(), 1);
    assert_eq!(feds[0].status, "completed");
    assert!(feds[0].target_endpoint.contains(&unauth_addr.to_string()));
    let atts = local_orch.state_store().list_remote_attachments(&feds[0].federated_id).unwrap();
    assert_eq!(atts.len(), 1, "federated dispatch must record task_manifest attachment");
    assert_eq!(atts[0].kind, "task_manifest");

    // Shut down remote server and confirm failed burst offload records a `failed` federated dispatch row.
    unauth_srv.abort();
    let failed_res = local_orch
        .run(
            TaskRequest::new(HarnessKind::Custom("echo".into()), "burst fails after remote stops")
                .with_policy(SessionPolicy::fresh_session()),
        )
        .await;
    assert!(failed_res.is_err());
    let feds_after = local_orch.state_store().list_federated_dispatches().unwrap();
    let failed_feds: Vec<_> = feds_after.iter().filter(|f| f.status == "failed" && f.error_text.is_some()).collect();
    assert!(!failed_feds.is_empty(), "failed burst offload must persist failed federated_dispatches row(s)");
    assert_eq!(
        local_orch.state_store().list_remote_attachments(&failed_feds[0].federated_id).unwrap().len(),
        1,
        "failed federated dispatch must also record its task_manifest attachment"
    );

    local_orch.shutdown(Duration::from_secs(2)).await;
    remote_orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn resolve_permission_rejects_tenant_callers_and_allows_operator_coordinator_deny() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, orch, srv) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");

    let mk_client = |tok: &str| {
        AgentSwarmClient::new(
            SwarmClientConfig::new(base.clone()).with_bearer_token(tok).with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap()
    };
    let dataplane = mk_client("dataplane-token-0123456789");
    let tenant_beta = mk_client("tenant-beta-token-01234567890");

    // Register a persisted session owned by tenant `alpha` in SQLite WAL.
    let alpha_sid = SessionId::new("ses-tenant-alpha-perm-1");
    let ts = agent_swarm_core::now_ms();
    orch.state_store()
        .upsert_session(&agent_swarm_orchestrator::PersistedSessionRow {
            session_id: alpha_sid.as_str().to_owned(),
            slot_id: "slot-alpha-1".into(),
            harness: "custom:echo".into(),
            tenant_id: Some("alpha".into()),
            fence: 1,
            auth_slot: None,
            payer: Some(agent_swarm_core::PayerMode::ManagedApi),
            workdir: None,
            worktree_slot_id: None,
            lifecycle_phase: agent_swarm_core::SlotLifecyclePhase::Active,
            last_used_ms: ts,
            created_at_ms: ts,
        })
        .unwrap();

    // Enqueue a pending permission on alpha's session.
    let (pv, _rx) = orch
        .hitl_broker()
        .enqueue_permission(&alpha_sid, None, "shell", &json!({"cmd": "ls"}), Some("ls".into()))
        .unwrap()
        .unwrap();

    // Tenant `beta` MUST be rejected before mutating tenant `alpha`'s pending permission request.
    let cross_tenant_deny = tenant_beta
        .resolve_permission(&pb::ResolvePermissionRequest {
            request_id: pv.request_id.clone(),
            approve: false,
            actor_kind: "coordinator".into(),
            ui_nonce: None,
            coordinator_id: Some("coord-beta".into()),
            input_digest: None,
            scope: None,
            pattern: None,
            reason: Some("cross-tenant sabotage".into()),
        })
        .await;
    assert!(cross_tenant_deny.is_err(), "tenant beta must be forbidden from denying tenant alpha's permission");
    assert_eq!(
        orch.hitl_broker().list_pending_permissions(Some(alpha_sid.as_str())).len(),
        1,
        "alpha's pending permission must remain intact after rejected cross-tenant deny"
    );

    // Operator/DataPlane coordinator CAN deny the pending permission with a non-empty reason.
    let own_deny = dataplane
        .resolve_permission(&pb::ResolvePermissionRequest {
            request_id: pv.request_id.clone(),
            approve: false,
            actor_kind: "coordinator".into(),
            ui_nonce: None,
            coordinator_id: Some("coord-alpha".into()),
            input_digest: None,
            scope: None,
            pattern: None,
            reason: Some("redirect to safer command".into()),
        })
        .await
        .expect("operator coordinator may deny pending permission");
    assert!(!own_deny.approved);
    assert!(orch.hitl_broker().list_pending_permissions(Some(alpha_sid.as_str())).is_empty());

    srv.abort();
    orch.shutdown(Duration::from_secs(2)).await;
}
