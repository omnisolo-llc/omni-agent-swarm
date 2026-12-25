//! Zero-mock regression suite for Round 6B orchestrator algorithm optimizations
//! and runtime wiring (`WFQ`, `AdaptiveConcurrencyLimiter`, `ElasticBurstController`,
//! `recovery_guards`, `tick_scheduler`, `plan_quota_warmer`).

use agent_swarm_client::SwarmClientConfig;
use agent_swarm_core::{
    FenceToken, HarnessKind, PayerMode, SandboxTier, SessionId, SessionPolicy, SlotId, TaskId, TaskRequest, TaskResult,
    TaskStatus, Usage, WorkspaceIsolation,
};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver, DEFAULT_DONE_MARKER};
use agent_swarm_orchestrator::burst::{BurstPolicy, ElasticBurstController, RemoteSwarmBurstTarget};
use agent_swarm_orchestrator::tiered_mode::{OrchestratorModeConfig, TieredTaskDispatcher};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_proto::{PROTOBUF_CONTENT_TYPE, pb, rpc_paths, task_result_to_pb};
use agent_swarm_quota::{AuthPool, AuthSlot, ModelCatalog, PlanQuotaBucket, PoolStrategy, QuotaFrame, WarmerConfig};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::post;
use parking_lot::Mutex;
use prost::Message as ProstMessage;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const WORKER: &str = "r6b-worker";

fn worker_kind() -> HarnessKind {
    HarnessKind::Custom(WORKER.into())
}

fn write_real_sh_worker(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("r6b_worker.sh");
    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    "sleep "*)
      sleep "${{line#sleep }}"
      echo "slept"
      ;;
    "quota-429")
      echo "429 rate limit exceeded, try again in 60s"
      ;;
    *)
      echo "ok:$line"
      ;;
  esac
  printf '%s\n' '{DEFAULT_DONE_MARKER}'
done
"#
    );
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

fn build_real_registry(script: &Path) -> HarnessRegistry {
    let cfg = CustomCliConfig::line_delimited(WORKER, "/bin/sh", vec![script.to_string_lossy().into_owned()]);
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::new(cfg)));
    reg
}

fn auth_slot(id: &str, key: &str) -> AuthSlot {
    AuthSlot {
        id: id.into(),
        provider: worker_kind().as_wire(),
        account: id.into(),
        payer: PayerMode::ByokApi,
        env: BTreeMap::from([("SWARM_TEST_KEY".into(), key.into())]),
        config_env: BTreeMap::new(),
        weight: 1,
    }
}

#[tokio::test]
async fn wfq_fair_queuing_isolates_quiet_tenant_under_noisy_flood() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_real_sh_worker(dir.path());
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: worker_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 2,
            max_slots: 2,
        }],
        max_concurrent: 2,
        queue_capacity: 64,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(build_real_registry(&script))
        .provider(provider)
        .config(cfg)
        .build()
        .unwrap();
    orch.warm_up().await.unwrap();

    let mut noisy_handles = Vec::new();
    for _ in 0..10 {
        let mut req = TaskRequest::new(worker_kind(), "sleep 0.06");
        req.tenant_id = Some("noisy-tenant".into());
        noisy_handles.push(orch.submit(req).unwrap());
    }
    let mut quiet_handles = Vec::new();
    for _ in 0..3 {
        let mut req = TaskRequest::new(worker_kind(), "ping");
        req.tenant_id = Some("quiet-tenant".into());
        let t0 = Instant::now();
        quiet_handles.push((t0, orch.submit(req).unwrap()));
    }

    let mut max_quiet_ms = 0.0_f64;
    for (t0, h) in quiet_handles {
        let res = h.wait().await.unwrap();
        assert!(res.output.contains("ok:"));
        max_quiet_ms = max_quiet_ms.max(t0.elapsed().as_secs_f64() * 1000.0);
    }
    for h in noisy_handles {
        h.wait().await.unwrap();
    }

    // Without WFQ, 10x60ms across 2 workers would block the quiet tenant >300ms.
    assert!(
        max_quiet_ms < 250.0,
        "WFQ should prevent noisy-tenant flood from starving quiet-tenant (max={max_quiet_ms:.1}ms)"
    );
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn adaptive_limiter_exposes_metrics_and_handles_burst_offload_over_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_real_sh_worker(dir.path());
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let app = axum::Router::new()
        .route(
            rpc_paths::SUBMIT_TASK,
            post(|State(cap): State<Arc<Mutex<Vec<String>>>>, body: Bytes| async move {
                let t = pb::SubmitTaskRequest::decode(body).unwrap().task.unwrap();
                cap.lock().push(t.prompt);
                let resp = pb::SubmitTaskResponse { task_id: t.task_id, ..Default::default() };
                ([(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)], resp.encode_to_vec()).into_response()
            }),
        )
        .route(
            rpc_paths::GET_TASK,
            post(|body: Bytes| async move {
                let req = pb::GetTaskRequest::decode(body).unwrap();
                let res = TaskResult {
                    task_id: TaskId::new(req.task_id.clone()),
                    session_id: SessionId::new("ses_remote"),
                    slot_id: SlotId::new("slot_remote"),
                    harness: worker_kind(),
                    tier: SandboxTier::LocalProcess,
                    status: TaskStatus::Completed,
                    output: "offloaded-remote-ok".into(),
                    error: None,
                    fence: FenceToken(1),
                    usage: Usage::default(),
                    auth_slot: None,
                    loss_report: None,
                    last_event_seq: 1,
                    tool_calls_count: 0,
                    tool_names: Vec::new(),
                    web_searches_count: 0,
                    provenance: None,
                };
                let snap = pb::TaskStatusResponse {
                    task_id: req.task_id,
                    state: pb::TaskState::Completed as i32,
                    result: Some(task_result_to_pb(&res)),
                    error: None,
                };
                ([(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)], snap.encode_to_vec()).into_response()
            }),
        )
        .with_state(captured.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let target = Arc::new(
        RemoteSwarmBurstTarget::new(
            SwarmClientConfig::new(format!("http://{addr}")).with_poll_interval(Duration::from_millis(10)),
        )
        .unwrap()
        .with_wait_timeout(Duration::from_secs(5)),
    );
    // threshold=0 queue depth triggers remote offload immediately on dispatch when queue_depth >= 0.
    let burst = Arc::new(ElasticBurstController::new(
        BurstPolicy {
            enabled: true,
            queue_depth_threshold: 0,
            utilization_threshold_pct: 100,
            max_local_queue_depth: 1,
            remote_timeout_ms: 5_000,
        },
        Some(target),
    ));

    let cfg = OrchestratorConfig { max_concurrent: 4, queue_capacity: 8, ..OrchestratorConfig::default() };
    let orch = SwarmOrchestrator::builder()
        .registry(build_real_registry(&script))
        .provider(provider)
        .burst_controller(burst)
        .config(cfg)
        .build()
        .unwrap();

    let (in_flight, eff_limit, cur_limit, mem_pct) = orch.concurrency_snapshot();
    assert_eq!(in_flight, 0);
    assert!(eff_limit >= 1 && cur_limit == 4 && mem_pct <= 100);

    let req = TaskRequest::new(worker_kind(), "contact alice@example.com with ssn 123-45-6789");
    let res = orch.run(req).await.unwrap();
    assert_eq!(res.output, "offloaded-remote-ok");

    let wire = captured.lock().clone();
    assert_eq!(wire.len(), 1);
    assert!(!wire[0].contains("alice@example.com") && !wire[0].contains("123-45-6789"));
    assert!(wire[0].contains("[REDACTED]"));

    let metrics = orch.render_metrics();
    assert!(metrics.contains("agent_swarm_concurrency_limit"));
    assert!(metrics.contains("agent_swarm_memory_pressure_pct"));
    assert!(metrics.contains("agent_swarm_burst_offloads_total"));

    srv.abort();
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn recovery_guards_refuse_arena_pool_and_tiered_scheduler_plus_warmer_work() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_real_sh_worker(dir.path());
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let pool = Arc::new(AuthPool::new(
        PoolStrategy::ExhaustFirst { switch_at_pct: 95.0 },
        vec![auth_slot("slot-1", "k1"), auth_slot("slot-2", "k2")],
    ));
    let bucket = PlanQuotaBucket {
        plan_id: "plan-a".into(),
        bucket_id: "b1".into(),
        harness: worker_kind(),
        payer: PayerMode::ByokApi,
        models: vec!["fast-model".into()],
        remaining_pct: 100.0,
        reset_at_epoch_ms: None,
        window_duration_ms: Some(18_000_000),
        cooldown_until_epoch_ms: None,
        active_sessions: 0,
        max_concurrent: 4,
        enabled: true,
        cost_multiplier: 1.0,
    };
    let dispatcher =
        Arc::new(TieredTaskDispatcher::new(ModelCatalog::default(), OrchestratorModeConfig::default(), vec![bucket]));

    let warmer_entries = dispatcher.plan_quota_warmer(&WarmerConfig::default(), 9 * 60 - 15, 0, 1_000);
    assert_eq!(warmer_entries.len(), 1);

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: worker_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 2,
        }],
        arena_auth_slots: std::collections::BTreeSet::from(["slot-1".to_owned()]),
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(build_real_registry(&script))
        .provider(provider)
        .auth_pool(Arc::clone(&pool))
        .tiered_dispatcher(Arc::clone(&dispatcher))
        .config(cfg)
        .build()
        .unwrap();

    // First fresh turn binds slot-1.
    let first = orch
        .run(TaskRequest::new(worker_kind(), "hello").with_policy(SessionPolicy::FreshSession {
            reuse_warm_sandbox: true,
            workspace_mode: WorkspaceIsolation::CleanScratch,
        }))
        .await
        .unwrap();
    assert_eq!(first.auth_slot.as_deref(), Some("slot-1"));

    // Cooldown slot-1, then try reuse (even with spoofed `arena_pool=false` metadata) -> must refuse failover.
    let now = agent_swarm_core::now_ms();
    pool.mark_exhausted("slot-1", &QuotaFrame::from_delay(60_000, now, "cooldown"), now);
    let mut blocked_req =
        TaskRequest::new(worker_kind(), "continue").with_policy(SessionPolicy::reuse(first.session_id.clone()));
    blocked_req.metadata.insert("arena_pool".into(), "false".into());
    let err = orch.run(blocked_req).await.unwrap_err();
    assert_eq!(err.code, "RESOURCE_EXHAUSTED", "unexpected err: {err:?}");
    let slot2 = orch.quota_status().auth_slots.into_iter().find(|s| s.slot_id == "slot-2").unwrap();
    assert_eq!(slot2.total_leases, 0, "arena_pool guard must block failover onto slot-2");

    let report = orch.run_maintenance().await.unwrap();
    assert_eq!(report.unhealthy_slots, 0);
    orch.shutdown(Duration::from_secs(2)).await;
}
