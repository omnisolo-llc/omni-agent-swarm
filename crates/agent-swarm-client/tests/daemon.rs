//! Exercise streams and scheduler mutations over the production Protobuf router.

use agent_swarm_client::{AgentSwarmClient, SwarmClientConfig, SwarmClientError};
use agent_swarm_core::{HarnessKind, TaskId, TaskRequest};
use agent_swarm_harnesses::{
    HarnessRegistry,
    custom::{CustomCliConfig, CustomCliDriver},
};
use agent_swarm_orchestrator::SwarmOrchestrator;
use agent_swarm_proto::pb;
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use agent_swarm_server::{AppState, RouterOptions, router_with_options};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

fn payload(response: pb::JsonPayloadResponse) -> Value {
    serde_json::from_str(&response.payload_json).unwrap()
}

#[tokio::test]
async fn resume_live_task_and_administer_quota_over_protobuf() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "print",
        "/usr/bin/printf",
        vec!["%s".into(), "{prompt}".into()],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path())).unwrap());
    let orch = SwarmOrchestrator::builder().registry(registry).provider(provider).build().unwrap();
    let admin = "canary-admin-token-0123456789";
    let operator = "canary-operator-token-0123456789";
    let app = router_with_options(
        AppState { orchestrator: orch.clone(), token: Some(Arc::from(operator)) },
        RouterOptions { admin_token: Some(Arc::from(admin)), require_explicit_admin_token: true, ..Default::default() },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client =
        |token: &str| AgentSwarmClient::new(SwarmClientConfig::new(endpoint.clone()).with_bearer_token(token)).unwrap();
    let user = client(operator);
    assert!(matches!(user.scheduler_tick().await, Err(SwarmClientError::HttpStatus { status: 403, .. })));
    assert!(matches!(
        user.stream_events(&TaskId::new("unknown"), 0).await,
        Err(SwarmClientError::HttpStatus { status: 404, .. })
    ));

    let req = TaskRequest::new(HarnessKind::Custom("print".into()), "hello");
    let task = TaskId::new(user.submit_task(&req, false).await.unwrap().task_id);
    let mut events = user.stream_events(&task, 0).await.unwrap();
    let first = events.next_event().await.unwrap().unwrap();
    assert!(matches!(first.payload, Some(pb::swarm_event::Payload::Queued(_))));
    drop(events);
    let mut resumed = user.stream_events(&task, first.seq).await.unwrap();
    let mut previous = first.seq;
    let mut finished = false;
    while let Some(event) = resumed.next_event().await.unwrap() {
        assert_eq!(event.task_id, task.0);
        assert!(event.seq > previous);
        previous = event.seq;
        finished = matches!(event.payload, Some(pb::swarm_event::Payload::Finished(_)));
    }
    assert!(finished);
    assert_eq!(user.await_task_completion(&task, Duration::from_secs(5)).await.unwrap().output, "hello");
    let mut done = user.stream_events(&task, previous).await.unwrap();
    assert!(done.next_event().await.unwrap().is_none());

    let admin = client(admin);
    let update = pb::UpdateBucketsRequest {
        buckets_json: json!([{
            "plan_id": "plan", "bucket_id": "bucket", "harness": "acp_v1",
            "models": ["model"], "remaining_pct": 20.0,
        }])
        .to_string(),
    };
    assert_eq!(payload(admin.update_buckets(&update).await.unwrap())["average_used_pct"], 80.0);
    let tick = payload(admin.scheduler_tick().await.unwrap());
    assert!(tick["evaluated_at_ms"].as_u64().unwrap() > 0);
    assert!(tick["actions"].is_array());
    let mut probe = pb::RecordProbeResultRequest {
        plan_id: "plan".into(),
        bucket_id: "bucket".into(),
        evaluation: "invalid".into(),
    };
    assert!(matches!(admin.record_probe_result(&probe).await, Err(SwarmClientError::HttpStatus { status: 400, .. })));
    probe.evaluation = json!({"outcome":"quota_available"}).to_string();
    let result = payload(admin.record_probe_result(&probe).await.unwrap());
    assert!(result["actions"].is_array());
    assert_eq!(payload(user.get_model_tiers().await.unwrap())["utilization"]["average_used_pct"], 0.0);
    server.abort();
    orch.shutdown(Duration::from_secs(2)).await;
}
