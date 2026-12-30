//! Persisted per-run ownership is enforced before the MCP bridge changes a lease.
use agent_swarm_core::{FenceToken, SessionId};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_orchestrator::{OrchestratorConfig, SessionMcpScope, SwarmOrchestrator};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use agent_swarm_workflow::{DagTaskSpec, TaskDag, TaskQueueStore};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

async fn call(url: &str, name: &str, args: Value) -> Value {
    reqwest::Client::new()
        .post(url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn scoped_claims_skip_higher_priority_work_in_other_runs_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        let provider =
            Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandbox"))).unwrap());
        let config = OrchestratorConfig { state_dir: Some(dir.path().to_owned()), ..Default::default() };
        SwarmOrchestrator::builder().registry(HarnessRegistry::new()).provider(provider).config(config).build().unwrap()
    };
    let orch = open();
    for (run, owner, priority) in [("red", "alpha", 10), ("green", "alpha", 20), ("blue", "beta", 30)] {
        let runner = orch.dag_runner();
        runner.create_run(Some(run.into()), Some(owner.into()), None, None, Default::default()).unwrap();
        let mut dag = TaskDag::new(run);
        dag.add_task(DagTaskSpec::new(run, run, "build").with_priority(priority));
        runner.submit_dag(Some(run), &dag).unwrap();
    }
    assert!(
        orch.dag_runner().create_run(Some("red".into()), Some("beta".into()), None, None, Default::default()).is_err()
    );
    orch.shutdown(Duration::from_secs(2)).await;
    drop(orch);

    let orch = open();
    let session = SessionId::new("worker");
    let bridge = |run: &str, tenant: &str| {
        orch.register_builtin_mcp_for_session(SessionMcpScope {
            session_id: session.clone(),
            run_id: run.into(),
            tenant_id: Some(tenant.into()),
            fence: FenceToken(1),
            spawn_depth: 0,
        })
    };
    let (url, _guard) = bridge("red", "alpha");
    let args = json!({"role":"engineer"});
    let result = call(&url, "swarm_task_claim", args.clone()).await;
    assert_eq!(result["result"]["structuredContent"]["claimed"]["task_id"], "red");
    let queue = orch.dag_runner().queue_store();
    assert_eq!(queue.get_task("green").unwrap().unwrap().attempt, 0);
    assert_eq!(queue.get_task("blue").unwrap().unwrap().attempt, 0);
    let update = json!({"task_id":"red","attempt":1,"action":"complete"});
    for (run, tenant) in [("green", "alpha"), ("red", "beta")] {
        let (other, _other_guard) = bridge(run, tenant);
        assert_eq!(call(&other, "swarm_task_update", update.clone()).await["error"]["code"], -32003);
    }
    let success = call(&url, "swarm_task_update", update).await;
    assert_eq!(success["result"]["structuredContent"]["status"], "completed");
    let empty = call(&url, "swarm_task_claim", args).await;
    assert_eq!(empty["result"]["structuredContent"], json!({"claimed":null}));
    orch.shutdown(Duration::from_secs(2)).await;
}
