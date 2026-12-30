//! Managed child observations and durable state must both permit idle hibernation.

use agent_swarm_core::{HarnessKind, SessionId, SessionPolicy, TaskRequest, now_ms};
use agent_swarm_harnesses::{
    HarnessRegistry, HibernationBlockReason, HibernationDecision,
    custom::{CustomCliConfig, CustomCliDriver},
    observability::SessionAttentionState,
};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use std::{path::Path, sync::Arc, time::Duration};

async fn run_session(path: &Path, diagnostic: &str) -> (Arc<SwarmOrchestrator>, SessionId) {
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "print",
        "/bin/sh",
        vec![
            "-c".into(),
            r#"printf '%s' "$1" >&2; printf '%s' "$2""#.into(),
            "sh".into(),
            diagnostic.into(),
            "{prompt}".into(),
        ],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(path.join("sandbox"))).unwrap());
    let config = OrchestratorConfig { state_dir: Some(path.to_owned()), session_idle_ttl_ms: 0, ..Default::default() };
    let orch = SwarmOrchestrator::builder().registry(registry).provider(provider).config(config).build().unwrap();
    let result = orch
        .run(TaskRequest::new(HarnessKind::Custom("print".into()), "hello").with_policy(SessionPolicy::fresh_session()))
        .await
        .unwrap();
    assert_eq!(result.output, "hello");
    (orch, result.session_id)
}

#[tokio::test]
async fn managed_child_activity_blocks_both_idle_evaluation_and_maintenance() {
    for (diagnostic, reason) in [
        (
            "\x1b]7501;state=waiting_input\x07",
            HibernationBlockReason::NotIdleDone { state: SessionAttentionState::WaitingForInput },
        ),
        ("\x1b]7501;state=working\x07", HibernationBlockReason::NotIdleDone { state: SessionAttentionState::Working }),
        (
            concat!(r#"{"hook_event_name":"PreToolUse","tool_name":"shell","requires_approval":true}"#, "\n"),
            HibernationBlockReason::NotIdleDone { state: SessionAttentionState::WaitingForApproval },
        ),
        (
            concat!(
                r#"{"hook_event_name":"SubagentStart","subagent_id":"child"}"#,
                "\n",
                r#"{"hook_event_name":"Stop"}"#,
                "\n"
            ),
            HibernationBlockReason::LiveChildWorkers { count: 1 },
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (orch, sid) = run_session(dir.path(), diagnostic).await;
        let decision = orch.evaluate_session_hibernation(&sid, now_ms()).unwrap();
        assert!(
            matches!(&decision, HibernationDecision::Ineligible { reasons } if reasons.contains(&reason)),
            "expected {reason:?}, got {decision:?}"
        );
        assert_eq!(orch.run_maintenance().await.unwrap().idle_evicted, 0);
        assert!(orch.evaluate_session_hibernation(&sid, now_ms()).is_some());
        orch.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn unreadable_lifecycle_tables_block_hibernation_until_recovered() {
    let dir = tempfile::tempdir().unwrap();
    let (orch, sid) = run_session(dir.path(), "\x1b]7501;state=idle_done\x07").await;
    let db = rusqlite::Connection::open(dir.path().join("orchestrator.db")).unwrap();
    for table in ["dispatches", "runs"] {
        assert!(orch.evaluate_session_hibernation(&sid, now_ms()).unwrap().is_eligible());
        db.execute_batch(&format!("ALTER TABLE {table} RENAME TO unavailable")).unwrap();
        let decision = orch.evaluate_session_hibernation(&sid, now_ms()).unwrap();
        assert_eq!(
            decision,
            HibernationDecision::Ineligible { reasons: vec![HibernationBlockReason::StateUnavailable] }
        );
        assert_eq!(orch.run_maintenance().await.unwrap().idle_evicted, 0);
        db.execute_batch(&format!("ALTER TABLE unavailable RENAME TO {table}")).unwrap();
    }
    assert_eq!(orch.run_maintenance().await.unwrap().idle_evicted, 1);
    orch.shutdown(Duration::from_secs(2)).await;
}
