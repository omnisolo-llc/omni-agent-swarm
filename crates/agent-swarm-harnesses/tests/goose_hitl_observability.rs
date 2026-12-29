// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! End-to-end integration tests for `GooseDriver`, async HITL `PermissionGateHook`
//! (wired through real ACP `session/request_permission`), dual-channel CLI hooks
//! + OSC 7501 observability, and conservative idle hibernation / wake.

use agent_swarm_core::cockpit::{ApprovalActor, PermissionApproval, PermissionGateError, PermissionScope};
use agent_swarm_core::{HarnessKind, SessionId, SwarmEventKind};
use agent_swarm_harnesses::{
    AcpV1Config, AgentHarnessDriver, AsyncPermissionHook, AsyncPermissionHookAdapter, DualChannelObserver, GooseConfig,
    GooseDriver, HarnessRegistry, HibernatedSessionRecord, HibernationBlockReason, HibernationCandidate,
    HibernationDecision, HibernationPolicy, ObservabilityChannel, PermissionGateHook, PermissionRequest,
    SessionAttentionState, SessionContext, WakeStrategy, async_permission_hook, build_resume_cli_args,
    evaluate_hibernation, parse_cli_hook_json, wake_hibernated_session,
};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

const TEST_AGENT: &str = env!("CARGO_BIN_EXE_agent-swarm-mock-agent");

fn test_goose_driver() -> GooseDriver {
    GooseDriver::with_goose_config(
        GooseConfig::from_acp(
            AcpV1Config::new(TEST_AGENT, ["--protocol", "acp"]).with_permission_timeout(Duration::from_secs(5)),
        )
        .with_provider("openai")
        .with_model("gpt-5"),
    )
}

#[tokio::test]
async fn goose_driver_end_to_end_start_resume_capsule_and_registry() {
    let dir = tempfile::tempdir().unwrap();
    let driver = test_goose_driver();
    assert_eq!(driver.kind(), HarnessKind::Goose);
    assert_eq!(driver.default_provider(), Some("openai"));
    assert_eq!(driver.default_model(), Some("gpt-5"));

    let registry = HarnessRegistry::new().with(Arc::new(driver.clone()));
    assert!(registry.get(&HarnessKind::Goose).is_some());
    assert!(registry.capabilities(&HarnessKind::Goose).unwrap().native_resume);

    let ctx = SessionContext::new(SessionId::random(), dir.path());
    let mut session = driver.start_session(ctx.clone()).await.unwrap();
    assert_eq!(session.kind(), HarnessKind::Goose);
    assert_eq!(session.prompt("remember cedar").await.unwrap().text, "stored");

    let handle = session.native_handle().expect("Goose ACP session must yield a native handle");
    let capsule = session.export_capsule().await.unwrap();
    assert_eq!(capsule.source_harness, HarnessKind::Goose);
    assert_eq!(capsule.native_handle.as_deref(), Some(handle.as_str()));

    // Verify hibernation eligibility + transparent wake via `wake_hibernated_session`.
    let policy = HibernationPolicy { idle_ttl_ms: 10_000, ..HibernationPolicy::default() };
    let candidate = HibernationCandidate {
        session_id: session.session_id().clone(),
        harness: HarnessKind::Goose,
        attention_state: SessionAttentionState::IdleDone,
        idle_since_ms: 1_000,
        active_viewers: 0,
        unsettled_dispatches: 0,
        live_child_workers: 0,
        pending_permissions: 0,
        native_handle: Some(handle.clone()),
        has_capsule: true,
    };
    assert_eq!(
        evaluate_hibernation(&policy, &candidate, 20_000),
        HibernationDecision::Eligible {
            idle_duration_ms: 19_000,
            wake_strategy: WakeStrategy::NativeResume { handle: handle.clone() },
        }
    );

    let record = HibernatedSessionRecord {
        session_id: session.session_id().clone(),
        harness: HarnessKind::Goose,
        native_handle: Some(handle),
        capsule: Some(capsule),
        workdir: dir.path().to_path_buf(),
        model: Some("gpt-5".into()),
        hibernated_at_ms: 20_000,
    };
    session.close().await.unwrap();

    // Wake transparently and verify state survived hibernation!
    let mut woken = wake_hibernated_session(&driver, ctx, &record).await.unwrap();
    assert!(woken.preamble.is_none(), "native resume should be lossless without a preamble");
    assert_eq!(woken.session.kind(), HarnessKind::Goose);
    assert_eq!(woken.session.prompt("recall").await.unwrap().text, "memory=cedar");
    woken.session.close().await.unwrap();
}

#[tokio::test]
async fn async_permission_gate_hook_suspends_acp_turn_until_human_approves_or_coordinator_denies() {
    let dir = tempfile::tempdir().unwrap();
    let driver = test_goose_driver();
    let gate_hook = Arc::new(PermissionGateHook::new().with_timeout(Duration::from_secs(5)));
    let mut pending_rx = gate_hook.subscribe_requests();

    let mut ctx = SessionContext::new(SessionId::random(), dir.path());
    ctx.permission_hook = gate_hook.clone();
    let mut session = driver.start_session(ctx).await.unwrap();
    let mut events_rx = session.events();

    // 1. Trigger a real ACP `session/request_permission` from the child process and approve asynchronously.
    let approver_hook = Arc::clone(&gate_hook);
    let approve_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(3), pending_rx.recv())
            .await
            .expect("timed out waiting for PermissionGateHook request")
            .unwrap();

        // Coordinator cannot approve — must fail closed with NonHumanActor.
        assert_eq!(
            approver_hook.approve(PermissionApproval {
                request_id: req.request_id.clone(),
                actor: ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
                input_digest: req.input_digest.clone(),
                scope: PermissionScope::Once,
            }),
            Err(PermissionGateError::NonHumanActor)
        );

        // Human UI with exact ui_nonce + SHA-256 input_digest approves -> unblocks ACP turn.
        tokio::time::sleep(Duration::from_millis(30)).await;
        approver_hook
            .approve(PermissionApproval {
                request_id: req.request_id,
                actor: ApprovalActor::HumanUi { ui_nonce: req.ui_nonce },
                input_digest: req.input_digest,
                scope: PermissionScope::Once,
            })
            .unwrap();
        pending_rx
    });

    let outcome = session.prompt("write report.txt").await.unwrap();
    assert_eq!(outcome.text, "permission=allow_once");
    let mut pending_rx = approve_task.await.unwrap();

    // 2. Second tool call denied by Coordinator -> agent receives `reject_once`.
    let denier_hook = Arc::clone(&gate_hook);
    let deny_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(3), pending_rx.recv())
            .await
            .expect("timed out waiting for second permission request")
            .unwrap();
        denier_hook
            .deny(
                &req.request_id,
                &ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
                Some("write to tmp/ instead".into()),
            )
            .unwrap();
    });

    let outcome2 = session.prompt("write danger.txt").await.unwrap();
    assert_eq!(outcome2.text, "permission=reject_once");
    deny_task.await.unwrap();

    // Verify PermissionDecision events were emitted for both turns.
    let mut decisions = Vec::new();
    while let Ok(ev) = events_rx.try_recv() {
        if let SwarmEventKind::PermissionDecision { decision, .. } = ev {
            decisions.push(decision);
        }
    }
    assert!(decisions.contains(&"allow_once".to_owned()), "expected allow_once in {decisions:?}");
    assert!(decisions.contains(&"reject_once".to_owned()), "expected reject_once in {decisions:?}");
    session.close().await.unwrap();
}

#[tokio::test]
async fn ergonomic_async_permission_hook_adapters_work_with_acp() {
    #[derive(Debug)]
    struct DelayedAllow;

    #[async_trait]
    impl AsyncPermissionHook for DelayedAllow {
        async fn decide(&self, request: &PermissionRequest) -> Option<String> {
            tokio::time::sleep(Duration::from_millis(15)).await;
            request.options.iter().find(|o| o.kind == "allow_once").map(|o| o.option_id.clone())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let driver = test_goose_driver();

    // Adapter 1: AsyncPermissionHookAdapter
    let mut ctx1 = SessionContext::new(SessionId::random(), dir.path());
    ctx1.permission_hook = Arc::new(AsyncPermissionHookAdapter::new(DelayedAllow));
    let mut s1 = driver.start_session(ctx1).await.unwrap();
    assert_eq!(s1.prompt("write a.txt").await.unwrap().text, "permission=allow_once");
    s1.close().await.unwrap();

    // Adapter 2: async_permission_hook closure
    let mut ctx2 = SessionContext::new(SessionId::random(), dir.path());
    ctx2.permission_hook = async_permission_hook(|req| async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        req.options.iter().find(|o| o.kind == "reject_once").map(|o| o.option_id.clone())
    });
    let mut s2 = driver.start_session(ctx2).await.unwrap();
    assert_eq!(s2.prompt("write b.txt").await.unwrap().text, "permission=reject_once");
    s2.close().await.unwrap();
}

#[test]
fn dual_channel_observability_and_hibernation_safety_matrix() {
    let mut obs = DualChannelObserver::new();

    // Hook channel: PreToolUse with approval -> WaitingForApproval.
    let pre = parse_cli_hook_json(r#"{"hook_event_name":"PreToolUse","tool_name":"shell","requires_approval":true}"#)
        .unwrap();
    let u = obs.ingest_cli_hook(&pre).unwrap();
    assert_eq!(u.state, SessionAttentionState::WaitingForApproval);
    assert_eq!(u.channel, ObservabilityChannel::CliHook);

    // Hook channel: SubagentStart increments active_subagents.
    let sub = parse_cli_hook_json(r#"{"hook_event_name":"SubagentStart","subagent_id":"w-1"}"#).unwrap();
    obs.ingest_cli_hook(&sub);
    assert_eq!(obs.active_subagents(), 1);

    // OSC 7501 channel: terminal reports idle_done, yet hibernation MUST remain blocked
    // while `active_subagents > 0`!
    let osc = obs.ingest_terminal_bytes(b"output\x1b]7501;state=idle_done\x07");
    assert_eq!(osc.len(), 1);
    assert_eq!(obs.state(), SessionAttentionState::IdleDone);

    let policy = HibernationPolicy { idle_ttl_ms: 1_000, ..HibernationPolicy::default() };
    let candidate = HibernationCandidate {
        session_id: SessionId::new("s-sub"),
        harness: HarnessKind::ClaudeCode,
        attention_state: obs.state(),
        idle_since_ms: 0,
        active_viewers: 0,
        unsettled_dispatches: 0,
        live_child_workers: obs.active_subagents(),
        pending_permissions: 0,
        native_handle: Some("claude-123".into()),
        has_capsule: true,
    };
    let decision = evaluate_hibernation(&policy, &candidate, 5_000);
    assert!(matches!(
        decision,
        HibernationDecision::Ineligible { ref reasons }
            if reasons == &[HibernationBlockReason::LiveChildWorkers { count: 1 }]
    ));

    // Once SubagentStop fires, hibernation becomes eligible and `--resume` args build cleanly.
    let stop_sub = parse_cli_hook_json(r#"{"hook_event_name":"SubagentStop","subagent_id":"w-1"}"#).unwrap();
    obs.ingest_cli_hook(&stop_sub);
    assert_eq!(obs.active_subagents(), 0);
    let mut ready = candidate;
    ready.live_child_workers = obs.active_subagents();
    assert!(evaluate_hibernation(&policy, &ready, 5_000).is_eligible());
    assert_eq!(build_resume_cli_args(&HarnessKind::ClaudeCode, "claude-123").unwrap(), vec!["--resume", "claude-123"]);
}
