// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

#![cfg(unix)]

use agent_swarm_core::SessionId;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver, DEFAULT_DONE_MARKER};
use agent_swarm_harnesses::{
    AgentHarnessDriver, AttentionUpdate, ObservabilityChannel, SessionAttentionState, SessionContext, SessionSupervisor,
};
use std::time::Duration;

#[tokio::test]
async fn managed_diagnostics_update_supervisor_before_a_newline_and_track_child_exit() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        printf '%s\n' '{"hook_event_name":"SubagentStart","subagent_id":"child-1"}' >&2
        printf '\033]7501;state=waiting_approval;detail=private\007' >&2
        read -r line
        printf '\n%s\n' '{"hookEventName":"Notification","notificationType":"elicitation_dialog","message":"private"}' >&2
        printf '%s\n' "$1"
        read -r line
        printf '%s\n' '{"hook_event_name":"Stop"}' '{"hook_event_name":"SubagentStop","subagent_id":"child-1"}' >&2
        printf '%s\n' "$1"
        read -r line
    "#;
    let driver = CustomCliDriver::new(CustomCliConfig::line_delimited(
        "observe",
        "/bin/sh",
        vec!["-c".into(), script.into(), "observe".into(), DEFAULT_DONE_MARKER.into()],
    ));
    let session = driver.start_session(SessionContext::new(SessionId::random(), dir.path())).await.unwrap();
    let mut receiver = session.subscribe_attention().unwrap();
    let supervisor = SessionSupervisor::new(session, 16);
    for (prompt, state, channel, active_subagents) in [
        (None, SessionAttentionState::WaitingForApproval, ObservabilityChannel::Osc7501, 1),
        (Some("continue"), SessionAttentionState::WaitingForInput, ObservabilityChannel::CliHook, 1),
        (Some("finish"), SessionAttentionState::IdleDone, ObservabilityChannel::CliHook, 0),
    ] {
        if let Some(text) = prompt {
            assert!(supervisor.prompt(text).await.unwrap().text.is_empty());
        }
        let expected = Some(AttentionUpdate { state, channel, detail: None, active_subagents });
        let observed = tokio::time::timeout(Duration::from_secs(3), receiver.wait_for(|v| v == &expected))
            .await
            .expect("managed diagnostics must be processed without a further prompt")
            .unwrap()
            .clone();
        assert_eq!(observed, expected);
        assert_eq!(supervisor.observed_attention(), expected);
    }
    supervisor.close().await.unwrap();
    assert_eq!(supervisor.observed_attention(), None);
}

#[tokio::test]
async fn one_shot_drains_status_without_treating_free_text_or_generic_logs_as_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        printf '%s\n' '{"hook_event_name":"PreToolUse","requires_approval":true,"tool_name":"private"}' >&2
        printf '%s\n' '{"event":"Stop"}' >&2
        printf '%s\n' '{"hook_event_name":"Stop"}'
    "#;
    let driver =
        CustomCliDriver::new(CustomCliConfig::one_shot("observe", "/bin/sh", vec!["-c".into(), script.into()]));
    let session = driver.start_session(SessionContext::new(SessionId::random(), dir.path())).await.unwrap();
    let supervisor = SessionSupervisor::new(session, 16);
    assert_eq!(supervisor.observed_attention(), None);
    let output = supervisor.prompt("run").await.unwrap();
    assert_eq!(output.text, r#"{"hook_event_name":"Stop"}"#);
    assert_eq!(
        supervisor.observed_attention(),
        Some(AttentionUpdate {
            state: SessionAttentionState::WaitingForApproval,
            channel: ObservabilityChannel::CliHook,
            detail: None,
            active_subagents: 0,
        })
    );
    supervisor.close().await.unwrap();
}
