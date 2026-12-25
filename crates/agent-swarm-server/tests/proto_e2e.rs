//! Binary Protobuf end-to-end tests (`application/x-protobuf`, length-delimited
//! streams, base64-Protobuf SSE, RPC routes) and golden wire-vector parity.

use agent_swarm_server::config::DaemonConfig;
use agent_swarm_server::{AppState, PROTOBUF_CONTENT_TYPE, pb, router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures::StreamExt;
use prost::Message as _;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "test-token-0123456789";

async fn spawn_server() -> (String, tempfile::TempDir, Arc<agent_swarm_orchestrator::SwarmOrchestrator>) {
    let dir = tempfile::Builder::new().prefix("agent-swarmd-pb").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [{"type": "mock", "name": "echo"}],
        "warm_pools": [{"harness": "custom:echo", "tier": "local_process", "min_warm": 1, "max_slots": 2}],
        "budgets": [{"tenant": "capped", "payer": "managed_api", "micro_usd": 1}]
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), dir, orch)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn custom_echo_harness() -> pb::Harness {
    pb::Harness { kind: pb::HarnessKind::Custom as i32, custom_name: "echo".into() }
}

fn simple_harness(kind: pb::HarnessKind) -> pb::Harness {
    pb::Harness { kind: kind as i32, custom_name: String::new() }
}

fn canonical_capsule() -> pb::SessionCapsule {
    let mut metadata = BTreeMap::new();
    metadata.insert("z".into(), "last".into());
    metadata.insert("a".into(), "first".into());
    metadata.insert("empty".into(), String::new());
    pb::SessionCapsule {
        version: 1,
        session_id: "ses_abc".into(),
        source_harness: Some(simple_harness(pb::HarnessKind::ClaudeCode)),
        fence: 7,
        exported_at_ms: 1_700_000_000_000,
        turns: vec![
            pb::CapsuleTurn { role: pb::TurnRole::System as i32, content: "be concise".into() },
            pb::CapsuleTurn { role: pb::TurnRole::User as i32, content: "hi".into() },
            pb::CapsuleTurn { role: pb::TurnRole::Assistant as i32, content: "hello".into() },
            pb::CapsuleTurn { role: pb::TurnRole::Tool as i32, content: "ok".into() },
        ],
        summary: Some(String::new()),
        native_handle: Some("nh-1".into()),
        workspace_ref: None,
        metadata,
    }
}

fn canonical_task_result() -> pb::TaskResult {
    pb::TaskResult {
        task_id: "tsk_1".into(),
        session_id: "ses_1".into(),
        slot_id: "slot_0".into(),
        harness: Some(simple_harness(pb::HarnessKind::Codex)),
        tier: pb::SandboxTier::K8sSandbox as i32,
        status: pb::TaskStatus::Failed as i32,
        output: String::new(),
        error: Some("boom".into()),
        fence: 9,
        usage: Some(pb::Usage { input_tokens: 100, output_tokens: 50, cached_input_tokens: 25, cost_micro_usd: 1200 }),
        auth_slot: Some("slot-a".into()),
        loss_report: Some(pb::LossReport {
            source_harness: Some(simple_harness(pb::HarnessKind::Codex)),
            target_harness: Some(simple_harness(pb::HarnessKind::OpenCode)),
            mode: pb::ImportMode::PromptEnvelope as i32,
            turns_carried: 3,
            turns_dropped: 1,
            native_state_dropped: true,
            notes: vec!["truncated tool output".into()],
        }),
        last_event_seq: 42,
        tool_calls_count: 0,
        tool_names: Vec::new(),
        web_searches_count: 0,
        provenance: None,
    }
}

fn canonical_vectors() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("B_KEY".into(), "2".into());
    env.insert("A_KEY".into(), "1".into());
    let mut meta = BTreeMap::new();
    meta.insert("b".into(), "2".into());
    meta.insert("a".into(), "1".into());

    let capsule = canonical_capsule();
    let task_request = pb::TaskRequest {
        task_id: "tsk_custom".into(),
        tenant_id: Some("tenant-1".into()),
        harness: Some(custom_echo_harness()),
        fallback_harnesses: vec![
            simple_harness(pb::HarnessKind::Codex),
            simple_harness(pb::HarnessKind::OpenCode),
            simple_harness(pb::HarnessKind::Goose),
            simple_harness(pb::HarnessKind::AcpV1),
        ],
        prompt: "do work".into(),
        policy: Some(pb::SessionPolicy {
            mode: Some(pb::session_policy::Mode::FreshSession(pb::FreshSession {
                reuse_warm_sandbox: Some(false),
                workspace_mode: pb::WorkspaceIsolation::EphemeralWorktree as i32,
            })),
        }),
        multi_tenant: true,
        min_tier: Some(pb::SandboxTier::MicroVm as i32),
        required_capabilities: Some(pb::HarnessCapabilities {
            streaming: true,
            native_resume: false,
            persistent_process: true,
            cooperative_cancel: true,
            permission_requests: false,
            mcp_servers: true,
            native_capsule_import: false,
        }),
        priority: -5,
        model: Some("model-x".into()),
        workspace: Some("/work/repo".into()),
        env,
        timeout_ms: Some(0),
        budget_micro_usd: Some(42_000),
        payer: pb::PayerMode::ByokApi as i32,
        capsule: Some(capsule.clone()),
        metadata: meta,
        isolation_mode: None,
        sandbox_tier: None,
        mcp_servers: Vec::new(),
    };

    let task_result = canonical_task_result();
    let api_error = pb::ApiError { code: "TASK_NOT_FOUND".into(), message: "missing".into() };
    let task_status = pb::TaskStatusResponse {
        task_id: "tsk_1".into(),
        state: pb::TaskState::Failed as i32,
        result: Some(task_result.clone()),
        error: Some(api_error.clone()),
    };
    let submit_response = pb::SubmitTaskResponse {
        task_id: "tsk_1".into(),
        events_url: "/v1/tasks/tsk_1/events".into(),
        status_url: "/v1/tasks/tsk_1".into(),
        result: Some(task_result.clone()),
    };

    let events = vec![
        pb::SwarmEvent {
            seq: 1,
            task_id: "t".into(),
            session_id: None,
            ts_ms: 10,
            payload: Some(pb::swarm_event::Payload::Queued(pb::Queued { position: 2 })),
        },
        pb::SwarmEvent {
            seq: 2,
            task_id: "t".into(),
            session_id: None,
            ts_ms: 11,
            payload: Some(pb::swarm_event::Payload::Routed(pb::Routed {
                slot_id: "sl1".into(),
                harness: Some(custom_echo_harness()),
                tier: pb::SandboxTier::Container as i32,
                policy: "fresh_session".into(),
            })),
        },
        pb::SwarmEvent {
            seq: 3,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 12,
            payload: Some(pb::swarm_event::Payload::SessionStarted(pb::SessionStarted {
                session_id: "s".into(),
                reused: true,
            })),
        },
        pb::SwarmEvent {
            seq: 4,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 13,
            payload: Some(pb::swarm_event::Payload::AgentMessageChunk(pb::AgentMessageChunk { text: "hello".into() })),
        },
        pb::SwarmEvent {
            seq: 5,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 14,
            payload: Some(pb::swarm_event::Payload::AgentThoughtChunk(pb::AgentThoughtChunk { text: "hmm".into() })),
        },
        pb::SwarmEvent {
            seq: 6,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 15,
            payload: Some(pb::swarm_event::Payload::ToolCall(pb::ToolCall {
                id: "c1".into(),
                title: "bash".into(),
                status: "completed".into(),
                kind: None,
                target: None,
            })),
        },
        pb::SwarmEvent {
            seq: 7,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 16,
            payload: Some(pb::swarm_event::Payload::PermissionDecision(pb::PermissionDecision {
                tool: "fs".into(),
                decision: "allow_once".into(),
                tool_call_id: None,
            })),
        },
        pb::SwarmEvent {
            seq: 8,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 17,
            payload: Some(pb::swarm_event::Payload::UsageUpdate(pb::UsageUpdate {
                usage: Some(pb::Usage { input_tokens: 1, output_tokens: 2, cached_input_tokens: 0, cost_micro_usd: 3 }),
            })),
        },
        pb::SwarmEvent {
            seq: 9,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 18,
            payload: Some(pb::swarm_event::Payload::QuotaRotated(pb::QuotaRotated {
                from_slot: "a".into(),
                to_slot: "b".into(),
                reason: "429".into(),
            })),
        },
        pb::SwarmEvent {
            seq: 10,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 19,
            payload: Some(pb::swarm_event::Payload::HarnessFallback(pb::HarnessFallback {
                from: Some(simple_harness(pb::HarnessKind::Codex)),
                to: Some(custom_echo_harness()),
                reason: "exhausted".into(),
            })),
        },
        pb::SwarmEvent {
            seq: 11,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 20,
            payload: Some(pb::swarm_event::Payload::CapsuleImported(pb::CapsuleImported {
                report: Some(pb::LossReport {
                    source_harness: Some(simple_harness(pb::HarnessKind::Codex)),
                    target_harness: Some(simple_harness(pb::HarnessKind::OpenCode)),
                    mode: pb::ImportMode::PromptEnvelope as i32,
                    turns_carried: 2,
                    turns_dropped: 0,
                    native_state_dropped: false,
                    notes: vec![],
                }),
            })),
        },
        pb::SwarmEvent {
            seq: 12,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 21,
            payload: Some(pb::swarm_event::Payload::Log(pb::Log { level: "info".into(), message: "ok".into() })),
        },
        pb::SwarmEvent {
            seq: 13,
            task_id: "t".into(),
            session_id: None,
            ts_ms: 22,
            payload: Some(pb::swarm_event::Payload::Heartbeat(pb::Heartbeat {})),
        },
        pb::SwarmEvent {
            seq: 14,
            task_id: "t".into(),
            session_id: Some("s".into()),
            ts_ms: 23,
            payload: Some(pb::swarm_event::Payload::Finished(pb::Finished {
                status: pb::TaskStatus::Cancelled as i32,
                error: Some("user".into()),
            })),
        },
    ];
    let mut framed_events = Vec::new();
    for ev in &events {
        framed_events.extend_from_slice(&ev.encode_length_delimited_to_vec());
    }

    let pool_status = pb::PoolStatus {
        slots: vec![pb::SlotStatus {
            slot_id: "sl1".into(),
            harness: Some(simple_harness(pb::HarnessKind::AcpV1)),
            tier: pb::SandboxTier::OsSandbox as i32,
            state: pb::SlotState::Draining as i32,
            session_id: None,
            tasks_served: 5,
            dedicated: true,
        }],
        queue_depth: 3,
        live_sessions: 0,
    };

    let quota_status = pb::QuotaStatus {
        auth_slots: vec![pb::AuthSlotStatus {
            slot_id: "s1".into(),
            provider: "codex".into(),
            account: "acct".into(),
            payer: pb::PayerMode::NativeSubscription as i32,
            used_pct: 42.125,
            cooldown_until_ms: Some(0),
            reset_at_ms: None,
            in_flight: 2,
            total_leases: 99,
            exhaustions: 1,
            healthy: false,
        }],
        ledger: vec![pb::ScopeSnapshot {
            scope: Some(pb::BudgetScope { tenant: "t1".into(), payer: pb::PayerMode::ManagedApi as i32 }),
            budget_micro_usd: Some(1000),
            remaining_micro_usd: Some(0),
            reserved_micro_usd: 1000,
            spent_micro_usd: 0,
            input_tokens: 1,
            output_tokens: 2,
            cached_input_tokens: 3,
            tasks: 4,
        }],
    };

    let cancel_response = pb::CancelResponse { cancelled: true };
    let close_session_response = pb::CloseSessionResponse { closed: true };

    let mut out = BTreeMap::new();
    out.insert("task_request".into(), to_hex(&task_request.encode_to_vec()));
    out.insert("session_capsule".into(), to_hex(&capsule.encode_to_vec()));
    out.insert("task_result".into(), to_hex(&task_result.encode_to_vec()));
    out.insert("task_status_response".into(), to_hex(&task_status.encode_to_vec()));
    out.insert("submit_response".into(), to_hex(&submit_response.encode_to_vec()));
    out.insert("swarm_events_framed".into(), to_hex(&framed_events));
    out.insert("pool_status".into(), to_hex(&pool_status.encode_to_vec()));
    out.insert("quota_status".into(), to_hex(&quota_status.encode_to_vec()));
    out.insert("cancel_response".into(), to_hex(&cancel_response.encode_to_vec()));
    out.insert("close_session_response".into(), to_hex(&close_session_response.encode_to_vec()));
    out.insert("api_error".into(), to_hex(&api_error.encode_to_vec()));
    out
}

#[test]
fn wire_vectors_match_prost_byte_for_byte() {
    let vectors = canonical_vectors();
    let committed: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../../../proto/agent_swarm/v1/testdata/wire_vectors.json")).unwrap();
    assert_eq!(committed, vectors, "committed Protobuf wire vectors drifted from prost encoding");
}

#[tokio::test]
async fn protobuf_rest_and_rpc_end_to_end() {
    let (base, _dir, _orch) = spawn_server().await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    // 401 unauthorized returns binary pb::ApiError when Accept: application/x-protobuf.
    let unauth =
        http.get(format!("{base}/v1/pool/status")).header("accept", PROTOBUF_CONTENT_TYPE).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(unauth.headers()["x-content-type-options"], "nosniff");
    assert_eq!(unauth.headers()["content-type"], PROTOBUF_CONTENT_TYPE);
    let err = pb::ApiError::decode(unauth.bytes().await.unwrap()).unwrap();
    assert_eq!(err.code, "UNAUTHORIZED");

    // 1. Synchronous REST Protobuf submit (?wait=true) -> 200 pb::TaskResult.
    let sync_req = pb::TaskRequest {
        harness: Some(custom_echo_harness()),
        prompt: "remember mango".into(),
        priority: -1,
        ..Default::default()
    };
    let resp = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .body(sync_req.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], PROTOBUF_CONTENT_TYPE);
    let first = pb::TaskResult::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(first.output, "stored");
    assert_eq!(first.status, pb::TaskStatus::Completed as i32);
    let session_id = first.session_id.clone();
    assert!(!session_id.is_empty());

    // 2. Async REST Protobuf submit reusing session -> 202 pb::SubmitTaskResponse.
    let async_req = pb::TaskRequest {
        harness: Some(custom_echo_harness()),
        prompt: "recall".into(),
        policy: Some(pb::SessionPolicy {
            mode: Some(pb::session_policy::Mode::ReuseSession(pb::ReuseSession {
                session_id: session_id.clone(),
                expected_fence: Some(first.fence),
                on_missing: pb::OnMissing::Fail as i32,
            })),
        }),
        ..Default::default()
    };
    let accepted_resp = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .body(async_req.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(accepted_resp.status(), 202);
    assert_eq!(accepted_resp.headers()["content-type"], PROTOBUF_CONTENT_TYPE);
    let accepted = pb::SubmitTaskResponse::decode(accepted_resp.bytes().await.unwrap()).unwrap();
    assert!(!accepted.task_id.is_empty());
    assert!(accepted.result.is_none());

    // 3. Length-delimited binary Protobuf event stream.
    let stream_resp = http
        .get(format!("{base}{}", accepted.events_url))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), 200);
    assert_eq!(stream_resp.headers()["content-type"], PROTOBUF_CONTENT_TYPE);
    let mut raw_stream = Vec::new();
    let mut byte_stream = stream_resp.bytes_stream();
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(chunk) = byte_stream.next().await {
            raw_stream.extend_from_slice(&chunk.unwrap());
        }
    })
    .await
    .expect("protobuf event stream finishes after terminal event");

    let mut slice: &[u8] = &raw_stream;
    let mut events = Vec::new();
    while !slice.is_empty() {
        events.push(pb::SwarmEvent::decode_length_delimited(&mut slice).unwrap());
    }
    assert!(events.len() >= 4);
    assert!(events.windows(2).all(|w| w[1].seq == w[0].seq + 1));
    assert!(events.iter().any(|e| matches!(
        &e.payload,
        Some(pb::swarm_event::Payload::AgentMessageChunk(c)) if c.text.contains("memory=mango")
    )));
    assert!(matches!(events.last().and_then(|e| e.payload.as_ref()), Some(pb::swarm_event::Payload::Finished(_))));

    // 4. Base64-Protobuf SSE stream with after_seq filter.
    let sse_pb = http
        .get(format!("{base}{}?after_seq=1&format=protobuf", accepted.events_url))
        .header("authorization", &auth)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_pb.status(), 200);
    assert_eq!(sse_pb.headers()["x-swarm-format"], "protobuf");
    let sse_text = sse_pb.text().await.unwrap();
    let sse_events: Vec<pb::SwarmEvent> = sse_text
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|d| !d.trim().is_empty())
        .map(|b64| {
            let decoded = BASE64.decode(b64.trim()).unwrap();
            pb::SwarmEvent::decode(Bytes::from(decoded)).unwrap()
        })
        .collect();
    assert!(!sse_events.is_empty());
    assert!(sse_events.iter().all(|e| e.seq > 1));

    // 5. GetTask (REST + RPC).
    let get_rest = http
        .get(format!("{base}{}", accepted.status_url))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(get_rest.status(), 200);
    let snap = pb::TaskStatusResponse::decode(get_rest.bytes().await.unwrap()).unwrap();
    assert_eq!(snap.state, pb::TaskState::Completed as i32);
    assert_eq!(snap.result.as_ref().unwrap().output, "memory=mango");

    let get_rpc = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/GetTask"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .body(pb::GetTaskRequest { task_id: accepted.task_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(get_rpc.status(), 200);
    let rpc_snap = pb::TaskStatusResponse::decode(get_rpc.bytes().await.unwrap()).unwrap();
    assert_eq!(rpc_snap, snap);

    // 6. ExportCapsule (REST + RPC).
    let cap_resp = http
        .get(format!("{base}/v1/sessions/{session_id}/capsule"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), 200);
    let capsule = pb::SessionCapsule::decode(cap_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(capsule.session_id, session_id);
    assert_eq!(capsule.turns.len(), 4);

    // 7. PoolStatus & QuotaStatus (REST + RPC).
    let pool_resp = http
        .get(format!("{base}/v1/pool/status"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(pool_resp.status(), 200);
    let pool = pb::PoolStatus::decode(pool_resp.bytes().await.unwrap()).unwrap();
    assert!(!pool.slots.is_empty());

    let pool_rpc = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/GetPoolStatus"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::GetPoolStatusRequest {}.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(pool_rpc.status(), 200);
    assert_eq!(pb::PoolStatus::decode(pool_rpc.bytes().await.unwrap()).unwrap(), pool);

    let quota_resp = http
        .get(format!("{base}/v1/quota/status"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(quota_resp.status(), 200);
    let quota = pb::QuotaStatus::decode(quota_resp.bytes().await.unwrap()).unwrap();
    assert!(quota.ledger.iter().any(|l| l.scope.as_ref().is_some_and(|s| s.tenant == "capped")));

    let quota_rpc = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/GetQuotaStatus"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::GetQuotaStatusRequest {}.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(quota_rpc.status(), 200);
    assert_eq!(pb::QuotaStatus::decode(quota_rpc.bytes().await.unwrap()).unwrap(), quota);

    // 8. Typed Protobuf ApiErrors + REST Cancel/Close while `session_id` is still live.
    let stale = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .body(
            pb::TaskRequest {
                harness: Some(custom_echo_harness()),
                prompt: "stale".into(),
                policy: Some(pb::SessionPolicy {
                    mode: Some(pb::session_policy::Mode::ReuseSession(pb::ReuseSession {
                        session_id: session_id.clone(),
                        expected_fence: Some(999),
                        on_missing: pb::OnMissing::Fail as i32,
                    })),
                }),
                ..Default::default()
            }
            .encode_to_vec(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 409);
    let stale_err = pb::ApiError::decode(stale.bytes().await.unwrap()).unwrap();
    assert_eq!(stale_err.code, "STALE_FENCE");

    let not_found = http
        .get(format!("{base}/v1/tasks/missing-id"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(not_found.status(), 404);
    let nf_err = pb::ApiError::decode(not_found.bytes().await.unwrap()).unwrap();
    assert_eq!(nf_err.code, "TASK_NOT_FOUND");

    let cancel_task = http
        .post(format!("{base}/v1/tasks/{}/cancel", accepted.task_id))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_task.status(), 200);
    let _ = pb::CancelResponse::decode(cancel_task.bytes().await.unwrap()).unwrap();

    let cancel_sess = http
        .post(format!("{base}/v1/sessions/{session_id}/cancel"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_sess.status(), 200);
    let _ = pb::CancelResponse::decode(cancel_sess.bytes().await.unwrap()).unwrap();

    let rpc_cancel_task = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CancelTask"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CancelTaskRequest { task_id: accepted.task_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_cancel_task.status(), 200);
    let _ = pb::CancelResponse::decode(rpc_cancel_task.bytes().await.unwrap()).unwrap();

    let rpc_cancel_sess = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CancelSession"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CancelSessionRequest { session_id: session_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_cancel_sess.status(), 200);
    let _ = pb::CancelResponse::decode(rpc_cancel_sess.bytes().await.unwrap()).unwrap();

    let close = http
        .delete(format!("{base}/v1/sessions/{session_id}"))
        .header("authorization", &auth)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .send()
        .await
        .unwrap();
    assert_eq!(close.status(), 200);
    let close_res = pb::CloseSessionResponse::decode(close.bytes().await.unwrap()).unwrap();
    assert!(close_res.closed);

    // 9. RPC SubmitTask(wait=true), StreamEvents, ExportCapsule, CloseSession, plus SubmitTaskRequest hint.
    let rpc_submit = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/SubmitTask"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(
            pb::SubmitTaskRequest {
                task: Some(pb::TaskRequest {
                    harness: Some(custom_echo_harness()),
                    prompt: "rpc echo".into(),
                    ..Default::default()
                }),
                wait: true,
            }
            .encode_to_vec(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_submit.status(), 200);
    let rpc_submit_res = pb::SubmitTaskResponse::decode(rpc_submit.bytes().await.unwrap()).unwrap();
    let rpc_res = rpc_submit_res.result.as_ref().unwrap();
    assert_eq!(rpc_res.status, pb::TaskStatus::Completed as i32);

    let rpc_events = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/StreamEvents"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::StreamEventsRequest { task_id: rpc_res.task_id.clone(), after_seq: 0 }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_events.status(), 200);
    assert_eq!(rpc_events.headers()["content-type"], PROTOBUF_CONTENT_TYPE);
    let rpc_ev_bytes = rpc_events.bytes().await.unwrap();
    let mut rpc_ev_slice: &[u8] = &rpc_ev_bytes;
    let mut rpc_ev_count = 0usize;
    while !rpc_ev_slice.is_empty() {
        let _ = pb::SwarmEvent::decode_length_delimited(&mut rpc_ev_slice).unwrap();
        rpc_ev_count += 1;
    }
    assert!(rpc_ev_count >= 4);

    let rpc_cap = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/ExportCapsule"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::ExportCapsuleRequest { session_id: rpc_res.session_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_cap.status(), 200);
    assert_eq!(pb::SessionCapsule::decode(rpc_cap.bytes().await.unwrap()).unwrap().session_id, rpc_res.session_id);

    let rpc_close = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CloseSession"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CloseSessionRequest { session_id: rpc_res.session_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_close.status(), 200);
    assert!(pb::CloseSessionResponse::decode(rpc_close.bytes().await.unwrap()).unwrap().closed);

    let hint_submit = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .header("x-protobuf-message", "SubmitTaskRequest")
        .body(
            pb::SubmitTaskRequest {
                task: Some(pb::TaskRequest {
                    harness: Some(custom_echo_harness()),
                    prompt: "hint submit".into(),
                    ..Default::default()
                }),
                wait: true,
            }
            .encode_to_vec(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(hint_submit.status(), 200);
    let hint_res = pb::SubmitTaskResponse::decode(hint_submit.bytes().await.unwrap()).unwrap();
    assert_eq!(hint_res.result.as_ref().unwrap().status, pb::TaskStatus::Completed as i32);
    let hint_close = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CloseSession"))
        .header("authorization", &auth)
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CloseSessionRequest { session_id: hint_res.result.unwrap().session_id }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(hint_close.status(), 200);
    assert!(pb::CloseSessionResponse::decode(hint_close.bytes().await.unwrap()).unwrap().closed);
}
