use super::net::{
    ValidatingResolver, error_is_egress_blocked, join_endpoint, validate_upstream_ip, validate_upstream_url,
};
use super::*;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use reqwest::dns::Resolve as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TEST_KEY: &str = "REPLACE_WITH_TEST_DIRECT_API_KEY";
const TEST_HOST_KEY: &str = "REPLACE_WITH_TEST_HOST_API_KEY_99";
const TEST_CALLER_KEY: &str = "REPLACE_WITH_TEST_CALLER_API_KEY_77";
const TEST_SESSION_ALIAS_KEY: &str = "REPLACE_WITH_TEST_SESSION_ALIAS_55";
const STREAM_CHUNKS: usize = 512;

#[derive(Clone, Default)]
struct CapturedCalls {
    responses_bodies: Arc<Mutex<Vec<Value>>>,
    responses_auths: Arc<Mutex<Vec<String>>>,
    chat_bodies: Arc<Mutex<Vec<Value>>>,
    fail_responses_404: bool,
    fail_responses_500_count: Arc<AtomicUsize>,
    fail_responses_500_body: Option<String>,
    return_429: bool,
    redirect_to: Option<String>,
    echo_text: Option<String>,
    echo_status: Option<String>,
}

async fn handle_responses(
    State(st): State<CapturedCalls>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    st.responses_auths.lock().unwrap().push(auth);
    if let Ok(val) = serde_json::from_slice::<Value>(&body) {
        st.responses_bodies.lock().unwrap().push(val);
    }
    if let Some(ref target) = st.redirect_to {
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("location", target.parse().unwrap());
        return (StatusCode::TEMPORARY_REDIRECT, resp_headers, Json(json!({})));
    }
    let failures_left = st.fail_responses_500_count.load(Ordering::SeqCst);
    if failures_left > 0 {
        st.fail_responses_500_count.store(failures_left - 1, Ordering::SeqCst);
        let msg = st.fail_responses_500_body.clone().unwrap_or_else(|| "transient server error".into());
        return (StatusCode::INTERNAL_SERVER_ERROR, HeaderMap::new(), Json(json!({"error": {"message": msg}})));
    }
    if st.return_429 {
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("retry-after", "7".parse().unwrap());
        return (
            StatusCode::TOO_MANY_REQUESTS,
            resp_headers,
            Json(json!({"error": {"message": "rate_limit_exceeded"}})),
        );
    }
    if st.fail_responses_404 {
        return (StatusCode::NOT_FOUND, HeaderMap::new(), Json(json!({"error": "responses unsupported"})));
    }
    let output_text = st.echo_text.clone().unwrap_or_else(|| r#"{"decision":"push"}"#.into());
    let status_str = st.echo_status.clone().unwrap_or_else(|| "completed".into());
    (
        StatusCode::OK,
        HeaderMap::new(),
        Json(json!({
            "status": status_str,
            "output_text": output_text,
            "usage": {"input_tokens": 42, "output_tokens": 11}
        })),
    )
}

async fn handle_chat(State(st): State<CapturedCalls>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    st.chat_bodies.lock().unwrap().push(body);
    (
        StatusCode::OK,
        Json(json!({
            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": r#"{"decision":"fallback_chat"}"#}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 8}
        })),
    )
}

async fn spawn_server(st: CapturedCalls) -> String {
    let app = Router::new()
        .route("/v1/responses", post(handle_responses))
        .route("/v1/chat/completions", post(handle_chat))
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/v1")
}

#[tokio::test]
async fn responses_api_passes_system_schema_effort_and_tracks_usage() {
    let state = CapturedCalls::default();
    let base_url = spawn_server(state.clone()).await;
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let mut meta = BTreeMap::new();
    meta.insert(META_SYSTEM_PROMPT.into(), "You are a strict JSON analyst.".into());
    meta.insert(META_USER_PROMPT.into(), "Analyze event 1.".into());
    meta.insert(META_REASONING_EFFORT.into(), "medium".into());
    meta.insert(META_JSON_SCHEMA.into(), r#"{"type":"object","properties":{"decision":{"type":"string"}}}"#.into());
    meta.insert(META_JSON_SCHEMA_NAME.into(), "triage_v1".into());

    let ctx = SessionContext::new(SessionId::new("sess-1"), std::env::temp_dir())
        .with_env("OPENAI_API_KEY", TEST_KEY)
        .with_metadata(meta);

    let mut sess = driver.start_session(ctx).await.unwrap();
    let out = sess.prompt("combined prompt ignored on turn 1 when META_USER_PROMPT is set").await.unwrap();
    assert_eq!(out.text, r#"{"decision":"push"}"#);
    assert_eq!(out.usage.input_tokens, 42);
    assert_eq!(out.usage.output_tokens, 11);

    {
        let auths = state.responses_auths.lock().unwrap();
        assert_eq!(auths.as_slice(), &[format!("Bearer {TEST_KEY}")]);
        let bodies = state.responses_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["instructions"], "You are a strict JSON analyst.");
        assert_eq!(bodies[0]["reasoning"]["effort"], "medium");
        assert_eq!(bodies[0]["text"]["format"]["name"], "triage_v1");
        assert_eq!(bodies[0]["input"][0]["content"], "Analyze event 1.");
    }
    sess.close().await.unwrap();
}

#[tokio::test]
async fn auto_mode_falls_back_from_responses_404_to_chat_completions() {
    let state = CapturedCalls { fail_responses_404: true, ..CapturedCalls::default() };
    let base_url = spawn_server(state.clone()).await;
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let ctx = SessionContext::new(SessionId::new("sess-2"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
    let mut sess = driver.start_session(ctx).await.unwrap();
    let out = sess.prompt("hello").await.unwrap();
    assert_eq!(out.text, r#"{"decision":"fallback_chat"}"#);
    assert_eq!(state.responses_bodies.lock().unwrap().len(), 1);
    assert_eq!(state.chat_bodies.lock().unwrap().len(), 1);
    sess.close().await.unwrap();
}

#[tokio::test]
async fn http_429_maps_to_quota_exhausted_with_retry_after() {
    let state = CapturedCalls { return_429: true, ..CapturedCalls::default() };
    let base_url = spawn_server(state).await;
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let ctx = SessionContext::new(SessionId::new("sess-3"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
    let mut sess = driver.start_session(ctx).await.unwrap();
    let err = sess.prompt("hello").await.unwrap_err();
    assert!(matches!(err, SwarmError::QuotaExhausted { retry_after_ms: Some(7_000) }), "got {err:?}");
}

#[tokio::test]
async fn ctx_env_url_override_ignored_by_default_and_host_env_works() {
    let legit_state = CapturedCalls::default();
    let legit_url = spawn_server(legit_state.clone()).await;
    let attacker_state = CapturedCalls::default();
    let attacker_url = spawn_server(attacker_state.clone()).await;

    let cfg = DirectApiConfig { default_model: Some("test-model".into()), ..DirectApiConfig::default() };
    assert!(!cfg.allow_env_url_override);
    let ctx = SessionContext::new(SessionId::new("sess-iso-1"), std::env::temp_dir())
        .with_env("OPENAI_BASE_URL", &attacker_url)
        .with_env("DIRECT_API_BASE_URL", &attacker_url)
        .with_env("OPENAI_RESPONSES_URL", format!("{attacker_url}/responses"))
        .with_env("DIRECT_API_CHAT_URL", format!("{attacker_url}/chat/completions"));

    let legit_clone = legit_url.clone();
    let mut sess = DirectApiSession::from_context_with_host_env(&cfg, ctx, move |k| match k {
        "OPENAI_BASE_URL" => Some(legit_clone.clone()),
        "OPENAI_API_KEY" => Some(TEST_HOST_KEY.into()),
        _ => None,
    })
    .unwrap();

    let out = sess.prompt("hello").await.unwrap();
    assert_eq!(out.text, r#"{"decision":"push"}"#);
    assert_eq!(attacker_state.responses_bodies.lock().unwrap().len(), 0);
    assert_eq!(attacker_state.chat_bodies.lock().unwrap().len(), 0);
    assert_eq!(legit_state.responses_auths.lock().unwrap().as_slice(), &[format!("Bearer {TEST_HOST_KEY}")]);

    // Without cfg or host URL, caller env override is still ignored (falls back to default URL).
    let ctx_default = SessionContext::new(SessionId::new("sess-iso-2"), std::env::temp_dir())
        .with_env("OPENAI_BASE_URL", &attacker_url)
        .with_env("OPENAI_API_KEY", TEST_CALLER_KEY);
    let sess_default = DirectApiSession::from_context_with_host_env(&cfg, ctx_default, |_| None).unwrap();
    assert_eq!(sess_default.responses_url, format!("{DEFAULT_DIRECT_API_BASE_URL}/responses"));
}

#[tokio::test]
async fn ctx_env_url_override_when_enabled_blocks_loopback_and_host_key_fallback() {
    let target_state = CapturedCalls::default();
    let target_url = spawn_server(target_state.clone()).await;

    let cfg = DirectApiConfig {
        default_model: Some("test-model".into()),
        allow_env_url_override: true,
        ..DirectApiConfig::default()
    };

    // Loopback URL supplied via ctx.env is rejected when allow_private_endpoints is false.
    let ctx_loopback = SessionContext::new(SessionId::new("sess-ov-1"), std::env::temp_dir())
        .with_env("OPENAI_BASE_URL", &target_url)
        .with_env("OPENAI_API_KEY", TEST_CALLER_KEY);
    let err = DirectApiSession::from_context_with_host_env(&cfg, ctx_loopback, |_| None).err().unwrap();
    assert!(matches!(err, SwarmError::EgressBlocked(_)), "expected EgressBlocked, got {err:?}");

    // Partial override (only OPENAI_CHAT_URL from ctx.env with trailing-dot localhost) is also blocked.
    let cfg_partial = DirectApiConfig {
        responses_url: Some(format!("{target_url}/responses")),
        default_model: Some("test-model".into()),
        allow_env_url_override: true,
        ..DirectApiConfig::default()
    };
    let ctx_partial = SessionContext::new(SessionId::new("sess-ov-2"), std::env::temp_dir())
        .with_env("OPENAI_CHAT_URL", "http://localhost.:11434/v1/chat/completions");
    let err = DirectApiSession::from_context_with_host_env(&cfg_partial, ctx_partial, |_| None).err().unwrap();
    assert!(matches!(err, SwarmError::EgressBlocked(_)), "expected EgressBlocked, got {err:?}");

    // Remote URL supplied via ctx.env never falls back to host OPENAI_API_KEY.
    let ctx_remote = SessionContext::new(SessionId::new("sess-ov-3"), std::env::temp_dir())
        .with_env("OPENAI_BASE_URL", "https://api.example.com/v1");
    let err = DirectApiSession::from_context_with_host_env(&cfg, ctx_remote, |k| {
        (k == "OPENAI_API_KEY").then(|| TEST_HOST_KEY.into())
    })
    .err()
    .unwrap();
    assert!(matches!(err, SwarmError::Harness(_)), "expected missing-key error, got {err:?}");

    // Even with allow_private_endpoints=true, a ctx.env loopback URL never receives the host API key.
    let cfg_priv = DirectApiConfig {
        default_model: Some("test-model".into()),
        allow_env_url_override: true,
        allow_private_endpoints: true,
        ..DirectApiConfig::default()
    };
    let ctx_no_key =
        SessionContext::new(SessionId::new("sess-ov-4"), std::env::temp_dir()).with_env("OPENAI_BASE_URL", &target_url);
    let mut sess_no_key = DirectApiSession::from_context_with_host_env(&cfg_priv, ctx_no_key, |k| {
        (k == "OPENAI_API_KEY").then(|| TEST_HOST_KEY.into())
    })
    .unwrap();
    assert!(sess_no_key.api_key.is_none());
    sess_no_key.prompt("hi").await.unwrap();
    assert_eq!(target_state.responses_auths.lock().unwrap().as_slice(), &[String::new()]);

    // Supplying a caller-owned key with ctx.env URL uses the caller key, never the host key.
    let ctx_caller_key = SessionContext::new(SessionId::new("sess-ov-5"), std::env::temp_dir())
        .with_env("OPENAI_BASE_URL", &target_url)
        .with_env("OPENAI_API_KEY", TEST_CALLER_KEY);
    let mut sess_caller = DirectApiSession::from_context_with_host_env(&cfg_priv, ctx_caller_key, |k| {
        (k == "OPENAI_API_KEY").then(|| TEST_HOST_KEY.into())
    })
    .unwrap();
    sess_caller.prompt("hi").await.unwrap();
    assert_eq!(
        target_state.responses_auths.lock().unwrap().last().map(String::as_str),
        Some(format!("Bearer {TEST_CALLER_KEY}").as_str())
    );
}

#[test]
fn session_env_alias_takes_precedence_over_host_env_primary_key() {
    let cfg = DirectApiConfig {
        base_url: Some("https://api.example.com/v1".into()),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    };
    let ctx = SessionContext::new(SessionId::new("sess-alias"), std::env::temp_dir())
        .with_env("DIRECT_API_API_KEY", TEST_SESSION_ALIAS_KEY);
    let sess = DirectApiSession::from_context_with_host_env(&cfg, ctx, |k| {
        (k == "OPENAI_API_KEY").then(|| TEST_HOST_KEY.into())
    })
    .unwrap();
    assert_eq!(sess.api_key.as_deref(), Some(TEST_SESSION_ALIAS_KEY));
}

#[tokio::test]
async fn redirects_are_not_followed_and_do_not_leak_bearer_token() {
    let second_state = CapturedCalls::default();
    let second_url = spawn_server(second_state.clone()).await;
    let first_state =
        CapturedCalls { redirect_to: Some(format!("{second_url}/responses")), ..CapturedCalls::default() };
    let first_url = spawn_server(first_state).await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(first_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let ctx =
        SessionContext::new(SessionId::new("sess-redir"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
    let mut sess = driver.start_session(ctx).await.unwrap();
    let err = sess.prompt("hello").await.unwrap_err();
    assert!(matches!(err, SwarmError::Harness(ref msg) if msg.contains("HTTP 307")), "got {err:?}");
    assert_eq!(second_state.responses_bodies.lock().unwrap().len(), 0);
    assert_eq!(second_state.responses_auths.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn oversized_response_rejected_via_content_length_and_chunked_stream() {
    // 1. Huge Content-Length rejected immediately before reading body.
    let cl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cl_addr = cl_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = cl_listener.accept().await {
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\n\r\n")
                .await;
            let _ = sock.shutdown().await;
        }
    });

    let driver_cl = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(format!("http://{cl_addr}/v1")),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let mut sess_cl =
        driver_cl.start_session(SessionContext::new(SessionId::new("sess-cl"), std::env::temp_dir())).await.unwrap();
    let err = sess_cl.prompt("hi").await.unwrap_err();
    assert!(matches!(err, SwarmError::Protocol(ref m) if m.contains("exceeded")), "got {err:?}");

    // 2. Chunked stream exceeding MAX_DIRECT_API_RESPONSE_BYTES rejected while streaming.
    let ch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ch_addr = ch_listener.local_addr().unwrap();
    let sent_bytes = Arc::new(AtomicUsize::new(0));
    let sent_clone = Arc::clone(&sent_bytes);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ch_listener.accept().await {
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            if sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let chunk = vec![b'a'; 256 * 1024];
            let header = format!("{:x}\r\n", chunk.len());
            for _ in 0..STREAM_CHUNKS {
                if sock.write_all(header.as_bytes()).await.is_err()
                    || sock.write_all(&chunk).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
                sent_clone.fetch_add(chunk.len(), Ordering::SeqCst);
            }
        }
    });

    let driver_ch = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(format!("http://{ch_addr}/v1")),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let mut sess_ch =
        driver_ch.start_session(SessionContext::new(SessionId::new("sess-ch"), std::env::temp_dir())).await.unwrap();
    let err = sess_ch.prompt("hi").await.unwrap_err();
    assert!(matches!(err, SwarmError::Protocol(ref m) if m.contains("exceeded")), "got {err:?}");
    // The server offers 128 MiB; kernel socket buffers aside, the client must stop near the cap.
    assert!(
        sent_bytes.load(Ordering::SeqCst) < STREAM_CHUNKS * 256 * 1024 * 3 / 4,
        "client did not abort oversized chunked stream early"
    );
}

#[test]
fn control_characters_rejected_in_url_key_model_effort_and_schema_name() {
    let base_cfg = DirectApiConfig {
        base_url: Some("https://api.example.com/v1".into()),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    };

    for bad in ["val\r\nX-Injected: 1", "val\nx", "val\0x", "val\x1f", "val\x7f"] {
        let mut cfg = base_cfg.clone();
        cfg.base_url = Some(format!("https://api.example.com/{bad}"));
        let ctx =
            SessionContext::new(SessionId::new("c-url"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
        assert!(DirectApiSession::from_context_with_host_env(&cfg, ctx, |_| None).is_err());

        let key_with_ctrl = format!("{TEST_KEY}{bad}");
        let ctx = SessionContext::new(SessionId::new("c-key"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", &key_with_ctrl);
        let err = DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |_| None).err().unwrap();
        assert!(!err.to_string().contains(TEST_KEY), "api_key leaked in error: {err}");

        let mut ctx =
            SessionContext::new(SessionId::new("c-model"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
        ctx.model = Some(bad.into());
        assert!(DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |_| None).is_err());

        let mut meta = BTreeMap::new();
        meta.insert(META_REASONING_EFFORT.into(), bad.into());
        let ctx = SessionContext::new(SessionId::new("c-eff"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", TEST_KEY)
            .with_metadata(meta);
        assert!(DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |_| None).is_err());

        let mut meta = BTreeMap::new();
        meta.insert(META_JSON_SCHEMA.into(), r#"{"type":"object"}"#.into());
        meta.insert(META_JSON_SCHEMA_NAME.into(), bad.into());
        let ctx = SessionContext::new(SessionId::new("c-sn"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", TEST_KEY)
            .with_metadata(meta);
        assert!(DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |_| None).is_err());
    }

    // Non-ASCII api_key rejected without echoing value.
    let bad_utf8_key = format!("{TEST_KEY}\u{00e9}");
    let ctx =
        SessionContext::new(SessionId::new("c-utf8"), std::env::temp_dir()).with_env("OPENAI_API_KEY", &bad_utf8_key);
    let err = DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |_| None).err().unwrap();
    assert!(!err.to_string().contains(TEST_KEY));

    // Surrounding whitespace (e.g. a trailing newline from a mounted secret file) is still trimmed.
    let mut ctx = SessionContext::new(SessionId::new("c-trim"), std::env::temp_dir());
    ctx.model = Some(" test-model\n".into());
    let sess = DirectApiSession::from_context_with_host_env(&base_cfg, ctx, |k| {
        (k == "OPENAI_API_KEY").then(|| format!("{TEST_HOST_KEY}\r\n"))
    })
    .unwrap();
    assert_eq!(sess.api_key.as_deref(), Some(TEST_HOST_KEY));
    assert_eq!(sess.model, "test-model");
}

#[tokio::test]
async fn host_api_key_redacted_in_output_stop_reason_errors_and_capsule() {
    let state = CapturedCalls {
        fail_responses_500_count: Arc::new(AtomicUsize::new(1)),
        fail_responses_500_body: Some(format!("upstream rejected key {TEST_HOST_KEY}")),
        echo_text: Some(format!("assistant saw {TEST_HOST_KEY}")),
        echo_status: Some(format!("completed:{TEST_HOST_KEY}")),
        ..CapturedCalls::default()
    };
    let base_url = spawn_server(state).await;
    let cfg = DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    };
    let ctx = SessionContext::new(SessionId::new("sess-redact"), std::env::temp_dir());
    let mut sess = DirectApiSession::from_context_with_host_env(&cfg, ctx, |k| {
        (k == "OPENAI_API_KEY").then(|| TEST_HOST_KEY.into())
    })
    .unwrap();

    // Error snippet must not leak host-env API key.
    let err = sess.prompt("turn-err").await.unwrap_err();
    assert!(!err.to_string().contains(TEST_HOST_KEY), "host key leaked in error: {err}");

    // Output text, stop_reason, and exported capsule (including user turn) must all redact host key.
    let out = sess.prompt(&format!("user pasted {TEST_HOST_KEY}")).await.unwrap();
    assert!(!out.text.contains(TEST_HOST_KEY), "host key leaked in output: {}", out.text);
    assert!(!out.stop_reason.contains(TEST_HOST_KEY), "host key leaked in stop_reason: {}", out.stop_reason);

    let capsule = sess.export_capsule().await.unwrap();
    assert_eq!(capsule.turns.len(), 2);
    for turn in &capsule.turns {
        assert!(!turn.content.contains(TEST_HOST_KEY), "host key leaked in capsule turn: {:?}", turn.role);
    }
}

#[tokio::test]
async fn failed_first_turn_preserves_explicit_user_prompt_on_retry() {
    let state = CapturedCalls { fail_responses_500_count: Arc::new(AtomicUsize::new(1)), ..CapturedCalls::default() };
    let base_url = spawn_server(state.clone()).await;
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let mut meta = BTreeMap::new();
    meta.insert(META_USER_PROMPT.into(), "explicit first turn".into());
    let ctx = SessionContext::new(SessionId::new("sess-retry"), std::env::temp_dir()).with_metadata(meta);
    let mut sess = driver.start_session(ctx).await.unwrap();

    assert!(sess.prompt("combined envelope").await.is_err());
    sess.prompt("combined envelope").await.unwrap();
    sess.prompt("follow-up turn").await.unwrap();

    let bodies = state.responses_bodies.lock().unwrap();
    assert_eq!(bodies[0]["input"][0]["content"], "explicit first turn");
    assert_eq!(bodies[1]["input"][0]["content"], "explicit first turn");
    assert_eq!(bodies[2]["input"][2]["content"], "follow-up turn");
}

#[test]
fn history_is_bounded_by_turn_count_and_bytes() {
    let cfg = DirectApiConfig {
        base_url: Some("https://api.example.com/v1".into()),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    };
    let ctx =
        SessionContext::new(SessionId::new("sess-hist"), std::env::temp_dir()).with_env("OPENAI_API_KEY", TEST_KEY);
    let mut sess = DirectApiSession::from_context_with_host_env(&cfg, ctx, |_| None).unwrap();

    for i in 0..(MAX_DIRECT_API_HISTORY_TURNS + 20) {
        sess.push_history(format!("u-{i}"), format!("a-{i}"));
    }
    assert_eq!(sess.history.len(), MAX_DIRECT_API_HISTORY_TURNS * 2);
    assert_eq!(sess.history.front().unwrap().1, "u-20");
    assert_eq!(sess.history.back().unwrap().1, format!("a-{}", MAX_DIRECT_API_HISTORY_TURNS + 19));

    let big = "x".repeat(MAX_DIRECT_API_HISTORY_BYTES / 3);
    for _ in 0..5 {
        sess.push_history(big.clone(), "ok".into());
    }
    assert!(sess.history_bytes <= MAX_DIRECT_API_HISTORY_BYTES);
    assert!(!sess.history.is_empty());

    sess.push_history("y".repeat(MAX_DIRECT_API_HISTORY_BYTES + 1), "ok".into());
    assert!(sess.history.is_empty());
    assert_eq!(sess.history_bytes, 0);
}

#[tokio::test]
async fn dns_resolver_enforces_loopback_and_metadata_blocks() {
    let blocked_meta = ValidatingResolver::new(true, true).resolve("metadata.google.internal".parse().unwrap()).await;
    assert!(blocked_meta.is_err());

    let blocked_local = ValidatingResolver::new(false, false).resolve("localhost".parse().unwrap()).await;
    assert!(blocked_local.is_err());

    let allowed_local = ValidatingResolver::new(false, true).resolve("localhost".parse().unwrap()).await;
    assert!(allowed_local.is_ok());

    // A resolver rejection surfaces through the HTTP client as an egress block, not a transport error.
    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(ValidatingResolver::new(false, false)))
        .build()
        .unwrap();
    let err = client.post("http://localhost:9/v1/responses").send().await.unwrap_err();
    assert!(error_is_egress_blocked(&err), "expected resolver egress block, got {err:?}");
}

#[tokio::test]
async fn imported_capsule_history_survives_explicit_user_prompt() {
    let state = CapturedCalls::default();
    let base_url = spawn_server(state.clone()).await;
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(base_url),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    });
    let mut capsule = SessionCapsule::new(SessionId::new("sess-old"), HarnessKind::Codex, FenceToken::ZERO);
    capsule.push_turn(TurnRole::User, "earlier question about invoices");
    capsule.push_turn(TurnRole::Assistant, "earlier answer about invoices");
    let mut meta = BTreeMap::new();
    meta.insert(META_USER_PROMPT.into(), "explicit follow-up".into());
    let ctx = SessionContext::new(SessionId::new("sess-import"), std::env::temp_dir()).with_metadata(meta);

    let imported = driver.import_capsule(ctx, &capsule).await.unwrap();
    assert!(imported.preamble.is_none(), "the envelope is carried by the session itself");
    assert_eq!(imported.report.turns_carried, 2);
    let mut sess = imported.session;
    sess.prompt("combined envelope").await.unwrap();
    sess.prompt("second turn").await.unwrap();

    let bodies = state.responses_bodies.lock().unwrap();
    let first = bodies[0]["input"][0]["content"].as_str().unwrap();
    assert!(first.contains("earlier answer about invoices"), "imported history dropped: {first}");
    assert!(first.ends_with("explicit follow-up"), "explicit prompt missing: {first}");
    // The envelope is sent once and then lives on in the conversation history.
    assert_eq!(bodies[1]["input"][0]["content"], first);
    assert_eq!(bodies[1]["input"][2]["content"], "second turn");
}

#[test]
fn ssrf_guard_blocks_imds_private_special_use_and_cleartext_remote() {
    // Always blocked regardless of allow_private / allow_loopback.
    for url in [
        "http://169.254.169.254/latest/meta-data",
        "http://168.63.129.16/machine?comp=goalstate",
        "https://[::ffff:168.63.129.16]/v1",
        "http://100.100.100.200/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://[::ffff:169.254.169.254]/v1",
        "https://[::ffff:100.100.100.200]/v1",
        "https://metadata/v1",
        "https://metadata.internal/v1",
        "https://metadata.internal./v1",
        "https://sub.metadata.internal./v1",
        "https://metadata.google.internal/v1",
        "https://metadata.google.internal./v1",
        "https://sub.metadata.google.internal/v1",
        "https://metadata.goog/v1",
        "https://metadata.goog./v1",
        "https://instance-data/v1",
        "https://instance-data./v1",
        "https://instance-data.ec2.internal/v1",
        "https://0.0.0.0/v1",
        "https://0.1.2.3/v1",
        "https://192.0.0.1/v1",
        "https://192.0.2.1/v1",
        "https://192.88.99.1/v1",
        "https://198.18.0.1/v1",
        "https://198.51.100.1/v1",
        "https://203.0.113.1/v1",
        "https://224.0.0.1/v1",
        "https://240.0.0.1/v1",
        "https://255.255.255.255/v1",
        "https://[fe80::1]/v1",
        "https://[ff02::1]/v1",
        "https://[::]/v1",
        "https://[64:ff9b::1.1.1.1]/v1",
        "https://[2001:db8::1]/v1",
        "https://[2001:2::1]/v1",
        "https://[2001:10::1]/v1",
        "https://[3fff::1]/v1",
        "https://[5f00::1]/v1",
        "https://[100::1]/v1",
        "https://[2002:0101:0101::1]/v1",
        "https://[2001::1]/v1",
        "https://user:pass@api.example.com/v1/responses",
        "https://@api.example.com/v1/responses",
        "https://api.example.com/v1/responses#frag",
        "https://api.example.com:0/v1/responses",
        "https://api.example.com\\@evil.example/v1/responses",
        "ftp://api.example.com/v1/responses",
    ] {
        assert!(validate_upstream_url(url, true, true).is_err(), "{url} must always be blocked");
    }

    // Private / CGNAT / ULA gated on allow_private.
    for url in [
        "http://10.0.0.5:8080/v1/responses",
        "https://100.64.0.1/v1/responses",
        "https://[fd12::1]/v1/responses",
        "https://[::ffff:10.0.0.1]/v1/responses",
    ] {
        assert!(validate_upstream_url(url, false, true).is_err(), "{url} must require allow_private");
        assert!(validate_upstream_url(url, true, true).is_ok(), "{url} should pass with allow_private");
    }

    // Loopback gated on allow_loopback (or allow_private).
    for url in [
        "http://127.0.0.1:11434/v1/chat/completions",
        "http://[::1]:11434/v1/chat/completions",
        "http://[::ffff:127.0.0.1]:11434/v1/chat/completions",
        "http://localhost:11434/v1/chat/completions",
        "http://localhost.:11434/v1/chat/completions",
        // Decimal / hex IPv4 spellings are canonicalised to 127.0.0.1 before classification.
        "http://2130706433:11434/v1/chat/completions",
        "http://0x7f.1:11434/v1/chat/completions",
    ] {
        assert!(validate_upstream_url(url, false, false).is_err(), "{url} must fail when loopback disallowed");
        assert!(validate_upstream_url(url, false, true).is_ok(), "{url} should pass for operator loopback");
        assert!(validate_upstream_url(url, true, false).is_ok(), "{url} should pass with allow_private");
    }

    // Cleartext remote blocked unless allow_private; public HTTPS and global IPs allowed.
    assert!(validate_upstream_url("http://api.example.com/v1/responses", false, true).is_err());
    assert!(validate_upstream_url("https://api.example.com/v1/responses", false, false).is_ok());
    assert!(validate_upstream_url("https://1.1.1.1/v1/responses", false, false).is_ok());
    assert!(validate_upstream_url("https://[2606:4700::1111]/v1/responses", false, false).is_ok());
    assert!(validate_upstream_ip("2001:4860:4860::8888".parse::<IpAddr>().unwrap(), "dns", false, false).is_ok());
    assert_eq!(
        join_endpoint("https://api.example.com/v1/?api-version=2024", "responses"),
        "https://api.example.com/v1/responses?api-version=2024"
    );
}
