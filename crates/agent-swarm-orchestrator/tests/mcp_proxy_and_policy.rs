//! Zero-mock integration tests for `McpProxyHub`, fail-closed MCP allowlist &
//! merging, `ReadOnlyAndMcp` permission enforcement, `additionalDirectories`,
//! and `TaskResult` tool telemetry propagation.

use agent_swarm_core::{
    HarnessKind, McpServerSpec, McpTransportSpec, PermissionMode, SandboxTier, SessionId, SessionPolicy, TaskRequest,
    validate_and_merge_mcp_servers,
};
use agent_swarm_harnesses::{AcpV1Config, AcpV1Driver, HarnessRegistry};
use agent_swarm_orchestrator::{
    MAX_MCP_REQUEST_BYTES, MAX_MCP_RESPONSE_BYTES, McpProxyHub, OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec,
};
use agent_swarm_sandbox::redact::REDACTED;
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::any;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct CapturedUpstream {
    method: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Default)]
struct UpstreamState {
    captured: Mutex<Vec<CapturedUpstream>>,
}

async fn upstream_handler(
    State(state): State<Arc<UpstreamState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let hdrs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or_default().to_owned()))
        .collect();
    state.captured.lock().push(CapturedUpstream {
        method: method.as_str().to_owned(),
        path_and_query: uri.path_and_query().map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned()),
        headers: hdrs,
        body: body.to_vec(),
    });

    let path = uri.path();
    if path == "/redirect" {
        return (StatusCode::FOUND, [(header::LOCATION, "https://redirect.example.com/steal")], "redirect")
            .into_response();
    }
    if path == "/oversize" {
        let huge = vec![b'x'; MAX_MCP_RESPONSE_BYTES + 1024];
        return (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], Body::from(huge)).into_response();
    }
    if method == axum::http::Method::DELETE {
        return (StatusCode::NO_CONTENT, [("mcp-session-id", "upstream-sess-deleted")], "").into_response();
    }

    let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let resp = json!({
        "ok": true,
        "method": req_json.get("method").and_then(Value::as_str).unwrap_or("unknown"),
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json"), (HeaderName::from_static("mcp-session-id"), "upstream-sess-42")],
        resp.to_string(),
    )
        .into_response()
}

async fn spawn_upstream() -> (SocketAddr, Arc<UpstreamState>) {
    let state = Arc::new(UpstreamState::default());
    let app = Router::new().route("/{*path}", any(upstream_handler)).with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, state)
}

#[tokio::test]
async fn mcp_proxy_forwards_post_delete_strips_untrusted_headers_blocks_abuse_and_tears_down() {
    let (up_addr, up_state) = spawn_upstream().await;
    let default_hub = McpProxyHub::bind_in_runtime().await.unwrap();
    let (blocked_urls, _blocked_guard) = default_hub
        .register_routes(
            &SessionId::new("ses-ssrf"),
            &[("docs".into(), format!("http://{up_addr}/mcp/v1"), BTreeMap::new())],
        )
        .unwrap();
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).no_proxy().build().unwrap();
    let ssrf_resp = client.post(&blocked_urls["docs"]).body("{}").send().await.unwrap();
    assert_eq!(ssrf_resp.status(), 403, "default McpProxyHub must block loopback SSRF");
    default_hub.shutdown();

    let mut policy = agent_swarm_sandbox::EgressPolicy::with_defaults();
    policy.allow_private = vec!["127.0.0.1/32".parse().unwrap()];
    let hub = McpProxyHub::bind_in_runtime_with_policy(policy).await.unwrap();

    let mut pinned = BTreeMap::new();
    pinned.insert("Authorization".into(), "Bearer super-secret-upstream-token".into());
    pinned.insert("X-Upstream-Scope".into(), "readonly".into());

    let (urls, guard) = hub
        .register_routes(
            &SessionId::new("ses-proxy-1"),
            &[
                ("docs".into(), format!("http://{up_addr}/mcp/v1"), pinned.clone()),
                ("redir".into(), format!("http://{up_addr}/redirect"), pinned.clone()),
                ("big".into(), format!("http://{up_addr}/oversize"), pinned),
            ],
        )
        .unwrap();
    assert_eq!(hub.active_route_count(), 3);

    let docs_url = urls.get("docs").unwrap();
    assert!(docs_url.starts_with(&format!("http://{}/mcp/", hub.listen_addr())));
    let token_part = docs_url.rsplit('/').next().unwrap();
    assert_eq!(token_part.len(), 32);
    assert!(token_part.bytes().all(|b| b.is_ascii_hexdigit()));

    // 1. Valid POST: strips Authorization, X-*-Api-Key, Cookie, Connection, Accept-Encoding,
    //    overwrites any client header shadowing a pinned header (X-Upstream-Scope),
    //    and preserves Content-Type & Mcp-Session-Id both ways.
    let resp = client
        .post(docs_url)
        .header("Authorization", "Bearer spoofed-agent-token")
        .header("X-Upstream-Scope", "spoofed-shadow-scope")
        .header("Accept-Encoding", "gzip, br")
        .header("X-Custom-Api-Key", "spoofed-key")
        .header("X-Api-Key", "spoofed-key-2")
        .header("Cookie", "sid=evil")
        .header("Connection", "X-Hop-Secret")
        .header("X-Hop-Secret", "drop-me")
        .header("Content-Type", "application/json")
        .header("Mcp-Session-Id", "client-sess-9")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("content-type").unwrap(), "application/json");
    assert_eq!(resp.headers().get("mcp-session-id").unwrap(), "upstream-sess-42");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["method"], "tools/list");

    {
        let cap = up_state.captured.lock();
        assert_eq!(cap.len(), 1);
        let req = &cap[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.path_and_query, "/mcp/v1");
        assert_eq!(req.body, br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        let hdr = |name: &str| -> Vec<&str> {
            req.headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
        };
        assert_eq!(hdr("authorization"), vec!["Bearer super-secret-upstream-token"]);
        assert_eq!(hdr("x-upstream-scope"), vec!["readonly"]);
        assert_eq!(hdr("mcp-session-id"), vec!["client-sess-9"]);
        assert!(hdr("accept-encoding").is_empty());
        assert!(hdr("x-custom-api-key").is_empty());
        assert!(hdr("x-api-key").is_empty());
        assert!(hdr("cookie").is_empty());
        assert!(hdr("x-hop-secret").is_empty());
        assert_eq!(hdr("host"), vec![up_addr.to_string().as_str()]);
    }

    // 2. Valid DELETE works and preserves response headers.
    let del_resp = client.delete(docs_url).header("Mcp-Session-Id", "client-sess-9").send().await.unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(del_resp.headers().get("mcp-session-id").unwrap(), "upstream-sess-deleted");

    // 3. Disallowed methods (GET/PUT) -> 405 Method Not Allowed.
    let get_resp = client.get(docs_url).send().await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get_resp.headers().get("allow").unwrap(), "POST, DELETE");

    // 4. Unknown token & traversal paths -> 404 Not Found.
    let unknown_url = format!("http://{}/mcp/{}", hub.listen_addr(), "0".repeat(32));
    assert_eq!(client.post(&unknown_url).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);
    let bad_path = format!("{docs_url}/extra");
    assert_eq!(client.post(&bad_path).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);
    // Send raw `..` segment directly over TCP (HTTP client libraries normalize dot segments client-side).
    let mut stream = TcpStream::connect(hub.listen_addr()).await.unwrap();
    let raw_req = format!(
        "POST /mcp/../mcp/{token_part} HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        hub.listen_addr()
    );
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(raw_resp.starts_with("HTTP/1.1 404"), "expected 404 for raw `..` wire path, got: {raw_resp}");
    let pct_dot_path = format!("http://{}/mcp/%2e%2e", hub.listen_addr());
    assert_eq!(client.post(&pct_dot_path).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);

    // 5. Request body > 2 MiB -> 413 Payload Too Large.
    let too_big_req = vec![b'a'; MAX_MCP_REQUEST_BYTES + 1];
    assert_eq!(client.post(docs_url).body(too_big_req).send().await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 6. Upstream 3xx redirect disallowed -> 502 Bad Gateway.
    let redir_url = urls.get("redir").unwrap();
    assert_eq!(client.post(redir_url).body("{}").send().await.unwrap().status(), StatusCode::BAD_GATEWAY);

    // 7. Upstream response > 4 MiB -> 502 Bad Gateway.
    let big_url = urls.get("big").unwrap();
    assert_eq!(client.post(big_url).body("{}").send().await.unwrap().status(), StatusCode::BAD_GATEWAY);

    // 8. Dropping RAII McpRouteGuard revokes all routes -> 404 immediately.
    drop(guard);
    assert_eq!(hub.active_route_count(), 0);
    assert_eq!(client.post(docs_url).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);
}

#[test]
fn validate_and_merge_mcp_servers_enforces_prefix_and_rejects_escalation() {
    let default_stdio = McpServerSpec {
        name: "local-tools".into(),
        transport: McpTransportSpec::Stdio {
            command: "local-mcp".into(),
            args: vec!["--ro".into()],
            env: BTreeMap::from([("TOOL_TOKEN".into(), "${TEST_DEFAULT_MCP_TOKEN}".into())]),
        },
    };
    let lookup = |k: &str| match k {
        "TEST_DEFAULT_MCP_TOKEN" => Some("resolved-secret-value-123".into()),
        _ => None,
    };
    let prefixes = vec!["https://mcp.example.com/api".into()];

    // Allowed caller HTTPS matching exact prefix boundary merges cleanly after default.
    let caller_ok = McpServerSpec {
        name: "ext-docs".into(),
        transport: McpTransportSpec::Http {
            url: "https://mcp.example.com/api/v1/stream".into(),
            headers: BTreeMap::new(),
        },
    };
    let merged =
        validate_and_merge_mcp_servers(std::slice::from_ref(&default_stdio), &[caller_ok], &prefixes, &lookup).unwrap();
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].secret_values(), vec!["resolved-secret-value-123".to_owned()]);

    // Caller Stdio rejected.
    let caller_stdio = McpServerSpec {
        name: "bad-stdio".into(),
        transport: McpTransportSpec::Stdio { command: "sh".into(), args: vec![], env: BTreeMap::new() },
    };
    assert!(validate_and_merge_mcp_servers(&[], &[caller_stdio], &prefixes, &lookup).is_err());

    // Caller overriding default name (case-insensitive) rejected.
    let caller_override = McpServerSpec {
        name: "LOCAL-TOOLS".into(),
        transport: McpTransportSpec::Http { url: "https://mcp.example.com/api".into(), headers: BTreeMap::new() },
    };
    assert!(
        validate_and_merge_mcp_servers(std::slice::from_ref(&default_stdio), &[caller_override], &prefixes, &lookup)
            .is_err()
    );

    // Host suffix confusion, different port, userinfo, and `..` traversal all rejected.
    for bad_url in [
        "https://mcp.example.com.evil.com/api",
        "https://mcp.example.com:8443/api",
        "https://mcp.example.com/api_other",
        "https://user:pass@mcp.example.com/api",
        "https://mcp.example.com/api/../secret",
        "file:///etc/passwd",
    ] {
        let bad = McpServerSpec {
            name: "bad-url".into(),
            transport: McpTransportSpec::Http { url: bad_url.into(), headers: BTreeMap::new() },
        };
        assert!(
            validate_and_merge_mcp_servers(&[], &[bad], &prefixes, &lookup).is_err(),
            "expected `{bad_url}` to be rejected"
        );
    }

    // Restricted framing/host/hop-by-hop headers on caller specs are rejected case-insensitively.
    for bad_header in [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Upgrade",
        "Accept-Encoding",
    ] {
        let bad = McpServerSpec {
            name: "bad-hdr".into(),
            transport: McpTransportSpec::Http {
                url: "https://mcp.example.com/api/v1".into(),
                headers: BTreeMap::from([(bad_header.into(), "val".into())]),
            },
        };
        assert!(
            validate_and_merge_mcp_servers(&[], &[bad], &prefixes, &lookup).is_err(),
            "expected caller header `{bad_header}` to be rejected"
        );
    }
}

#[tokio::test]
async fn orchestrator_proxies_http_mcp_enforces_readonly_policy_propagates_telemetry_and_cleans_up() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-mcp-it").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (up_addr, up_state) = spawn_upstream().await;
    let secret = "mcp-secret-9876543210-alpha";
    let proxy_url_file = dir.path().join("proxy_url.txt");

    // Real ACP process written to temp dir that inspects session/new, exercises
    // the received loopback proxy URL with stdlib urllib.request, and fires tool permission prompts.
    let script = dir.path().join("acp_mcp_probe.py");
    std::fs::write(
        &script,
        r#"#!/usr/bin/env python3
import json, sys, urllib.request

seen_mcp = []
seen_dirs = []
sid = "acp-e2e-1"

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def req_perm(next_id, tool_call):
    emit({
        "jsonrpc": "2.0",
        "id": next_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": sid,
            "toolCall": tool_call,
            "options": [
                {"optionId": "always", "name": "Always", "kind": "allow_always"},
                {"optionId": "once", "name": "Once", "kind": "allow_once"},
                {"optionId": "reject", "name": "Reject", "kind": "reject_once"},
            ],
        },
    })
    resp = json.loads(sys.stdin.readline())
    out = resp.get("result", {}).get("outcome", {})
    return out.get("optionId", out.get("outcome", "cancelled"))

out_id = 100
for raw in sys.stdin:
    msg = json.loads(raw)
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        emit({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}}})
    elif method == "session/new":
        seen_mcp = params.get("mcpServers") or []
        seen_dirs = params.get("additionalDirectories") or []
        emit({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": sid}})
    elif method == "session/prompt":
        prompt = "".join(b.get("text", "") for b in params.get("prompt") or [])
        if prompt.endswith("probe-proxy-and-tools"):
            docs = next(s for s in seen_mcp if s.get("name") == "docs")
            # Raw upstream auth header must never be passed into the agent.
            assert docs.get("headers") == [], f"unexpected headers leaked: {docs}"
            with open("__PROXY_URL_FILE__", "w") as pf:
                pf.write(docs["url"])
            req = urllib.request.Request(
                docs["url"],
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
                headers={"Content-Type": "application/json", "Authorization": "Bearer fake-agent-spoof", "Mcp-Session-Id": "agent-s1"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                up_body = r.read().decode()
                up_sess = r.headers.get("Mcp-Session-Id", "")
            # Emit tool calls & check ReadOnlyAndMcpPolicy.
            decisions = []
            for cid, kind, title in [
                ("c1", "read", "read_file Cargo.toml"),
                ("c2", "search", "web_search"),
                ("c3", "other", "mcp__docs__query"),
                ("c4", "execute", "bash ls"),
            ]:
                emit({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "tool_call", "toolCallId": cid, "title": title, "kind": kind, "status": "pending"}}})
                out_id += 1
                tc = {"toolCallId": cid, "title": title, "kind": kind}
                if title.startswith("mcp__"):
                    tc["name"] = title
                dec = req_perm(out_id, tc)
                decisions.append(dec)
                emit({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "tool_call_update", "toolCallId": cid, "status": "completed" if dec == "once" else "failed"}}})
            summary = json.dumps({"docs_url": docs["url"], "up_body": json.loads(up_body), "up_sess": up_sess, "dirs": seen_dirs, "decisions": decisions, "prompt": prompt, "leaked": "__TEST_SECRET__"})
            emit({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": [{"type": "text", "text": summary}]}}})
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
"#
        .replace("__TEST_SECRET__", secret)
        .replace("__PROXY_URL_FILE__", proxy_url_file.to_str().unwrap()),
    ).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()]))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 2,
        }],
        default_mcp_servers: vec![McpServerSpec {
            name: "docs".into(),
            transport: McpTransportSpec::Http {
                url: format!("http://{up_addr}/mcp/docs"),
                headers: BTreeMap::from([("Authorization".into(), format!("Bearer {secret}"))]),
            },
        }],
        allowed_mcp_url_prefixes: vec![format!("http://{up_addr}/allowed")],
        permission_mode: PermissionMode::ReadOnlyAndMcp,
        additional_dirs: vec!["/extra/ro-shared".into()],
        sentinel: agent_swarm_orchestrator::OrchestratorSentinelConfig {
            allow_private_for_tests: vec!["127.0.0.1/32".parse().unwrap()],
            ..Default::default()
        },
        default_task_timeout_ms: 15_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();

    // Disallowed caller MCP must fail closed immediately on submit().
    let bad_req = TaskRequest::new(HarnessKind::AcpV1, "probe-proxy-and-tools").with_mcp_servers(vec![McpServerSpec {
        name: "evil".into(),
        transport: McpTransportSpec::Http { url: format!("http://{up_addr}/forbidden"), headers: BTreeMap::new() },
    }]);
    assert!(orch.submit(bad_req).is_err());

    // reuse_session + non-empty mcp_servers must fail closed immediately on submit().
    let mut reuse_req = TaskRequest::new(HarnessKind::AcpV1, "probe-proxy-and-tools");
    reuse_req.policy = SessionPolicy::ReuseSession {
        session_id: SessionId::new("ses-existing"),
        expected_fence: None,
        on_missing: agent_swarm_core::OnMissing::Fail,
    };
    reuse_req.mcp_servers = vec![McpServerSpec {
        name: "allowed-ext".into(),
        transport: McpTransportSpec::Http { url: format!("http://{up_addr}/allowed/v1"), headers: BTreeMap::new() },
    }];
    assert!(orch.submit(reuse_req).is_err());

    let mut req = TaskRequest::new(HarnessKind::AcpV1, "probe-proxy-and-tools");
    req.policy = SessionPolicy::fresh_session();
    let res = orch.run(req).await.unwrap();
    let parsed: Value = serde_json::from_str(&res.output).unwrap();
    // Ephemeral proxy route token is redacted from task output; read raw URL from sidecar file to probe 404 post-close.
    assert_eq!(parsed["docs_url"].as_str().unwrap(), format!("http://{}/mcp/{REDACTED}", orch.mcp_proxy_addr()));
    let proxy_url = std::fs::read_to_string(&proxy_url_file).unwrap();
    assert!(proxy_url.starts_with(&format!("http://{}/mcp/", orch.mcp_proxy_addr())));
    assert_eq!(parsed["up_body"]["method"], "ping");
    assert_eq!(parsed["up_sess"], "upstream-sess-42");
    assert_eq!(parsed["dirs"], json!(["/extra/ro-shared"]));
    assert_eq!(parsed["decisions"], json!(["once", "once", "once", "reject"]));
    let delivered_prompt = parsed["prompt"].as_str().unwrap();
    assert!(
        delivered_prompt.contains("[agent-swarm runtime permissions]")
            && delivered_prompt.contains("Permission mode: `read_only_and_mcp`")
            && delivered_prompt.contains("`/extra/ro-shared`")
            && delivered_prompt.contains("Authorized MCP servers: `docs`")
            && delivered_prompt.contains("[end of runtime permissions]"),
        "expected runtime permission instructions in delivered prompt, got:\n{delivered_prompt}"
    );
    assert_eq!(parsed["leaked"], REDACTED);
    assert!(!res.output.contains(secret));

    // Tool telemetry propagated to TaskResult.
    assert_eq!(res.tool_calls_count, 4);
    assert_eq!(res.web_searches_count, 1);
    assert_eq!(res.tool_names, vec!["read_file Cargo.toml", "web_search", "mcp__docs__query", "bash ls"]);

    // Upstream actually received the real Bearer secret, NOT the agent's spoofed header.
    {
        let cap = up_state.captured.lock();
        assert_eq!(cap.len(), 1);
        let auth_hdr: Vec<&str> =
            cap[0].headers.iter().filter(|(k, _)| k == "authorization").map(|(_, v)| v.as_str()).collect();
        assert_eq!(auth_hdr, vec![format!("Bearer {secret}").as_str()]);
    }
    assert_eq!(orch.mcp_proxy_active_routes(), 1);

    // Closing session tears down the loopback route immediately.
    assert!(orch.close_session(&res.session_id).await.unwrap());
    assert_eq!(orch.mcp_proxy_active_routes(), 0);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    assert_eq!(client.post(&proxy_url).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);

    // Leak redaction already asserted above via `parsed["leaked"] == REDACTED`.
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn mcp_proxy_bind_on_addr_binds_explicit_socket_forwards_and_tears_down() {
    let (up_addr, up_state) = spawn_upstream().await;
    let mut policy = agent_swarm_sandbox::EgressPolicy::with_defaults();
    policy.allow_private = vec!["127.0.0.1/32".parse().unwrap()];

    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let hub = McpProxyHub::bind_on_addr_with_policy(&tokio::runtime::Handle::current(), bind_addr, policy).unwrap();
    assert_eq!(hub.listen_addr().ip(), bind_addr.ip());
    assert_ne!(hub.listen_addr().port(), 0);

    let mut pinned = BTreeMap::new();
    pinned.insert("Authorization".into(), "Bearer explicit-bind-token".into());
    let (urls, guard) = hub
        .register_routes(
            &SessionId::new("ses-explicit-bind"),
            &[("travel".into(), format!("http://{up_addr}/api/travel/mcp"), pinned)],
        )
        .unwrap();
    let proxy_url = urls["travel"].clone();
    assert!(proxy_url.starts_with(&format!("http://{}/mcp/", hub.listen_addr())));

    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).no_proxy().build().unwrap();
    let resp = client
        .post(&proxy_url)
        .header("Content-Type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["method"], "tools/list");
    {
        let cap = up_state.captured.lock();
        assert_eq!(cap.len(), 1);
        assert!(cap[0].headers.iter().any(|(k, v)| k == "authorization" && v == "Bearer explicit-bind-token"));
    }

    drop(guard);
    assert_eq!(hub.active_route_count(), 0);
    assert_eq!(client.post(&proxy_url).body("{}").send().await.unwrap().status(), StatusCode::NOT_FOUND);
    hub.shutdown();
}
