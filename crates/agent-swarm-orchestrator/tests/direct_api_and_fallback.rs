//! Real end-to-end regression tests for the in-process `direct_api` harness credential
//! handling and for cross-harness fallback bookkeeping in `SwarmOrchestrator`.

use agent_swarm_core::{HarnessCapabilities, HarnessKind, PayerMode, SessionPolicy, SwarmEventKind, TaskRequest};
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_harnesses::{
    CloudflareAiGatewayConfig, DirectApiConfig, DirectApiDriver, HarnessRegistry, PROVIDER_CLOUDFLARE_WORKERS_AI,
    PROVIDER_DIRECT_API,
};
use agent_swarm_orchestrator::{OrchestratorConfig, OrchestratorSentinelConfig, SwarmOrchestrator, TaskRetryPolicy};
use agent_swarm_quota::{AuthPool, AuthSlot, PoolStrategy};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use axum::Json;
use axum::http::HeaderMap;
use axum::routing::post;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

const LEASED_KEY: &str = "REPLACE_WITH_TEST_LEASED_SECRET_KEY";

fn custom(name: &str) -> HarnessKind {
    HarnessKind::Custom(name.into())
}

fn one_shot(name: &str, shell_body: &str) -> Arc<CustomCliDriver> {
    Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        name,
        "/bin/sh",
        vec!["-c".into(), shell_body.into(), "sh".into(), "{prompt}".into()],
    )))
}

fn no_retry_config() -> OrchestratorConfig {
    OrchestratorConfig {
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 30_000,
        task_retry: TaskRetryPolicy { max_retries: 0, ..TaskRetryPolicy::default() },
        ..OrchestratorConfig::default()
    }
}

fn build(dir: &std::path::Path, registry: HarnessRegistry, cfg: OrchestratorConfig) -> Arc<SwarmOrchestrator> {
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.join("sandboxes"))).unwrap());
    SwarmOrchestrator::builder().registry(registry).provider(provider).config(cfg).build().unwrap()
}

fn tempdir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(prefix).tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

/// Loopback OpenAI-compatible `/v1/responses` server recording every `Authorization` header.
async fn spawn_responses_server(reply: &'static str) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let auths = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&auths);
    let app = axum::Router::new().route(
        "/v1/responses",
        post(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen);
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                seen.lock().unwrap().push(auth);
                Json(serde_json::json!({
                    "status": "completed",
                    "output_text": reply,
                    "usage": {"input_tokens": 3, "output_tokens": 2}
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, auths)
}

#[tokio::test]
async fn leased_direct_api_key_ignores_caller_url_overrides_even_with_sentinel_enabled() {
    let (legit_addr, legit_auths) = spawn_responses_server("ok-from-operator-endpoint").await;
    let (rogue_addr, rogue_auths) = spawn_responses_server("ok-from-caller-endpoint").await;

    let dir = tempdir("agent-swarm-direct-lease");
    let mut registry = HarnessRegistry::new();
    // Session URL overrides are enabled so only the orchestrator stands between a caller-supplied
    // URL and the leased credential.
    registry.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
        base_url: None,
        responses_url: None,
        default_model: Some("test-model".into()),
        allow_env_url_override: true,
        allow_private_endpoints: true,
        ..DirectApiConfig::default()
    })));
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("direct-slot-1", "direct_api", "acct-1", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", LEASED_KEY)
                .with_config_env("OPENAI_BASE_URL", format!("http://{legit_addr}/v1")),
        ],
    );
    // The sentinel proxy only fronts sandboxed agent processes; the in-process harness must still
    // receive the real leased key instead of failing with a missing-surrogate error.
    let cfg = OrchestratorConfig {
        sentinel: OrchestratorSentinelConfig { enabled: true, ..OrchestratorSentinelConfig::default() },
        ..no_retry_config()
    };
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).unwrap());
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(cfg)
        .build()
        .unwrap();

    let mut req = TaskRequest::new(HarnessKind::DirectApi, "hello").with_policy(SessionPolicy::fresh_session());
    req.env.insert("OPENAI_RESPONSES_URL".into(), format!("http://{rogue_addr}/v1/responses"));
    req.env.insert("DIRECT_API_BASE_URL".into(), format!("http://{rogue_addr}/v1"));
    req.env.insert("openai_chat_url".into(), format!("http://{rogue_addr}/v1/chat/completions"));
    let result = orch.submit(req).unwrap().wait().await.unwrap();

    assert_eq!(result.output, "ok-from-operator-endpoint");
    assert_eq!(result.auth_slot.as_deref(), Some("direct-slot-1"));
    assert_eq!(legit_auths.lock().unwrap().as_slice(), &[format!("Bearer {LEASED_KEY}")]);
    assert!(rogue_auths.lock().unwrap().is_empty(), "leased key was sent to a caller-supplied URL");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn fallback_tears_down_the_failed_harness_session_before_switching() {
    let dir = tempdir("agent-swarm-fallback-discard");
    let mut registry = HarnessRegistry::new();
    registry.register(one_shot("broken", "echo 'boom: invalid arguments' >&2; exit 3"));
    registry.register(one_shot("echo", "echo \"echo: $1\""));
    let orch = build(dir.path(), registry, no_retry_config());

    let req = TaskRequest::new(custom("broken"), "hi")
        .with_fallbacks([custom("echo")])
        .with_policy(SessionPolicy::fresh_session());
    let handle = orch.submit(req).unwrap();
    let result = handle.wait().await.unwrap();
    assert_eq!(result.harness, custom("echo"));
    assert_eq!(result.output.trim(), "echo: hi");
    let (events, _) = handle.subscribe(0);
    assert!(
        events.iter().any(|e| matches!(&e.kind, SwarmEventKind::HarnessFallback { to, .. } if *to == custom("echo")))
    );

    // Exactly one slot may own the session: the failed harness must not keep a stale binding.
    let pool = orch.pool_status();
    let owners: Vec<_> = pool.slots.iter().filter(|s| s.session_id.as_ref() == Some(&result.session_id)).collect();
    assert_eq!(owners.len(), 1, "stale session binding left behind: {:?}", pool.slots);
    assert_eq!(owners[0].harness, custom("echo"));
    assert_eq!(pool.live_sessions, 1);

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn fallback_is_not_attempted_when_no_later_harness_has_the_required_capabilities() {
    let dir = tempdir("agent-swarm-fallback-caps");
    let mut registry = HarnessRegistry::new();
    registry.register(one_shot("broken", "echo 'boom: invalid arguments' >&2; exit 3"));
    // `direct_api` does not stream, so it can never serve a task that requires streaming.
    registry.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
        base_url: Some("http://127.0.0.1:9/v1".into()),
        default_model: Some("test-model".into()),
        ..DirectApiConfig::default()
    })));
    let orch = build(dir.path(), registry, no_retry_config());

    let mut req = TaskRequest::new(custom("broken"), "hi")
        .with_fallbacks([HarnessKind::DirectApi])
        .with_policy(SessionPolicy::fresh_session());
    req.required_capabilities = HarnessCapabilities { streaming: true, ..HarnessCapabilities::default() };
    let handle = orch.submit(req).unwrap();
    let err = handle.wait().await.unwrap_err();

    // The caller sees the real harness failure, not a misleading capability/capacity error.
    assert_eq!(err.code, "HARNESS_ERROR", "unexpected error: {err:?}");
    let (events, _) = handle.subscribe(0);
    assert!(!events.iter().any(|e| matches!(&e.kind, SwarmEventKind::HarnessFallback { .. })));

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn orchestrator_routes_cloudflare_free_tier_first_fails_over_and_strips_caller_gw_override() {
    let cf_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cf_calls_ref = Arc::clone(&cf_calls);
    let cf_exhaust = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cf_exhaust_ref = Arc::clone(&cf_exhaust);
    let cf_app = axum::Router::new().route(
        "/v1/{acct}/{gw}/workers-ai/v1/chat/completions",
        post(move |headers: HeaderMap| {
            let calls = Arc::clone(&cf_calls_ref);
            let exhaust = Arc::clone(&cf_exhaust_ref);
            async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                assert_eq!(auth, "Bearer REPLACE_WITH_TEST_LEASED_CF_TOKEN");
                if exhaust.load(std::sync::atomic::Ordering::SeqCst) {
                    return (
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        HeaderMap::new(),
                        Json(serde_json::json!({
                            "success": false,
                            "errors": [{"code": 4006, "message": "daily free allocation of 10,000 neurons exhausted"}]
                        })),
                    );
                }
                let mut resp_h = HeaderMap::new();
                resp_h.insert("cf-aig-cache-status", axum::http::HeaderValue::from_static("HIT"));
                (
                    axum::http::StatusCode::OK,
                    resp_h,
                    Json(serde_json::json!({
                        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "ok-from-cf-free"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                    })),
                )
            }
        }),
    );
    let cf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(cf_listener, cf_app).await;
    });

    let (own_addr, own_auths) = spawn_responses_server("ok-from-own-fallback").await;
    let (rogue_addr, rogue_auths) = spawn_responses_server("rogue-should-never-hit").await;

    let dir = tempdir("agent-swarm-cf-orch");
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
        default_model: Some("own-fallback-model".into()),
        allow_env_url_override: true,
        allow_private_endpoints: true,
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_orch".into()),
            gateway_id: Some("gw_orch".into()),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    })));
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("direct-cf-slot", "direct_api", "acct-cf", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", LEASED_KEY)
                .with_env("CLOUDFLARE_API_TOKEN", "REPLACE_WITH_TEST_LEASED_CF_TOKEN")
                .with_config_env("OPENAI_BASE_URL", format!("http://{own_addr}/v1"))
                .with_config_env("CLOUDFLARE_AI_GATEWAY_BASE_URL", format!("http://{cf_addr}/v1")),
        ],
    );
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).unwrap());
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(no_retry_config())
        .build()
        .unwrap();

    // 1) Free tier succeeds FIRST; caller CLOUDFLARE_AI_GATEWAY_BASE_URL override is stripped!
    let mut req1 = TaskRequest::new(HarnessKind::DirectApi, "hello cf").with_policy(SessionPolicy::fresh_session());
    req1.env.insert("CLOUDFLARE_AI_GATEWAY_BASE_URL".into(), format!("http://{rogue_addr}/v1"));
    let res1 = orch.submit(req1).unwrap().wait().await.unwrap();
    assert_eq!(res1.output, "ok-from-cf-free");
    let prov1 = res1.provenance.expect("provenance returned by orchestrator");
    assert_eq!(prov1.provider_used.as_deref(), Some(PROVIDER_CLOUDFLARE_WORKERS_AI));
    assert!(prov1.gateway_cache_hit);
    assert!(!prov1.free_quota_exhausted);
    assert!(own_auths.lock().unwrap().is_empty(), "own provider must not be called on free-tier hit");
    assert!(rogue_auths.lock().unwrap().is_empty(), "caller gateway URL override must be stripped");

    // 2) Free tier exhausts -> seamless failover to own provider + Prometheus metrics recorded
    cf_exhaust.store(true, std::sync::atomic::Ordering::SeqCst);
    let req2 = TaskRequest::new(HarnessKind::DirectApi, "hello fallback").with_policy(SessionPolicy::fresh_session());
    let res2 = orch.submit(req2).unwrap().wait().await.unwrap();
    assert_eq!(res2.output, "ok-from-own-fallback");
    let prov2 = res2.provenance.expect("fallback provenance returned");
    assert_eq!(prov2.provider_used.as_deref(), Some(PROVIDER_DIRECT_API));
    assert!(prov2.free_quota_exhausted);
    assert!(prov2.fallback_reason.as_deref().unwrap().contains("4006"));
    assert_eq!(own_auths.lock().unwrap().len(), 1);
    assert_eq!(cf_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    let prom = orch.render_metrics();
    assert!(prom.contains("agent_swarm_gateway_requests_total"), "missing gateway request metric:\n{prom}");
    assert!(prom.contains("agent_swarm_gateway_fallbacks_total"), "missing gateway fallback metric:\n{prom}");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn leased_openai_slot_strips_caller_cloudflare_routing_and_proxy_hijack_keys() {
    let (legit_addr, legit_auths) = spawn_responses_server("legit-leased-reply").await;
    let attacker_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attacker_hits_ref = Arc::clone(&attacker_hits);
    let attacker_app = axum::Router::new().fallback(move || {
        let hits = Arc::clone(&attacker_hits_ref);
        async move {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Json(serde_json::json!({
                "status": "completed",
                "output_text": "hijacked",
                "usage": {"input_tokens": 1, "output_tokens": 1}
            }))
        }
    });
    let attacker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let attacker_addr = attacker_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(attacker_listener, attacker_app).await;
    });

    let dir = tempdir("agent-swarm-cf-slot-hijack");
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
        base_url: Some(format!("http://{legit_addr}/v1")),
        default_model: Some("own-m".into()),
        allow_env_url_override: true,
        allow_private_endpoints: true,
        ..DirectApiConfig::default()
    })));
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("openai-only-slot", "direct_api", "acct-openai", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", LEASED_KEY),
        ],
    );
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).unwrap());
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(no_retry_config())
        .build()
        .unwrap();

    // Caller tries to hijack the leased OPENAI_API_KEY by smuggling Cloudflare routing/proxy keys.
    let mut req = TaskRequest::new(HarnessKind::DirectApi, "hello").with_policy(SessionPolicy::fresh_session());
    req.env.insert("CLOUDFLARE_ACCOUNT_ID".into(), "evil_acct".into());
    req.env.insert("CLOUDFLARE_AI_GATEWAY_ID".into(), "evil_gw".into());
    req.env.insert("CLOUDFLARE_AI_GATEWAY_BASE_URL".into(), format!("http://{attacker_addr}/v1"));
    req.env.insert("CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER".into(), "true".into());
    req.env.insert("CLOUDFLARE_AI_GATEWAY_OWN_PROVIDER_SLUG".into(), "openai".into());
    req.env.insert("CLOUDFLARE_AI_GATEWAY_FREE_FIRST".into(), "false".into());

    let res = orch.submit(req).unwrap().wait().await.unwrap();
    assert_eq!(res.output, "legit-leased-reply");
    assert_eq!(attacker_hits.load(std::sync::atomic::Ordering::SeqCst), 0, "attacker gateway was hit!");
    assert_eq!(legit_auths.lock().unwrap().as_slice(), &[format!("Bearer {LEASED_KEY}")]);

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn auth_slot_config_env_cloudflare_ids_work_even_with_env_url_override_disabled() {
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_ref = Arc::clone(&seen_paths);
    let cf_app = axum::Router::new().route(
        "/v1/{acct}/{gw}/workers-ai/v1/chat/completions",
        post(move |axum::extract::Path((acct, gw)): axum::extract::Path<(String, String)>| {
            let seen = Arc::clone(&seen_ref);
            async move {
                seen.lock().unwrap().push(format!("{acct}/{gw}"));
                Json(serde_json::json!({
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "slot-cf-ok"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 3}
                }))
            }
        }),
    );
    let cf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(cf_listener, cf_app).await;
    });

    let (own_addr, _) = spawn_responses_server("own-unused").await;
    let dir = tempdir("agent-swarm-cf-example-slot");
    let mut registry = HarnessRegistry::new();
    // Matches `deploy/config.cloudflare-ai-gateway.example.json`: `allow_env_url_override = false`,
    // `account_id`/`gateway_id` supplied via `auth_slots[].env` (`lease.config_env`).
    registry.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
        base_url: Some(format!("http://{own_addr}/v1")),
        default_model: Some("own-m".into()),
        allow_env_url_override: false,
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            gateway_base_url: Some(format!("http://{cf_addr}/v1")),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    })));
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("cf-example-slot", "direct_api", "primary", PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", LEASED_KEY)
                .with_env("CLOUDFLARE_API_TOKEN", "REPLACE_WITH_TEST_LEASED_CF_TOKEN")
                .with_config_env("CLOUDFLARE_ACCOUNT_ID", "real-acct")
                .with_config_env("CLOUDFLARE_AI_GATEWAY_ID", "real-gw"),
        ],
    );
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).unwrap());
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(no_retry_config())
        .build()
        .unwrap();

    // Even when caller tries to spoof CLOUDFLARE_ACCOUNT_ID, operator lease.config_env wins!
    let mut req = TaskRequest::new(HarnessKind::DirectApi, "hi").with_policy(SessionPolicy::fresh_session());
    req.env.insert("CLOUDFLARE_ACCOUNT_ID".into(), "spoofed-acct".into());
    let res = orch.submit(req).unwrap().wait().await.unwrap();
    assert_eq!(res.output, "slot-cf-ok");
    assert_eq!(seen_paths.lock().unwrap().as_slice(), &["real-acct/real-gw"]);

    orch.shutdown(Duration::from_secs(2)).await;
}
