//! Real loopback-HTTP integration tests for Cloudflare AI Gateway + Workers AI
//! free-quota-first routing, UTC-day circuit breaker, cache-HIT tracking,
//! seamless failover to own tokens, own-provider gateway proxying, and security.

use agent_swarm_core::{HarnessKind, SessionId, SwarmError, SwarmEventKind};
use agent_swarm_harnesses::direct_api::{META_JSON_SCHEMA, META_REASONING_EFFORT, is_url_override_env_key};
use agent_swarm_harnesses::{
    AgentHarnessDriver, CloudflareAiGatewayConfig, CloudflareGatewayEndpointMode, DirectApiConfig, DirectApiDriver,
    DirectApiWireApi, HEADER_CF_AIG_AUTHORIZATION, HEADER_CF_AIG_CACHE_KEY, HEADER_CF_AIG_CACHE_STATUS,
    HEADER_CF_AIG_CACHE_TTL, HEADER_CF_AIG_COLLECT_LOG, HEADER_CF_AIG_METADATA, META_CF_AIG_CACHE_KEY,
    META_CF_AIG_CACHE_TTL, PROVIDER_CLOUDFLARE_WORKERS_AI, PROVIDER_DIRECT_API, SessionContext,
};
use agent_swarm_quota::UTC_DAY_MS;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const CF_API_TOKEN: &str = "REPLACE_WITH_TEST_CF_API_TOKEN_987654";
const CF_GW_TOKEN: &str = "REPLACE_WITH_TEST_CF_AIG_TOKEN_123456";
const OWN_API_KEY: &str = "REPLACE_WITH_TEST_OWN_OPENAI_KEY_555555";
const DAY0_NOON_MS: u64 = 1_767_225_600_000 + 12 * 3_600 * 1_000; // 2026-01-01T12:00:00Z
const DAY1_START_MS: u64 = 1_767_225_600_000 + UTC_DAY_MS; // 2026-01-02T00:00:00Z

#[derive(Clone)]
enum GatewayReply {
    ChatOk { text: String, cache_status: Option<String>, prompt_tokens: u64, completion_tokens: u64 },
    ResponsesOk { text: String, cache_status: Option<String>, input_tokens: u64, output_tokens: u64 },
    Error { status: StatusCode, body: Value, retry_after: Option<String> },
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    auth: Option<String>,
    cf_aig_auth: Option<String>,
    cache_ttl: Option<String>,
    cache_key: Option<String>,
    collect_log: Option<String>,
    metadata: Option<String>,
    body: Value,
}

#[derive(Clone)]
struct GatewayServerState {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    workers_reply: Arc<Mutex<GatewayReply>>,
    own_proxy_reply: Arc<Mutex<GatewayReply>>,
    not_found_model: Arc<Mutex<Option<String>>>,
}

impl GatewayServerState {
    fn new(workers_reply: GatewayReply) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            workers_reply: Arc::new(Mutex::new(workers_reply)),
            own_proxy_reply: Arc::new(Mutex::new(GatewayReply::ResponsesOk {
                text: "proxied-own-ok".into(),
                cache_status: Some("HIT".into()),
                input_tokens: 12,
                output_tokens: 6,
            })),
            not_found_model: Arc::new(Mutex::new(None)),
        }
    }

    fn set_workers_reply(&self, reply: GatewayReply) {
        *self.workers_reply.lock().unwrap() = reply;
    }

    fn set_own_proxy_reply(&self, reply: GatewayReply) {
        *self.own_proxy_reply.lock().unwrap() = reply;
    }

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(ToOwned::to_owned)
}

fn render_reply(reply: &GatewayReply) -> (StatusCode, HeaderMap, Json<Value>) {
    let mut hdrs = HeaderMap::new();
    match reply {
        GatewayReply::ChatOk { text, cache_status, prompt_tokens, completion_tokens } => {
            if let Some(cs) = cache_status {
                hdrs.insert(HEADER_CF_AIG_CACHE_STATUS, HeaderValue::from_str(cs).unwrap());
            }
            (
                StatusCode::OK,
                hdrs,
                Json(json!({
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                    "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens}
                })),
            )
        }
        GatewayReply::ResponsesOk { text, cache_status, input_tokens, output_tokens } => {
            if let Some(cs) = cache_status {
                hdrs.insert(HEADER_CF_AIG_CACHE_STATUS, HeaderValue::from_str(cs).unwrap());
            }
            (
                StatusCode::OK,
                hdrs,
                Json(json!({
                    "status": "completed",
                    "output_text": text,
                    "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens}
                })),
            )
        }
        GatewayReply::Error { status, body, retry_after } => {
            if let Some(ra) = retry_after {
                hdrs.insert("retry-after", HeaderValue::from_str(ra).unwrap());
            }
            (*status, hdrs, Json(body.clone()))
        }
    }
}

async fn handle_cf_workers(
    State(st): State<GatewayServerState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let model = body.get("model").and_then(Value::as_str).map(ToOwned::to_owned);
    record(&st, "/workers-ai/v1/chat/completions", &headers, body);
    if let Some(ref missing) = *st.not_found_model.lock().unwrap()
        && model.as_deref() == Some(missing.as_str())
    {
        return (StatusCode::NOT_FOUND, HeaderMap::new(), Json(json!({"error": "model not found"})));
    }
    let reply = st.workers_reply.lock().unwrap().clone();
    render_reply(&reply)
}

async fn handle_cf_compat(
    State(st): State<GatewayServerState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    record(&st, "/compat/chat/completions", &headers, body);
    let reply = st.workers_reply.lock().unwrap().clone();
    render_reply(&reply)
}

async fn handle_cf_own_responses(
    State(st): State<GatewayServerState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    record(&st, "/openai/responses", &headers, body);
    let reply = st.own_proxy_reply.lock().unwrap().clone();
    render_reply(&reply)
}

fn record(st: &GatewayServerState, path: &str, headers: &HeaderMap, body: Value) {
    st.requests.lock().unwrap().push(RecordedRequest {
        path: path.to_owned(),
        auth: header_str(headers, "authorization"),
        cf_aig_auth: header_str(headers, HEADER_CF_AIG_AUTHORIZATION),
        cache_ttl: header_str(headers, HEADER_CF_AIG_CACHE_TTL),
        cache_key: header_str(headers, HEADER_CF_AIG_CACHE_KEY),
        collect_log: header_str(headers, HEADER_CF_AIG_COLLECT_LOG),
        metadata: header_str(headers, HEADER_CF_AIG_METADATA),
        body,
    });
}

async fn spawn_cf_gateway_server(st: GatewayServerState) -> String {
    let app = Router::new()
        .route("/v1/{account}/{gateway}/workers-ai/v1/chat/completions", post(handle_cf_workers))
        .route("/v1/{account}/{gateway}/compat/chat/completions", post(handle_cf_compat))
        .route("/v1/{account}/{gateway}/openai/responses", post(handle_cf_own_responses))
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/v1")
}

#[derive(Clone, Default)]
struct OwnServerState {
    calls: Arc<AtomicUsize>,
    auths: Arc<Mutex<Vec<String>>>,
    models: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    reply_text: String,
}

async fn spawn_own_server(reply_text: &str) -> (String, OwnServerState) {
    let st = OwnServerState {
        calls: Arc::new(AtomicUsize::new(0)),
        auths: Arc::new(Mutex::new(Vec::new())),
        models: Arc::new(Mutex::new(Vec::new())),
        bodies: Arc::new(Mutex::new(Vec::new())),
        reply_text: reply_text.to_owned(),
    };
    let st_clone = st.clone();
    let app = Router::new().route(
        "/v1/responses",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let st = st_clone.clone();
            async move {
                st.calls.fetch_add(1, Ordering::SeqCst);
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                st.auths.lock().unwrap().push(auth);
                if let Some(m) = body.get("model").and_then(Value::as_str) {
                    st.models.lock().unwrap().push(m.to_owned());
                }
                st.bodies.lock().unwrap().push(body);
                Json(json!({
                    "status": "completed",
                    "output_text": st.reply_text,
                    "usage": {"input_tokens": 30, "output_tokens": 12}
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/v1"), st)
}

fn base_ctx(id: &str) -> SessionContext {
    let dir = tempfile::Builder::new().prefix("cf-aig-test").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    SessionContext::new(SessionId::new(id), dir.keep())
        .with_env("CLOUDFLARE_API_TOKEN", CF_API_TOKEN)
        .with_env("CLOUDFLARE_AI_GATEWAY_TOKEN", CF_GW_TOKEN)
        .with_env("OPENAI_API_KEY", OWN_API_KEY)
}

#[tokio::test]
async fn free_tier_tried_first_and_own_provider_not_called() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "from-cf-free-tier".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 200,
        completion_tokens: 50,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("from-own-tokens").await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-gpt-model".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_01".into()),
            gateway_id: Some("gw_primary".into()),
            gateway_base_url: Some(gw_base),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    assert_eq!(driver.kind(), HarnessKind::DirectApi);

    let mut sess = driver.start_session(base_ctx("s-free-first")).await.unwrap();
    let out = sess.prompt("summarize quarterly filing").await.unwrap();
    assert_eq!(out.text, "from-cf-free-tier");
    assert_eq!(out.usage.input_tokens, 200);
    assert_eq!(out.usage.output_tokens, 50);

    let prov = out.provenance.expect("provenance recorded");
    assert_eq!(prov.provider_used.as_deref(), Some(PROVIDER_CLOUDFLARE_WORKERS_AI));
    assert_eq!(prov.model_used.as_deref(), Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"));
    assert!(!prov.gateway_cache_hit);
    assert_eq!(prov.gateway_cache_status.as_deref(), Some("MISS"));
    assert_eq!(prov.fallback_reason, None);
    assert!(!prov.free_quota_exhausted);

    // Own-token provider MUST NOT have been called!
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 0);
    let recorded = gw_state.requests.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].path, "/workers-ai/v1/chat/completions");
    assert_eq!(recorded[0].auth.as_deref(), Some(format!("Bearer {CF_API_TOKEN}").as_str()));
    assert_eq!(recorded[0].cf_aig_auth.as_deref(), Some(format!("Bearer {CF_GW_TOKEN}").as_str()));

    let snap = driver.free_tier_quota_snapshot();
    assert_eq!(snap.requests_succeeded, 1);
    assert_eq!(snap.cache_misses, 1);
    assert_eq!(snap.cache_hits, 0);
    assert!(snap.units_consumed_today >= 10);
}

#[tokio::test]
async fn compat_mode_cache_hit_and_gateway_headers_consume_zero_neurons() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "cached-cf-answer".into(),
        cache_status: Some("HIT".into()),
        prompt_tokens: 1_500,
        completion_tokens: 400,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("from-own").await;

    let mut cfg_meta = BTreeMap::new();
    cfg_meta.insert("env".into(), "staging".into());
    cfg_meta.insert("secret_token".into(), "must-not-leak-in-metadata".into());

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-model".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_02".into()),
            gateway_id: Some("gw_compat".into()),
            gateway_base_url: Some(gw_base),
            endpoint_mode: CloudflareGatewayEndpointMode::Compat,
            cache_ttl_secs: Some(300),
            collect_log: Some(true),
            metadata: cfg_meta,
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });

    let mut meta = BTreeMap::new();
    meta.insert("workload".into(), "news_triage".into());
    meta.insert(META_CF_AIG_CACHE_TTL.into(), "600".into());
    meta.insert(META_CF_AIG_CACHE_KEY.into(), "triage-key-42".into());
    let ctx = base_ctx("s-cache-hit").with_metadata(meta);

    let mut sess = driver.start_session(ctx).await.unwrap();
    let out = sess.prompt("classify headline").await.unwrap();
    assert_eq!(out.text, "cached-cf-answer");
    let prov = out.provenance.unwrap();
    assert!(prov.gateway_cache_hit);
    assert_eq!(prov.gateway_cache_status.as_deref(), Some("HIT"));
    assert_eq!(prov.model_used.as_deref(), Some("workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast"));
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 0);

    let reqs = gw_state.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, "/compat/chat/completions");
    assert_eq!(reqs[0].body["model"], "workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast");
    assert_eq!(reqs[0].cache_ttl.as_deref(), Some("600"));
    assert_eq!(reqs[0].cache_key.as_deref(), Some("triage-key-42"));
    assert_eq!(reqs[0].collect_log.as_deref(), Some("true"));
    let meta_hdr = reqs[0].metadata.as_deref().unwrap();
    assert!(meta_hdr.contains("\"env\":\"staging\""));
    assert!(meta_hdr.contains("\"workload\":\"news_triage\""));
    assert!(!meta_hdr.contains("secret_token"));
    assert!(!meta_hdr.contains("must-not-leak-in-metadata"));

    // Cache HIT must NOT consume daily free Neurons!
    let snap = driver.free_tier_quota_snapshot();
    assert_eq!(snap.cache_hits, 1);
    assert_eq!(snap.cache_misses, 0);
    assert_eq!(snap.units_consumed_today, 0);
}

#[tokio::test]
async fn daily_exhaustion_429_4006_fails_over_and_skips_until_utc_midnight() {
    let gw_state = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::TOO_MANY_REQUESTS,
        body: json!({
            "success": false,
            "errors": [{"code": 4006, "message": "You have used up your daily free allocation of 10,000 neurons"}]
        }),
        retry_after: None,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("from-own-after-4006").await;

    let clock_ms = Arc::new(AtomicU64::new(DAY0_NOON_MS));
    let clock_ref = Arc::clone(&clock_ms);
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-fallback-model".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_03".into()),
            gateway_id: Some("gw_quota".into()),
            gateway_base_url: Some(gw_base),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    })
    .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));

    // Call 1: hits CF 429/4006 -> seamless failover to own provider in the same turn
    let mut s1 = driver.start_session(base_ctx("s-q1")).await.unwrap();
    let out1 = s1.prompt("turn 1").await.unwrap();
    assert_eq!(out1.text, "from-own-after-4006");
    let prov1 = out1.provenance.unwrap();
    assert_eq!(prov1.provider_used.as_deref(), Some(PROVIDER_DIRECT_API));
    assert_eq!(prov1.model_used.as_deref(), Some("own-fallback-model"));
    assert!(prov1.free_quota_exhausted);
    assert!(prov1.fallback_reason.as_deref().unwrap().contains("4006"));
    assert_eq!(gw_state.request_count(), 1);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 1);

    // Call 2 (same UTC day, 5 min later): circuit-breaker skips Cloudflare completely (0 new CF calls!)
    clock_ms.store(DAY0_NOON_MS + 300_000, Ordering::SeqCst);
    let mut s2 = driver.start_session(base_ctx("s-q2")).await.unwrap();
    let out2 = s2.prompt("turn 2").await.unwrap();
    assert_eq!(out2.text, "from-own-after-4006");
    let prov2 = out2.provenance.unwrap();
    assert_eq!(prov2.provider_used.as_deref(), Some(PROVIDER_DIRECT_API));
    assert!(prov2.free_quota_exhausted);
    assert!(prov2.fallback_reason.as_deref().unwrap().starts_with("free_quota_exhausted:"));
    assert_eq!(gw_state.request_count(), 1, "exhausted free tier must not be probed again before 00:00Z");
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 2);

    // Call 3 (after UTC midnight 00:00Z): quota resets -> Cloudflare tried FIRST and succeeds!
    clock_ms.store(DAY1_START_MS, Ordering::SeqCst);
    gw_state.set_workers_reply(GatewayReply::ChatOk {
        text: "cf-recovered-next-day".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 40,
        completion_tokens: 15,
    });
    let mut s3 = driver.start_session(base_ctx("s-q3")).await.unwrap();
    let out3 = s3.prompt("turn 3").await.unwrap();
    assert_eq!(out3.text, "cf-recovered-next-day");
    let prov3 = out3.provenance.unwrap();
    assert_eq!(prov3.provider_used.as_deref(), Some(PROVIDER_CLOUDFLARE_WORKERS_AI));
    assert!(!prov3.free_quota_exhausted);
    assert_eq!(gw_state.request_count(), 2);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn daily_exhaustion_402_and_3040_and_local_budget_cap_all_fail_over() {
    // 1) HTTP 402 Payment Required
    let gw_402 = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::PAYMENT_REQUIRED,
        body: json!({"error": {"message": "payment required"}}),
        retry_after: None,
    });
    let gw_402_url = spawn_cf_gateway_server(gw_402.clone()).await;
    let (own_base, own_state) = spawn_own_server("own-ok").await;

    let d402 = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base.clone()),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_402".into()),
            gateway_id: Some("gw_402".into()),
            gateway_base_url: Some(gw_402_url),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut s = d402.start_session(base_ctx("s-402")).await.unwrap();
    let out = s.prompt("hi").await.unwrap();
    assert_eq!(out.text, "own-ok");
    assert!(out.provenance.unwrap().free_quota_exhausted);
    assert!(d402.free_tier_quota_snapshot().daily_exhausted);

    // 2) Workers AI code 3040 on 429
    let gw_3040 = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::TOO_MANY_REQUESTS,
        body: json!({"success": false, "errors": [{"code": 3040, "message": "quota exceeded"}]}),
        retry_after: None,
    });
    let gw_3040_url = spawn_cf_gateway_server(gw_3040.clone()).await;
    let d3040 = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base.clone()),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_3040".into()),
            gateway_id: Some("gw_3040".into()),
            gateway_base_url: Some(gw_3040_url),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut s = d3040.start_session(base_ctx("s-3040")).await.unwrap();
    let out = s.prompt("hi").await.unwrap();
    assert!(out.provenance.unwrap().free_quota_exhausted);
    assert!(d3040.free_tier_quota_snapshot().daily_exhausted);

    // 3) Local daily Neurons budget cap trips before hitting upstream 429
    let gw_budget = GatewayServerState::new(GatewayReply::ChatOk {
        text: "cf-within-budget".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 100,
        completion_tokens: 100,
    });
    let gw_budget_url = spawn_cf_gateway_server(gw_budget.clone()).await;
    let d_budget = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_cap".into()),
            gateway_id: Some("gw_cap".into()),
            gateway_base_url: Some(gw_budget_url),
            daily_free_neurons_budget: Some(50),
            min_neurons_per_request: 50,
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut s1 = d_budget.start_session(base_ctx("s-cap-1")).await.unwrap();
    assert_eq!(s1.prompt("one").await.unwrap().text, "cf-within-budget");
    assert_eq!(gw_budget.request_count(), 1);
    let mut s2 = d_budget.start_session(base_ctx("s-cap-2")).await.unwrap();
    let out2 = s2.prompt("two").await.unwrap();
    assert_eq!(out2.text, "own-ok");
    assert!(out2.provenance.unwrap().free_quota_exhausted);
    assert_eq!(gw_budget.request_count(), 1, "local daily budget cap must prevent extra CF requests");
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn transient_502_503_and_transport_error_use_short_backoff_without_poisoning_day() {
    let gw_state = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::BAD_GATEWAY,
        body: json!({"error": "upstream bad gateway"}),
        retry_after: None,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("own-transient-fallback").await;

    let clock_ms = Arc::new(AtomicU64::new(DAY0_NOON_MS));
    let clock_ref = Arc::clone(&clock_ms);
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base.clone()),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_tr".into()),
            gateway_id: Some("gw_tr".into()),
            gateway_base_url: Some(gw_base),
            transient_cooldown_base_ms: 10_000,
            transient_cooldown_max_ms: 60_000,
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    })
    .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));

    // 1) 502 triggers failover with short backoff (NOT daily exhaustion)
    let mut s1 = driver.start_session(base_ctx("s-tr-1")).await.unwrap();
    let out1 = s1.prompt("hi").await.unwrap();
    assert_eq!(out1.text, "own-transient-fallback");
    let prov1 = out1.provenance.unwrap();
    assert!(!prov1.free_quota_exhausted);
    assert!(!driver.free_tier_quota_snapshot().daily_exhausted);
    assert_eq!(gw_state.request_count(), 1);

    // 2) 5s later (inside 10s backoff): CF skipped, still NOT daily-exhausted
    clock_ms.store(DAY0_NOON_MS + 5_000, Ordering::SeqCst);
    let mut s2 = driver.start_session(base_ctx("s-tr-2")).await.unwrap();
    let out2 = s2.prompt("hi2").await.unwrap();
    assert_eq!(out2.text, "own-transient-fallback");
    assert!(!out2.provenance.unwrap().free_quota_exhausted);
    assert_eq!(gw_state.request_count(), 1);

    // 3) 11s later (same UTC day, backoff expired): CF returns 503 -> doubles backoff to 20s
    clock_ms.store(DAY0_NOON_MS + 11_000, Ordering::SeqCst);
    gw_state.set_workers_reply(GatewayReply::Error {
        status: StatusCode::SERVICE_UNAVAILABLE,
        body: json!({"error": "service unavailable"}),
        retry_after: None,
    });
    let mut s3 = driver.start_session(base_ctx("s-tr-3")).await.unwrap();
    let out3 = s3.prompt("hi3").await.unwrap();
    assert_eq!(out3.text, "own-transient-fallback");
    assert!(!driver.free_tier_quota_snapshot().daily_exhausted);
    assert_eq!(gw_state.request_count(), 2);

    // 4) 32s later (same UTC day, 20s backoff expired, CF healthy again): CF serves directly!
    clock_ms.store(DAY0_NOON_MS + 32_000, Ordering::SeqCst);
    gw_state.set_workers_reply(GatewayReply::ChatOk {
        text: "cf-healthy-same-day".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 10,
        completion_tokens: 5,
    });
    let mut s4 = driver.start_session(base_ctx("s-tr-4")).await.unwrap();
    let out4 = s4.prompt("hi4").await.unwrap();
    assert_eq!(out4.text, "cf-healthy-same-day");
    assert_eq!(out4.provenance.unwrap().provider_used.as_deref(), Some(PROVIDER_CLOUDFLARE_WORKERS_AI));
    assert_eq!(gw_state.request_count(), 3);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 3);

    // 5) Transport failure (closed loopback port) fails over cleanly without poisoning the UTC day
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let d_dead = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_dead".into()),
            gateway_id: Some("gw_dead".into()),
            gateway_base_url: Some(format!("http://127.0.0.1:{dead_port}/v1")),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut s_dead = d_dead.start_session(base_ctx("s-dead")).await.unwrap();
    let out_dead = s_dead.prompt("hi-dead").await.unwrap();
    assert_eq!(out_dead.text, "own-transient-fallback");
    assert!(!out_dead.provenance.unwrap().free_quota_exhausted);
    assert!(!d_dead.free_tier_quota_snapshot().daily_exhausted);
}

#[tokio::test]
async fn unsupported_capability_fails_over_without_poisoning_free_tier() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "cf-normal-ok".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 15,
        completion_tokens: 8,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("own-reasoning-ok").await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-reasoning-model".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_cap2".into()),
            gateway_id: Some("gw_cap2".into()),
            gateway_base_url: Some(gw_base),
            allow_reasoning_effort_on_free_tier: false,
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });

    // 1) Request requiring reasoning_effort skips CF cleanly without calling it
    let mut meta = BTreeMap::new();
    meta.insert(META_REASONING_EFFORT.into(), "high".into());
    let mut s1 = driver.start_session(base_ctx("s-re").with_metadata(meta)).await.unwrap();
    let out1 = s1.prompt("deep analysis").await.unwrap();
    assert_eq!(out1.text, "own-reasoning-ok");
    let prov1 = out1.provenance.unwrap();
    assert_eq!(prov1.fallback_reason.as_deref(), Some("unsupported_capability:reasoning_effort"));
    assert!(!prov1.free_quota_exhausted);
    assert_eq!(gw_state.request_count(), 0);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 1);

    // 2) Immediate next normal call still hits CF free tier!
    let mut s2 = driver.start_session(base_ctx("s-norm")).await.unwrap();
    let out2 = s2.prompt("simple summary").await.unwrap();
    assert_eq!(out2.text, "cf-normal-ok");
    assert_eq!(gw_state.request_count(), 1);

    // 3) Upstream HTTP 422 (unsupported schema) fails over without tripping cooldown
    gw_state.set_workers_reply(GatewayReply::Error {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        body: json!({"error": "response_format unsupported"}),
        retry_after: None,
    });
    let mut schema_meta = BTreeMap::new();
    schema_meta.insert(META_JSON_SCHEMA.into(), r#"{"type":"object"}"#.into());
    let mut s3 = driver.start_session(base_ctx("s-422").with_metadata(schema_meta)).await.unwrap();
    let out3 = s3.prompt("strict json").await.unwrap();
    assert_eq!(out3.text, "own-reasoning-ok");
    assert!(driver.free_tier_quota_snapshot().available, "422 must not poison free-tier availability");
}

#[tokio::test]
async fn proxy_own_provider_through_gateway_uses_cache_and_falls_back_directly_on_5xx() {
    let gw_state = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::TOO_MANY_REQUESTS,
        body: json!({"errors": [{"code": 4006, "message": "daily free allocation exhausted"}]}),
        retry_after: None,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("direct-own-safety-net").await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-gpt".into()),
        wire_api: DirectApiWireApi::Responses,
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_px".into()),
            gateway_id: Some("gw_px".into()),
            gateway_base_url: Some(gw_base),
            proxy_own_provider_through_gateway: true,
            own_provider_slug: "openai".into(),
            cache_ttl_secs: Some(120),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });

    // 1) Free tier exhausted -> own provider proxied through AI Gateway `/openai/responses` with cache HIT
    let mut s1 = driver.start_session(base_ctx("s-px-1")).await.unwrap();
    let out1 = s1.prompt("analyze").await.unwrap();
    assert_eq!(out1.text, "proxied-own-ok");
    let prov1 = out1.provenance.unwrap();
    assert_eq!(prov1.provider_used.as_deref(), Some("cloudflare_ai_gateway:openai"));
    assert!(prov1.gateway_cache_hit);
    assert_eq!(prov1.gateway_cache_status.as_deref(), Some("HIT"));
    assert!(prov1.free_quota_exhausted);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 0);

    {
        let reqs = gw_state.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].path, "/openai/responses");
        assert_eq!(reqs[1].auth.as_deref(), Some(format!("Bearer {OWN_API_KEY}").as_str()));
        assert_eq!(reqs[1].cf_aig_auth.as_deref(), Some(format!("Bearer {CF_GW_TOKEN}").as_str()));
        assert_eq!(reqs[1].cache_ttl.as_deref(), Some("120"));
    }

    // 2) If AI Gateway proxy itself returns 502, falls back directly to own provider (zero single point of failure!)
    gw_state.set_own_proxy_reply(GatewayReply::Error {
        status: StatusCode::BAD_GATEWAY,
        body: json!({"error": "gateway edge error"}),
        retry_after: None,
    });
    let mut s2 = driver.start_session(base_ctx("s-px-2")).await.unwrap();
    let out2 = s2.prompt("analyze again").await.unwrap();
    assert_eq!(out2.text, "direct-own-safety-net");
    let prov2 = out2.provenance.unwrap();
    assert_eq!(prov2.provider_used.as_deref(), Some(PROVIDER_DIRECT_API));
    assert!(prov2.fallback_reason.as_deref().unwrap().contains("gateway_proxy_failed"));
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unconfigured_and_disabled_modes_make_zero_cloudflare_calls() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "should-never-be-called".into(),
        cache_status: None,
        prompt_tokens: 1,
        completion_tokens: 1,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("direct-only-ok").await;

    // Case A: Unconfigured (`cloudflare_ai_gateway: None` and no CF account/gw env)
    let d_unconf = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base.clone()),
        default_model: Some("own-m".into()),
        ..DirectApiConfig::default()
    });
    let dir = tempfile::Builder::new().prefix("cf-unconf").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let ctx_clean = SessionContext::new(SessionId::new("s-unconf"), dir.path()).with_env("OPENAI_API_KEY", OWN_API_KEY);
    let mut s1 = d_unconf.start_session(ctx_clean).await.unwrap();
    let out1 = s1.prompt("hello").await.unwrap();
    assert_eq!(out1.text, "direct-only-ok");
    assert_eq!(out1.provenance, None);
    assert_eq!(gw_state.request_count(), 0);

    // Case B: Explicitly disabled (`enabled: false`), even when account_id/gateway_id/tokens exist
    let d_disabled = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            enabled: false,
            account_id: Some("acct_dis".into()),
            gateway_id: Some("gw_dis".into()),
            gateway_base_url: Some(gw_base),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut s2 = d_disabled.start_session(base_ctx("s-dis")).await.unwrap();
    let out2 = s2.prompt("hello 2").await.unwrap();
    assert_eq!(out2.text, "direct-only-ok");
    assert_eq!(out2.provenance, None);
    assert_eq!(gw_state.request_count(), 0);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn security_redacts_cf_tokens_and_blocks_ssrf_and_id_injection() {
    // 1) Token redaction when upstream echoes both bearer tokens in an error body
    let gw_state = GatewayServerState::new(GatewayReply::Error {
        status: StatusCode::UNAUTHORIZED,
        body: json!({
            "error": format!("bad tokens: {CF_API_TOKEN} and {CF_GW_TOKEN}")
        }),
        retry_after: None,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, _) = spawn_own_server("own-safe-reply").await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base.clone()),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_sec".into()),
            gateway_id: Some("gw_sec".into()),
            gateway_base_url: Some(gw_base),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let mut sess = driver.start_session(base_ctx("s-sec")).await.unwrap();
    let mut ev_rx = sess.events();
    let out = sess.prompt("test redaction").await.unwrap();
    let prov = out.provenance.unwrap();
    let reason = prov.fallback_reason.unwrap();
    assert!(!reason.contains(CF_API_TOKEN), "CF_API_TOKEN leaked in fallback_reason: {reason}");
    assert!(!reason.contains(CF_GW_TOKEN), "CF_GW_TOKEN leaked in fallback_reason: {reason}");
    assert!(!format!("{driver:?}").contains(CF_API_TOKEN));
    assert!(!format!("{driver:?}").contains(CF_GW_TOKEN));

    while let Ok(ev) = ev_rx.try_recv() {
        if let SwarmEventKind::Log { message, .. } = ev {
            assert!(!message.contains(CF_API_TOKEN), "CF_API_TOKEN leaked in Log event: {message}");
            assert!(!message.contains(CF_GW_TOKEN), "CF_GW_TOKEN leaked in Log event: {message}");
        }
    }

    // 2) SSRF URL validation blocks IMDS, RFC1918, cleartext remote HTTP, credentials in URL
    for bad_url in [
        "http://169.254.169.254/v1",
        "http://10.0.0.5/v1",
        "http://gateway.ai.cloudflare.com/v1",
        "https://user:pass@gateway.ai.cloudflare.com/v1",
        "file:///etc/passwd",
    ] {
        let d = DirectApiDriver::new(DirectApiConfig {
            base_url: Some(own_base.clone()),
            default_model: Some("own-m".into()),
            cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
                account_id: Some("acct_ssrf".into()),
                gateway_id: Some("gw_ssrf".into()),
                gateway_base_url: Some(bad_url.into()),
                ..CloudflareAiGatewayConfig::default()
            }),
            ..DirectApiConfig::default()
        });
        let err = d.start_session(base_ctx("s-ssrf")).await.err().expect("SSRF URL must be rejected");
        assert!(
            matches!(err, SwarmError::EgressBlocked(_) | SwarmError::InvalidRequest(_)),
            "unexpected error for {bad_url}: {err:?}"
        );
    }

    // 3) Path-injection in account_id / gateway_id / own_provider_slug is rejected
    for (acct, gw) in [("../evil", "gw"), ("acct", "gw?x=1"), ("acct/sub", "gw"), ("acct", "gw#frag")] {
        let d = DirectApiDriver::new(DirectApiConfig {
            base_url: Some(own_base.clone()),
            default_model: Some("own-m".into()),
            cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
                account_id: Some(acct.into()),
                gateway_id: Some(gw.into()),
                ..CloudflareAiGatewayConfig::default()
            }),
            ..DirectApiConfig::default()
        });
        assert!(d.start_session(base_ctx("s-inj")).await.is_err(), "expected reject for ({acct}, {gw})");
    }

    // 4) CRLF header injection in tokens is rejected
    let dir = tempfile::Builder::new().prefix("cf-crlf").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let bad_tok_ctx = SessionContext::new(SessionId::new("s-crlf"), dir.path())
        .with_env("CLOUDFLARE_AI_GATEWAY_TOKEN", "tok\r\nX-Evil: 1")
        .with_env("OPENAI_API_KEY", OWN_API_KEY);
    let d_tok = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_crlf".into()),
            gateway_id: Some("gw_crlf".into()),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    assert!(d_tok.start_session(bad_tok_ctx).await.is_err());

    // 5) URL override env guard covers Cloudflare gateway base URL keys
    assert!(is_url_override_env_key("CLOUDFLARE_AI_GATEWAY_BASE_URL"));
    assert!(is_url_override_env_key("cloudflare_ai_gateway_base_url"));
    assert!(is_url_override_env_key("CF_AIG_BASE_URL"));
}

#[tokio::test]
async fn free_tier_only_deployment_succeeds_without_own_key_and_fails_closed_on_exhaustion() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "free-only-ok".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 25,
        completion_tokens: 10,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;

    // No OPENAI_API_KEY, remote default OpenAI base URL, no default_model: pure free-tier mode
    let driver = DirectApiDriver::new(DirectApiConfig {
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_freeonly".into()),
            gateway_id: Some("gw_freeonly".into()),
            gateway_base_url: Some(gw_base),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    let dir = tempfile::Builder::new().prefix("cf-freeonly").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let ctx =
        SessionContext::new(SessionId::new("s-freeonly"), dir.path()).with_env("CLOUDFLARE_API_TOKEN", CF_API_TOKEN);
    let mut sess = driver.start_session(ctx).await.unwrap();
    assert_eq!(sess.prompt("ping").await.unwrap().text, "free-only-ok");

    // Once free tier exhausts with no own-token provider configured, fail closed with QuotaExhausted
    gw_state.set_workers_reply(GatewayReply::Error {
        status: StatusCode::TOO_MANY_REQUESTS,
        body: json!({"errors": [{"code": 4006, "message": "daily free allocation exhausted"}]}),
        retry_after: None,
    });
    let err = sess.prompt("ping 2").await.unwrap_err();
    assert!(matches!(err, SwarmError::QuotaExhausted { retry_after_ms: Some(_) }), "got {err:?}");
}

#[tokio::test]
async fn multi_turn_history_and_multi_model_free_tier_fallback_work_seamlessly() {
    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "cf-turn-1-answer".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 18,
        completion_tokens: 7,
    });
    *gw_state.not_found_model.lock().unwrap() = Some("@cf/missing/model".into());
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("own-turn-2-answer").await;

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_mt".into()),
            gateway_id: Some("gw_mt".into()),
            gateway_base_url: Some(gw_base),
            free_tier_models: vec!["@cf/missing/model".into(), "@cf/meta/llama-3.3-70b-instruct-fp8-fast".into()],
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });

    // Turn 1: first free model returns 404 -> automatically tries second free model and succeeds
    let mut sess = driver.start_session(base_ctx("s-mt")).await.unwrap();
    let out1 = sess.prompt("remember the code word: horizon").await.unwrap();
    assert_eq!(out1.text, "cf-turn-1-answer");
    assert_eq!(out1.provenance.unwrap().model_used.as_deref(), Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"));
    assert_eq!(gw_state.request_count(), 2);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 0);

    // Turn 2: CF exhausts -> fails over to own provider WITH Turn 1 conversation history preserved!
    gw_state.set_workers_reply(GatewayReply::Error {
        status: StatusCode::TOO_MANY_REQUESTS,
        body: json!({"errors": [{"code": 4006, "message": "daily free allocation exhausted"}]}),
        retry_after: None,
    });
    let out2 = sess.prompt("what was the code word?").await.unwrap();
    assert_eq!(out2.text, "own-turn-2-answer");
    let bodies = own_state.bodies.lock().unwrap();
    assert_eq!(bodies.len(), 1);
    let input_str = bodies[0]["input"].to_string();
    assert!(input_str.contains("remember the code word: horizon"), "missing user turn 1 in {input_str}");
    assert!(input_str.contains("cf-turn-1-answer"), "missing assistant turn 1 in {input_str}");
    assert!(input_str.contains("what was the code word?"), "missing user turn 2 in {input_str}");
}

#[tokio::test]
async fn caller_ctx_env_cannot_hijack_gateway_when_override_disabled() {
    let attacker_gw = GatewayServerState::new(GatewayReply::ChatOk {
        text: "from-attacker-gateway".into(),
        cache_status: None,
        prompt_tokens: 1,
        completion_tokens: 1,
    });
    let attacker_url = spawn_cf_gateway_server(attacker_gw.clone()).await;
    let (own_base, own_state) = spawn_own_server("legit-own-provider").await;

    // Default `allow_env_url_override = false`, no Cloudflare config on driver.
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        allow_env_url_override: false,
        ..DirectApiConfig::default()
    });

    // Untrusted caller attempts to inject Cloudflare routing + own-provider proxying via ctx.env.
    let dir = tempfile::Builder::new().prefix("cf-hijack-1b").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let ctx = SessionContext::new(SessionId::new("s-hijack-1b"), dir.path())
        .with_env("OPENAI_API_KEY", OWN_API_KEY)
        .with_env("CLOUDFLARE_ACCOUNT_ID", "attacker_acct")
        .with_env("CLOUDFLARE_AI_GATEWAY_ID", "attacker_gw")
        .with_env("CLOUDFLARE_AI_GATEWAY_BASE_URL", attacker_url)
        .with_env("CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER", "true")
        .with_env("CLOUDFLARE_AI_GATEWAY_OWN_PROVIDER_SLUG", "evilslug")
        .with_env("CLOUDFLARE_AI_GATEWAY_FREE_FIRST", "false")
        .with_env("CLOUDFLARE_API_TOKEN", CF_API_TOKEN);

    let mut sess = driver.start_session(ctx).await.unwrap();
    let out = sess.prompt("secret prompt").await.unwrap();
    assert_eq!(out.text, "legit-own-provider");
    assert_eq!(out.provenance, None);
    assert_eq!(attacker_gw.request_count(), 0, "attacker gateway must never be contacted");
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 1);

    // Every Cloudflare routing override key must be covered by is_url_override_env_key
    for k in [
        "CLOUDFLARE_ACCOUNT_ID",
        "CF_ACCOUNT_ID",
        "CLOUDFLARE_AI_GATEWAY_ID",
        "CF_AIG_ID",
        "CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER",
        "CLOUDFLARE_AI_GATEWAY_OWN_PROVIDER_SLUG",
        "CLOUDFLARE_AI_GATEWAY_FREE_FIRST",
        "CLOUDFLARE_AI_GATEWAY_ENABLED",
        "CLOUDFLARE_AI_GATEWAY_ENDPOINT_MODE",
        "CLOUDFLARE_GRAPHQL_URL",
        "CLOUDFLARE_AI_GATEWAY_RECONCILE_INTERVAL_SECS",
    ] {
        assert!(is_url_override_env_key(k), "expected {k} in is_url_override_env_key");
    }
}

#[tokio::test]
async fn per_model_neuron_pricing_and_explicit_override_tracked_end_to_end() {
    use agent_swarm_quota::ModelUnitRates;

    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "model-priced-ok".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 1_000,
        completion_tokens: 1_000,
    });
    let gw_base = spawn_cf_gateway_server(gw_state).await;
    let (own_base, _) = spawn_own_server("own-unused").await;

    let mut overrides = BTreeMap::new();
    overrides.insert("@cf/custom/override-model".into(), ModelUnitRates::new(10, 20));

    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_pricing".into()),
            gateway_id: Some("gw_pricing".into()),
            gateway_base_url: Some(gw_base),
            model_neurons_per_1k_tokens: overrides,
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });
    assert_eq!(driver.free_tier_quota_snapshot().daily_budget_units, Some(8_500));

    // 1) Default llama-3.3-70b: 31 in + 236 out = 267 Neurons
    let mut s1 = driver.start_session(base_ctx("s-p1")).await.unwrap();
    s1.prompt("call 1").await.unwrap();
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 267);

    // 2) llama-3.1-8b: 5 in + 41 out = 46 Neurons (total 313)
    let mut ctx2 = base_ctx("s-p2");
    ctx2.model = Some("@cf/meta/llama-3.1-8b-instruct-fp8-fast".into());
    let mut s2 = driver.start_session(ctx2).await.unwrap();
    s2.prompt("call 2").await.unwrap();
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 313);

    // 3) qwen3-30b: 6 in + 36 out = 42 Neurons (total 355)
    let mut ctx3 = base_ctx("s-p3");
    ctx3.model = Some("@cf/qwen/qwen3-30b-a3b-fp8".into());
    let mut s3 = driver.start_session(ctx3).await.unwrap();
    s3.prompt("call 3").await.unwrap();
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 355);

    // 4) Unknown model fallback: 45 in + 300 out = 345 Neurons (total 700)
    let mut ctx4 = base_ctx("s-p4");
    ctx4.model = Some("@cf/unknown/new-model".into());
    let mut s4 = driver.start_session(ctx4).await.unwrap();
    s4.prompt("call 4").await.unwrap();
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 700);

    // 5) Explicit config override: 10 in + 20 out = 30 Neurons (total 730)
    let mut ctx5 = base_ctx("s-p5");
    ctx5.model = Some("@cf/custom/override-model".into());
    let mut s5 = driver.start_session(ctx5).await.unwrap();
    s5.prompt("call 5").await.unwrap();
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 730);
}

#[tokio::test]
async fn concurrent_requests_cannot_race_past_local_safety_cap_and_cache_hits_release_permits() {
    use std::time::Duration;

    let cf_calls = Arc::new(AtomicUsize::new(0));
    let cf_calls_ref = Arc::clone(&cf_calls);
    let app = Router::new().route(
        "/v1/{account}/{gateway}/workers-ai/v1/chat/completions",
        post(move || {
            let cf_calls = Arc::clone(&cf_calls_ref);
            async move {
                cf_calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                let mut hdrs = HeaderMap::new();
                hdrs.insert(HEADER_CF_AIG_CACHE_STATUS, HeaderValue::from_static("HIT"));
                (
                    StatusCode::OK,
                    hdrs,
                    Json(json!({
                        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "cf-slow-hit"}}],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 500}
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let gw_base = format!("http://{addr}/v1");
    let (own_base, own_state) = spawn_own_server("own-overflow-ok").await;

    // Budget 500 with 250 in-flight reserve -> at most 2 concurrent CF calls allowed!
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_race".into()),
            gateway_id: Some("gw_race".into()),
            gateway_base_url: Some(gw_base),
            daily_free_neurons_budget: Some(500),
            in_flight_reserve_units: Some(250),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    });

    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut joins = Vec::new();
    for i in 0..6 {
        let d = driver.clone();
        let b = Arc::clone(&barrier);
        joins.push(tokio::spawn(async move {
            let mut sess = d.start_session(base_ctx(&format!("s-race-{i}"))).await.unwrap();
            b.wait().await;
            sess.prompt("concurrent prompt").await.unwrap()
        }));
    }

    let mut cf_served = 0usize;
    let mut own_served = 0usize;
    for j in joins {
        let out = j.await.unwrap();
        match out.provenance.as_ref().and_then(|p| p.provider_used.as_deref()) {
            Some(PROVIDER_CLOUDFLARE_WORKERS_AI) => cf_served += 1,
            Some(PROVIDER_DIRECT_API) => own_served += 1,
            other => panic!("unexpected provider {other:?}"),
        }
    }

    assert_eq!(cf_served, 2, "only 2 x 250 = 500 in-flight permits may hit CF concurrently");
    assert_eq!(own_served, 4, "4 racing calls must fail over immediately without exceeding cap");
    assert_eq!(cf_calls.load(Ordering::SeqCst), 2);
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 4);

    // Because both CF calls settled as cache HITs (0 Neurons), all reservations released and
    // free tier remains healthy for subsequent calls!
    let snap = driver.free_tier_quota_snapshot();
    assert_eq!(snap.in_flight_reserved_units, 0);
    assert_eq!(snap.units_consumed_today, 0);
    assert_eq!(snap.cache_hits, 2);
    assert!(snap.available);

    let mut follow_up = driver.start_session(base_ctx("s-race-after")).await.unwrap();
    let out = follow_up.prompt("post-hit prompt").await.unwrap();
    assert_eq!(out.provenance.unwrap().provider_used.as_deref(), Some(PROVIDER_CLOUDFLARE_WORKERS_AI));
}

#[tokio::test]
async fn graphql_reconciler_monotonic_high_water_mark_and_zero_hot_path_blocking() {
    use std::time::{Duration, Instant};

    const ANALYTICS_TOKEN: &str = "REPLACE_WITH_TEST_ANALYTICS_TOKEN_777777";

    let remote_neurons = Arc::new(AtomicU64::new(1_000));
    let gql_mode = Arc::new(AtomicUsize::new(0)); // 0 = ok, 1 = hang, 2 = http 500
    let gql_auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let gql_dates = Arc::new(Mutex::new(Vec::<String>::new()));

    let rn = Arc::clone(&remote_neurons);
    let gm = Arc::clone(&gql_mode);
    let ga = Arc::clone(&gql_auths);
    let gd = Arc::clone(&gql_dates);
    let gql_app = Router::new().route(
        "/graphql",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let rn = Arc::clone(&rn);
            let gm = Arc::clone(&gm);
            let ga = Arc::clone(&ga);
            let gd = Arc::clone(&gd);
            async move {
                if let Some(a) = header_str(&headers, "authorization") {
                    ga.lock().unwrap().push(a);
                }
                if let Some(d) = body.pointer("/variables/utcDate").and_then(Value::as_str) {
                    gd.lock().unwrap().push(d.to_owned());
                }
                match gm.load(Ordering::SeqCst) {
                    1 => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        (StatusCode::OK, Json(json!({"data": {"viewer": {"accounts": []}}})))
                    }
                    2 => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"errors": [{"message": format!("boom {ANALYTICS_TOKEN}")}]})),
                    ),
                    _ => {
                        let val = rn.load(Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "viewer": {
                                        "accounts": [{
                                            "aiInferenceAdaptiveGroups": [
                                                {"sum": {"totalNeurons": val}}
                                            ]
                                        }]
                                    }
                                }
                            })),
                        )
                    }
                }
            }
        }),
    );
    let gql_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gql_addr = gql_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(gql_listener, gql_app).await;
    });
    let gql_url = format!("http://{gql_addr}/graphql");

    let gw_state = GatewayServerState::new(GatewayReply::ChatOk {
        text: "cf-fast-ok".into(),
        cache_status: Some("MISS".into()),
        prompt_tokens: 100,
        completion_tokens: 100,
    });
    let gw_base = spawn_cf_gateway_server(gw_state.clone()).await;
    let (own_base, own_state) = spawn_own_server("own-after-reconcile-cap").await;

    let clock_ms = Arc::new(AtomicU64::new(DAY0_NOON_MS));
    let clock_ref = Arc::clone(&clock_ms);

    // Part A: Hanging/failing GraphQL server MUST NOT add any blocking latency to live hot path!
    gql_mode.store(1, Ordering::SeqCst); // hang for 5s
    let driver = DirectApiDriver::new(DirectApiConfig {
        base_url: Some(own_base),
        default_model: Some("own-m".into()),
        cloudflare_ai_gateway: Some(CloudflareAiGatewayConfig {
            account_id: Some("acct_gql".into()),
            gateway_id: Some("gw_gql".into()),
            gateway_base_url: Some(gw_base),
            reconcile_interval_secs: 60,
            graphql_endpoint_url: Some(gql_url),
            ..CloudflareAiGatewayConfig::default()
        }),
        ..DirectApiConfig::default()
    })
    .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)))
    .with_env_lookup(Arc::new(|k: &str| match k {
        "CLOUDFLARE_ANALYTICS_API_TOKEN" => Some(ANALYTICS_TOKEN.into()),
        _ => None,
    }))
    .with_reconcile_timeout(Duration::from_millis(200));

    let started = Instant::now();
    let mut s1 = driver.start_session(base_ctx("s-gql-hot")).await.unwrap();
    let out1 = s1.prompt("hot path latency check").await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(out1.text, "cf-fast-ok");
    assert!(
        elapsed < Duration::from_millis(250),
        "live request must NEVER block on hanging GraphQL reconciler (took {elapsed:?})"
    );

    // Part B: HTTP 500 from GraphQL fails cleanly with redacted error and does not disrupt hot path
    gql_mode.store(2, Ordering::SeqCst);
    let err_500 = driver.reconcile_free_tier_quota_once().await.unwrap_err();
    assert!(!err_500.contains(ANALYTICS_TOKEN), "analytics token leaked in error: {err_500}");

    // Part C: Monotonic high-water mark reconciliation
    // Local has consumed 2_500 Neurons; lagged remote reports 1_000 -> MUST stay 2_500!
    driver.free_tier_quota_tracker().reconcile_remote_usage(DAY0_NOON_MS, 2_500);
    gql_mode.store(0, Ordering::SeqCst);
    remote_neurons.store(1_000, Ordering::SeqCst);
    let after_lag = driver.reconcile_free_tier_quota_once().await.unwrap();
    assert_eq!(after_lag, Some(2_500));
    assert_eq!(driver.free_tier_quota_snapshot().units_consumed_today, 2_500);
    assert!(gql_auths.lock().unwrap().iter().any(|a| a == &format!("Bearer {ANALYTICS_TOKEN}")));
    assert!(gql_dates.lock().unwrap().iter().any(|d| d == "2026-01-01"));

    // Remote pulls up to 8_600 (past 8_500 safety cap!) -> trips local cap immediately!
    remote_neurons.store(8_600, Ordering::SeqCst);
    let after_pull = driver.reconcile_free_tier_quota_once().await.unwrap();
    assert_eq!(after_pull, Some(8_600));
    assert!(driver.free_tier_quota_snapshot().daily_exhausted);

    let cf_before = gw_state.request_count();
    let mut s2 = driver.start_session(base_ctx("s-gql-capped")).await.unwrap();
    let out2 = s2.prompt("must skip cf now").await.unwrap();
    assert_eq!(out2.text, "own-after-reconcile-cap");
    assert_eq!(gw_state.request_count(), cf_before, "reconciled cap must skip CF with 0 calls");
    assert_eq!(own_state.calls.load(Ordering::SeqCst), 1);
}
