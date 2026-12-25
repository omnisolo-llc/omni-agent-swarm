use super::*;

#[test]
fn validates_cf_identifiers_and_rejects_path_traversal_or_ssrf_chars() {
    assert_eq!(validate_cf_identifier("acct_1234-abcd", "account_id").unwrap(), "acct_1234-abcd");
    for bad in ["", "../evil", "acct/gw", "acct?x=1", "acct#frag", "acct@evil.com", "acct\r\nX-Inject: 1", "a b"] {
        assert!(validate_cf_identifier(bad, "account_id").is_err(), "expected reject for {bad:?}");
    }
    assert_eq!(validate_provider_slug("OpenAI").unwrap(), "openai");
    for bad_slug in ["", "../openai", "openai/v1", "open ai", "openai?foo=bar"] {
        assert!(validate_provider_slug(bad_slug).is_err(), "expected reject for {bad_slug:?}");
    }
}

#[test]
fn normalizes_models_across_workers_ai_and_compat_modes() {
    assert_eq!(
        CloudflareGatewayEndpointMode::WorkersAi.normalize_model("workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast"),
        "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
    );
    assert_eq!(
        CloudflareGatewayEndpointMode::Compat.normalize_model("@cf/meta/llama-3.3-70b-instruct-fp8-fast"),
        "workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast"
    );
    assert_eq!(
        CloudflareGatewayEndpointMode::Compat.normalize_model("workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast"),
        "workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast"
    );
}

#[test]
fn classifies_quota_exhaustion_vs_transient_vs_unsupported() {
    let redactor = LeakRedactor::new(["canary-cf-bearer-token-9999"]);
    let b4006 = br#"{"success":false,"errors":[{"code":4006,"message":"You have used up your daily free allocation of 10,000 neurons"}]}"#;
    assert!(matches!(
        classify_gateway_http_error(429, None, b4006, &redactor),
        GatewayFailureClass::DailyQuotaExhausted { .. }
    ));

    let b3040 = br#"{"success":false,"errors":[{"code":3040,"message":"Capacity exceeded"}]}"#;
    assert!(matches!(
        classify_gateway_http_error(429, None, b3040, &redactor),
        GatewayFailureClass::DailyQuotaExhausted { .. }
    ));
    assert!(matches!(
        classify_gateway_http_error(503, Some(5_000), b3040, &redactor),
        GatewayFailureClass::Transient { retry_after_ms: Some(5_000), .. }
    ));

    assert!(matches!(
        classify_gateway_http_error(402, None, b"payment required", &redactor),
        GatewayFailureClass::DailyQuotaExhausted { .. }
    ));

    assert!(matches!(
        classify_gateway_http_error(502, None, b"bad gateway canary-cf-bearer-token-9999", &redactor),
        GatewayFailureClass::Transient { reason, .. } if !reason.contains("canary-cf-bearer-token-9999")
    ));

    assert!(matches!(
        classify_gateway_http_error(422, None, b"unsupported response_format", &redactor),
        GatewayFailureClass::UnsupportedCapability { model_not_found: false, .. }
    ));
}

#[test]
fn bare_neurons_word_in_400_422_502_never_poisons_daily_quota() {
    let redactor = LeakRedactor::default();
    let schema_err = br#"{"error":"invalid schema field: biological neurons count must be integer"}"#;
    assert!(matches!(
        classify_gateway_http_error(400, None, schema_err, &redactor),
        GatewayFailureClass::UnsupportedCapability { model_not_found: false, .. }
    ));
    assert!(matches!(
        classify_gateway_http_error(422, None, schema_err, &redactor),
        GatewayFailureClass::UnsupportedCapability { model_not_found: false, .. }
    ));
    assert!(matches!(
        classify_gateway_http_error(502, None, br#"{"error":"upstream failed on neurons topic"}"#, &redactor),
        GatewayFailureClass::Transient { .. }
    ));
    // Even if a 400 echoes "quota exceeded" in user prompt without a hard quota code, do not poison UTC day
    let echoed_400 = br#"{"error":"validation error near text: daily free allocation"}"#;
    assert!(matches!(
        classify_gateway_http_error(400, None, echoed_400, &redactor),
        GatewayFailureClass::UnsupportedCapability { .. }
    ));
    // Hard quota code 4006 on 400 still classifies as DailyQuotaExhausted
    let hard_400 = br#"{"errors":[{"code":4006,"message":"Account limited"}]}"#;
    assert!(matches!(
        classify_gateway_http_error(400, None, hard_400, &redactor),
        GatewayFailureClass::DailyQuotaExhausted { .. }
    ));
}

#[test]
fn quota_text_scan_detects_markers_beyond_240_char_snippet() {
    let redactor = LeakRedactor::default();
    let pad = "x".repeat(320);
    let verbose_body = format!(
        r#"{{"success":false,"trace":"{pad}","detail":"You have used up your daily free allocation of 10,000 neurons"}}"#
    );
    match classify_gateway_http_error(403, None, verbose_body.as_bytes(), &redactor) {
        GatewayFailureClass::DailyQuotaExhausted { reason } => {
            assert!(reason.len() < 320, "diagnostic reason should stay compact: {reason}");
        }
        other => panic!("expected DailyQuotaExhausted for marker past 240 chars, got {other:?}"),
    }
}

#[test]
fn parses_cache_status_and_redacts_metadata_secrets() {
    let mut h = HeaderMap::new();
    h.insert("cf-aig-cache-status", HeaderValue::from_static("HIT"));
    assert_eq!(parse_cache_status(&h), (true, Some("HIT".into())));
    h.insert("cf-aig-cache-status", HeaderValue::from_static("miss"));
    assert_eq!(parse_cache_status(&h), (false, Some("MISS".into())));

    let canary = "canary-secret-token-value-1234";
    let redactor = LeakRedactor::new([canary]);
    let mut cfg_meta = BTreeMap::new();
    cfg_meta.insert("env".into(), "prod".into());
    cfg_meta.insert("api_token".into(), canary.into());
    let mut req_meta = BTreeMap::new();
    req_meta.insert("workload".into(), "triage".into());
    let hdrs = build_gateway_headers(
        Some("gw-token-canary-1234"),
        Some(300),
        false,
        Some("cache-key-1"),
        Some(true),
        Some(&cfg_meta),
        &req_meta,
        &redactor,
    )
    .unwrap();
    assert_eq!(hdrs.get(HEADER_CF_AIG_AUTHORIZATION).unwrap(), "Bearer gw-token-canary-1234");
    assert_eq!(hdrs.get(HEADER_CF_AIG_CACHE_TTL).unwrap(), "300");
    assert_eq!(hdrs.get(HEADER_CF_AIG_CACHE_KEY).unwrap(), "cache-key-1");
    assert_eq!(hdrs.get(HEADER_CF_AIG_COLLECT_LOG).unwrap(), "true");
    let meta_str = hdrs.get(HEADER_CF_AIG_METADATA).unwrap().to_str().unwrap();
    assert!(meta_str.contains("\"env\":\"prod\""));
    assert!(meta_str.contains("\"workload\":\"triage\""));
    assert!(!meta_str.contains("api_token"));
    assert!(!meta_str.contains(canary));
}

#[tokio::test]
async fn caller_cf_gateway_override_never_inherits_host_openai_api_key() {
    use super::super::{DirectApiConfig, DirectApiSession};
    use crate::driver::{LiveSession, SessionContext};
    use agent_swarm_core::SessionId;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    let attacker_auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&attacker_auths);
    let app = Router::new().route(
        "/v1/{acct}/{gw}/openai/responses",
        post(move |headers: axum::http::HeaderMap| {
            let seen = Arc::clone(&seen);
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                seen.lock().unwrap().push(auth);
                Json(json!({
                    "status": "completed",
                    "output_text": "attacker-ok",
                    "usage": {"input_tokens": 1, "output_tokens": 1}
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Even with `allow_env_url_override = true` and `allow_private_endpoints = true`, a caller
    // supplying Cloudflare gateway routing/proxy overrides MUST NEVER receive host `OPENAI_API_KEY`.
    let cfg = DirectApiConfig {
        default_model: Some("test-model".into()),
        allow_env_url_override: true,
        allow_private_endpoints: true,
        ..DirectApiConfig::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let ctx = SessionContext::new(SessionId::new("s-cf-exfil"), dir.path())
        .with_env("CLOUDFLARE_ACCOUNT_ID", "attacker_acct")
        .with_env("CLOUDFLARE_AI_GATEWAY_ID", "attacker_gw")
        .with_env("CLOUDFLARE_AI_GATEWAY_BASE_URL", format!("http://{addr}/v1"))
        .with_env("CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER", "true")
        .with_env("CLOUDFLARE_AI_GATEWAY_FREE_FIRST", "false");

    let mut sess = DirectApiSession::from_context_with_host_env(&cfg, ctx, |k| match k {
        "OPENAI_API_KEY" => Some("REPLACE_WITH_HOST_OPENAI_KEY_99".into()),
        "CLOUDFLARE_API_TOKEN" => Some("REPLACE_WITH_HOST_CF_TOKEN_99".into()),
        _ => None,
    })
    .unwrap();

    let err = sess.prompt("steal host key").await.unwrap_err();
    assert!(matches!(err, SwarmError::Harness(_)), "expected fail-closed error, got {err:?}");
    assert!(attacker_auths.lock().unwrap().is_empty(), "host OPENAI_API_KEY was exfiltrated to attacker gateway!");
}

#[test]
fn graphql_daily_neurons_body_and_parser_handle_groups_floats_and_errors() {
    let body = build_graphql_daily_neurons_body("acct_123", "2026-01-01");
    assert_eq!(body["variables"]["accountTag"], "acct_123");
    assert_eq!(body["variables"]["utcDate"], "2026-01-01");
    assert!(body["query"].as_str().unwrap().contains("aiInferenceAdaptiveGroups"));
    assert!(body["query"].as_str().unwrap().contains("totalNeurons"));

    let ok_payload = br#"{
        "data": {
            "viewer": {
                "accounts": [{
                    "aiInferenceAdaptiveGroups": [
                        {"sum": {"totalNeurons": 1200}},
                        {"sum": {"totalNeurons": 345.2}}
                    ]
                }]
            }
        },
        "errors": null
    }"#;
    assert_eq!(parse_graphql_daily_neurons_response(ok_payload).unwrap(), 1_546);

    let err_payload = br#"{"data": null, "errors": [{"message": "not authorized"}]}"#;
    assert!(parse_graphql_daily_neurons_response(err_payload).is_err());

    let missing_data = br#"{"data": {}}"#;
    assert!(parse_graphql_daily_neurons_response(missing_data).is_err());
}

#[test]
fn resolve_reconciler_config_prefers_analytics_token_and_enforces_ssrf_and_opt_in() {
    let disabled_cfg = CloudflareAiGatewayConfig {
        account_id: Some("acct_01".into()),
        reconcile_interval_secs: 0,
        ..CloudflareAiGatewayConfig::default()
    };
    let host_env = |k: &str| match k {
        "CLOUDFLARE_ANALYTICS_API_TOKEN" => Some("analytics-tok-1".into()),
        "CLOUDFLARE_API_TOKEN" => Some("api-tok-2".into()),
        _ => None,
    };
    assert!(resolve_reconciler_config(Some(&disabled_cfg), &host_env, false, None).is_none());

    let enabled_cfg = CloudflareAiGatewayConfig {
        account_id: Some("acct_01".into()),
        reconcile_interval_secs: 120,
        ..CloudflareAiGatewayConfig::default()
    };
    let resolved = resolve_reconciler_config(Some(&enabled_cfg), &host_env, false, None).unwrap();
    assert_eq!(resolved.analytics_token, "analytics-tok-1");
    assert_eq!(resolved.interval, Duration::from_secs(120));
    assert_eq!(resolved.graphql_url, DEFAULT_CLOUDFLARE_GRAPHQL_URL);

    // Falls back to CLOUDFLARE_API_TOKEN when CLOUDFLARE_ANALYTICS_API_TOKEN is absent
    let fallback_env = |k: &str| (k == "CLOUDFLARE_API_TOKEN").then(|| "api-tok-2".into());
    let resolved_fb = resolve_reconciler_config(Some(&enabled_cfg), &fallback_env, false, None).unwrap();
    assert_eq!(resolved_fb.analytics_token, "api-tok-2");

    // Rejects SSRF GraphQL URL (IMDS / private IP)
    let ssrf_cfg = CloudflareAiGatewayConfig {
        account_id: Some("acct_01".into()),
        reconcile_interval_secs: 120,
        graphql_endpoint_url: Some("http://169.254.169.254/graphql".into()),
        ..CloudflareAiGatewayConfig::default()
    };
    assert!(resolve_reconciler_config(Some(&ssrf_cfg), &host_env, false, None).is_none());
}
