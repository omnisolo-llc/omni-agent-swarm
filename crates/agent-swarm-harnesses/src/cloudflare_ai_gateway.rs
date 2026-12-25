//! Cloudflare AI Gateway + Workers AI free-quota-first adapter for [`super::direct_api::DirectApiDriver`].
//!
//! Keeps all Cloudflare-specific endpoint conventions, headers (`cf-aig-*`),
//! and Workers AI quota/error classification isolated in one pluggable module
//! while delegating UTC-day quota & circuit-breaker state to the vendor-neutral
//! [`agent_swarm_quota::FreeTierQuotaTracker`].

use super::net::{
    ValidatingResolver, env_value, is_loopback_url, join_endpoint, sanitize_single_line, session_env_value,
    validate_upstream_url,
};
use agent_swarm_core::{Result, SwarmError};
use agent_swarm_quota::{
    DEFAULT_DAILY_FREE_BUDGET_UNITS, DEFAULT_MIN_UNITS_PER_REQUEST, DEFAULT_TRANSIENT_COOLDOWN_BASE_MS,
    DEFAULT_TRANSIENT_COOLDOWN_MAX_MS, DEFAULT_UNITS_PER_1K_INPUT_TOKENS, DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS,
    FreeTierQuotaConfig, FreeTierQuotaTracker, ModelUnitRates, format_utc_date, utc_day_index,
};
use agent_swarm_sandbox::{LeakRedactor, truncate_chars};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
#[path = "cloudflare_ai_gateway_tests.rs"]
mod tests;

/// Default Cloudflare AI Gateway base URL.
pub const DEFAULT_CLOUDFLARE_AI_GATEWAY_BASE_URL: &str = "https://gateway.ai.cloudflare.com/v1";
/// Default Cloudflare GraphQL Analytics API endpoint for optional async background reconciliation.
pub const DEFAULT_CLOUDFLARE_GRAPHQL_URL: &str = "https://api.cloudflare.com/client/v4/graphql";
/// Default HTTP timeout (seconds) for background GraphQL quota reconciliation requests.
pub const DEFAULT_RECONCILE_TIMEOUT_SECS: u64 = 5;
/// Default free-tier Workers AI chat model.
pub const DEFAULT_CLOUDFLARE_FREE_MODEL: &str = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
/// Default provider slug used when proxying own-token OpenAI-compatible calls through AI Gateway.
pub const DEFAULT_OWN_PROVIDER_SLUG: &str = "openai";

/// Provenance provider label when fulfilled by Cloudflare Workers AI free tier.
pub const PROVIDER_CLOUDFLARE_WORKERS_AI: &str = "cloudflare_workers_ai";
/// Provenance provider label when fulfilled directly by own-token `direct_api`.
pub const PROVIDER_DIRECT_API: &str = "direct_api";

/// Authenticated Gateway request header (`cf-aig-authorization: Bearer <token>`).
pub const HEADER_CF_AIG_AUTHORIZATION: &str = "cf-aig-authorization";
/// Gateway response cache TTL override header (seconds).
pub const HEADER_CF_AIG_CACHE_TTL: &str = "cf-aig-cache-ttl";
/// Gateway cache bypass header (`true`).
pub const HEADER_CF_AIG_SKIP_CACHE: &str = "cf-aig-skip-cache";
/// Gateway custom cache key header.
pub const HEADER_CF_AIG_CACHE_KEY: &str = "cf-aig-cache-key";
/// Gateway JSON metadata header (max 5 key/value entries).
pub const HEADER_CF_AIG_METADATA: &str = "cf-aig-metadata";
/// Gateway log collection toggle header (`true` | `false`).
pub const HEADER_CF_AIG_COLLECT_LOG: &str = "cf-aig-collect-log";
/// Gateway response header indicating cache status (`HIT` | `MISS`).
pub const HEADER_CF_AIG_CACHE_STATUS: &str = "cf-aig-cache-status";

/// Per-request metadata key overriding `cf-aig-cache-ttl` (seconds).
pub const META_CF_AIG_CACHE_TTL: &str = "cf_aig_cache_ttl";
/// Per-request metadata key overriding `cf-aig-skip-cache` (`true` | `false`).
pub const META_CF_AIG_SKIP_CACHE: &str = "cf_aig_skip_cache";
/// Per-request metadata key overriding `cf-aig-cache-key`.
pub const META_CF_AIG_CACHE_KEY: &str = "cf_aig_cache_key";
/// Per-request metadata key overriding `cf-aig-collect-log` (`true` | `false`).
pub const META_CF_AIG_COLLECT_LOG: &str = "cf_aig_collect_log";

pub(crate) const CF_GATEWAY_BASE_URL_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_BASE_URL", "CF_AIG_BASE_URL"];
const CF_ACCOUNT_ID_ENV_KEYS: &[&str] = &["CLOUDFLARE_ACCOUNT_ID", "CF_ACCOUNT_ID"];
const CF_GATEWAY_ID_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_ID", "CF_AIG_ID"];
const CF_API_TOKEN_ENV_KEYS: &[&str] = &["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"];
const CF_ANALYTICS_TOKEN_ENV_KEYS: &[&str] =
    &["CLOUDFLARE_ANALYTICS_API_TOKEN", "CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"];
const CF_GATEWAY_TOKEN_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_TOKEN", "CF_AIG_TOKEN"];
const CF_GRAPHQL_URL_ENV_KEYS: &[&str] = &["CLOUDFLARE_GRAPHQL_URL"];
const CF_RECONCILE_INTERVAL_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_RECONCILE_INTERVAL_SECS"];
const CF_ENABLED_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_ENABLED"];
const CF_MODELS_ENV_KEYS: &[&str] = &["CLOUDFLARE_WORKERS_AI_MODELS", "CLOUDFLARE_WORKERS_AI_MODEL"];
const CF_ENDPOINT_MODE_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_ENDPOINT_MODE"];
const CF_FREE_FIRST_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_FREE_FIRST"];
const CF_PROXY_OWN_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER"];
const CF_OWN_SLUG_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_OWN_PROVIDER_SLUG"];

/// All Cloudflare AI Gateway routing/endpoint/proxy environment keys that must
/// be stripped from untrusted caller `TaskRequest.env` before merging a leased
/// auth slot, and gated behind `allow_env_url_override` in `DirectApiDriver`.
pub(crate) const CF_ROUTING_OVERRIDE_ENV_KEYS: &[&str] = &[
    "CLOUDFLARE_AI_GATEWAY_BASE_URL",
    "CF_AIG_BASE_URL",
    "CLOUDFLARE_GRAPHQL_URL",
    "CLOUDFLARE_AI_GATEWAY_RECONCILE_INTERVAL_SECS",
    "CLOUDFLARE_ACCOUNT_ID",
    "CF_ACCOUNT_ID",
    "CLOUDFLARE_AI_GATEWAY_ID",
    "CF_AIG_ID",
    "CLOUDFLARE_AI_GATEWAY_ENABLED",
    "CLOUDFLARE_AI_GATEWAY_ENDPOINT_MODE",
    "CLOUDFLARE_AI_GATEWAY_FREE_FIRST",
    "CLOUDFLARE_AI_GATEWAY_PROXY_OWN_PROVIDER",
    "CLOUDFLARE_AI_GATEWAY_OWN_PROVIDER_SLUG",
    "CLOUDFLARE_WORKERS_AI_MODELS",
    "CLOUDFLARE_WORKERS_AI_MODEL",
];
const CF_DAILY_BUDGET_ENV_KEYS: &[&str] = &["CLOUDFLARE_WORKERS_AI_DAILY_NEURONS_BUDGET"];
const CF_CACHE_TTL_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_CACHE_TTL_SECS"];
const CF_SKIP_CACHE_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_SKIP_CACHE"];
const CF_COLLECT_LOG_ENV_KEYS: &[&str] = &["CLOUDFLARE_AI_GATEWAY_COLLECT_LOG"];

const MAX_CF_ID_LEN: usize = 128;
const MAX_SLUG_LEN: usize = 64;
const MAX_CACHE_KEY_LEN: usize = 256;
const MAX_CF_METADATA_ENTRIES: usize = 5;
const MAX_CF_METADATA_JSON_BYTES: usize = 1024;
const MAX_ERROR_SCAN_BYTES: usize = 64 * 1024;
const MAX_GRAPHQL_RESPONSE_BYTES: usize = 1024 * 1024;

/// Cloudflare GraphQL Analytics query fetching today's UTC Workers AI Neuron total.
pub const WORKERS_AI_DAILY_NEURONS_QUERY: &str = "query WorkersAiDailyNeurons($accountTag: String!, $utcDate: Date!) { viewer { accounts(filter: { accountTag: $accountTag }) { aiInferenceAdaptiveGroups(limit: 100, filter: { date_geq: $utcDate, date_leq: $utcDate }) { sum { totalNeurons } } } } }";

/// Cloudflare AI Gateway endpoint route format for free-tier Workers AI calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudflareGatewayEndpointMode {
    /// Workers AI OpenAI-compatible route:
    /// `{base}/{account_id}/{gateway_id}/workers-ai/v1/chat/completions`
    #[default]
    WorkersAi,
    /// Unified OpenAI-compatible route:
    /// `{base}/{account_id}/{gateway_id}/compat/chat/completions`
    /// (models are automatically prefixed with `workers-ai/` when needed).
    Compat,
}

impl CloudflareGatewayEndpointMode {
    fn parse_env(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "workers_ai" | "workers-ai" | "workersai" => Some(Self::WorkersAi),
            "compat" | "unified" => Some(Self::Compat),
            _ => None,
        }
    }

    /// Normalize a Workers AI model identifier for this endpoint mode.
    #[must_use]
    pub fn normalize_model(self, model: &str) -> String {
        let trimmed = model.trim();
        match self {
            Self::WorkersAi => trimmed.strip_prefix("workers-ai/").unwrap_or(trimmed).to_owned(),
            Self::Compat => {
                if trimmed.starts_with("workers-ai/") {
                    trimmed.to_owned()
                } else if trimmed.starts_with("@cf/") || trimmed.starts_with("@hf/") {
                    format!("workers-ai/{trimmed}")
                } else {
                    trimmed.to_owned()
                }
            }
        }
    }
}

/// Optional Cloudflare AI Gateway + Workers AI free-quota-first configuration.
///
/// Secrets (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_AI_GATEWAY_TOKEN`) are never
/// stored in this config struct; they are read at runtime from the daemon or
/// auth-slot environment and registered with the session [`LeakRedactor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareAiGatewayConfig {
    /// Master switch. Defaults to `true` when this struct is explicitly
    /// provided; set `false` (or `CLOUDFLARE_AI_GATEWAY_ENABLED=false`) to
    /// force-disable Cloudflare AI Gateway with zero network calls.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Cloudflare account identifier (falls back to `CLOUDFLARE_ACCOUNT_ID`).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Cloudflare AI Gateway identifier / slug (falls back to `CLOUDFLARE_AI_GATEWAY_ID`).
    #[serde(default)]
    pub gateway_id: Option<String>,
    /// Optional gateway base URL override (defaults to
    /// [`DEFAULT_CLOUDFLARE_AI_GATEWAY_BASE_URL`]; falls back to
    /// `CLOUDFLARE_AI_GATEWAY_BASE_URL`). Subject to full SSRF validation.
    #[serde(default)]
    pub gateway_base_url: Option<String>,
    /// Endpoint route mode (`workers_ai` or `compat`).
    #[serde(default)]
    pub endpoint_mode: CloudflareGatewayEndpointMode,
    /// Ordered Workers AI free-tier models tried before failing over to own
    /// tokens (defaults to `[@cf/meta/llama-3.3-70b-instruct-fp8-fast]`).
    #[serde(default)]
    pub free_tier_models: Vec<String>,
    /// Attempt Workers AI free tier FIRST when healthy (default `true`).
    #[serde(default = "default_true")]
    pub free_tier_first: bool,
    /// Optional mode to also proxy fallback own-token calls through Cloudflare
    /// AI Gateway (`/{own_provider_slug}/...`) for caching & observability.
    /// Automatically falls back directly to the own-provider URL if the
    /// gateway proxy suffers a 5xx/transport failure.
    #[serde(default)]
    pub proxy_own_provider_through_gateway: bool,
    /// Provider slug used when `proxy_own_provider_through_gateway = true`
    /// (default `"openai"`).
    #[serde(default = "default_own_provider_slug")]
    pub own_provider_slug: String,
    /// Allow attempting free-tier models when the caller sets `reasoning_effort`
    /// (default `false`: skips free tier cleanly when explicit reasoning effort
    /// is requested so own-token reasoning models serve it accurately).
    #[serde(default)]
    pub allow_reasoning_effort_on_free_tier: bool,
    /// Allow attempting free-tier models when the caller requests strict
    /// `json_schema` output (default `true`; falls back cleanly on 400/422).
    #[serde(default = "default_true")]
    pub allow_json_schema_on_free_tier: bool,
    /// Optional local daily free Neurons safety cap (`Some(8_500)` default = 85%
    /// of 10,000 daily free Neurons; set `Some(0)` or `None` to rely strictly on
    /// observed upstream exhaustion).
    #[serde(default = "default_daily_neurons_budget")]
    pub daily_free_neurons_budget: Option<u64>,
    /// Conservative unknown-model fallback Neurons per 1,000 input tokens (default `45`).
    #[serde(default = "default_neurons_per_1k_input")]
    pub estimated_neurons_per_1k_input_tokens: u64,
    /// Conservative unknown-model fallback Neurons per 1,000 output tokens (default `300`).
    #[serde(default = "default_neurons_per_1k_output")]
    pub estimated_neurons_per_1k_output_tokens: u64,
    /// Explicit per-model Neuron rate overrides (per 1,000 input/output tokens).
    /// Takes precedence over the built-in 1.15x Workers AI model pricing table.
    #[serde(default)]
    pub model_neurons_per_1k_tokens: BTreeMap<String, ModelUnitRates>,
    /// Whether to use the built-in per-model Workers AI Neuron pricing table
    /// with 1.15x safety factor when a model is not in `model_neurons_per_1k_tokens`
    /// (default `true`).
    #[serde(default = "default_true")]
    pub use_builtin_model_rates: bool,
    /// Minimum Neurons charged per non-cached free-tier request.
    #[serde(default = "default_min_neurons")]
    pub min_neurons_per_request: u64,
    /// Optional explicit per-call in-flight reservation floor before dispatch
    /// (defaults to `250`, capped to `daily_free_neurons_budget` when smaller).
    #[serde(default)]
    pub in_flight_reserve_units: Option<u64>,
    /// Optional asynchronous background Cloudflare GraphQL reconciliation
    /// interval in seconds (off the hot path; `0` disables background sync;
    /// recommended `60..=300` seconds when `CLOUDFLARE_ANALYTICS_API_TOKEN` or
    /// `CLOUDFLARE_API_TOKEN` with `Account Analytics: Read` is configured).
    #[serde(default)]
    pub reconcile_interval_secs: u64,
    /// Optional Cloudflare GraphQL Analytics API URL override (defaults to
    /// [`DEFAULT_CLOUDFLARE_GRAPHQL_URL`]; subject to full SSRF validation).
    #[serde(default)]
    pub graphql_endpoint_url: Option<String>,
    /// Initial backoff (ms) after a transient gateway/upstream error (`5xx`/timeout).
    #[serde(default = "default_transient_base")]
    pub transient_cooldown_base_ms: u64,
    /// Maximum backoff (ms) for repeated transient gateway/upstream errors.
    #[serde(default = "default_transient_max")]
    pub transient_cooldown_max_ms: u64,
    /// Optional `cf-aig-cache-ttl` header value (seconds).
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    /// When `true`, sends `cf-aig-skip-cache: true`.
    #[serde(default)]
    pub skip_cache: bool,
    /// Optional static `cf-aig-cache-key` header value.
    #[serde(default)]
    pub cache_key: Option<String>,
    /// Optional `cf-aig-collect-log` header value (`true` | `false`).
    #[serde(default)]
    pub collect_log: Option<bool>,
    /// Optional non-secret key/value metadata sent via `cf-aig-metadata` (max 5 entries).
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

fn default_own_provider_slug() -> String {
    DEFAULT_OWN_PROVIDER_SLUG.to_owned()
}

fn default_daily_neurons_budget() -> Option<u64> {
    Some(DEFAULT_DAILY_FREE_BUDGET_UNITS)
}

fn default_neurons_per_1k_input() -> u64 {
    DEFAULT_UNITS_PER_1K_INPUT_TOKENS
}

fn default_neurons_per_1k_output() -> u64 {
    DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS
}

fn default_min_neurons() -> u64 {
    DEFAULT_MIN_UNITS_PER_REQUEST
}

fn default_transient_base() -> u64 {
    DEFAULT_TRANSIENT_COOLDOWN_BASE_MS
}

fn default_transient_max() -> u64 {
    DEFAULT_TRANSIENT_COOLDOWN_MAX_MS
}

impl Default for CloudflareAiGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            account_id: None,
            gateway_id: None,
            gateway_base_url: None,
            endpoint_mode: CloudflareGatewayEndpointMode::WorkersAi,
            free_tier_models: Vec::new(),
            free_tier_first: true,
            proxy_own_provider_through_gateway: false,
            own_provider_slug: DEFAULT_OWN_PROVIDER_SLUG.to_owned(),
            allow_reasoning_effort_on_free_tier: false,
            allow_json_schema_on_free_tier: true,
            daily_free_neurons_budget: Some(DEFAULT_DAILY_FREE_BUDGET_UNITS),
            estimated_neurons_per_1k_input_tokens: DEFAULT_UNITS_PER_1K_INPUT_TOKENS,
            estimated_neurons_per_1k_output_tokens: DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS,
            model_neurons_per_1k_tokens: BTreeMap::new(),
            use_builtin_model_rates: true,
            min_neurons_per_request: DEFAULT_MIN_UNITS_PER_REQUEST,
            in_flight_reserve_units: None,
            reconcile_interval_secs: 0,
            graphql_endpoint_url: None,
            transient_cooldown_base_ms: DEFAULT_TRANSIENT_COOLDOWN_BASE_MS,
            transient_cooldown_max_ms: DEFAULT_TRANSIENT_COOLDOWN_MAX_MS,
            cache_ttl_secs: None,
            skip_cache: false,
            cache_key: None,
            collect_log: None,
            metadata: BTreeMap::new(),
        }
    }
}

impl CloudflareAiGatewayConfig {
    /// Convert budget/backoff settings into the vendor-neutral [`FreeTierQuotaConfig`].
    #[must_use]
    pub fn quota_config(&self) -> FreeTierQuotaConfig {
        FreeTierQuotaConfig {
            daily_budget_units: self.daily_free_neurons_budget,
            units_per_1k_input_tokens: self.estimated_neurons_per_1k_input_tokens,
            units_per_1k_output_tokens: self.estimated_neurons_per_1k_output_tokens,
            model_unit_rates: self.model_neurons_per_1k_tokens.clone(),
            use_builtin_model_rates: self.use_builtin_model_rates,
            min_units_per_request: self.min_neurons_per_request,
            in_flight_reserve_units: self.in_flight_reserve_units,
            transient_cooldown_base_ms: self.transient_cooldown_base_ms,
            transient_cooldown_max_ms: self.transient_cooldown_max_ms,
        }
    }
}

/// Resolved, SSRF-validated Cloudflare AI Gateway routing endpoints & credentials
/// for a single [`super::direct_api::DirectApiSession`].
#[derive(Clone)]
pub(crate) struct ResolvedCloudflareGateway {
    pub(crate) free_tier_chat_url: String,
    pub(crate) endpoint_mode: CloudflareGatewayEndpointMode,
    pub(crate) free_tier_models: Vec<String>,
    pub(crate) free_tier_first: bool,
    pub(crate) api_token: Option<String>,
    pub(crate) gateway_token: Option<String>,
    pub(crate) proxy_own_provider: Option<ResolvedOwnGatewayProxy>,
    pub(crate) allow_reasoning_effort_on_free_tier: bool,
    pub(crate) allow_json_schema_on_free_tier: bool,
    pub(crate) gateway_headers: HeaderMap,
    pub(crate) allow_loopback: bool,
}

#[derive(Clone)]
pub(crate) struct ResolvedOwnGatewayProxy {
    pub(crate) slug: String,
    pub(crate) responses_url: String,
    pub(crate) chat_url: String,
}

impl std::fmt::Debug for ResolvedCloudflareGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCloudflareGateway")
            .field("free_tier_chat_url", &self.free_tier_chat_url)
            .field("endpoint_mode", &self.endpoint_mode)
            .field("free_tier_models", &self.free_tier_models)
            .field("free_tier_first", &self.free_tier_first)
            .field("has_api_token", &self.api_token.is_some())
            .field("has_gateway_token", &self.gateway_token.is_some())
            .field("proxy_own_provider", &self.proxy_own_provider.as_ref().map(|p| p.slug.as_str()))
            .finish()
    }
}

/// Classification of a Cloudflare AI Gateway / Workers AI error response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayFailureClass {
    /// Daily free-tier allocation exhausted (HTTP 402/429, error codes 4006/3036/3040,
    /// or Neurons/quota exhaustion payload). Circuit-breaks until `00:00Z`.
    DailyQuotaExhausted {
        /// Redacted diagnostic reason.
        reason: String,
    },
    /// Transient gateway/upstream failure (`5xx`, Cloudflare `52x`, timeout,
    /// or network error). Uses short exponential backoff only.
    Transient {
        /// Optional server `Retry-After` hint in milliseconds.
        retry_after_ms: Option<u64>,
        /// Redacted diagnostic reason.
        reason: String,
    },
    /// Request or model capability unsupported by the free-tier route (`400`/`404`/`405`/`422`/`501`).
    /// Fails over cleanly without poisoning the free tier.
    UnsupportedCapability {
        /// Whether this error indicates the specific free model was not found (`404`).
        model_not_found: bool,
        /// Redacted diagnostic reason.
        reason: String,
    },
    /// Authentication or gateway configuration failure (`401`/`403` without quota markers).
    AuthOrConfig {
        /// Redacted diagnostic reason.
        reason: String,
    },
}

/// Extract Cloudflare AI Gateway tokens from session/host env so they can be
/// registered in [`LeakRedactor`] BEFORE any validation error is returned.
pub(crate) fn collect_cf_secret_env<F>(
    session_env: &BTreeMap<String, String>,
    host_env: &F,
    from_ctx_url: bool,
) -> BTreeMap<String, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut secrets = BTreeMap::new();
    let api_token = if from_ctx_url {
        session_env_value(session_env, CF_API_TOKEN_ENV_KEYS)
    } else {
        env_value(session_env, host_env, CF_API_TOKEN_ENV_KEYS)
    };
    if let Some(tok) = api_token {
        secrets.insert("CLOUDFLARE_API_TOKEN".into(), tok.trim().to_owned());
    }
    let gw_token = if from_ctx_url {
        session_env_value(session_env, CF_GATEWAY_TOKEN_ENV_KEYS)
    } else {
        env_value(session_env, host_env, CF_GATEWAY_TOKEN_ENV_KEYS)
    };
    if let Some(tok) = gw_token {
        secrets.insert("CLOUDFLARE_AI_GATEWAY_TOKEN".into(), tok.trim().to_owned());
    }
    if !from_ctx_url && let Some(tok) = host_env("CLOUDFLARE_ANALYTICS_API_TOKEN").filter(|v| !v.trim().is_empty()) {
        secrets.insert("CLOUDFLARE_ANALYTICS_API_TOKEN".into(), tok.trim().to_owned());
    }
    secrets
}

/// Resolve a Cloudflare routing/proxy env key with strict operator isolation:
/// 1. Operator-trusted `trusted_session_keys` (populated exclusively from `AuthSlot.config_env`).
/// 2. Untrusted caller `session_env` ONLY when `allow_env_url_override = true` (returns `from_caller = true`).
/// 3. Host daemon environment (`host_env`).
fn resolve_cf_env_with_trust<F: Fn(&str) -> Option<String>>(
    session_env: &BTreeMap<String, String>,
    trusted_session_keys: &BTreeSet<String>,
    host_env: &F,
    keys: &[&str],
    allow_env_url_override: bool,
) -> Option<(String, bool)> {
    for key in keys {
        if trusted_session_keys.contains(*key)
            && let Some(val) = session_env.get(*key).filter(|v| !v.trim().is_empty())
        {
            return Some((val.clone(), false));
        }
    }
    if allow_env_url_override {
        for key in keys {
            if let Some(val) = session_env.get(*key).filter(|v| !v.trim().is_empty()) {
                return Some((val.clone(), true));
            }
        }
    }
    keys.iter().find_map(|k| host_env(k).filter(|v| !v.trim().is_empty())).map(|v| (v, false))
}

/// Return `true` if `allow_env_url_override` is enabled and untrusted caller
/// `session_env` supplied ANY Cloudflare routing/endpoint/proxy override key.
///
/// When `true`, neither host `OPENAI_API_KEY` nor host Cloudflare tokens may
/// ever be inherited by the session.
pub(crate) fn caller_supplied_cf_routing(
    session_env: &BTreeMap<String, String>,
    trusted_session_keys: &BTreeSet<String>,
    allow_env_url_override: bool,
) -> bool {
    if !allow_env_url_override {
        return false;
    }
    CF_ROUTING_OVERRIDE_ENV_KEYS
        .iter()
        .any(|key| !trusted_session_keys.contains(*key) && session_env.get(*key).is_some_and(|v| !v.trim().is_empty()))
}

/// Resolve an optional [`CloudflareAiGatewayConfig`] + environment into a
/// validated [`ResolvedCloudflareGateway`].
///
/// Returns `Ok(None)` cleanly (zero network calls) when Cloudflare AI Gateway
/// is explicitly disabled or unconfigured.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_cloudflare_gateway<F>(
    cfg: Option<&CloudflareAiGatewayConfig>,
    session_env: &BTreeMap<String, String>,
    trusted_session_keys: &BTreeSet<String>,
    host_env: &F,
    request_metadata: &BTreeMap<String, String>,
    allow_private_endpoints: bool,
    allow_unauthenticated: bool,
    allow_env_url_override: bool,
    redactor: &LeakRedactor,
) -> Result<Option<ResolvedCloudflareGateway>>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(c) = cfg
        && !c.enabled
    {
        return Ok(None);
    }
    let enabled_env = resolve_cf_env_with_trust(
        session_env,
        trusted_session_keys,
        host_env,
        CF_ENABLED_ENV_KEYS,
        allow_env_url_override,
    );
    if let Some((raw_enabled, _)) = enabled_env
        && parse_bool_str(&raw_enabled) == Some(false)
    {
        return Ok(None);
    }

    let mut routing_from_caller = caller_supplied_cf_routing(session_env, trusted_session_keys, allow_env_url_override);

    let (account_raw, account_from_caller) =
        match cfg.and_then(|c| c.account_id.as_deref()).filter(|s| !s.trim().is_empty()) {
            Some(v) => (Some(v.to_owned()), false),
            None => match resolve_cf_env_with_trust(
                session_env,
                trusted_session_keys,
                host_env,
                CF_ACCOUNT_ID_ENV_KEYS,
                allow_env_url_override,
            ) {
                Some((v, from_caller)) => (Some(v), from_caller),
                None => (None, false),
            },
        };
    let (gateway_raw, gateway_from_caller) =
        match cfg.and_then(|c| c.gateway_id.as_deref()).filter(|s| !s.trim().is_empty()) {
            Some(v) => (Some(v.to_owned()), false),
            None => match resolve_cf_env_with_trust(
                session_env,
                trusted_session_keys,
                host_env,
                CF_GATEWAY_ID_ENV_KEYS,
                allow_env_url_override,
            ) {
                Some((v, from_caller)) => (Some(v), from_caller),
                None => (None, false),
            },
        };
    routing_from_caller |= account_from_caller || gateway_from_caller;

    // Graceful opt-out when neither explicit config nor both env identifiers are present.
    if cfg.is_none() && (account_raw.is_none() || gateway_raw.is_none()) {
        return Ok(None);
    }

    let account_id_raw = account_raw.ok_or_else(|| {
        SwarmError::InvalidRequest("cloudflare_ai_gateway requires account_id (or CLOUDFLARE_ACCOUNT_ID)".into())
    })?;
    let gateway_id_raw = gateway_raw.ok_or_else(|| {
        SwarmError::InvalidRequest("cloudflare_ai_gateway requires gateway_id (or CLOUDFLARE_AI_GATEWAY_ID)".into())
    })?;
    let account_id = validate_cf_identifier(&account_id_raw, "account_id")?;
    let gateway_id = validate_cf_identifier(&gateway_id_raw, "gateway_id")?;

    let (base_raw, base_from_ctx) =
        match cfg.and_then(|c| c.gateway_base_url.as_deref()).filter(|s| !s.trim().is_empty()) {
            Some(v) => (v.to_owned(), false),
            None => resolve_cf_env_with_trust(
                session_env,
                trusted_session_keys,
                host_env,
                CF_GATEWAY_BASE_URL_ENV_KEYS,
                allow_env_url_override,
            )
            .unwrap_or_else(|| (DEFAULT_CLOUDFLARE_AI_GATEWAY_BASE_URL.to_owned(), false)),
        };
    routing_from_caller |= base_from_ctx;

    let allow_loopback = !base_from_ctx || allow_private_endpoints;
    let validated_base = validate_upstream_url(&base_raw, allow_private_endpoints, allow_loopback)?;

    // Session-supplied gateway URL or routing override never inherits host process tokens.
    let api_token_raw = if routing_from_caller {
        session_env_value(session_env, CF_API_TOKEN_ENV_KEYS)
    } else {
        env_value(session_env, host_env, CF_API_TOKEN_ENV_KEYS)
    };
    let gateway_token_raw = if routing_from_caller {
        session_env_value(session_env, CF_GATEWAY_TOKEN_ENV_KEYS)
    } else {
        env_value(session_env, host_env, CF_GATEWAY_TOKEN_ENV_KEYS)
    };

    let api_token = api_token_raw.map(|raw| sanitize_single_line(&raw, "cloudflare_api_token")).transpose()?;
    let gateway_token =
        gateway_token_raw.map(|raw| sanitize_single_line(&raw, "cloudflare_ai_gateway_token")).transpose()?;

    if let Some(ref tok) = api_token
        && HeaderValue::from_str(&format!("Bearer {tok}")).is_err()
    {
        return Err(SwarmError::InvalidRequest("cloudflare_api_token contains invalid HTTP header characters".into()));
    }
    if let Some(ref tok) = gateway_token
        && HeaderValue::from_str(&format!("Bearer {tok}")).is_err()
    {
        return Err(SwarmError::InvalidRequest(
            "cloudflare_ai_gateway_token contains invalid HTTP header characters".into(),
        ));
    }

    let is_loopback = is_loopback_url(&validated_base);
    if api_token.is_none() && gateway_token.is_none() && !is_loopback && !allow_unauthenticated {
        if cfg.is_none() {
            // Env-only auto-discovery with no credentials stays safely opted out (zero calls).
            return Ok(None);
        }
        return Err(SwarmError::Harness(
            "cloudflare_ai_gateway requires CLOUDFLARE_API_TOKEN or CLOUDFLARE_AI_GATEWAY_TOKEN for remote endpoints"
                .into(),
        ));
    }

    let endpoint_mode = resolve_cf_env_with_trust(
        session_env,
        trusted_session_keys,
        host_env,
        CF_ENDPOINT_MODE_ENV_KEYS,
        allow_env_url_override,
    )
    .and_then(|(v, _)| CloudflareGatewayEndpointMode::parse_env(&v))
    .unwrap_or_else(|| cfg.map_or(CloudflareGatewayEndpointMode::WorkersAi, |c| c.endpoint_mode));

    let gateway_prefix = join_endpoint(&validated_base, &format!("{account_id}/{gateway_id}"));
    let free_tier_path = match endpoint_mode {
        CloudflareGatewayEndpointMode::WorkersAi => "workers-ai/v1/chat/completions",
        CloudflareGatewayEndpointMode::Compat => "compat/chat/completions",
    };
    let free_tier_chat_url = validate_upstream_url(
        &join_endpoint(&gateway_prefix, free_tier_path),
        allow_private_endpoints,
        allow_loopback,
    )?;

    let mut free_tier_models = Vec::new();
    if let Some(c) = cfg {
        for m in &c.free_tier_models {
            let clean = sanitize_single_line(m, "free_tier_model")?;
            if !clean.is_empty() && !free_tier_models.contains(&clean) {
                free_tier_models.push(clean);
            }
        }
    }
    if free_tier_models.is_empty()
        && let Some((raw_models, _)) = resolve_cf_env_with_trust(
            session_env,
            trusted_session_keys,
            host_env,
            CF_MODELS_ENV_KEYS,
            allow_env_url_override,
        )
    {
        for part in raw_models.split([',', ';']) {
            let clean = sanitize_single_line(part, "free_tier_model")?;
            if !clean.is_empty() && !free_tier_models.contains(&clean) {
                free_tier_models.push(clean);
            }
        }
    }
    if free_tier_models.is_empty() {
        free_tier_models.push(DEFAULT_CLOUDFLARE_FREE_MODEL.to_owned());
    }

    let free_tier_first = match cfg {
        Some(c) if !allow_env_url_override => c.free_tier_first,
        _ => resolve_cf_env_with_trust(
            session_env,
            trusted_session_keys,
            host_env,
            CF_FREE_FIRST_ENV_KEYS,
            allow_env_url_override,
        )
        .and_then(|(v, _)| parse_bool_str(&v))
        .unwrap_or_else(|| cfg.is_none_or(|c| c.free_tier_first)),
    };

    let proxy_own = match cfg {
        Some(c) if !allow_env_url_override => c.proxy_own_provider_through_gateway,
        _ => resolve_cf_env_with_trust(
            session_env,
            trusted_session_keys,
            host_env,
            CF_PROXY_OWN_ENV_KEYS,
            allow_env_url_override,
        )
        .and_then(|(v, _)| parse_bool_str(&v))
        .unwrap_or_else(|| cfg.is_some_and(|c| c.proxy_own_provider_through_gateway)),
    };

    let proxy_own_provider = if proxy_own {
        let slug_raw = match cfg {
            Some(c) if !allow_env_url_override => c.own_provider_slug.clone(),
            _ => resolve_cf_env_with_trust(
                session_env,
                trusted_session_keys,
                host_env,
                CF_OWN_SLUG_ENV_KEYS,
                allow_env_url_override,
            )
            .map(|(v, _)| v)
            .unwrap_or_else(|| cfg.map_or_else(default_own_provider_slug, |c| c.own_provider_slug.clone())),
        };
        let slug = validate_provider_slug(&slug_raw)?;
        let own_base = join_endpoint(&gateway_prefix, &slug);
        let responses_url =
            validate_upstream_url(&join_endpoint(&own_base, "responses"), allow_private_endpoints, allow_loopback)?;
        let chat_url = validate_upstream_url(
            &join_endpoint(&own_base, "chat/completions"),
            allow_private_endpoints,
            allow_loopback,
        )?;
        Some(ResolvedOwnGatewayProxy { slug, responses_url, chat_url })
    } else {
        None
    };

    let cache_ttl_secs = request_metadata
        .get(META_CF_AIG_CACHE_TTL)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| env_value(session_env, host_env, CF_CACHE_TTL_ENV_KEYS).and_then(|s| s.trim().parse::<u64>().ok()))
        .or_else(|| cfg.and_then(|c| c.cache_ttl_secs))
        .filter(|&ttl| ttl > 0);

    let skip_cache = request_metadata
        .get(META_CF_AIG_SKIP_CACHE)
        .and_then(|s| parse_bool_str(s))
        .or_else(|| env_value(session_env, host_env, CF_SKIP_CACHE_ENV_KEYS).and_then(|s| parse_bool_str(&s)))
        .unwrap_or_else(|| cfg.is_some_and(|c| c.skip_cache));

    let cache_key = request_metadata
        .get(META_CF_AIG_CACHE_KEY)
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| cfg.and_then(|c| c.cache_key.as_deref()).filter(|s| !s.trim().is_empty()))
        .map(sanitize_cache_key)
        .transpose()?;

    let collect_log = request_metadata
        .get(META_CF_AIG_COLLECT_LOG)
        .and_then(|s| parse_bool_str(s))
        .or_else(|| env_value(session_env, host_env, CF_COLLECT_LOG_ENV_KEYS).and_then(|s| parse_bool_str(&s)))
        .or_else(|| cfg.and_then(|c| c.collect_log));

    let gateway_headers = build_gateway_headers(
        gateway_token.as_deref(),
        cache_ttl_secs,
        skip_cache,
        cache_key.as_deref(),
        collect_log,
        cfg.map(|c| &c.metadata),
        request_metadata,
        redactor,
    )?;

    Ok(Some(ResolvedCloudflareGateway {
        free_tier_chat_url,
        endpoint_mode,
        free_tier_models,
        free_tier_first,
        api_token,
        gateway_token,
        proxy_own_provider,
        allow_reasoning_effort_on_free_tier: cfg.is_some_and(|c| c.allow_reasoning_effort_on_free_tier),
        allow_json_schema_on_free_tier: cfg.is_none_or(|c| c.allow_json_schema_on_free_tier),
        gateway_headers,
        allow_loopback,
    }))
}

/// Resolve [`FreeTierQuotaConfig`] from optional config and daemon environment.
#[must_use]
pub(crate) fn resolve_quota_config_from_env(cfg: Option<&CloudflareAiGatewayConfig>) -> FreeTierQuotaConfig {
    let mut qcfg = cfg.map_or_else(FreeTierQuotaConfig::default, CloudflareAiGatewayConfig::quota_config);
    if let Some(raw) = CF_DAILY_BUDGET_ENV_KEYS.iter().find_map(|k| std::env::var(k).ok())
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        qcfg.daily_budget_units = Some(parsed);
    }
    qcfg
}

/// Strictly validate a Cloudflare account or gateway identifier to prevent path
/// injection or SSRF URL manipulation.
pub fn validate_cf_identifier(raw: &str, label: &str) -> Result<String> {
    let trimmed = sanitize_single_line(raw, label)?;
    if trimmed.is_empty() || trimmed.len() > MAX_CF_ID_LEN {
        return Err(SwarmError::InvalidRequest(format!(
            "cloudflare_ai_gateway {label} must be 1..={MAX_CF_ID_LEN} characters"
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(SwarmError::InvalidRequest(format!(
            "cloudflare_ai_gateway {label} may contain only ASCII letters, digits, '-' and '_'"
        )));
    }
    Ok(trimmed)
}

/// Strictly validate a Cloudflare AI Gateway provider slug (e.g. `openai`, `anthropic`).
pub fn validate_provider_slug(raw: &str) -> Result<String> {
    let trimmed = sanitize_single_line(raw, "own_provider_slug")?.to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_SLUG_LEN {
        return Err(SwarmError::InvalidRequest(format!(
            "cloudflare_ai_gateway own_provider_slug must be 1..={MAX_SLUG_LEN} characters"
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(SwarmError::InvalidRequest(
            "cloudflare_ai_gateway own_provider_slug may contain only lowercase ASCII letters, digits, '-' and '_'"
                .into(),
        ));
    }
    Ok(trimmed)
}

fn sanitize_cache_key(raw: &str) -> Result<String> {
    let clean = sanitize_single_line(raw, "cf_aig_cache_key")?;
    if clean.len() > MAX_CACHE_KEY_LEN {
        return Err(SwarmError::InvalidRequest(format!(
            "cloudflare_ai_gateway cache_key exceeds {MAX_CACHE_KEY_LEN} bytes"
        )));
    }
    Ok(clean)
}

fn parse_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn is_sensitive_metadata_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["secret", "token", "password", "passwd", "api_key", "apikey", "auth", "cookie", "credential", "private"]
        .iter()
        .any(|needle| lower.contains(needle))
}

#[allow(clippy::too_many_arguments)]
fn build_gateway_headers(
    gateway_token: Option<&str>,
    cache_ttl_secs: Option<u64>,
    skip_cache: bool,
    cache_key: Option<&str>,
    collect_log: Option<bool>,
    cfg_metadata: Option<&BTreeMap<String, String>>,
    request_metadata: &BTreeMap<String, String>,
    redactor: &LeakRedactor,
) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    if let Some(tok) = gateway_token {
        let val = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|_| {
            SwarmError::InvalidRequest("cloudflare_ai_gateway_token contains invalid header characters".into())
        })?;
        headers.insert(HeaderName::from_static(HEADER_CF_AIG_AUTHORIZATION), val);
    }
    if let Some(ttl) = cache_ttl_secs {
        let val = HeaderValue::from_str(&ttl.to_string())
            .map_err(|_| SwarmError::InvalidRequest("invalid cf-aig-cache-ttl header value".into()))?;
        headers.insert(HeaderName::from_static(HEADER_CF_AIG_CACHE_TTL), val);
    }
    if skip_cache {
        headers.insert(HeaderName::from_static(HEADER_CF_AIG_SKIP_CACHE), HeaderValue::from_static("true"));
    }
    if let Some(key) = cache_key {
        let val = HeaderValue::from_str(key)
            .map_err(|_| SwarmError::InvalidRequest("invalid cf-aig-cache-key header value".into()))?;
        headers.insert(HeaderName::from_static(HEADER_CF_AIG_CACHE_KEY), val);
    }
    if let Some(collect) = collect_log {
        headers.insert(
            HeaderName::from_static(HEADER_CF_AIG_COLLECT_LOG),
            HeaderValue::from_static(if collect { "true" } else { "false" }),
        );
    }

    // Build bounded, non-secret `cf-aig-metadata` JSON object (<= 5 keys).
    let mut meta = serde_json::Map::new();
    if let Some(base) = cfg_metadata {
        for (k, v) in base {
            if meta.len() >= MAX_CF_METADATA_ENTRIES {
                break;
            }
            if is_sensitive_metadata_key(k) {
                continue;
            }
            let ck = sanitize_single_line(k, "cf_aig_metadata_key")?;
            let cv = redactor.redact(&sanitize_single_line(v, "cf_aig_metadata_value")?);
            if !ck.is_empty() && !cv.is_empty() {
                meta.insert(ck, Value::String(truncate_chars(&cv, 128)));
            }
        }
    }
    for safe_key in ["workload", "tenant_id", "agent_role", "role", "route"] {
        if meta.len() >= MAX_CF_METADATA_ENTRIES {
            break;
        }
        if !meta.contains_key(safe_key)
            && let Some(raw_val) = request_metadata.get(safe_key)
            && let Ok(clean) = sanitize_single_line(raw_val, safe_key)
            && !clean.is_empty()
        {
            let redacted = redactor.redact(&clean);
            meta.insert(safe_key.to_owned(), Value::String(truncate_chars(&redacted, 128)));
        }
    }
    if !meta.is_empty()
        && let Ok(encoded) = serde_json::to_string(&Value::Object(meta))
        && encoded.len() <= MAX_CF_METADATA_JSON_BYTES
        && let Ok(val) = HeaderValue::from_str(&encoded)
    {
        headers.insert(HeaderName::from_static(HEADER_CF_AIG_METADATA), val);
    }
    Ok(headers)
}

/// Extract `(is_cache_hit, raw_status)` from Cloudflare AI Gateway response headers.
#[must_use]
pub fn parse_cache_status(headers: &HeaderMap) -> (bool, Option<String>) {
    let Some(raw) = headers.get(HEADER_CF_AIG_CACHE_STATUS).and_then(|v| v.to_str().ok()) else {
        return (false, None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return (false, None);
    }
    let upper = truncate_chars(trimmed, 32).to_ascii_uppercase();
    let hit = upper == "HIT";
    (hit, Some(upper))
}

/// Return `true` when `model` explicitly targets a Cloudflare Workers AI model.
#[must_use]
pub fn is_workers_ai_model(model: &str) -> bool {
    let trimmed = model.trim();
    trimmed.starts_with("@cf/") || trimmed.starts_with("@hf/") || trimmed.starts_with("workers-ai/")
}

/// Extract numeric Cloudflare / Workers AI error codes from a JSON error payload.
fn extract_error_codes(raw: &[u8]) -> Vec<u64> {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return Vec::new();
    };
    let mut codes = Vec::new();
    let mut push_code = |v: &Value| {
        if let Some(n) = v.as_u64() {
            codes.push(n);
        } else if let Some(s) = v.as_str()
            && let Ok(n) = s.trim().parse::<u64>()
        {
            codes.push(n);
        }
    };
    if let Some(arr) = val.get("errors").and_then(Value::as_array) {
        for item in arr.iter().take(16) {
            if let Some(c) = item.get("code") {
                push_code(c);
            }
        }
    }
    if let Some(err_obj) = val.get("error").and_then(Value::as_object)
        && let Some(c) = err_obj.get("code")
    {
        push_code(c);
    }
    if let Some(c) = val.get("code") {
        push_code(c);
    }
    codes
}

fn body_indicates_daily_quota_exhaustion(lower: &str) -> bool {
    const MARKERS: &[&str] = &[
        "daily free allocation",
        "free allocation",
        "10,000 neurons",
        "10000 neurons",
        "neurons limit",
        "neurons exhausted",
        "neurons quota",
        "out of neurons",
        "workers paid",
        "quota exceeded",
        "insufficient_quota",
        "daily quota",
        "daily limit",
        "account limited",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

/// Classify a non-2xx Cloudflare AI Gateway / Workers AI HTTP response.
#[must_use]
pub fn classify_gateway_http_error(
    status: u16,
    retry_after_ms: Option<u64>,
    raw: &[u8],
    redactor: &LeakRedactor,
) -> GatewayFailureClass {
    let bounded = &raw[..raw.len().min(MAX_ERROR_SCAN_BYTES)];
    let codes = extract_error_codes(bounded);
    let redacted = redactor.redact(&String::from_utf8_lossy(bounded));
    let snippet = truncate_chars(&redacted, 240);
    // Scan the full bounded (<=64 KiB) redacted body so quota markers past 240 bytes are never missed.
    let lower_full = redacted.to_ascii_lowercase();

    let has_hard_quota_code = codes.iter().any(|&c| matches!(c, 4006 | 3036));
    let has_capacity_or_quota_code = codes.contains(&3040);
    let is_client_unsupported_status = matches!(status, 400 | 404 | 405 | 422 | 501);
    let has_quota_text = body_indicates_daily_quota_exhaustion(&lower_full);

    if status == 402
        || status == 429
        || has_hard_quota_code
        || (!is_client_unsupported_status && has_quota_text)
        || (has_capacity_or_quota_code && !matches!(status, 500 | 502 | 503 | 504))
    {
        let code_tag = codes.first().map(|c| format!(" code={c}")).unwrap_or_default();
        return GatewayFailureClass::DailyQuotaExhausted {
            reason: format!("cloudflare_free_quota_exhausted(http={status}{code_tag}): {snippet}"),
        };
    }

    if is_client_unsupported_status {
        return GatewayFailureClass::UnsupportedCapability {
            model_not_found: status == 404,
            reason: format!("cloudflare_unsupported(http={status}): {snippet}"),
        };
    }

    if matches!(status, 401 | 403) {
        return GatewayFailureClass::AuthOrConfig {
            reason: format!("cloudflare_auth_error(http={status}): {snippet}"),
        };
    }

    GatewayFailureClass::Transient { retry_after_ms, reason: format!("cloudflare_transient(http={status}): {snippet}") }
}

/// Classify a transport/timeout failure against Cloudflare AI Gateway.
#[must_use]
pub fn classify_gateway_transport_error(message: &str, redactor: &LeakRedactor) -> GatewayFailureClass {
    let redacted = redactor.redact(message);
    GatewayFailureClass::Transient {
        retry_after_ms: None,
        reason: format!("cloudflare_transport_error: {}", truncate_chars(&redacted, 240)),
    }
}

/// Build the GraphQL request JSON payload querying today's UTC Workers AI Neuron total.
#[must_use]
pub fn build_graphql_daily_neurons_body(account_id: &str, utc_date: &str) -> Value {
    json!({
        "query": WORKERS_AI_DAILY_NEURONS_QUERY,
        "variables": {
            "accountTag": account_id,
            "utcDate": utc_date,
        }
    })
}

/// Parse Cloudflare GraphQL `aiInferenceAdaptiveGroups` response and sum `sum.totalNeurons`.
///
/// Fails closed on invalid JSON or non-empty GraphQL `errors` arrays so transient
/// analytics errors never fabricate a fake `0` reading.
pub fn parse_graphql_daily_neurons_response(raw: &[u8]) -> std::result::Result<u64, String> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid GraphQL JSON: {e}"))?;
    if let Some(errs) = val.get("errors").and_then(Value::as_array)
        && !errs.is_empty()
    {
        let first_msg =
            errs.first().and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("unknown GraphQL error");
        return Err(format!("GraphQL returned {} error(s): {}", errs.len(), truncate_chars(first_msg, 160)));
    }
    let Some(accounts) =
        val.get("data").and_then(|d| d.get("viewer")).and_then(|v| v.get("accounts")).and_then(Value::as_array)
    else {
        return Err("GraphQL response missing data.viewer.accounts".into());
    };
    let mut total: u64 = 0;
    for acct in accounts {
        let Some(groups) = acct.get("aiInferenceAdaptiveGroups").and_then(Value::as_array) else {
            continue;
        };
        for group in groups {
            let Some(neurons_val) = group.get("sum").and_then(|s| s.get("totalNeurons")) else {
                continue;
            };
            let n = if let Some(u) = neurons_val.as_u64() {
                u
            } else if let Some(f) = neurons_val.as_f64() {
                if f.is_finite() && f > 0.0 { f.ceil().min(u64::MAX as f64) as u64 } else { 0 }
            } else {
                0
            };
            total = total.saturating_add(n);
        }
    }
    Ok(total)
}

/// Resolved, SSRF-validated configuration for the optional asynchronous
/// background Cloudflare GraphQL quota reconciler.
#[derive(Clone)]
pub(crate) struct ResolvedReconcilerConfig {
    pub(crate) graphql_url: String,
    pub(crate) account_id: String,
    pub(crate) analytics_token: String,
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) allow_private_endpoints: bool,
    pub(crate) allow_loopback: bool,
}

impl std::fmt::Debug for ResolvedReconcilerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedReconcilerConfig")
            .field("graphql_url", &self.graphql_url)
            .field("account_id", &self.account_id)
            .field("has_analytics_token", &!self.analytics_token.is_empty())
            .field("interval", &self.interval)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Resolve the optional background GraphQL reconciler from operator config and
/// daemon `host_env` ONLY (never untrusted caller `ctx.env`).
///
/// Returns `None` cleanly when disabled (`reconcile_interval_secs == 0`), when
/// `account_id` or analytics API token is absent, or when the GraphQL URL fails
/// SSRF validation.
pub(crate) fn resolve_reconciler_config<F>(
    cfg: Option<&CloudflareAiGatewayConfig>,
    host_env: &F,
    allow_private_endpoints: bool,
    timeout_override: Option<Duration>,
) -> Option<ResolvedReconcilerConfig>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(c) = cfg
        && !c.enabled
    {
        return None;
    }
    if let Some(raw_enabled) = CF_ENABLED_ENV_KEYS.iter().find_map(|k| host_env(k))
        && parse_bool_str(&raw_enabled) == Some(false)
    {
        return None;
    }

    let interval_secs = cfg
        .map(|c| c.reconcile_interval_secs)
        .filter(|&s| s > 0)
        .or_else(|| {
            CF_RECONCILE_INTERVAL_ENV_KEYS
                .iter()
                .find_map(|k| host_env(k))
                .and_then(|raw| raw.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    if interval_secs == 0 {
        return None;
    }

    let account_raw = cfg
        .and_then(|c| c.account_id.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| CF_ACCOUNT_ID_ENV_KEYS.iter().find_map(|k| host_env(k)).filter(|v| !v.trim().is_empty()))?;
    let account_id = validate_cf_identifier(&account_raw, "account_id").ok()?;

    let token_raw = CF_ANALYTICS_TOKEN_ENV_KEYS.iter().find_map(|k| host_env(k)).filter(|v| !v.trim().is_empty())?;
    let analytics_token = sanitize_single_line(&token_raw, "cloudflare_analytics_api_token").ok()?;
    if HeaderValue::from_str(&format!("Bearer {analytics_token}")).is_err() {
        return None;
    }

    let graphql_raw = cfg
        .and_then(|c| c.graphql_endpoint_url.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| CF_GRAPHQL_URL_ENV_KEYS.iter().find_map(|k| host_env(k)).filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_CLOUDFLARE_GRAPHQL_URL.to_owned());
    let graphql_url = validate_upstream_url(&graphql_raw, allow_private_endpoints, true).ok()?;

    Some(ResolvedReconcilerConfig {
        graphql_url,
        account_id,
        analytics_token,
        interval: Duration::from_secs(interval_secs.clamp(1, 3_600)),
        timeout: timeout_override.unwrap_or(Duration::from_secs(DEFAULT_RECONCILE_TIMEOUT_SECS)),
        allow_private_endpoints,
        allow_loopback: true,
    })
}

fn build_reconciler_http_client(cfg: &ResolvedReconcilerConfig) -> std::result::Result<reqwest::Client, String> {
    let resolver = ValidatingResolver::new(cfg.allow_private_endpoints, cfg.allow_loopback);
    reqwest::Client::builder()
        .timeout(cfg.timeout)
        .connect_timeout(cfg.timeout.min(Duration::from_secs(5)))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(resolver))
        .build()
        .map_err(|e| format!("failed building GraphQL reconciler HTTP client: {e}"))
}

/// Execute a single bounded, non-fatal GraphQL fetch for `utc_date`.
pub(crate) async fn fetch_remote_daily_neurons(
    http: &reqwest::Client,
    cfg: &ResolvedReconcilerConfig,
    utc_date: &str,
    redactor: &LeakRedactor,
) -> std::result::Result<u64, String> {
    let body = build_graphql_daily_neurons_body(&cfg.account_id, utc_date);
    let mut resp = http
        .post(&cfg.graphql_url)
        .bearer_auth(&cfg.analytics_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| redactor.redact(&format!("cloudflare GraphQL transport error: {}", e.without_url())))?;

    let status = resp.status();
    if let Some(len) = resp.content_length()
        && len > MAX_GRAPHQL_RESPONSE_BYTES as u64
    {
        return Err(format!("cloudflare GraphQL response exceeded {MAX_GRAPHQL_RESPONSE_BYTES} bytes"));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| redactor.redact(&format!("cloudflare GraphQL body read error: {}", e.without_url())))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_GRAPHQL_RESPONSE_BYTES {
            return Err(format!("cloudflare GraphQL response exceeded {MAX_GRAPHQL_RESPONSE_BYTES} bytes"));
        }
        buf.extend_from_slice(&chunk);
    }

    if !status.is_success() {
        let snippet = truncate_chars(&redactor.redact(&String::from_utf8_lossy(&buf)), 200);
        return Err(format!("cloudflare GraphQL HTTP {}: {snippet}", status.as_u16()));
    }

    parse_graphql_daily_neurons_response(&buf).map_err(|e| redactor.redact(&e))
}

/// Run one reconciliation round and apply monotonic high-water-mark update to `tracker`.
pub(crate) async fn reconcile_quota_once(
    http: &reqwest::Client,
    cfg: &ResolvedReconcilerConfig,
    tracker: &FreeTierQuotaTracker,
    clock: &(dyn Fn() -> u64 + Send + Sync),
    redactor: &LeakRedactor,
) -> std::result::Result<u64, String> {
    let query_now_ms = clock();
    let query_utc_day = utc_day_index(query_now_ms);
    let utc_date = format_utc_date(query_now_ms);
    let remote_neurons = fetch_remote_daily_neurons(http, cfg, &utc_date, redactor).await?;
    Ok(tracker.reconcile_remote_usage_for_day(clock(), query_utc_day, remote_neurons))
}

/// Spawn the asynchronous background GraphQL reconciliation loop strictly off
/// the request hot path. Exits cleanly when `cancel` is triggered.
pub(crate) fn spawn_background_reconciler(
    cfg: ResolvedReconcilerConfig,
    tracker: Arc<FreeTierQuotaTracker>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    cancel: CancellationToken,
) {
    let redactor = LeakRedactor::new([cfg.analytics_token.clone()]);
    let Ok(http) = build_reconciler_http_client(&cfg) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = reconcile_quota_once(&http, &cfg, &tracker, clock.as_ref(), &redactor) => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, "cloudflare_ai_gateway background quota reconciliation skipped");
                    }
                }
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(cfg.interval) => {}
            }
        }
    });
}

/// Execute a one-shot reconciliation using a freshly built SSRF-validated client.
pub(crate) async fn reconcile_quota_once_standalone(
    cfg: &ResolvedReconcilerConfig,
    tracker: &FreeTierQuotaTracker,
    clock: &(dyn Fn() -> u64 + Send + Sync),
) -> std::result::Result<u64, String> {
    let redactor = LeakRedactor::new([cfg.analytics_token.clone()]);
    let http = build_reconciler_http_client(cfg)?;
    reconcile_quota_once(&http, cfg, tracker, clock, &redactor).await
}
