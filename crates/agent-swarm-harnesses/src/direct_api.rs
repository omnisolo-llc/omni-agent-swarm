//! Direct OpenAI-compatible HTTP inference harness (`/v1/responses` & `/v1/chat/completions`).
//!
//! Runs inside `agent-swarmd` so callers can treat `acp_v1`, `codex`, and
//! `direct_api` through one unified Protobuf RPC & SDK without duplicating
//! HTTP/auth/retry/failover logic in every application.

#[path = "cloudflare_ai_gateway.rs"]
pub mod cloudflare_ai_gateway;
#[path = "direct_api_net.rs"]
mod net;
#[cfg(test)]
#[path = "direct_api_tests.rs"]
mod tests;

use self::cloudflare_ai_gateway::{
    CF_ROUTING_OVERRIDE_ENV_KEYS, CloudflareAiGatewayConfig, GatewayFailureClass, PROVIDER_CLOUDFLARE_WORKERS_AI,
    PROVIDER_DIRECT_API, ResolvedCloudflareGateway, caller_supplied_cf_routing, classify_gateway_http_error,
    classify_gateway_transport_error, collect_cf_secret_env, is_workers_ai_model, parse_cache_status,
    reconcile_quota_once_standalone, resolve_cloudflare_gateway, resolve_quota_config_from_env,
    resolve_reconciler_config, spawn_background_reconciler,
};
use self::net::{
    ValidatingResolver, env_value, error_is_egress_blocked, is_loopback_url, join_endpoint, resolve_url_candidate,
    sanitize_single_line, session_env_value, validate_upstream_url,
};
use crate::driver::{
    AgentHarnessDriver, DEFAULT_ENVELOPE_BYTES, ImportedSession, LiveSession, SessionContext, TurnOutcome,
};
use crate::redact::scrub_error;
use agent_swarm_core::{
    CapsuleTurn, ExecutionProvenance, FenceToken, HarnessCapabilities, HarnessKind, Result, SessionCapsule, SessionId,
    SwarmError, SwarmEventKind, TurnRole, Usage, now_ms,
};
use agent_swarm_quota::{FreeTierAvailability, FreeTierQuotaSnapshot, FreeTierQuotaTracker};
use agent_swarm_sandbox::{LeakRedactor, truncate_chars};
use async_trait::async_trait;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Default base URL when neither config nor environment overrides it.
pub const DEFAULT_DIRECT_API_BASE_URL: &str = "https://api.openai.com/v1";
/// Default HTTP request timeout in seconds.
pub const DEFAULT_DIRECT_API_TIMEOUT_SECS: u64 = 150;
/// Maximum response payload read from upstream HTTP endpoints (8 MiB).
pub const MAX_DIRECT_API_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP error body prefix scanned for diagnostic snippets (64 KiB).
const MAX_DIRECT_API_ERROR_SCAN_BYTES: usize = 64 * 1024;
/// Maximum initial allocation when pre-sizing the streaming response buffer (64 KiB).
const MAX_INITIAL_RESPONSE_CAP: usize = 64 * 1024;
/// Maximum user/assistant turn pairs retained in per-session conversation history.
pub const MAX_DIRECT_API_HISTORY_TURNS: usize = 256;
/// Maximum total UTF-8 bytes retained across per-session conversation history (4 MiB).
pub const MAX_DIRECT_API_HISTORY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum length (in bytes) accepted for [`META_JSON_SCHEMA_NAME`].
const MAX_SCHEMA_NAME_LEN: usize = 256;

const BASE_URL_ENV_KEYS: &[&str] = &["DIRECT_API_BASE_URL", "OPENAI_BASE_URL"];
const RESPONSES_URL_ENV_KEYS: &[&str] = &["DIRECT_API_RESPONSES_URL", "OPENAI_RESPONSES_URL"];
const CHAT_URL_ENV_KEYS: &[&str] = &["DIRECT_API_CHAT_URL", "OPENAI_CHAT_URL"];
const API_KEY_ENV_KEYS: &[&str] = &["OPENAI_API_KEY", "DIRECT_API_API_KEY"];

/// Whether `key` is a session environment variable that can override a [`DirectApiDriver`]
/// endpoint URL or gateway routing target (compared case-insensitively so no spelling survives stripping).
#[must_use]
pub fn is_url_override_env_key(key: &str) -> bool {
    [BASE_URL_ENV_KEYS, RESPONSES_URL_ENV_KEYS, CHAT_URL_ENV_KEYS, CF_ROUTING_OVERRIDE_ENV_KEYS]
        .iter()
        .flat_map(|keys| keys.iter())
        .any(|k| k.eq_ignore_ascii_case(key))
}

/// Metadata keys honored by [`DirectApiDriver`] when callers pass structured hints.
pub const META_SYSTEM_PROMPT: &str = "system_prompt";
/// Separate user prompt used by [`DirectApiDriver`] when `TaskRequest.prompt` carries
/// a combined envelope for CLI harnesses.
pub const META_USER_PROMPT: &str = "user_prompt";
/// Optional reasoning effort hint (`low` | `medium` | `high` | `xhigh`).
pub const META_REASONING_EFFORT: &str = "reasoning_effort";
/// Optional JSON Schema string for strict structured output.
pub const META_JSON_SCHEMA: &str = "json_schema";
/// Optional JSON Schema name (defaults to `structured_response`).
pub const META_JSON_SCHEMA_NAME: &str = "json_schema_name";

/// Wire endpoint selection for OpenAI-compatible endpoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectApiWireApi {
    /// Try `/v1/responses` first and automatically retry `/v1/chat/completions` on
    /// unsupported-endpoint responses (`400`/`404`/`405`/`422`/`501`).
    #[default]
    Auto,
    /// Use `/v1/responses` exclusively.
    Responses,
    /// Use `/v1/chat/completions` exclusively.
    ChatCompletions,
}

impl DirectApiWireApi {
    fn parse_env(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "responses" | "response" => Some(Self::Responses),
            "chat" | "chat_completions" | "chat-completions" | "completions" => Some(Self::ChatCompletions),
            _ => None,
        }
    }
}

/// Configuration for [`DirectApiDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectApiConfig {
    /// Base URL (e.g. `https://api.example.com/v1`). Falls back to `DIRECT_API_BASE_URL`
    /// or `OPENAI_BASE_URL` in daemon env (and session env only when
    /// `allow_env_url_override = true`), else [`DEFAULT_DIRECT_API_BASE_URL`].
    #[serde(default)]
    pub base_url: Option<String>,
    /// Explicit `/responses` URL override (falls back to `DIRECT_API_RESPONSES_URL` or
    /// `OPENAI_RESPONSES_URL`).
    #[serde(default)]
    pub responses_url: Option<String>,
    /// Explicit `/chat/completions` URL override (falls back to `DIRECT_API_CHAT_URL` or
    /// `OPENAI_CHAT_URL`).
    #[serde(default)]
    pub chat_url: Option<String>,
    /// Default model when `TaskRequest.model` is omitted (falls back to `DIRECT_API_MODEL`
    /// or `OPENAI_MODEL`).
    #[serde(default)]
    pub default_model: Option<String>,
    /// Default reasoning effort (`low` | `medium` | `high` | `xhigh`).
    #[serde(default)]
    pub default_reasoning_effort: Option<String>,
    /// Wire endpoint preference (`auto` | `responses` | `chat_completions`).
    #[serde(default)]
    pub wire_api: DirectApiWireApi,
    /// Per-HTTP-request timeout in seconds (clamped `5..=1800`).
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Allow RFC1918/ULA/CGNAT private HTTP endpoints (operator-configured loopback is
    /// allowed for local inference servers; link-local/IMDS/multicast/unspecified are
    /// always rejected).
    #[serde(default)]
    pub allow_private_endpoints: bool,
    /// Allow calling remote HTTPS endpoints without a Bearer API key (default: `false`,
    /// fail-closed). Loopback local inference endpoints do not require a key.
    #[serde(default)]
    pub allow_unauthenticated: bool,
    /// Allow per-session `ctx.env` URL overrides (`DIRECT_API_*_URL`, `OPENAI_*_URL`,
    /// `CLOUDFLARE_AI_GATEWAY_BASE_URL`) (default: `false`, fail-closed). Even when enabled,
    /// a session-supplied URL never falls back to host process API keys and requires
    /// `allow_private_endpoints = true` for loopback targets.
    #[serde(default)]
    pub allow_env_url_override: bool,
    /// Optional Cloudflare AI Gateway + Workers AI free-quota-first routing configuration.
    /// When `None`, Cloudflare AI Gateway stays opted out unless `CLOUDFLARE_ACCOUNT_ID`,
    /// `CLOUDFLARE_AI_GATEWAY_ID`, and a Cloudflare token are configured in the daemon env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_ai_gateway: Option<CloudflareAiGatewayConfig>,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_DIRECT_API_TIMEOUT_SECS
}

impl Default for DirectApiConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            responses_url: None,
            chat_url: None,
            default_model: None,
            default_reasoning_effort: None,
            wire_api: DirectApiWireApi::Auto,
            request_timeout_secs: DEFAULT_DIRECT_API_TIMEOUT_SECS,
            allow_private_endpoints: false,
            allow_unauthenticated: false,
            allow_env_url_override: false,
            cloudflare_ai_gateway: None,
        }
    }
}

type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;
/// Host environment lookup callback used by [`DirectApiDriver`].
pub type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

struct ReconcilerGuard(CancellationToken);

impl Drop for ReconcilerGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// In-process OpenAI-compatible HTTP harness driver with optional free-quota-first
/// Cloudflare AI Gateway routing and deterministic failover to own tokens.
#[derive(Clone)]
pub struct DirectApiDriver {
    cfg: DirectApiConfig,
    free_tier_quota: Arc<FreeTierQuotaTracker>,
    clock: ClockFn,
    env_lookup: EnvLookupFn,
    reconcile_timeout: Option<Duration>,
    reconciler_started: Arc<AtomicBool>,
    reconciler_guard: Arc<ReconcilerGuard>,
}

impl std::fmt::Debug for DirectApiDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectApiDriver")
            .field("cfg", &self.cfg)
            .field("free_tier_quota", &self.free_tier_quota.snapshot((self.clock)()))
            .field("reconciler_started", &self.reconciler_started.load(Ordering::Relaxed))
            .finish()
    }
}

impl DirectApiDriver {
    /// Construct a new driver from `cfg`.
    #[must_use]
    pub fn new(cfg: DirectApiConfig) -> Self {
        let quota_cfg = resolve_quota_config_from_env(cfg.cloudflare_ai_gateway.as_ref());
        Self {
            cfg,
            free_tier_quota: Arc::new(FreeTierQuotaTracker::new(quota_cfg)),
            clock: Arc::new(now_ms),
            env_lookup: Arc::new(|k: &str| std::env::var(k).ok()),
            reconcile_timeout: None,
            reconciler_started: Arc::new(AtomicBool::new(false)),
            reconciler_guard: Arc::new(ReconcilerGuard(CancellationToken::new())),
        }
    }

    /// Override the wall-clock source (ms since Unix epoch) used for UTC-day
    /// free-quota rollover and transient backoff windows.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the daemon host environment lookup (useful for isolated tests
    /// without mutating process-global environment variables).
    #[must_use]
    pub fn with_env_lookup(mut self, env_lookup: EnvLookupFn) -> Self {
        self.env_lookup = env_lookup;
        self
    }

    /// Override the HTTP timeout for optional asynchronous background Cloudflare
    /// GraphQL quota reconciliation (defaults to 5 seconds).
    #[must_use]
    pub fn with_reconcile_timeout(mut self, timeout: Duration) -> Self {
        self.reconcile_timeout = Some(timeout);
        self
    }

    /// Start the optional asynchronous background Cloudflare GraphQL reconciler
    /// once if configured (`reconcile_interval_secs > 0` + analytics token present)
    /// and a Tokio runtime is active. Strictly non-blocking (`~0ms` inline).
    ///
    /// Returns `true` if a new background reconciler task was spawned.
    pub fn start_background_reconciler(&self) -> bool {
        if self.reconciler_started.load(Ordering::Acquire) {
            return false;
        }
        let Some(rec_cfg) = resolve_reconciler_config(
            self.cfg.cloudflare_ai_gateway.as_ref(),
            &|k| (self.env_lookup)(k),
            self.cfg.allow_private_endpoints,
            self.reconcile_timeout,
        ) else {
            return false;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return false;
        }
        if self.reconciler_started.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        spawn_background_reconciler(
            rec_cfg,
            Arc::clone(&self.free_tier_quota),
            Arc::clone(&self.clock),
            self.reconciler_guard.0.clone(),
        );
        true
    }

    /// Execute one non-blocking-to-hot-path GraphQL reconciliation round and
    /// return the updated local daily usage count (`Ok(None)` when disabled or
    /// unconfigured).
    pub async fn reconcile_free_tier_quota_once(&self) -> std::result::Result<Option<u64>, String> {
        let Some(rec_cfg) = resolve_reconciler_config(
            self.cfg.cloudflare_ai_gateway.as_ref(),
            &|k| (self.env_lookup)(k),
            self.cfg.allow_private_endpoints,
            self.reconcile_timeout,
        ) else {
            return Ok(None);
        };
        let updated = reconcile_quota_once_standalone(&rec_cfg, &self.free_tier_quota, self.clock.as_ref()).await?;
        Ok(Some(updated))
    }

    /// Return a handle to the shared free-tier quota tracker.
    #[must_use]
    pub fn free_tier_quota_tracker(&self) -> Arc<FreeTierQuotaTracker> {
        Arc::clone(&self.free_tier_quota)
    }

    /// Snapshot the current free-tier quota and circuit-breaker state.
    #[must_use]
    pub fn free_tier_quota_snapshot(&self) -> FreeTierQuotaSnapshot {
        self.free_tier_quota.snapshot((self.clock)())
    }
}

#[async_trait]
impl AgentHarnessDriver for DirectApiDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::DirectApi
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            streaming: false,
            native_resume: false,
            persistent_process: true,
            cooperative_cancel: true,
            permission_requests: false,
            mcp_servers: false,
            native_capsule_import: false,
        }
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.start_background_reconciler();
        let session = DirectApiSession::from_context_full(
            &self.cfg,
            ctx,
            |key| (self.env_lookup)(key),
            Arc::clone(&self.free_tier_quota),
            Arc::clone(&self.clock),
        )?;
        Ok(Box::new(session))
    }

    async fn resume_session(&self, ctx: SessionContext, _native_handle: &str) -> Result<Box<dyn LiveSession>> {
        self.start_session(ctx).await
    }

    /// Keeps the capsule envelope inside the session: an explicit [`META_USER_PROMPT`] replaces
    /// the caller-composed first prompt, which would otherwise drop the imported history.
    async fn import_capsule(&self, ctx: SessionContext, capsule: &SessionCapsule) -> Result<ImportedSession> {
        self.start_background_reconciler();
        let (report, envelope) = capsule.plan_import(&self.kind(), false, DEFAULT_ENVELOPE_BYTES);
        let mut session = DirectApiSession::from_context_full(
            &self.cfg,
            ctx,
            |key| (self.env_lookup)(key),
            Arc::clone(&self.free_tier_quota),
            Arc::clone(&self.clock),
        )?;
        session.import_envelope = envelope;
        Ok(ImportedSession { session: Box::new(session), report, preamble: None })
    }
}

struct DirectApiSession {
    session_id: SessionId,
    http: reqwest::Client,
    responses_url: String,
    chat_url: String,
    api_key: Option<String>,
    model: String,
    own_provider_ready: bool,
    explicit_cf_model: Option<String>,
    cf_gateway: Option<ResolvedCloudflareGateway>,
    free_tier_quota: Arc<FreeTierQuotaTracker>,
    clock: ClockFn,
    reasoning_effort: Option<String>,
    wire_api: DirectApiWireApi,
    system_prompt: Option<String>,
    explicit_user_prompt: Option<String>,
    json_schema: Option<(String, Value)>,
    redactor: LeakRedactor,
    events_tx: broadcast::Sender<SwarmEventKind>,
    cancel: CancellationToken,
    history: VecDeque<(TurnRole, String)>,
    history_bytes: usize,
    used_explicit_user_prompt: bool,
    import_envelope: Option<String>,
    alive: bool,
}

impl DirectApiSession {
    #[cfg(test)]
    fn from_context_with_host_env<F>(cfg: &DirectApiConfig, ctx: SessionContext, host_env: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let quota =
            Arc::new(FreeTierQuotaTracker::new(resolve_quota_config_from_env(cfg.cloudflare_ai_gateway.as_ref())));
        Self::from_context_full(cfg, ctx, host_env, quota, Arc::new(now_ms))
    }

    fn from_context_full<F>(
        cfg: &DirectApiConfig,
        ctx: SessionContext,
        host_env: F,
        free_tier_quota: Arc<FreeTierQuotaTracker>,
        clock: ClockFn,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let allow_override = cfg.allow_env_url_override;
        let (base_raw, base_from_ctx) =
            resolve_url_candidate(cfg.base_url.as_deref(), &ctx.env, &host_env, BASE_URL_ENV_KEYS, allow_override)
                .unwrap_or_else(|| (DEFAULT_DIRECT_API_BASE_URL.to_owned(), false));
        let (responses_raw, responses_from_ctx) = resolve_url_candidate(
            cfg.responses_url.as_deref(),
            &ctx.env,
            &host_env,
            RESPONSES_URL_ENV_KEYS,
            allow_override,
        )
        .unwrap_or_else(|| (join_endpoint(&base_raw, "responses"), base_from_ctx));
        let (chat_raw, chat_from_ctx) =
            resolve_url_candidate(cfg.chat_url.as_deref(), &ctx.env, &host_env, CHAT_URL_ENV_KEYS, allow_override)
                .unwrap_or_else(|| (join_endpoint(&base_raw, "chat/completions"), base_from_ctx));

        let cf_routing_from_ctx = caller_supplied_cf_routing(&ctx.env, &ctx.non_secret_env_keys, allow_override);

        // A session-supplied URL or gateway routing override NEVER receives a host process API key
        // (neither `OPENAI_API_KEY` nor Cloudflare tokens), and may only target loopback when the
        // operator also allows private endpoints.
        let api_key_raw = if responses_from_ctx || chat_from_ctx || cf_routing_from_ctx {
            session_env_value(&ctx.env, API_KEY_ENV_KEYS)
        } else {
            env_value(&ctx.env, &host_env, API_KEY_ENV_KEYS)
        };
        // Host process keys (both own-provider and Cloudflare) are not part of `ctx.env`, so
        // register every secret explicitly before any validation error can be returned.
        let mut key_secrets: BTreeMap<String, String> =
            api_key_raw.iter().map(|k| ("DIRECT_API_API_KEY".to_owned(), k.trim().to_owned())).collect();
        key_secrets.extend(collect_cf_secret_env(&ctx.env, &host_env, cf_routing_from_ctx));
        let redactor = ctx.effective_redactor(Some(&key_secrets));
        let scrub = |e: SwarmError| scrub_error(&redactor, e);

        let cf_gateway = resolve_cloudflare_gateway(
            cfg.cloudflare_ai_gateway.as_ref(),
            &ctx.env,
            &ctx.non_secret_env_keys,
            &host_env,
            &ctx.metadata,
            cfg.allow_private_endpoints,
            cfg.allow_unauthenticated,
            allow_override,
            &redactor,
        )
        .map_err(&scrub)?;

        let responses_allow_loopback = !responses_from_ctx || cfg.allow_private_endpoints;
        let chat_allow_loopback = !chat_from_ctx || cfg.allow_private_endpoints;
        let responses_url =
            validate_upstream_url(&responses_raw, cfg.allow_private_endpoints, responses_allow_loopback)
                .map_err(&scrub)?;
        let chat_url =
            validate_upstream_url(&chat_raw, cfg.allow_private_endpoints, chat_allow_loopback).map_err(&scrub)?;

        let api_key = api_key_raw.map(|raw| sanitize_single_line(&raw, "api_key")).transpose()?;
        if let Some(key) = &api_key
            && reqwest::header::HeaderValue::from_str(&format!("Bearer {key}")).is_err()
        {
            return Err(SwarmError::InvalidRequest(
                "direct_api api_key contains invalid HTTP header characters".into(),
            ));
        }
        let is_loopback = is_loopback_url(&responses_url) && is_loopback_url(&chat_url);
        let has_own_auth = api_key.is_some() || is_loopback || cfg.allow_unauthenticated;
        if !has_own_auth && cf_gateway.is_none() {
            return Err(SwarmError::Harness(
                "direct_api requires OPENAI_API_KEY (or DIRECT_API_API_KEY) for remote endpoints".into(),
            ));
        }

        let non_blank = |s: &&str| !s.trim().is_empty();
        let ctx_model = ctx.model.as_deref().filter(non_blank).map(|m| sanitize_single_line(m, "model")).transpose()?;
        let explicit_cf_model = ctx_model.as_ref().filter(|m| is_workers_ai_model(m)).cloned();
        let fallback_own_model = cfg
            .default_model
            .as_deref()
            .filter(non_blank)
            .map(ToOwned::to_owned)
            .or_else(|| env_value(&ctx.env, &host_env, &["DIRECT_API_MODEL", "OPENAI_MODEL"]))
            .map(|raw| sanitize_single_line(&raw, "model"))
            .transpose()?;

        let own_model = match (&ctx_model, &fallback_own_model, &cf_gateway) {
            (Some(m), Some(fallback), Some(_)) if is_workers_ai_model(m) && !is_workers_ai_model(fallback) => {
                Some(fallback.clone())
            }
            (Some(m), _, _) => Some(m.clone()),
            (None, Some(fallback), _) => Some(fallback.clone()),
            (None, None, _) => None,
        };

        let (model, own_provider_ready) = match own_model {
            Some(m) => (m, has_own_auth),
            None => {
                if let Some(ref gw) = cf_gateway {
                    (gw.free_tier_models.first().cloned().unwrap_or_default(), false)
                } else {
                    return Err(SwarmError::InvalidRequest(
                        "direct_api requires a model (TaskRequest.model or default_model)".into(),
                    ));
                }
            }
        };

        let reasoning_effort = ctx
            .metadata
            .get(META_REASONING_EFFORT)
            .map(String::as_str)
            .filter(non_blank)
            .or(cfg.default_reasoning_effort.as_deref().filter(non_blank))
            .map(ToOwned::to_owned)
            .or_else(|| env_value(&ctx.env, &host_env, &["DIRECT_API_REASONING_EFFORT", "OPENAI_REASONING_EFFORT"]))
            .map(|raw| sanitize_single_line(&raw, "reasoning_effort"))
            .transpose()?;

        let wire_api = env_value(&ctx.env, &host_env, &["DIRECT_API_WIRE_API", "OPENAI_WIRE_API"])
            .and_then(|v| DirectApiWireApi::parse_env(&v))
            .unwrap_or(cfg.wire_api);

        let system_prompt = ctx.metadata.get(META_SYSTEM_PROMPT).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());

        let explicit_user_prompt =
            ctx.metadata.get(META_USER_PROMPT).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());

        let json_schema = match ctx.metadata.get(META_JSON_SCHEMA).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(raw_schema) => {
                let parsed: Value = serde_json::from_str(raw_schema).map_err(|e| {
                    SwarmError::InvalidRequest(format!("invalid `{META_JSON_SCHEMA}` JSON metadata: {e}"))
                })?;
                let schema_name = match ctx.metadata.get(META_JSON_SCHEMA_NAME).map(String::as_str).filter(non_blank) {
                    Some(raw_name) => sanitize_single_line(raw_name, "json_schema_name")?,
                    None => "structured_response".to_owned(),
                };
                if schema_name.len() > MAX_SCHEMA_NAME_LEN {
                    return Err(SwarmError::InvalidRequest(format!(
                        "direct_api json_schema_name exceeds {MAX_SCHEMA_NAME_LEN} bytes"
                    )));
                }
                Some((schema_name, parsed))
            }
            None => None,
        };

        let timeout = Duration::from_secs(cfg.request_timeout_secs.clamp(5, 1800));
        let allow_loopback =
            responses_allow_loopback || chat_allow_loopback || cf_gateway.as_ref().is_some_and(|g| g.allow_loopback);
        let resolver = ValidatingResolver::new(cfg.allow_private_endpoints, allow_loopback);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(30)))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(resolver))
            .build()
            .map_err(|e| {
                SwarmError::Harness(redactor.redact(&format!("failed building direct_api HTTP client: {e}")))
            })?;

        let (events_tx, _) = broadcast::channel(32);
        Ok(Self {
            session_id: ctx.session_id,
            http,
            responses_url,
            chat_url,
            api_key,
            model,
            own_provider_ready,
            explicit_cf_model,
            cf_gateway,
            free_tier_quota,
            clock,
            reasoning_effort,
            wire_api,
            system_prompt,
            explicit_user_prompt,
            json_schema,
            redactor,
            events_tx,
            cancel: CancellationToken::new(),
            history: VecDeque::new(),
            history_bytes: 0,
            used_explicit_user_prompt: false,
            import_envelope: None,
            alive: true,
        })
    }

    fn push_history(&mut self, user: String, assistant: String) {
        let pair_bytes = user.len().saturating_add(assistant.len());
        if pair_bytes > MAX_DIRECT_API_HISTORY_BYTES {
            self.history.clear();
            self.history_bytes = 0;
            return;
        }
        self.history.push_back((TurnRole::User, user));
        self.history.push_back((TurnRole::Assistant, assistant));
        self.history_bytes = self.history_bytes.saturating_add(pair_bytes);
        while self.history.len() > MAX_DIRECT_API_HISTORY_TURNS * 2 || self.history_bytes > MAX_DIRECT_API_HISTORY_BYTES
        {
            for _ in 0..2 {
                if let Some((_, evicted)) = self.history.pop_front() {
                    self.history_bytes = self.history_bytes.saturating_sub(evicted.len());
                }
            }
        }
    }

    fn build_responses_body(&self, model: &str, user_text: &str) -> Value {
        let mut input_items = Vec::new();
        for (role, text) in &self.history {
            let role_str = match role {
                TurnRole::Assistant => "assistant",
                TurnRole::System => "system",
                TurnRole::User | TurnRole::Tool => "user",
            };
            input_items.push(json!({ "role": role_str, "content": text }));
        }
        input_items.push(json!({ "role": "user", "content": user_text }));

        let mut body = json!({
            "model": model,
            "input": input_items,
        });
        if let Some(ref sys) = self.system_prompt {
            body["instructions"] = Value::String(sys.clone());
        }
        if let Some(ref effort) = self.reasoning_effort {
            body["reasoning"] = json!({ "effort": effort });
        }
        if let Some((ref name, ref schema)) = self.json_schema {
            body["text"] = json!({
                "format": {
                    "type": "json_schema",
                    "name": name,
                    "strict": true,
                    "schema": schema,
                }
            });
        }
        body
    }

    fn build_chat_body(
        &self,
        model: &str,
        user_text: &str,
        include_reasoning_effort: bool,
        include_json_schema: bool,
    ) -> Value {
        let mut messages = Vec::new();
        if let Some(ref sys) = self.system_prompt {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        for (role, text) in &self.history {
            let role_str = match role {
                TurnRole::Assistant => "assistant",
                TurnRole::System => "system",
                TurnRole::User | TurnRole::Tool => "user",
            };
            messages.push(json!({ "role": role_str, "content": text }));
        }
        messages.push(json!({ "role": "user", "content": user_text }));

        let mut body = json!({
            "model": model,
            "messages": messages,
        });
        if include_reasoning_effort && let Some(ref effort) = self.reasoning_effort {
            body["reasoning_effort"] = Value::String(effort.clone());
        }
        if include_json_schema && let Some((ref name, ref schema)) = self.json_schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": name,
                    "strict": true,
                    "schema": schema,
                }
            });
        }
        body
    }

    async fn call_responses_at(
        &self,
        url: &str,
        bearer: Option<&str>,
        extra_headers: Option<&HeaderMap>,
        user_text: &str,
    ) -> std::result::Result<(TurnOutcome, (bool, Option<String>)), UpstreamCallError> {
        let body = self.build_responses_body(&self.model, user_text);
        let (status, retry_after_ms, cache_info, raw) = self.post_json(url, &body, bearer, extra_headers).await?;
        if !status.is_success() {
            return Err(classify_http_error("responses", status.as_u16(), retry_after_ms, &raw, &self.redactor));
        }
        let parsed: Value = serde_json::from_slice(&raw)
            .map_err(|e| UpstreamCallError::fatal(SwarmError::Protocol(format!("responses invalid JSON: {e}"))))?;
        let text = extract_responses_text(&parsed).ok_or_else(|| {
            UpstreamCallError::fatal(SwarmError::Protocol("responses payload missing assistant text".into()))
        })?;
        let usage = extract_usage(&parsed);
        let stop_reason = self.redactor.redact(parsed.get("status").and_then(Value::as_str).unwrap_or("end_turn"));
        Ok((
            TurnOutcome { text: self.redactor.redact(&text), stop_reason, usage, ..TurnOutcome::default() },
            cache_info,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_chat_completions_at(
        &self,
        url: &str,
        model: &str,
        bearer: Option<&str>,
        extra_headers: Option<&HeaderMap>,
        include_reasoning_effort: bool,
        include_json_schema: bool,
        user_text: &str,
    ) -> std::result::Result<(TurnOutcome, (bool, Option<String>)), UpstreamCallError> {
        let body = self.build_chat_body(model, user_text, include_reasoning_effort, include_json_schema);
        let (status, retry_after_ms, cache_info, raw) = self.post_json(url, &body, bearer, extra_headers).await?;
        if !status.is_success() {
            return Err(classify_http_error("chat/completions", status.as_u16(), retry_after_ms, &raw, &self.redactor));
        }
        let parsed: Value = serde_json::from_slice(&raw).map_err(|e| {
            UpstreamCallError::fatal(SwarmError::Protocol(format!("chat/completions invalid JSON: {e}")))
        })?;
        let text = extract_chat_text(&parsed).ok_or_else(|| {
            UpstreamCallError::fatal(SwarmError::Protocol("chat/completions payload missing assistant content".into()))
        })?;
        let usage = extract_usage(&parsed);
        let raw_stop = parsed
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("finish_reason"))
            .and_then(Value::as_str)
            .unwrap_or("end_turn");
        let stop_reason = self.redactor.redact(raw_stop);
        Ok((
            TurnOutcome { text: self.redactor.redact(&text), stop_reason, usage, ..TurnOutcome::default() },
            cache_info,
        ))
    }

    async fn call_own_provider_at(
        &self,
        responses_url: &str,
        chat_url: &str,
        extra_headers: Option<&HeaderMap>,
        user_text: &str,
    ) -> std::result::Result<(TurnOutcome, (bool, Option<String>)), UpstreamCallError> {
        let bearer = self.api_key.as_deref();
        match self.wire_api {
            DirectApiWireApi::Responses => {
                self.call_responses_at(responses_url, bearer, extra_headers, user_text).await
            }
            DirectApiWireApi::ChatCompletions => {
                self.call_chat_completions_at(chat_url, &self.model, bearer, extra_headers, true, true, user_text).await
            }
            DirectApiWireApi::Auto => match self
                .call_responses_at(responses_url, bearer, extra_headers, user_text)
                .await
            {
                Ok(out) => Ok(out),
                Err(err) if err.retry_chat_completions => {
                    self.call_chat_completions_at(chat_url, &self.model, bearer, extra_headers, true, true, user_text)
                        .await
                }
                Err(err) => Err(err),
            },
        }
    }

    async fn try_cloudflare_free_tier(
        &self,
        gw: &ResolvedCloudflareGateway,
        user_text: &str,
    ) -> std::result::Result<TurnOutcome, FreeTierAttemptOutcome> {
        let now = (self.clock)();
        if self.reasoning_effort.is_some() && !gw.allow_reasoning_effort_on_free_tier {
            let reason = "unsupported_capability:reasoning_effort".to_owned();
            self.free_tier_quota.record_fallback(now, &reason);
            return Err(FreeTierAttemptOutcome::Failover { reason, free_quota_exhausted: false, retry_after_ms: None });
        }
        if self.json_schema.is_some() && !gw.allow_json_schema_on_free_tier {
            let reason = "unsupported_capability:json_schema".to_owned();
            self.free_tier_quota.record_fallback(now, &reason);
            return Err(FreeTierAttemptOutcome::Failover { reason, free_quota_exhausted: false, retry_after_ms: None });
        }

        let mut candidate_models: Vec<String> = Vec::with_capacity(gw.free_tier_models.len() + 1);
        if let Some(ref explicit) = self.explicit_cf_model {
            candidate_models.push(gw.endpoint_mode.normalize_model(explicit));
        }
        for m in &gw.free_tier_models {
            let norm = gw.endpoint_mode.normalize_model(m);
            if !candidate_models.contains(&norm) {
                candidate_models.push(norm);
            }
        }

        // Pure in-memory (~0ms) atomic pre-dispatch reservation prevents concurrent
        // calls from racing past the daily safety cap.
        let total_prompt_bytes = self
            .system_prompt
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(self.history_bytes)
            .saturating_add(user_text.len());
        let estimated_input_tokens = ((total_prompt_bytes as u64) / 4).max(1);
        let reserve_units = self
            .free_tier_quota
            .config()
            .estimate_reservation_units(candidate_models.first().map(String::as_str), estimated_input_tokens);

        let reservation = match self.free_tier_quota.reserve_units(now, reserve_units) {
            Ok(permit) => permit,
            Err(FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, reason }) => {
                let full_reason = format!("free_quota_exhausted:{reason}");
                self.free_tier_quota.record_fallback(now, &full_reason);
                return Err(FreeTierAttemptOutcome::Failover {
                    reason: full_reason,
                    free_quota_exhausted: true,
                    retry_after_ms: Some(reset_at_ms.saturating_sub(now)),
                });
            }
            Err(FreeTierAvailability::TransientCooldown { retry_at_ms, reason }) => {
                let full_reason = format!("gateway_cooldown:{reason}");
                self.free_tier_quota.record_fallback(now, &full_reason);
                return Err(FreeTierAttemptOutcome::Failover {
                    reason: full_reason,
                    free_quota_exhausted: false,
                    retry_after_ms: Some(retry_at_ms.saturating_sub(now)),
                });
            }
            Err(FreeTierAvailability::Available) => unreachable!("reserve_units never returns Err(Available)"),
        };

        let mut last_reason = "cloudflare_free_tier_unavailable".to_owned();
        for (idx, model_name) in candidate_models.iter().enumerate() {
            let body = self.build_chat_body(
                model_name,
                user_text,
                gw.allow_reasoning_effort_on_free_tier,
                gw.allow_json_schema_on_free_tier,
            );
            let resp =
                self.post_json(&gw.free_tier_chat_url, &body, gw.api_token.as_deref(), Some(&gw.gateway_headers)).await;
            let settle_now = (self.clock)();
            let (status, retry_after_ms, (cache_hit, cache_status), raw) = match resp {
                Ok(ok) => ok,
                Err(err) => {
                    if matches!(err.err, SwarmError::Cancelled | SwarmError::EgressBlocked(_)) {
                        reservation.release();
                        return Err(FreeTierAttemptOutcome::Fatal(err.err));
                    }
                    let failure = classify_gateway_transport_error(&err.err.to_string(), &self.redactor);
                    if let GatewayFailureClass::Transient { retry_after_ms, reason } = failure {
                        reservation.settle_transient_failure(settle_now, retry_after_ms, &reason);
                        self.emit_fallback_log(&reason);
                        return Err(FreeTierAttemptOutcome::Failover {
                            reason,
                            free_quota_exhausted: false,
                            retry_after_ms,
                        });
                    }
                    reservation.release();
                    return Err(FreeTierAttemptOutcome::Fatal(err.err));
                }
            };

            if status.is_success() {
                let parsed: Value = match serde_json::from_slice(&raw) {
                    Ok(v) => v,
                    Err(e) => {
                        let reason = format!("cloudflare_invalid_json: {e}");
                        reservation.settle_transient_failure(settle_now, None, &reason);
                        self.emit_fallback_log(&reason);
                        return Err(FreeTierAttemptOutcome::Failover {
                            reason,
                            free_quota_exhausted: false,
                            retry_after_ms: None,
                        });
                    }
                };
                let Some(text) = extract_chat_text(&parsed) else {
                    let reason = "cloudflare_missing_assistant_content".to_owned();
                    reservation.settle_transient_failure(settle_now, None, &reason);
                    self.emit_fallback_log(&reason);
                    return Err(FreeTierAttemptOutcome::Failover {
                        reason,
                        free_quota_exhausted: false,
                        retry_after_ms: None,
                    });
                };
                let usage = extract_usage(&parsed);
                let raw_stop = parsed
                    .get("choices")
                    .and_then(Value::as_array)
                    .and_then(|c| c.first())
                    .and_then(|c| c.get("finish_reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("end_turn");
                let stop_reason = self.redactor.redact(raw_stop);
                reservation.settle_success(
                    settle_now,
                    Some(model_name.as_str()),
                    cache_hit,
                    usage.input_tokens,
                    usage.output_tokens,
                );
                let snap = self.free_tier_quota.snapshot(settle_now);
                return Ok(TurnOutcome {
                    text: self.redactor.redact(&text),
                    stop_reason,
                    usage,
                    provenance: Some(ExecutionProvenance {
                        provider_used: Some(PROVIDER_CLOUDFLARE_WORKERS_AI.to_owned()),
                        model_used: Some(model_name.clone()),
                        gateway_cache_hit: cache_hit,
                        gateway_cache_status: cache_status,
                        fallback_reason: None,
                        free_quota_exhausted: snap.daily_exhausted,
                    }),
                    ..TurnOutcome::default()
                });
            }

            match classify_gateway_http_error(status.as_u16(), retry_after_ms, &raw, &self.redactor) {
                GatewayFailureClass::DailyQuotaExhausted { reason } => {
                    let reset_at_ms = reservation.settle_daily_exhaustion(settle_now, &reason);
                    self.emit_fallback_log(&reason);
                    return Err(FreeTierAttemptOutcome::Failover {
                        reason,
                        free_quota_exhausted: true,
                        retry_after_ms: Some(reset_at_ms.saturating_sub(settle_now)),
                    });
                }
                GatewayFailureClass::Transient { retry_after_ms, reason } => {
                    reservation.settle_transient_failure(settle_now, retry_after_ms, &reason);
                    self.emit_fallback_log(&reason);
                    return Err(FreeTierAttemptOutcome::Failover {
                        reason,
                        free_quota_exhausted: false,
                        retry_after_ms,
                    });
                }
                GatewayFailureClass::AuthOrConfig { reason } => {
                    reservation.settle_transient_failure(settle_now, None, &reason);
                    self.emit_fallback_log(&reason);
                    return Err(FreeTierAttemptOutcome::Failover {
                        reason,
                        free_quota_exhausted: false,
                        retry_after_ms: None,
                    });
                }
                GatewayFailureClass::UnsupportedCapability { model_not_found, reason } => {
                    last_reason = reason;
                    if model_not_found && idx + 1 < candidate_models.len() {
                        continue;
                    }
                    reservation.settle_fallback(settle_now, &last_reason);
                    self.emit_fallback_log(&last_reason);
                    return Err(FreeTierAttemptOutcome::Failover {
                        reason: last_reason,
                        free_quota_exhausted: false,
                        retry_after_ms: None,
                    });
                }
            }
        }

        reservation.settle_fallback((self.clock)(), &last_reason);
        Err(FreeTierAttemptOutcome::Failover { reason: last_reason, free_quota_exhausted: false, retry_after_ms: None })
    }

    fn emit_fallback_log(&self, reason: &str) {
        let _ = self.events_tx.send(SwarmEventKind::Log {
            level: "info".into(),
            message: self.redactor.redact(&format!("cloudflare_ai_gateway failover to own provider: {reason}")),
        });
    }

    async fn prompt_with_cloudflare_gateway(
        &self,
        gw: &ResolvedCloudflareGateway,
        user_text: &str,
    ) -> std::result::Result<TurnOutcome, UpstreamCallError> {
        let mut fallback_reason: Option<String> = None;
        let mut free_quota_exhausted = self.free_tier_quota.snapshot((self.clock)()).daily_exhausted;
        let mut free_retry_after_ms: Option<u64> = None;

        if gw.free_tier_first {
            match self.try_cloudflare_free_tier(gw, user_text).await {
                Ok(outcome) => return Ok(outcome),
                Err(FreeTierAttemptOutcome::Fatal(err)) => return Err(UpstreamCallError::fatal(err)),
                Err(FreeTierAttemptOutcome::Failover { reason, free_quota_exhausted: ex, retry_after_ms }) => {
                    fallback_reason = Some(reason);
                    free_quota_exhausted = ex;
                    free_retry_after_ms = retry_after_ms;
                }
            }
        }

        if !self.own_provider_ready {
            if free_quota_exhausted {
                return Err(UpstreamCallError::fatal(SwarmError::QuotaExhausted {
                    retry_after_ms: free_retry_after_ms,
                }));
            }
            let detail = fallback_reason.unwrap_or_else(|| "no own-token fallback provider configured".into());
            return Err(UpstreamCallError::fatal(SwarmError::Harness(self.redactor.redact(&detail))));
        }

        if let Some(ref proxy) = gw.proxy_own_provider {
            match self
                .call_own_provider_at(&proxy.responses_url, &proxy.chat_url, Some(&gw.gateway_headers), user_text)
                .await
            {
                Ok((mut outcome, (cache_hit, cache_status))) => {
                    outcome.provenance = Some(ExecutionProvenance {
                        provider_used: Some(format!("cloudflare_ai_gateway:{}", proxy.slug)),
                        model_used: Some(self.model.clone()),
                        gateway_cache_hit: cache_hit,
                        gateway_cache_status: cache_status,
                        fallback_reason,
                        free_quota_exhausted,
                    });
                    return Ok(outcome);
                }
                Err(err) if err.retry_direct_on_gateway_error => {
                    let proxy_note = format!("gateway_proxy_failed: {}", err.err);
                    self.emit_fallback_log(&proxy_note);
                    fallback_reason = Some(match fallback_reason {
                        Some(prev) => format!("{prev}; {proxy_note}"),
                        None => proxy_note,
                    });
                }
                Err(err) => return Err(err),
            }
        }

        let (mut outcome, _) = self.call_own_provider_at(&self.responses_url, &self.chat_url, None, user_text).await?;
        outcome.provenance = Some(ExecutionProvenance {
            provider_used: Some(PROVIDER_DIRECT_API.to_owned()),
            model_used: Some(self.model.clone()),
            gateway_cache_hit: false,
            gateway_cache_status: None,
            fallback_reason,
            free_quota_exhausted,
        });
        Ok(outcome)
    }

    async fn post_json(
        &self,
        url: &str,
        body: &Value,
        bearer: Option<&str>,
        extra_headers: Option<&HeaderMap>,
    ) -> std::result::Result<(reqwest::StatusCode, Option<u64>, (bool, Option<String>), Vec<u8>), UpstreamCallError>
    {
        let mut req = self.http.post(url).json(body);
        if let Some(key) = bearer {
            req = req.bearer_auth(key);
        }
        if let Some(hdrs) = extra_headers {
            for (name, val) in hdrs {
                req = req.header(name, val);
            }
        }
        let mut resp = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(UpstreamCallError::fatal(SwarmError::Cancelled)),
            res = req.send() => res.map_err(|e| {
                let blocked = error_is_egress_blocked(&e);
                let msg = self.redactor.redact(&format!("direct_api transport error: {}", e.without_url()));
                let err = if blocked { SwarmError::EgressBlocked(msg) } else { SwarmError::Harness(msg) };
                UpstreamCallError { err, retry_chat_completions: false, retry_direct_on_gateway_error: !blocked }
            })?,
        };
        let status = resp.status();
        let cache_info = parse_cache_status(resp.headers());
        let retry_after_ms = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1_000));

        if let Some(len) = resp.content_length()
            && len > MAX_DIRECT_API_RESPONSE_BYTES as u64
        {
            return Err(UpstreamCallError::fatal(SwarmError::Protocol(format!(
                "direct_api response exceeded {MAX_DIRECT_API_RESPONSE_BYTES} bytes"
            ))));
        }

        let initial_cap =
            resp.content_length().and_then(|n| usize::try_from(n).ok()).map_or(0, |n| n.min(MAX_INITIAL_RESPONSE_CAP));
        let mut buf = Vec::with_capacity(initial_cap);
        loop {
            let next = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(UpstreamCallError::fatal(SwarmError::Cancelled)),
                res = resp.chunk() => res.map_err(|e| {
                    let msg = self.redactor.redact(&format!("direct_api body read error: {}", e.without_url()));
                    UpstreamCallError {
                        err: SwarmError::Harness(msg),
                        retry_chat_completions: false,
                        retry_direct_on_gateway_error: true,
                    }
                })?,
            };
            let Some(chunk) = next else { break };
            if buf.len().saturating_add(chunk.len()) > MAX_DIRECT_API_RESPONSE_BYTES {
                return Err(UpstreamCallError::fatal(SwarmError::Protocol(format!(
                    "direct_api response exceeded {MAX_DIRECT_API_RESPONSE_BYTES} bytes"
                ))));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, retry_after_ms, cache_info, buf))
    }
}

enum FreeTierAttemptOutcome {
    Failover { reason: String, free_quota_exhausted: bool, retry_after_ms: Option<u64> },
    Fatal(SwarmError),
}

#[async_trait]
impl LiveSession for DirectApiSession {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn kind(&self) -> HarnessKind {
        HarnessKind::DirectApi
    }

    fn native_handle(&self) -> Option<String> {
        None
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        if !self.alive {
            return Err(SwarmError::Harness("direct_api session is closed".into()));
        }
        if self.cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }

        // The explicit prompt and capsule envelope are only consumed once a turn succeeds, so a
        // failed first turn can be retried without losing either.
        let first_turn_prompt = self.explicit_user_prompt.as_deref().filter(|_| !self.used_explicit_user_prompt);
        let effective_user = match &self.import_envelope {
            Some(envelope) => format!("{envelope}\n{}", first_turn_prompt.unwrap_or(text)),
            None => first_turn_prompt.unwrap_or(text).to_owned(),
        };

        let res = match &self.cf_gateway {
            Some(gw) => self.prompt_with_cloudflare_gateway(gw, &effective_user).await,
            None => self
                .call_own_provider_at(&self.responses_url, &self.chat_url, None, &effective_user)
                .await
                .map(|(out, _)| out),
        };

        match res {
            Ok(outcome) => {
                self.used_explicit_user_prompt = true;
                self.import_envelope = None;
                self.push_history(effective_user, outcome.text.clone());
                let _ = self.events_tx.send(SwarmEventKind::AgentMessageChunk { text: outcome.text.clone() });
                Ok(outcome)
            }
            Err(err) => {
                if matches!(err.err, SwarmError::Cancelled) {
                    self.cancel = CancellationToken::new();
                }
                Err(err.err)
            }
        }
    }

    fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn events(&self) -> broadcast::Receiver<SwarmEventKind> {
        self.events_tx.subscribe()
    }

    async fn export_capsule(&self) -> Result<SessionCapsule> {
        let mut capsule = SessionCapsule::new(self.session_id.clone(), HarnessKind::DirectApi, FenceToken::ZERO);
        for (role, text) in &self.history {
            capsule.turns.push(CapsuleTurn { role: *role, content: self.redactor.redact(text) });
        }
        Ok(capsule)
    }

    fn is_alive(&mut self) -> bool {
        self.alive
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        self.alive = false;
        self.cancel.cancel();
        Ok(())
    }
}

struct UpstreamCallError {
    err: SwarmError,
    retry_chat_completions: bool,
    retry_direct_on_gateway_error: bool,
}

impl UpstreamCallError {
    fn fatal(err: SwarmError) -> Self {
        Self { err, retry_chat_completions: false, retry_direct_on_gateway_error: false }
    }
}

fn classify_http_error(
    endpoint_label: &str,
    status: u16,
    retry_after_ms: Option<u64>,
    raw: &[u8],
    redactor: &LeakRedactor,
) -> UpstreamCallError {
    let bounded = &raw[..raw.len().min(MAX_DIRECT_API_ERROR_SCAN_BYTES)];
    let redacted = redactor.redact(&String::from_utf8_lossy(bounded));
    let snippet = truncate_chars(&redacted, 400);
    let lower = snippet.to_ascii_lowercase();

    if status == 429
        || lower.contains("rate_limit_exceeded")
        || lower.contains("insufficient_quota")
        || lower.contains("quota exceeded")
    {
        return UpstreamCallError::fatal(SwarmError::QuotaExhausted { retry_after_ms });
    }

    let retry_chat_completions = endpoint_label == "responses" && matches!(status, 400 | 404 | 405 | 422 | 501);
    let retry_direct_on_gateway_error = matches!(status, 500 | 502 | 503 | 504 | 520..=530);
    UpstreamCallError {
        err: SwarmError::Harness(format!("direct_api {endpoint_label} HTTP {status}: {snippet}")),
        retry_chat_completions,
        retry_direct_on_gateway_error,
    }
}

fn extract_responses_text(val: &Value) -> Option<String> {
    if let Some(s) = val.get("output_text").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_owned());
    }
    let mut chunks = Vec::new();
    if let Some(items) = val.get("output").and_then(Value::as_array) {
        for item in items {
            if let Some(parts) = item.get("content").and_then(Value::as_array) {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        chunks.push(t);
                    }
                }
            }
        }
    }
    let joined = chunks.join("");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn extract_chat_text(val: &Value) -> Option<String> {
    let msg = val.get("choices")?.as_array()?.first()?.get("message")?;
    if let Some(s) = msg.get("content").and_then(Value::as_str) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(parts) = msg.get("content").and_then(Value::as_array) {
        let joined: String = parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect();
        let trimmed = joined.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn extract_usage(val: &Value) -> Usage {
    let Some(u) = val.get("usage").and_then(Value::as_object) else {
        return Usage::default();
    };
    let input_tokens = u.get("input_tokens").or_else(|| u.get("prompt_tokens")).and_then(Value::as_u64).unwrap_or(0);
    let output_tokens =
        u.get("output_tokens").or_else(|| u.get("completion_tokens")).and_then(Value::as_u64).unwrap_or(0);
    let cached_input_tokens = u
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| u.get("prompt_tokens_details").and_then(|d| d.get("cached_tokens")))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Usage { input_tokens, output_tokens, cached_input_tokens, cost_micro_usd: 0 }
}
