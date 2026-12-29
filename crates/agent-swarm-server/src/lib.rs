//! # agent-swarm-server
//!
//! Axum HTTP/Protobuf + JSON/SSE control plane for [`SwarmOrchestrator`]:
//!
//! | Method | Path | Description |
//! |---|---|---|
//! | `POST` | `/v1/tasks[?wait=true]` | Submit a task (202 + URLs, or 200 `TaskResult` when waiting) |
//! | `GET` | `/v1/tasks/{id}` | Task snapshot |
//! | `GET` | `/v1/tasks/{id}/events[?after_seq=N]` | Length-delimited Protobuf stream or SSE stream (`Last-Event-ID`) |
//! | `GET` | `/v1/tasks/{id}/trajectory` | Projected trajectory document (replay-only) |
//! | `POST` | `/v1/tasks/{id}/cancel` | Cancel a task |
//! | `POST` | `/v1/sessions/{id}/cancel` | Cancel a session's in-flight turn |
//! | `GET` | `/v1/sessions/{id}/capsule` | Export a portable session capsule |
//! | `DELETE` | `/v1/sessions/{id}` | Close a session |
//! | `GET` | `/v1/pool/status` | Warm pool status |
//! | `GET` | `/v1/quota/status` | Credential pool + budget ledger |
//! | `GET` | `/metrics` | Prometheus metrics |
//! | `GET` | `/healthz` | Liveness (unauthenticated) |

pub mod admission;
pub mod config;
pub mod proto;
mod rpc;
pub mod tiering_routes;
pub mod workflow_routes;

pub use proto::{PROTOBUF_CONTENT_TYPE, pb};

use agent_swarm_core::{SessionId, SwarmError, SwarmEvent, TaskId, TaskRequest, TaskResult};
use agent_swarm_orchestrator::SwarmOrchestrator;
use agent_swarm_orchestrator::task::{TaskError, TaskHandle};
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Version, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use prost::Message as _;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, watch};

/// Shared server state passed to [`router`] and [`router_with_options`].
#[derive(Clone)]
pub struct AppState {
    /// Orchestrator.
    pub orchestrator: Arc<SwarmOrchestrator>,
    /// Data-plane bearer token (`None` disables auth; only allowed on loopback binds).
    pub token: Option<Arc<str>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").field("auth", &self.token.is_some()).finish()
    }
}

/// Additional hardening and multi-tenant options for [`router_with_options`].
#[derive(Clone, Default)]
pub struct RouterOptions {
    /// Separate operator admin bearer token required for global tiering/scheduler mutations.
    pub admin_token: Option<Arc<str>>,
    /// Map of bearer token -> authenticated `tenant_id` (all tokens compared in constant time).
    pub tenant_tokens: HashMap<String, String>,
    /// Optional human-UI session bearer token mapped to [`CallerScope::HumanUi`].
    pub human_ui_token: Option<Arc<str>>,
    /// Map of bearer token -> sandboxed agent session id mapped to [`CallerScope::SandboxedAgent`].
    pub agent_tokens: HashMap<String, String>,
    /// Explicit lowercase hostnames (without port) allowed in the `Host` header.
    pub allowed_hosts: Vec<String>,
    /// When `true` and `allowed_hosts` is empty, allow non-loopback `Host` headers on authenticated binds.
    pub allow_remote_hosts: bool,
    /// Explicit browser `Origin` header values permitted on state-changing requests (empty = reject all).
    pub allowed_origins: Vec<String>,
    /// Require an explicit `admin_token` for mutating tiering/scheduler routes when `AppState::token` is set.
    pub require_explicit_admin_token: bool,
    /// Optional shutdown signal watch receiver; when `true`, SSE streams close and `wait=true` returns 503.
    pub shutdown: Option<watch::Receiver<bool>>,
}

impl std::fmt::Debug for RouterOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterOptions")
            .field("has_admin_token", &self.admin_token.is_some())
            .field("tenant_token_count", &self.tenant_tokens.len())
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allow_remote_hosts", &self.allow_remote_hosts)
            .field("require_explicit_admin_token", &self.require_explicit_admin_token)
            .finish()
    }
}

/// Authenticated caller scope attached to request extensions by `auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerScope {
    /// Full operator/admin scope (may mutate global tiering/scheduler state).
    Admin,
    /// Shared data-plane operator token (may manage tasks/sessions/reads, not mutate global tiering state).
    DataPlane,
    /// Tenant-scoped caller bound to one canonical `tenant_id`.
    Tenant(String),
    /// Human operator acting through an authenticated UI session.
    HumanUi,
    /// Sandboxed agent caller strictly limited by [`admission::RPC_ADMISSION_MATRIX`].
    SandboxedAgent(String),
}

impl CallerScope {
    pub(crate) fn tenant(&self) -> Option<&str> {
        match self {
            Self::Tenant(t) => Some(t.as_str()),
            Self::Admin | Self::DataPlane | Self::HumanUi | Self::SandboxedAgent(_) => None,
        }
    }

    pub(crate) fn sandboxed_agent(&self) -> Option<&str> {
        match self {
            Self::SandboxedAgent(a) => Some(a.as_str()),
            Self::Admin | Self::DataPlane | Self::Tenant(_) | Self::HumanUi => None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ServerState {
    pub(crate) orchestrator: Arc<SwarmOrchestrator>,
    token: Option<Arc<str>>,
    admin_token: Option<Arc<str>>,
    human_ui_token: Option<Arc<str>>,
    tenant_tokens: Arc<Vec<(Arc<str>, String)>>,
    agent_tokens: Arc<Vec<(Arc<str>, String)>>,
    allowed_hosts: Arc<Vec<String>>,
    allow_remote_hosts: bool,
    allowed_origins: Arc<Vec<String>>,
    require_explicit_admin_token: bool,
    pub(crate) shutdown: watch::Receiver<bool>,
    _shutdown_tx: Option<Arc<watch::Sender<bool>>>,
}

impl ServerState {
    /// Returns `true` ONLY when `caller` is permitted to exercise `HumanUi`
    /// capabilities (receiving `ui_nonce` and approving pending HITL permissions).
    pub(crate) fn can_act_as_human_ui(&self, caller: &CallerScope) -> bool {
        match caller {
            CallerScope::HumanUi => true,
            CallerScope::Admin => self.human_ui_token.is_none(),
            CallerScope::DataPlane | CallerScope::Tenant(_) | CallerScope::SandboxedAgent(_) => false,
        }
    }
}

/// Wire encoding negotiated per request/response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    /// JSON (`application/json`).
    Json,
    /// Binary Protobuf (`application/x-protobuf`).
    Protobuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventsFormat {
    ProtobufStream,
    ProtobufSse,
    JsonSse,
}

/// Typed HTTP error response (supports JSON and binary Protobuf).
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: String,
    message: String,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self { status, code: code.into(), message: message.into() }
    }

    fn into_format_response(self, fmt: WireFormat) -> Response {
        match fmt {
            WireFormat::Json => {
                (self.status, Json(json!({ "error": { "code": self.code, "message": self.message } }))).into_response()
            }
            WireFormat::Protobuf => pb_response(self.status, &proto::api_error_to_pb(&self.code, &self.message)),
        }
    }
}

pub(crate) fn api_err_from_swarm(orch: &SwarmOrchestrator, e: SwarmError) -> ApiError {
    let scrubbed = orch.scrub_error(e);
    ApiError {
        status: StatusCode::from_u16(scrubbed.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        code: scrubbed.code().into(),
        message: scrubbed.to_string(),
    }
}

pub(crate) fn api_err_from_task(orch: &SwarmOrchestrator, e: TaskError) -> ApiError {
    ApiError {
        status: StatusCode::from_u16(e.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        code: e.code,
        message: orch.scrub_text(&e.message),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.into_format_response(WireFormat::Json)
    }
}

pub(crate) struct NegotiatedError(pub(crate) WireFormat, pub(crate) ApiError);

impl IntoResponse for NegotiatedError {
    fn into_response(self) -> Response {
        self.1.into_format_response(self.0)
    }
}

type ApiResult<T> = Result<T, ApiError>;
pub(crate) type NegResult<T> = Result<T, NegotiatedError>;

pub(crate) fn require_operator_read(caller: &CallerScope) -> ApiResult<()> {
    match caller {
        CallerScope::Admin | CallerScope::DataPlane | CallerScope::HumanUi => Ok(()),
        CallerScope::Tenant(_) | CallerScope::SandboxedAgent(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "tenant-scoped or agent credentials cannot read global pool, quota, or metrics endpoints",
        )),
    }
}

pub(crate) fn bind_caller_tenant(req: &mut TaskRequest, caller: &CallerScope) -> ApiResult<()> {
    if let CallerScope::Tenant(t) = caller {
        if let Some(ref requested) = req.tenant_id {
            if requested.trim() != t.as_str() {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "TENANT_MISMATCH",
                    "request tenant_id does not match authenticated caller tenant",
                ));
            }
        }
        req.tenant_id = Some(t.clone());
        req.multi_tenant = true;
    }
    Ok(())
}

pub(crate) async fn wait_task_with_shutdown(
    state: &ServerState,
    handle: TaskHandle,
) -> Result<TaskResult, Result<TaskError, ApiError>> {
    let mut shutdown = state.shutdown.clone();
    if *shutdown.borrow() {
        return Err(Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "SHUTTING_DOWN", "server is shutting down")));
    }
    tokio::select! {
        biased;
        fired = async { shutdown.wait_for(|v| *v).await.is_ok() } => {
            if fired {
                return Err(Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "SHUTTING_DOWN", "server is shutting down")));
            }
            handle.wait().await.map_err(Ok)
        }
        res = handle.wait() => res.map_err(Ok),
    }
}

fn media_type(raw: &str) -> &str {
    raw.split(';').next().map(str::trim).unwrap_or("")
}

fn is_protobuf_media(media: &str) -> bool {
    media.eq_ignore_ascii_case(PROTOBUF_CONTENT_TYPE) || media.eq_ignore_ascii_case("application/protobuf")
}

fn is_cors_safelisted_media(media: &str) -> bool {
    media.eq_ignore_ascii_case("text/plain")
        || media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || media.eq_ignore_ascii_case("multipart/form-data")
}

pub(crate) fn request_wire_format(headers: &HeaderMap, body_non_empty: bool) -> ApiResult<WireFormat> {
    let Some(raw) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        if body_non_empty {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "UNSUPPORTED",
                "missing Content-Type header (expected application/json or application/x-protobuf)",
            ));
        }
        return Ok(WireFormat::Json);
    };
    let media = media_type(raw);
    if is_protobuf_media(media) {
        return Ok(WireFormat::Protobuf);
    }
    if media.eq_ignore_ascii_case("application/json") {
        return Ok(WireFormat::Json);
    }
    Err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED", format!("unsupported content-type `{media}`")))
}

fn accept_q(item: &str) -> f32 {
    for param in item.split(';').skip(1) {
        let param = param.trim();
        if let Some(val) = param.strip_prefix("q=").or_else(|| param.strip_prefix("Q=")) {
            if let Ok(q) = val.trim().parse::<f32>() {
                return if q.is_finite() { q.clamp(0.0, 1.0) } else { 0.0 };
            }
        }
    }
    1.0
}

pub(crate) fn response_wire_format(headers: &HeaderMap) -> WireFormat {
    let mut pb_best: Option<(f32, usize)> = None;
    let mut json_best: Option<(f32, usize)> = None;
    if let Some(raw) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        for (idx, item) in raw.split(',').enumerate() {
            let media = media_type(item);
            let q = accept_q(item);
            if q <= 0.0 {
                continue;
            }
            if is_protobuf_media(media) && pb_best.is_none_or(|(bq, _)| q > bq) {
                pb_best = Some((q, idx));
            } else if media.eq_ignore_ascii_case("application/json") && json_best.is_none_or(|(bq, _)| q > bq) {
                json_best = Some((q, idx));
            }
        }
    }
    match (pb_best, json_best) {
        (Some((pq, pi)), Some((jq, ji))) => {
            if pq > jq || (pq == jq && pi < ji) {
                WireFormat::Protobuf
            } else {
                WireFormat::Json
            }
        }
        (Some(_), None) => WireFormat::Protobuf,
        (None, Some(_)) => WireFormat::Json,
        (None, None) => request_wire_format(headers, false).unwrap_or(WireFormat::Json),
    }
}

fn events_wire_format(headers: &HeaderMap, query_format: Option<&str>) -> EventsFormat {
    if query_format.is_some_and(|f| f.eq_ignore_ascii_case("protobuf"))
        || headers
            .get("x-swarm-format")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("protobuf"))
    {
        return EventsFormat::ProtobufSse;
    }

    let mut pb_best: Option<(f32, usize)> = None;
    let mut sse_best: Option<(f32, usize)> = None;
    if let Some(raw) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        for (idx, item) in raw.split(',').enumerate() {
            let media = media_type(item);
            let q = accept_q(item);
            if q <= 0.0 {
                continue;
            }
            if is_protobuf_media(media) && pb_best.is_none_or(|(bq, _)| q > bq) {
                pb_best = Some((q, idx));
            } else if media.eq_ignore_ascii_case("text/event-stream") && sse_best.is_none_or(|(bq, _)| q > bq) {
                sse_best = Some((q, idx));
            }
        }
    }
    match (pb_best, sse_best) {
        (Some((pq, pi)), Some((sq, si))) if pq > sq || (pq == sq && pi < si) => EventsFormat::ProtobufStream,
        (Some(_), None) => EventsFormat::ProtobufStream,
        _ => EventsFormat::JsonSse,
    }
}

pub(crate) fn pb_response<M: prost::Message>(status: StatusCode, msg: &M) -> Response {
    (status, [(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE))], msg.encode_to_vec())
        .into_response()
}

pub(crate) fn decode_pb<M: prost::Message + Default>(
    state: &ServerState,
    body: &[u8],
    fmt: WireFormat,
    what: &str,
) -> Result<M, NegotiatedError> {
    M::decode(body).map_err(|e| {
        let msg = state.orchestrator.scrub_text(&format!("invalid {what}: {e}"));
        NegotiatedError(fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
    })
}

/// Validate a configured bearer token (rejects empty/whitespace-only,
/// leading/trailing whitespace padding, or ASCII control characters).
#[must_use]
pub fn is_valid_configured_token(token: &str) -> bool {
    !token.is_empty() && token.trim() == token && !token.bytes().any(|b| b.is_ascii_control())
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Constant-time bearer token check (rejects control characters and pre-trim whitespace padding).
pub fn token_matches(expected: &str, header_value: Option<&HeaderValue>) -> bool {
    if !is_valid_configured_token(expected) {
        return false;
    }
    let Some(raw) = header_value.and_then(|v| v.to_str().ok()) else { return false };
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let Some(presented) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")) else { return false };
    ct_str_eq(expected, presented)
}

fn extract_host_without_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0)) {
            return None;
        }
        return Some(inner.to_ascii_lowercase());
    }
    let host = match trimmed.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok_and(|n| n > 0) => h,
        Some(_) => return None,
        None => trimmed,
    };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host == "localhost"
}

fn is_state_changing(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
}

async fn csrf_and_host_guard(State(state): State<ServerState>, req: Request, next: Next) -> Response {
    let fmt = response_wire_format(req.headers());
    let has_any_auth = state.token.is_some()
        || state.admin_token.is_some()
        || state.human_ui_token.is_some()
        || !state.tenant_tokens.is_empty()
        || !state.agent_tokens.is_empty();
    let enforce_host = !state.allowed_hosts.is_empty() || !has_any_auth || !state.allow_remote_hosts;

    if enforce_host {
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let first = hosts.next();
        let dup = hosts.next().is_some();
        if dup {
            return ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HOST", "duplicate Host header")
                .into_format_response(fmt);
        }
        match first.and_then(|v| v.to_str().ok()) {
            Some(raw) => {
                let Some(host) = extract_host_without_port(raw) else {
                    return ApiError::new(StatusCode::MISDIRECTED_REQUEST, "INVALID_HOST", "malformed Host header")
                        .into_format_response(fmt);
                };
                let ok = if state.allowed_hosts.is_empty() {
                    is_loopback_host(&host)
                } else {
                    is_loopback_host(&host) || state.allowed_hosts.iter().any(|h| h == &host)
                };
                if !ok {
                    return ApiError::new(
                        StatusCode::FORBIDDEN,
                        "FORBIDDEN_HOST",
                        "Host header rejected by DNS-rebinding guard",
                    )
                    .into_format_response(fmt);
                }
            }
            None if req.version() >= Version::HTTP_11 && req.version() != Version::HTTP_2 => {
                return ApiError::new(StatusCode::BAD_REQUEST, "MISSING_HOST", "missing Host header")
                    .into_format_response(fmt);
            }
            None => {}
        }
    }

    if req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
    {
        return ApiError::new(StatusCode::FORBIDDEN, "CSRF_REJECTED", "cross-site browser request rejected")
            .into_format_response(fmt);
    }

    if is_state_changing(req.method()) {
        if let Some(origin) = req.headers().get(header::ORIGIN) {
            let allowed = origin
                .to_str()
                .ok()
                .is_some_and(|o| state.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(o.trim())));
            if !allowed {
                return ApiError::new(StatusCode::FORBIDDEN, "CSRF_REJECTED", "Origin header not allowed")
                    .into_format_response(fmt);
            }
        }
        if let Some(ct) = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            let media = media_type(ct);
            if is_cors_safelisted_media(media) {
                return ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "UNSUPPORTED",
                    format!("unsupported content-type `{media}`"),
                )
                .into_format_response(fmt);
            }
        }
    }

    next.run(req).await
}

async fn auth(State(state): State<ServerState>, mut req: Request, next: Next) -> Response {
    let has_any = state.token.is_some()
        || state.admin_token.is_some()
        || state.human_ui_token.is_some()
        || !state.tenant_tokens.is_empty()
        || !state.agent_tokens.is_empty();
    let scope = if !has_any {
        Some(CallerScope::Admin)
    } else {
        let mut hdrs = req.headers().get_all(header::AUTHORIZATION).iter();
        let first = hdrs.next();
        let has_duplicate = hdrs.next().is_some();
        if has_duplicate {
            None
        } else if let Some(raw) = first.and_then(|v| v.to_str().ok()) {
            if raw.bytes().any(|b| b.is_ascii_control()) {
                None
            } else if let Some(presented) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")) {
                let mut matched: Option<CallerScope> = None;
                if let Some(ref admin) = state.admin_token {
                    if is_valid_configured_token(admin) && ct_str_eq(admin, presented) {
                        matched = Some(CallerScope::Admin);
                    }
                }
                if let Some(ref human_ui) = state.human_ui_token {
                    if is_valid_configured_token(human_ui) && ct_str_eq(human_ui, presented) && matched.is_none() {
                        matched = Some(CallerScope::HumanUi);
                    }
                }
                for (tok, tenant) in state.tenant_tokens.iter() {
                    if is_valid_configured_token(tok) && ct_str_eq(tok, presented) && matched.is_none() {
                        matched = Some(CallerScope::Tenant(tenant.clone()));
                    }
                }
                for (tok, agent_id) in state.agent_tokens.iter() {
                    if is_valid_configured_token(tok) && ct_str_eq(tok, presented) && matched.is_none() {
                        matched = Some(CallerScope::SandboxedAgent(agent_id.clone()));
                    }
                }
                if let Some(ref expected) = state.token {
                    if is_valid_configured_token(expected) && ct_str_eq(expected, presented) && matched.is_none() {
                        matched = Some(if state.require_explicit_admin_token {
                            CallerScope::DataPlane
                        } else {
                            CallerScope::Admin
                        });
                    }
                }
                matched
            } else {
                None
            }
        } else {
            None
        }
    };
    let Some(caller) = scope else {
        let fmt = response_wire_format(req.headers());
        let mut resp = ApiError::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing or invalid bearer token")
            .into_format_response(fmt);
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
    };
    req.extensions_mut().insert(caller);
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

/// Build the HTTP router with fail-closed default options.
///
/// When `state.token` is `Some(_)`, mutating global tiering/scheduler routes
/// require an explicit `admin_token` passed via [`router_with_options`].
pub fn router(state: AppState) -> Router {
    let require_explicit_admin_token = state.token.is_some();
    router_with_options(state, RouterOptions { require_explicit_admin_token, ..RouterOptions::default() })
}

/// Build the HTTP router with explicit admin/tenant tokens, host allowlist, and shutdown signal.
pub fn router_with_options(state: AppState, opts: RouterOptions) -> Router {
    let (_shutdown_tx, shutdown) = match opts.shutdown {
        Some(rx) => (None, rx),
        None => {
            let (tx, rx) = watch::channel(false);
            (Some(Arc::new(tx)), rx)
        }
    };
    let tenant_tokens: Vec<(Arc<str>, String)> =
        opts.tenant_tokens.into_iter().map(|(k, v)| (Arc::from(k), v)).collect();
    let agent_tokens: Vec<(Arc<str>, String)> = opts.agent_tokens.into_iter().map(|(k, v)| (Arc::from(k), v)).collect();
    let internal = ServerState {
        orchestrator: state.orchestrator,
        token: state.token,
        admin_token: opts.admin_token,
        human_ui_token: opts.human_ui_token,
        tenant_tokens: Arc::new(tenant_tokens),
        agent_tokens: Arc::new(agent_tokens),
        allowed_hosts: Arc::new(opts.allowed_hosts.into_iter().map(|h| h.trim().to_ascii_lowercase()).collect()),
        allow_remote_hosts: opts.allow_remote_hosts,
        allowed_origins: Arc::new(opts.allowed_origins),
        require_explicit_admin_token: opts.require_explicit_admin_token,
        shutdown,
        _shutdown_tx,
    };
    let protected = Router::new()
        .route("/v1/tasks", post(submit_task))
        .route("/v1/tasks/{id}", get(get_task))
        .route("/v1/tasks/{id}/events", get(task_events))
        .route("/v1/tasks/{id}/trajectory", get(get_task_trajectory))
        .route("/v1/tasks/{id}/cancel", post(cancel_task))
        .route("/v1/sessions/{id}/cancel", post(cancel_session))
        .route("/v1/sessions/{id}/capsule", get(export_capsule))
        .route("/v1/sessions/{id}", axum::routing::delete(close_session))
        .route("/v1/sessions/{id}/steer", post(workflow_routes::steer_session_http))
        .route("/v1/sessions/{id}/follow-up", post(workflow_routes::queue_follow_up_http))
        .route("/v1/sessions/{id}/fork", post(workflow_routes::fork_session_http))
        .route("/v1/sessions/{id}/rewind", post(workflow_routes::rewind_session_http))
        .route("/v1/pool/status", get(pool_status))
        .route("/v1/quota/status", get(quota_status))
        .route("/v1/models/tiers", get(tiering_routes::get_model_tiers))
        .route("/v1/models/select", post(tiering_routes::select_model))
        .route("/v1/models/plan-workflow", post(tiering_routes::plan_workflow))
        .route("/v1/models/buckets", post(tiering_routes::update_buckets))
        .route("/v1/quota/scheduler/tick", post(tiering_routes::scheduler_tick))
        .route("/v1/quota/scheduler/probe-result", post(tiering_routes::record_probe_result))
        .route("/v1/workflow/runs", post(workflow_routes::create_run))
        .route("/v1/workflow/dags", post(workflow_routes::submit_dag))
        .route("/v1/workflow/tasks/claim", post(workflow_routes::claim_task))
        .route("/v1/workflow/tasks/update", post(workflow_routes::update_workflow_task))
        .route("/v1/dispatches/abandon", post(workflow_routes::abandon_dispatch))
        .route("/v1/dispatches/release", post(workflow_routes::release_slot))
        .route("/v1/workflow/board/messages", post(workflow_routes::post_message))
        .route("/v1/workflow/board/read", post(workflow_routes::read_board))
        .route("/v1/workflow/deliberations/start", post(workflow_routes::start_deliberation))
        .route("/v1/workflow/deliberations/propose", post(workflow_routes::propose_deliberation))
        .route("/v1/workflow/deliberations/critique", post(workflow_routes::critique_deliberation))
        .route("/v1/workflow/deliberations/execute", post(workflow_routes::execute_deliberation))
        .route("/v1/hitl/decision-gates", post(workflow_routes::create_decision_gate))
        .route("/v1/hitl/permissions", get(workflow_routes::list_pending_permissions))
        .route("/v1/hitl/permissions/resolve", post(workflow_routes::resolve_permission))
        .route("/v1/hitl/questions/answer", post(workflow_routes::answer_question))
        .route("/v1/memory/query", post(workflow_routes::query_memory))
        .route("/v1/memory/propose", post(workflow_routes::propose_memory))
        .route("/v1/federation/dispatches", get(workflow_routes::list_federated_dispatches))
        .route("/agent_swarm.v1.AgentSwarmService/SubmitTask", post(rpc::rpc_submit_task))
        .route("/agent_swarm.v1.AgentSwarmService/GetTask", post(rpc::rpc_get_task))
        .route("/agent_swarm.v1.AgentSwarmService/StreamEvents", post(rpc::rpc_stream_events))
        .route("/agent_swarm.v1.AgentSwarmService/GetTaskTrajectory", post(workflow_routes::rpc_get_task_trajectory))
        .route("/agent_swarm.v1.AgentSwarmService/CancelTask", post(rpc::rpc_cancel_task))
        .route("/agent_swarm.v1.AgentSwarmService/CancelSession", post(rpc::rpc_cancel_session))
        .route("/agent_swarm.v1.AgentSwarmService/ExportCapsule", post(rpc::rpc_export_capsule))
        .route("/agent_swarm.v1.AgentSwarmService/CloseSession", post(rpc::rpc_close_session))
        .route("/agent_swarm.v1.AgentSwarmService/GetPoolStatus", post(rpc::rpc_get_pool_status))
        .route("/agent_swarm.v1.AgentSwarmService/GetQuotaStatus", post(rpc::rpc_get_quota_status))
        .route("/agent_swarm.v1.AgentSwarmService/GetModelTiers", post(workflow_routes::rpc_get_model_tiers))
        .route("/agent_swarm.v1.AgentSwarmService/SelectModel", post(workflow_routes::rpc_select_model))
        .route("/agent_swarm.v1.AgentSwarmService/PlanWorkflow", post(workflow_routes::rpc_plan_workflow))
        .route("/agent_swarm.v1.AgentSwarmService/UpdateBuckets", post(workflow_routes::rpc_update_buckets))
        .route("/agent_swarm.v1.AgentSwarmService/SchedulerTick", post(workflow_routes::rpc_scheduler_tick))
        .route("/agent_swarm.v1.AgentSwarmService/RecordProbeResult", post(workflow_routes::rpc_record_probe_result))
        .route("/agent_swarm.v1.AgentSwarmService/CreateRun", post(workflow_routes::create_run))
        .route("/agent_swarm.v1.AgentSwarmService/SubmitDag", post(workflow_routes::submit_dag))
        .route("/agent_swarm.v1.AgentSwarmService/ClaimTask", post(workflow_routes::claim_task))
        .route("/agent_swarm.v1.AgentSwarmService/UpdateWorkflowTask", post(workflow_routes::update_workflow_task))
        .route("/agent_swarm.v1.AgentSwarmService/AbandonDispatch", post(workflow_routes::abandon_dispatch))
        .route("/agent_swarm.v1.AgentSwarmService/ReleaseSlot", post(workflow_routes::release_slot))
        .route("/agent_swarm.v1.AgentSwarmService/PostMessage", post(workflow_routes::post_message))
        .route("/agent_swarm.v1.AgentSwarmService/ReadBoard", post(workflow_routes::read_board))
        .route("/agent_swarm.v1.AgentSwarmService/StartDeliberation", post(workflow_routes::start_deliberation))
        .route("/agent_swarm.v1.AgentSwarmService/ProposeDeliberation", post(workflow_routes::propose_deliberation))
        .route("/agent_swarm.v1.AgentSwarmService/CritiqueDeliberation", post(workflow_routes::critique_deliberation))
        .route("/agent_swarm.v1.AgentSwarmService/ExecuteDeliberation", post(workflow_routes::execute_deliberation))
        .route("/agent_swarm.v1.AgentSwarmService/CreateDecisionGate", post(workflow_routes::create_decision_gate))
        .route(
            "/agent_swarm.v1.AgentSwarmService/ListPendingPermissions",
            post(workflow_routes::list_pending_permissions),
        )
        .route("/agent_swarm.v1.AgentSwarmService/ResolvePermission", post(workflow_routes::resolve_permission))
        .route("/agent_swarm.v1.AgentSwarmService/SteerSession", post(workflow_routes::steer_session_rpc))
        .route("/agent_swarm.v1.AgentSwarmService/QueueFollowUp", post(workflow_routes::queue_follow_up_rpc))
        .route("/agent_swarm.v1.AgentSwarmService/AnswerQuestion", post(workflow_routes::answer_question))
        .route("/agent_swarm.v1.AgentSwarmService/ForkSession", post(workflow_routes::fork_session_rpc))
        .route("/agent_swarm.v1.AgentSwarmService/RewindSession", post(workflow_routes::rewind_session_rpc))
        .route("/agent_swarm.v1.AgentSwarmService/QueryMemory", post(workflow_routes::query_memory))
        .route("/agent_swarm.v1.AgentSwarmService/ProposeMemory", post(workflow_routes::propose_memory))
        .route(
            "/agent_swarm.v1.AgentSwarmService/ListFederatedDispatches",
            post(workflow_routes::list_federated_dispatches),
        )
        .route("/metrics", get(metrics))
        .route_layer(middleware::from_fn(admission::rpc_admission_guard))
        .route_layer(middleware::from_fn_with_state(internal.clone(), auth));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(protected)
        .layer(middleware::from_fn_with_state(internal.clone(), csrf_and_host_guard))
        .layer(middleware::from_fn(security_headers))
        .with_state(internal)
}

/// Refuse unsafe bind configurations (fail closed).
pub fn validate_bind(addr: &SocketAddr, token: Option<&str>, allow_remote: bool) -> Result<(), String> {
    let loopback = addr.ip().is_loopback();
    if !loopback && !allow_remote {
        return Err(format!("refusing to bind non-loopback address {addr} without --allow-remote"));
    }
    if !loopback && token.is_none_or(str::is_empty) {
        return Err(format!("refusing to bind non-loopback address {addr} without a bearer token"));
    }
    if let Some(t) = token.filter(|t| !t.is_empty()) {
        if !is_valid_configured_token(t) {
            return Err(
                "bearer token must not be whitespace-only, padded with whitespace, or contain control characters"
                    .into(),
            );
        }
        if t.len() < 16 {
            return Err("bearer token must be at least 16 characters".into());
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SubmitQuery {
    #[serde(default)]
    wait: bool,
}

async fn submit_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Query(q): Query<SubmitQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let resp_fmt = response_wire_format(&headers);
    let req_fmt = request_wire_format(&headers, !body.is_empty()).map_err(|e| NegotiatedError(resp_fmt, e))?;
    let msg_hint = headers.get("x-protobuf-message").and_then(|v| v.to_str().ok()).unwrap_or("");

    if req_fmt == WireFormat::Protobuf && msg_hint.eq_ignore_ascii_case("SubmitTaskRequest") {
        let pb_req: pb::SubmitTaskRequest = decode_pb(&state, &body, resp_fmt, "submit task request")?;
        let task_pb = pb_req.task.ok_or_else(|| {
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "missing task"))
        })?;
        let mut req = proto::task_request_from_pb(task_pb).map_err(|e| {
            let msg = state.orchestrator.scrub_text(&format!("invalid task request: {e}"));
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
        })?;
        bind_caller_tenant(&mut req, &caller).map_err(|e| NegotiatedError(resp_fmt, e))?;
        let wait = pb_req.wait || q.wait;
        let handle = state
            .orchestrator
            .submit(req)
            .map_err(|e| NegotiatedError(resp_fmt, api_err_from_swarm(&state.orchestrator, e)))?;
        let id = handle.task_id.to_string();
        let result = if wait {
            let res = wait_task_with_shutdown(&state, handle).await.map_err(|e| match e {
                Ok(te) => NegotiatedError(resp_fmt, api_err_from_task(&state.orchestrator, te)),
                Err(api) => NegotiatedError(resp_fmt, api),
            })?;
            Some(proto::task_result_to_pb(&res))
        } else {
            None
        };
        let status = if wait { StatusCode::OK } else { StatusCode::ACCEPTED };
        return Ok(pb_response(
            status,
            &pb::SubmitTaskResponse {
                events_url: format!("/v1/tasks/{id}/events"),
                status_url: format!("/v1/tasks/{id}"),
                task_id: id,
                result,
            },
        ));
    }

    let mut req: TaskRequest = match req_fmt {
        WireFormat::Protobuf => {
            let pb_req: pb::TaskRequest = decode_pb(&state, &body, resp_fmt, "task request")?;
            proto::task_request_from_pb(pb_req).map_err(|e| {
                let msg = state.orchestrator.scrub_text(&format!("invalid task request: {e}"));
                NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
            })?
        }
        WireFormat::Json => serde_json::from_slice(&body).map_err(|e| {
            let msg = state.orchestrator.scrub_text(&format!("invalid task request: {e}"));
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
        })?,
    };
    bind_caller_tenant(&mut req, &caller).map_err(|e| NegotiatedError(resp_fmt, e))?;

    let handle = state
        .orchestrator
        .submit(req)
        .map_err(|e| NegotiatedError(resp_fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    if q.wait {
        let result = wait_task_with_shutdown(&state, handle).await.map_err(|e| match e {
            Ok(te) => NegotiatedError(resp_fmt, api_err_from_task(&state.orchestrator, te)),
            Err(api) => NegotiatedError(resp_fmt, api),
        })?;
        return Ok(match resp_fmt {
            WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::task_result_to_pb(&result)),
            WireFormat::Json => (StatusCode::OK, Json(result)).into_response(),
        });
    }
    let id = handle.task_id.to_string();
    let events_url = format!("/v1/tasks/{id}/events");
    let status_url = format!("/v1/tasks/{id}");
    Ok(match resp_fmt {
        WireFormat::Protobuf => pb_response(
            StatusCode::ACCEPTED,
            &pb::SubmitTaskResponse { task_id: id, events_url, status_url, result: None },
        ),
        WireFormat::Json => {
            (StatusCode::ACCEPTED, Json(json!({ "task_id": id, "events_url": events_url, "status_url": status_url })))
                .into_response()
        }
    })
}

async fn get_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let snap = state.orchestrator.task_for_tenant(&TaskId::new(id.clone()), caller.tenant()).ok_or_else(|| {
        NegotiatedError(fmt, ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")))
    })?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::task_snapshot_to_pb(&snap)),
        WireFormat::Json => Json(snap).into_response(),
    })
}

async fn get_task_trajectory(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
) -> std::result::Result<Response, ApiError> {
    let task_id = TaskId::new(id.clone());
    let snap = state
        .orchestrator
        .task_for_tenant(&task_id, caller.tenant())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")))?;
    let replay = state.orchestrator.replay_events_for_tenant(&task_id, 0, caller.tenant()).unwrap_or_default();
    let mut doc = agent_swarm_core::project_trajectory(
        &replay,
        snap.result.as_ref(),
        agent_swarm_core::TrajectoryProjectionOptions::default(),
    );
    if doc.task_id.is_empty() {
        doc.task_id = id;
    }
    if doc.session_id.is_none() {
        doc.session_id = snap.session_id.map(|s| s.as_str().to_owned());
    }
    Ok(Json(doc).into_response())
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after_seq: Option<u64>,
    #[serde(default)]
    format: Option<String>,
}

fn to_sse_json(ev: &SwarmEvent) -> Event {
    let kind = proto::event_type_label(&ev.kind);
    Event::default().id(ev.seq.to_string()).event(kind).data(serde_json::to_string(ev).unwrap_or_else(|_| "{}".into()))
}

fn to_sse_protobuf(ev: &SwarmEvent) -> Event {
    let kind = proto::event_type_label(&ev.kind);
    let encoded = BASE64.encode(proto::event_to_pb(ev).encode_to_vec());
    Event::default().id(ev.seq.to_string()).event(kind).data(encoded)
}

fn event_stream(
    orch: Arc<SwarmOrchestrator>,
    task_id: TaskId,
    replay: Vec<SwarmEvent>,
    rx: broadcast::Receiver<SwarmEvent>,
    after: u64,
    shutdown: watch::Receiver<bool>,
) -> impl Stream<Item = SwarmEvent> {
    let pending: std::collections::VecDeque<SwarmEvent> = replay.into_iter().filter(|e| e.seq > after).collect();
    stream::unfold(
        (orch, task_id, pending, rx, after, false, shutdown),
        |(orch, task_id, mut pending, mut rx, mut last, mut done, mut shutdown)| async move {
            loop {
                if let Some(ev) = pending.pop_front() {
                    if ev.seq <= last {
                        continue;
                    }
                    last = ev.seq;
                    if ev.kind.is_terminal() {
                        done = true;
                    }
                    return Some((ev, (orch, task_id, pending, rx, last, done, shutdown)));
                }
                if done || *shutdown.borrow() {
                    return None;
                }
                let recv = tokio::select! {
                    biased;
                    fired = async { shutdown.wait_for(|v| *v).await.is_ok() } => {
                        if fired {
                            return None;
                        }
                        rx.recv().await
                    }
                    r = rx.recv() => r,
                };
                match recv {
                    Ok(ev) if ev.seq <= last => {}
                    Ok(ev) => {
                        last = ev.seq;
                        let terminal = ev.kind.is_terminal();
                        return Some((ev, (orch, task_id, pending, rx, last, terminal, shutdown)));
                    }
                    Err(broadcast::error::RecvError::Lagged(lagged_n)) => match orch.subscribe(&task_id, last) {
                        Some((missed, next_rx)) => {
                            let has_gap_marker = missed.first().is_some_and(|e| {
                                matches!(
                                    &e.kind,
                                    agent_swarm_core::SwarmEventKind::Log { level, message }
                                        if level == "warn" && message.starts_with("event_buffer_gap:")
                                )
                            });
                            if !has_gap_marker && missed.first().is_some_and(|e| e.seq > last.saturating_add(1)) {
                                let skipped = missed[0].seq.saturating_sub(last.saturating_add(1));
                                pending.push_back(gap_event(
                                    last.saturating_add(1),
                                    &task_id,
                                    missed[0].session_id.clone(),
                                    missed[0].ts_ms,
                                    skipped,
                                ));
                            } else if missed.is_empty() && lagged_n > 0 {
                                pending.push_back(gap_event(
                                    last.saturating_add(1),
                                    &task_id,
                                    None,
                                    agent_swarm_core::now_ms(),
                                    lagged_n,
                                ));
                            }
                            let had_missed = !pending.is_empty() || missed.iter().any(|e| e.seq > last);
                            pending.extend(missed.into_iter().filter(|e| e.seq > last));
                            rx = next_rx;
                            if !had_missed && orch.task(&task_id).is_none_or(|s| s.state.is_terminal()) {
                                return None;
                            }
                        }
                        None => {
                            if lagged_n > 0 {
                                let ev = gap_event(
                                    last.saturating_add(1),
                                    &task_id,
                                    None,
                                    agent_swarm_core::now_ms(),
                                    lagged_n,
                                );
                                return Some((
                                    ev,
                                    (orch, task_id, pending, rx, last.saturating_add(1), true, shutdown),
                                ));
                            }
                            return None;
                        }
                    },
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    )
}

fn gap_event(seq: u64, task_id: &TaskId, session_id: Option<SessionId>, ts_ms: u64, skipped: u64) -> SwarmEvent {
    SwarmEvent {
        seq,
        task_id: task_id.clone(),
        session_id,
        ts_ms,
        kind: agent_swarm_core::SwarmEventKind::Log {
            level: "warn".into(),
            message: format!("event_buffer_gap: skipped {skipped} event(s)"),
        },
    }
}

pub(crate) fn stream_task_events_response(
    state: &ServerState,
    caller_tenant: Option<&str>,
    id: String,
    after: u64,
    ev_fmt: EventsFormat,
    err_fmt: WireFormat,
) -> NegResult<Response> {
    let task_id = TaskId::new(id.clone());
    let (replay, rx) = state.orchestrator.subscribe_for_tenant(&task_id, after, caller_tenant).ok_or_else(|| {
        NegotiatedError(
            err_fmt,
            ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")),
        )
    })?;
    let orch = Arc::clone(&state.orchestrator);
    let shutdown = state.shutdown.clone();
    match ev_fmt {
        EventsFormat::JsonSse => {
            let s = event_stream(orch, task_id, replay, rx, after, shutdown)
                .map(|ev| Ok::<_, Infallible>(to_sse_json(&ev)));
            Ok(Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response())
        }
        EventsFormat::ProtobufSse => {
            let s = event_stream(orch, task_id, replay, rx, after, shutdown)
                .map(|ev| Ok::<_, Infallible>(to_sse_protobuf(&ev)));
            let mut resp = Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response();
            resp.headers_mut().insert("x-swarm-format", HeaderValue::from_static("protobuf"));
            Ok(resp)
        }
        EventsFormat::ProtobufStream => {
            let s = event_stream(orch, task_id, replay, rx, after, shutdown).map(|ev| {
                let bytes = proto::event_to_pb(&ev).encode_length_delimited_to_vec();
                Ok::<Bytes, Infallible>(Bytes::from(bytes))
            });
            let mut resp = Response::new(Body::from_stream(s));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
            Ok(resp)
        }
    }
}

async fn task_events(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let last_event_id =
        headers.get("last-event-id").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    let after = q.after_seq.or(last_event_id).unwrap_or(0);
    let ev_fmt = events_wire_format(&headers, q.format.as_deref());
    let err_fmt = match ev_fmt {
        EventsFormat::ProtobufStream => WireFormat::Protobuf,
        EventsFormat::ProtobufSse | EventsFormat::JsonSse => response_wire_format(&headers),
    };
    stream_task_events_response(&state, caller.tenant(), id, after, ev_fmt, err_fmt)
}

async fn cancel_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let cancelled = state.orchestrator.cancel_task_for_tenant(&TaskId::new(id), caller.tenant());
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }),
        WireFormat::Json => Json(json!({ "cancelled": cancelled })).into_response(),
    }
}

async fn cancel_session(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let cancelled = state.orchestrator.cancel_session_for_tenant(&SessionId::new(id.clone()), caller.tenant());
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }),
        WireFormat::Json => Json(json!({ "session_id": id, "cancelled": cancelled })).into_response(),
    }
}

async fn export_capsule(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let capsule = state
        .orchestrator
        .export_capsule_for_tenant(&SessionId::new(id), caller.tenant())
        .await
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::capsule_to_pb(&capsule)),
        WireFormat::Json => Json(capsule).into_response(),
    })
}

async fn close_session(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let closed = state
        .orchestrator
        .close_session_for_tenant(&SessionId::new(id), caller.tenant())
        .await
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CloseSessionResponse { closed }),
        WireFormat::Json => Json(json!({ "closed": closed })).into_response(),
    })
}

async fn pool_status(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    require_operator_read(&caller).map_err(|e| NegotiatedError(fmt, e))?;
    let pool = state.orchestrator.pool_status();
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::pool_status_to_pb(&pool)),
        WireFormat::Json => Json(pool).into_response(),
    })
}

async fn quota_status(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    require_operator_read(&caller).map_err(|e| NegotiatedError(fmt, e))?;
    let quota = state.orchestrator.quota_status();
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::quota_status_to_pb(&quota)),
        WireFormat::Json => Json(quota).into_response(),
    })
}

async fn metrics(State(state): State<ServerState>, Extension(caller): Extension<CallerScope>) -> ApiResult<Response> {
    require_operator_read(&caller)?;
    Ok((
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"))],
        state.orchestrator.render_metrics(),
    )
        .into_response())
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_validation_is_fail_closed() {
        let lo: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let any: SocketAddr = "0.0.0.0:7878".parse().unwrap();
        assert!(validate_bind(&lo, None, false).is_ok());
        assert!(validate_bind(&any, Some("0123456789abcdef"), false).is_err());
        assert!(validate_bind(&any, None, true).is_err());
        assert!(validate_bind(&any, Some("0123456789abcdef"), true).is_ok());
        assert!(validate_bind(&lo, Some("short"), false).is_err());
    }

    #[test]
    fn bearer_compare() {
        let ok = HeaderValue::from_static("Bearer 0123456789abcdef");
        let bad = HeaderValue::from_static("Bearer 0123456789abcdeX");
        assert!(token_matches("0123456789abcdef", Some(&ok)));
        assert!(!token_matches("0123456789abcdef", Some(&bad)));
        assert!(!token_matches("0123456789abcdef", None));
    }

    #[test]
    fn accept_q_rejects_nan_and_inf() {
        assert_eq!(accept_q("application/x-protobuf;q=NaN"), 0.0);
        assert_eq!(accept_q("application/x-protobuf;q=inf"), 0.0);
        assert_eq!(accept_q("application/x-protobuf;q=-0.5"), 0.0);
        assert_eq!(accept_q("application/x-protobuf;q=0.7"), 0.7);
    }

    #[test]
    fn host_extraction_blocks_rebinding_and_malformed_values() {
        assert_eq!(extract_host_without_port("127.0.0.1:7878").as_deref(), Some("127.0.0.1"));
        assert_eq!(extract_host_without_port("[::1]:7878").as_deref(), Some("::1"));
        assert_eq!(extract_host_without_port("localhost.").as_deref(), Some("localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(!is_loopback_host("rebind.example.com"));
        assert!(extract_host_without_port("evil@127.0.0.1").is_none());
        assert!(extract_host_without_port("127.0.0.1:0").is_none());
        assert!(extract_host_without_port("127.0.0.1/path").is_none());
    }

    #[test]
    fn request_wire_format_rejects_text_plain_and_missing_ct_with_body() {
        let mut h = HeaderMap::new();
        assert!(request_wire_format(&h, true).is_err());
        assert_eq!(request_wire_format(&h, false).unwrap(), WireFormat::Json);
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(request_wire_format(&h, true).is_err());
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(request_wire_format(&h, true).unwrap(), WireFormat::Json);
    }

    #[test]
    fn content_negotiation_handles_protobuf_and_json() {
        let mut h = HeaderMap::new();
        assert_eq!(response_wire_format(&h), WireFormat::Json);
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        assert_eq!(response_wire_format(&h), WireFormat::Protobuf);
        h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert_eq!(response_wire_format(&h), WireFormat::Json);
        h.insert(header::ACCEPT, HeaderValue::from_static("application/x-protobuf, application/json;q=0.8"));
        assert_eq!(response_wire_format(&h), WireFormat::Protobuf);
        assert_eq!(events_wire_format(&h, None), EventsFormat::ProtobufStream);

        let mut sse_h = HeaderMap::new();
        sse_h.insert(header::ACCEPT, HeaderValue::from_static("application/x-protobuf, text/event-stream;q=0.9"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::ProtobufStream);
        sse_h.insert(header::ACCEPT, HeaderValue::from_static("text/event-stream"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::JsonSse);
        sse_h.insert("x-swarm-format", HeaderValue::from_static("protobuf"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::ProtobufSse);
    }

    #[tokio::test]
    async fn event_stream_emits_gap_marker_when_broadcast_lags() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::DaemonConfig { state_dir: Some(dir.path().to_path_buf()), ..Default::default() };
        let orch = cfg.build().await.unwrap();
        let task_id = TaskId::new("tsk_lag_test");
        let (tx, rx) = tokio::sync::broadcast::channel::<SwarmEvent>(2);
        for seq in 1..=6u64 {
            let _ = tx.send(SwarmEvent {
                seq,
                task_id: task_id.clone(),
                session_id: None,
                ts_ms: seq,
                kind: agent_swarm_core::SwarmEventKind::Log { level: "info".into(), message: format!("m-{seq}") },
            });
        }
        drop(tx);
        let replay = vec![SwarmEvent {
            seq: 1,
            task_id: task_id.clone(),
            session_id: None,
            ts_ms: 1,
            kind: agent_swarm_core::SwarmEventKind::Log { level: "info".into(), message: "m-1".into() },
        }];
        let (_stx, srx) = watch::channel(false);
        let mut collected = Vec::new();
        let mut stream = std::pin::pin!(event_stream(Arc::clone(&orch), task_id, replay, rx, 0, srx));
        while let Some(ev) = stream.next().await {
            collected.push(ev);
        }
        assert_eq!(collected.len(), 2, "expected initial replay plus lag gap marker: {collected:?}");
        assert!(matches!(
            &collected[1].kind,
            agent_swarm_core::SwarmEventKind::Log { level, message }
                if level == "warn" && message.starts_with("event_buffer_gap: skipped")
        ));
        orch.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn event_stream_terminates_immediately_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::DaemonConfig { state_dir: Some(dir.path().to_path_buf()), ..Default::default() };
        let orch = cfg.build().await.unwrap();
        let (_tx, rx) = tokio::sync::broadcast::channel::<SwarmEvent>(4);
        let (stx, srx) = watch::channel(false);
        let mut stream = std::pin::pin!(event_stream(Arc::clone(&orch), TaskId::new("tsk_sd"), Vec::new(), rx, 0, srx));
        stx.send(true).unwrap();
        let next = tokio::time::timeout(Duration::from_millis(500), stream.next()).await.unwrap();
        assert!(next.is_none(), "event stream must close on shutdown signal");
        orch.shutdown(Duration::from_secs(1)).await;
    }
}
