//! Loopback HTTP MCP proxy injecting pinned authentication headers per session.
//!
//! When an [`agent_swarm_core::McpServerSpec`] uses an HTTP transport with
//! sensitive headers, the orchestrator registers an ephemeral loopback route on
//! `127.0.0.1:0` with a 128-bit random token and forwards only a sanitized local
//! URL (no auth headers) to the agent harness. When the owning session closes or
//! its [`McpRouteGuard`] drops, the token is immediately invalidated.

use crate::mcp_bridge::{BuiltinMcpToolHandler, SessionMcpScope};
use agent_swarm_core::{Result, SessionId, SwarmError};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use bytes::Bytes;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::AbortHandle;
use url::Url;
use uuid::Uuid;

/// Maximum incoming MCP request body size forwarded by [`McpProxyHub`] (2 MiB).
pub const MAX_MCP_REQUEST_BYTES: usize = 2 * 1024 * 1024;
/// Maximum upstream MCP response body size relayed by [`McpProxyHub`] (4 MiB).
pub const MAX_MCP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Upstream HTTP timeout applied by [`McpProxyHub`] (60s).
pub const MCP_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct RegisteredRoute {
    _session_id: SessionId,
    upstream_url: Url,
    headers: BTreeMap<String, String>,
}

#[derive(Clone)]
struct RegisteredBuiltinRoute {
    scope: SessionMcpScope,
    handler: Arc<dyn BuiltinMcpToolHandler>,
}

/// RAII guard revoking every loopback MCP route bound to one session on drop.
pub struct McpRouteGuard {
    tokens: Vec<String>,
    routes: Arc<RwLock<HashMap<String, RegisteredRoute>>>,
    builtin_tokens: Vec<String>,
    builtin_routes: Arc<RwLock<HashMap<String, RegisteredBuiltinRoute>>>,
}

impl std::fmt::Debug for McpRouteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpRouteGuard").field("route_count", &(self.tokens.len() + self.builtin_tokens.len())).finish()
    }
}

impl McpRouteGuard {
    /// Number of active session routes owned by this guard.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len() + self.builtin_tokens.len()
    }

    /// Returns `true` when no routes are owned by this guard.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.builtin_tokens.is_empty()
    }

    /// Ephemeral 32-hex upstream proxy route tokens bound to this session (for leak redaction).
    #[must_use]
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// Ephemeral 32-hex built-in loopback MCP route tokens bound to this session (for leak redaction).
    #[must_use]
    pub fn builtin_tokens(&self) -> &[String] {
        &self.builtin_tokens
    }

    /// All ephemeral 32-hex route tokens (both upstream proxy and built-in) owned by this guard.
    #[must_use]
    pub fn all_tokens(&self) -> Vec<String> {
        let mut all = Vec::with_capacity(self.tokens.len() + self.builtin_tokens.len());
        all.extend(self.tokens.iter().cloned());
        all.extend(self.builtin_tokens.iter().cloned());
        all
    }

    /// Merge another guard into this guard so both revoke together on drop.
    pub fn merge(&mut self, mut other: McpRouteGuard) {
        self.tokens.append(&mut other.tokens);
        self.builtin_tokens.append(&mut other.builtin_tokens);
    }
}

impl Drop for McpRouteGuard {
    fn drop(&mut self) {
        if !self.tokens.is_empty() {
            let mut map = self.routes.write();
            for token in &self.tokens {
                map.remove(token);
            }
        }
        if !self.builtin_tokens.is_empty() {
            let mut map = self.builtin_routes.write();
            for token in &self.builtin_tokens {
                map.remove(token);
            }
        }
    }
}

struct HubState {
    routes: Arc<RwLock<HashMap<String, RegisteredRoute>>>,
    builtin_routes: Arc<RwLock<HashMap<String, RegisteredBuiltinRoute>>>,
    client: reqwest::Client,
    policy: agent_swarm_sandbox::EgressPolicy,
}

/// Ephemeral loopback HTTP forwarder for authenticated HTTP MCP servers and
/// per-session built-in swarm tool servers.
pub struct McpProxyHub {
    addr: SocketAddr,
    routes: Arc<RwLock<HashMap<String, RegisteredRoute>>>,
    builtin_routes: Arc<RwLock<HashMap<String, RegisteredBuiltinRoute>>>,
    task_abort: AbortHandle,
}

impl std::fmt::Debug for McpProxyHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpProxyHub")
            .field("addr", &self.addr)
            .field("active_routes", &(self.routes.read().len() + self.builtin_routes.read().len()))
            .finish()
    }
}

impl Drop for McpProxyHub {
    fn drop(&mut self) {
        self.task_abort.abort();
    }
}

impl McpProxyHub {
    /// Bind a loopback HTTP listener on `127.0.0.1:0` with the default fail-closed
    /// [`agent_swarm_sandbox::EgressPolicy`] (blocks loopback/private/IMDS targets).
    pub async fn bind_in_runtime() -> Result<Arc<Self>> {
        Self::bind_in_runtime_with_policy(agent_swarm_sandbox::EgressPolicy::with_defaults()).await
    }

    /// Bind a loopback HTTP listener on `127.0.0.1:0` with an explicit egress policy.
    pub async fn bind_in_runtime_with_policy(policy: agent_swarm_sandbox::EgressPolicy) -> Result<Arc<Self>> {
        let std_listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|e| SwarmError::Sandbox(format!("failed to bind MCP loopback proxy: {e}")))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| SwarmError::Sandbox(format!("failed to set MCP loopback socket nonblocking: {e}")))?;
        let listener = TcpListener::from_std(std_listener)
            .map_err(|e| SwarmError::Sandbox(format!("failed to register MCP loopback socket: {e}")))?;
        Self::serve_listener(listener, policy)
    }

    /// Bind using an already-created [`std::net::TcpListener`] (sync-friendly wrapper for builders).
    pub fn bind_on(handle: &tokio::runtime::Handle) -> Result<Arc<Self>> {
        Self::bind_on_with_policy(handle, agent_swarm_sandbox::EgressPolicy::with_defaults())
    }

    /// Sync-friendly wrapper binding with an explicit [`agent_swarm_sandbox::EgressPolicy`].
    pub fn bind_on_with_policy(
        handle: &tokio::runtime::Handle,
        policy: agent_swarm_sandbox::EgressPolicy,
    ) -> Result<Arc<Self>> {
        Self::bind_on_addr_with_policy(handle, SocketAddr::from(([127, 0, 0, 1], 0)), policy)
    }

    /// Sync-friendly wrapper binding on an explicit local interface (e.g. a
    /// container bridge gateway IP when Sentinel listens on that bridge) with an
    /// explicit [`agent_swarm_sandbox::EgressPolicy`].
    pub fn bind_on_addr_with_policy(
        handle: &tokio::runtime::Handle,
        bind_addr: SocketAddr,
        policy: agent_swarm_sandbox::EgressPolicy,
    ) -> Result<Arc<Self>> {
        let std_listener = std::net::TcpListener::bind(bind_addr)
            .map_err(|e| SwarmError::Sandbox(format!("failed to bind MCP loopback proxy on {bind_addr}: {e}")))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| SwarmError::Sandbox(format!("failed to set MCP loopback socket nonblocking: {e}")))?;
        let _guard = handle.enter();
        let listener = TcpListener::from_std(std_listener)
            .map_err(|e| SwarmError::Sandbox(format!("failed to register MCP loopback socket: {e}")))?;
        Self::serve_listener(listener, policy)
    }

    fn serve_listener(listener: TcpListener, policy: agent_swarm_sandbox::EgressPolicy) -> Result<Arc<Self>> {
        let addr = listener
            .local_addr()
            .map_err(|e| SwarmError::Sandbox(format!("MCP loopback proxy missing local addr: {e}")))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(MCP_UPSTREAM_TIMEOUT)
            .build()
            .map_err(|e| SwarmError::Sandbox(format!("failed to build MCP proxy client: {e}")))?;
        let routes = Arc::new(RwLock::new(HashMap::new()));
        let builtin_routes = Arc::new(RwLock::new(HashMap::new()));
        let state = Arc::new(HubState {
            routes: Arc::clone(&routes),
            builtin_routes: Arc::clone(&builtin_routes),
            client,
            policy,
        });
        let app = Router::new()
            .route("/mcp/builtin/{token}", any(handle_builtin_mcp_request))
            .route("/mcp/{token}", any(handle_mcp_request))
            .fallback(not_found_handler)
            .layer(DefaultBodyLimit::max(MAX_MCP_REQUEST_BYTES))
            .with_state(state);

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Arc::new(Self { addr, routes, builtin_routes, task_abort: task.abort_handle() }))
    }

    /// Immediately stop the proxy listener task and revoke all registered routes.
    pub fn shutdown(&self) {
        self.routes.write().clear();
        self.builtin_routes.write().clear();
        self.task_abort.abort();
    }

    /// Bound loopback socket address.
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Number of currently active routes (exposed for diagnostics and tests).
    #[must_use]
    pub fn active_route_count(&self) -> usize {
        self.routes.read().len() + self.builtin_routes.read().len()
    }

    /// Register a per-session built-in loopback MCP JSON-RPC 2.0 endpoint
    /// (`/mcp/builtin/{token}`) bound to `scope`. Revoked automatically on drop.
    pub fn register_builtin_route(
        &self,
        scope: SessionMcpScope,
        handler: Arc<dyn BuiltinMcpToolHandler>,
    ) -> (String, McpRouteGuard) {
        let token = Uuid::new_v4().simple().to_string();
        let url = format!("http://{}/mcp/builtin/{token}", self.addr);
        self.builtin_routes.write().insert(token.clone(), RegisteredBuiltinRoute { scope, handler });
        (
            url,
            McpRouteGuard {
                tokens: Vec::new(),
                routes: Arc::clone(&self.routes),
                builtin_tokens: vec![token],
                builtin_routes: Arc::clone(&self.builtin_routes),
            },
        )
    }

    /// Register ephemeral loopback routes for a session.
    ///
    /// Each entry in `specs` is `(server_name, upstream_url, headers)`. Returns
    /// a map of `server_name -> local_proxy_url` plus a [`McpRouteGuard`] that
    /// removes all registered tokens when dropped.
    pub fn register_routes(
        &self,
        session_id: &SessionId,
        specs: &[(String, String, BTreeMap<String, String>)],
    ) -> Result<(BTreeMap<String, String>, McpRouteGuard)> {
        let mut urls = BTreeMap::new();
        let mut tokens = Vec::with_capacity(specs.len());
        let mut staged = Vec::with_capacity(specs.len());

        for (server_name, raw_url, headers) in specs {
            let parsed = Url::parse(raw_url).map_err(|e| {
                SwarmError::InvalidRequest(format!("MCP server `{server_name}` has invalid URL `{raw_url}`: {e}"))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(SwarmError::InvalidRequest(format!(
                    "MCP server `{server_name}` proxy requires http/https URL"
                )));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(SwarmError::InvalidRequest(format!(
                    "MCP server `{server_name}` URL must not embed credentials"
                )));
            }
            for (k, v) in headers {
                HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                    SwarmError::InvalidRequest(format!("MCP server `{server_name}` has invalid header name `{k}`"))
                })?;
                HeaderValue::from_str(v).map_err(|_| {
                    SwarmError::InvalidRequest(format!(
                        "MCP server `{server_name}` header `{k}` contains invalid characters"
                    ))
                })?;
            }
            let token = Uuid::new_v4().simple().to_string();
            let proxy_url = format!("http://{}/mcp/{token}", self.addr);
            urls.insert(server_name.clone(), proxy_url);
            tokens.push(token.clone());
            staged.push((
                token,
                RegisteredRoute { _session_id: session_id.clone(), upstream_url: parsed, headers: headers.clone() },
            ));
        }

        if !staged.is_empty() {
            let mut map = self.routes.write();
            for (token, route) in staged {
                map.insert(token, route);
            }
        }

        Ok((
            urls,
            McpRouteGuard {
                tokens,
                routes: Arc::clone(&self.routes),
                builtin_tokens: Vec::new(),
                builtin_routes: Arc::clone(&self.builtin_routes),
            },
        ))
    }
}

fn is_valid_builtin_token(uri: &Uri, token: &str) -> bool {
    let raw_path = uri.path();
    let lower_path = raw_path.to_ascii_lowercase();
    if raw_path.contains("..") || lower_path.contains("%2e") || lower_path.contains("%2f") || raw_path.contains('\\') {
        return false;
    }
    let Some(suffix) = raw_path.strip_prefix("/mcp/builtin/") else {
        return false;
    };
    suffix == token && token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn handle_builtin_mcp_request(
    State(state): State<Arc<HubState>>,
    Path(token): Path<String>,
    method: Method,
    uri: Uri,
    body: Body,
) -> Response {
    if !is_valid_builtin_token(&uri, &token) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let Some(route) = state.builtin_routes.read().get(&token).cloned() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    if method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")], "method not allowed").into_response();
    }
    let raw = match to_bytes(body, MAX_MCP_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 2 MiB limit").into_response(),
    };
    let req_json: serde_json::Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            let err = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            });
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                serde_json::to_vec(&err).unwrap_or_default(),
            )
                .into_response();
        }
    };
    let reply = route.handler.handle_jsonrpc(&route.scope, req_json).await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serde_json::to_vec(&reply).unwrap_or_default(),
    )
        .into_response()
}

async fn not_found_handler() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn is_valid_route_token(uri: &Uri, token: &str) -> bool {
    let raw_path = uri.path();
    let lower_path = raw_path.to_ascii_lowercase();
    if raw_path.contains("..") || lower_path.contains("%2e") || lower_path.contains("%2f") || raw_path.contains('\\') {
        return false;
    }
    let Some(suffix) = raw_path.strip_prefix("/mcp/") else {
        return false;
    };
    suffix == token && token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_stripped_request_header(name: &str, connection_tokens: &BTreeSet<String>) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "accept-encoding"
            | "x-api-key"
            | "api-key"
            | "forwarded"
            | "x-real-ip"
    ) || lower.starts_with("x-forwarded-")
        || (lower.starts_with("x-") && lower.ends_with("-api-key"))
        || connection_tokens.contains(&lower)
}

fn is_preserved_response_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-type" | "mcp-session-id" | "mcp-protocol-version" | "cache-control"
    )
}

async fn resolve_pinned_mcp_client(
    state: &HubState,
    url: &Url,
    method: &str,
) -> std::result::Result<reqwest::Client, (StatusCode, &'static str)> {
    let host = url.host_str().ok_or((StatusCode::FORBIDDEN, "MCP upstream URL missing host"))?;
    let port = url.port_or_known_default().ok_or((StatusCode::FORBIDDEN, "MCP upstream URL missing port"))?;
    if port == 0 {
        return Err((StatusCode::FORBIDDEN, "MCP upstream port 0 is disallowed"));
    }
    let bare = host.trim_matches(['[', ']']);
    state.policy.check_host(bare).map_err(|_| (StatusCode::FORBIDDEN, "MCP upstream blocked by egress policy"))?;
    state
        .policy
        .check_method(bare, method)
        .map_err(|_| (StatusCode::FORBIDDEN, "MCP upstream HTTP method blocked by egress policy"))?;
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        state.policy.check(bare, port, &[ip]).map_err(|_| (StatusCode::FORBIDDEN, "MCP upstream IP blocked"))?;
        return Ok(state.client.clone());
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "MCP upstream DNS resolution failed"))?
        .collect();
    if addrs.is_empty() {
        return Err((StatusCode::BAD_GATEWAY, "MCP upstream DNS returned no addresses"));
    }
    let ips: Vec<std::net::IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    state.policy.check(bare, port, &ips).map_err(|_| (StatusCode::FORBIDDEN, "MCP upstream IP blocked"))?;
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(MCP_UPSTREAM_TIMEOUT)
        .resolve_to_addrs(bare, &addrs)
        .build()
        .map_err(|_| (StatusCode::BAD_GATEWAY, "failed to build pinned MCP proxy client"))
}

async fn handle_mcp_request(
    State(state): State<Arc<HubState>>,
    Path(token): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !is_valid_route_token(&uri, &token) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    let Some(route) = state.routes.read().get(&token).cloned() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    let req_method = match method {
        Method::POST => reqwest::Method::POST,
        Method::DELETE => reqwest::Method::DELETE,
        _ => {
            return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST, DELETE")], "method not allowed")
                .into_response();
        }
    };

    let upstream_client = match resolve_pinned_mcp_client(&state, &route.upstream_url, req_method.as_str()).await {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };

    let body_bytes = match to_bytes(body, MAX_MCP_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 2 MiB limit").into_response(),
    };

    let connection_tokens: BTreeSet<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let pinned_names: BTreeSet<String> = route.headers.keys().map(|k| k.to_ascii_lowercase()).collect();
    let mut req_builder = upstream_client.request(req_method, route.upstream_url.clone());
    for (name, val) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_stripped_request_header(&lower, &connection_tokens) || pinned_names.contains(&lower) {
            continue;
        }
        if let Ok(req_name) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(req_val) = reqwest::header::HeaderValue::from_bytes(val.as_bytes())
        {
            req_builder = req_builder.header(req_name, req_val);
        }
    }
    for (k, v) in &route.headers {
        let Ok(req_name) = reqwest::header::HeaderName::from_bytes(k.as_bytes()) else {
            return (StatusCode::BAD_GATEWAY, "invalid pinned header name").into_response();
        };
        let Ok(req_val) = reqwest::header::HeaderValue::from_str(v) else {
            return (StatusCode::BAD_GATEWAY, "invalid pinned header value").into_response();
        };
        req_builder = req_builder.header(req_name, req_val);
    }

    let mut upstream_resp = match req_builder.body(body_bytes).send().await {
        Ok(r) => r,
        Err(err) if err.is_timeout() => return (StatusCode::GATEWAY_TIMEOUT, "MCP upstream timed out").into_response(),
        Err(_) => return (StatusCode::BAD_GATEWAY, "MCP upstream request failed").into_response(),
    };

    if upstream_resp.status().is_redirection() {
        return (StatusCode::BAD_GATEWAY, "MCP upstream redirects are disallowed").into_response();
    }

    if upstream_resp.content_length().is_some_and(|len| len > MAX_MCP_RESPONSE_BYTES as u64) {
        return (StatusCode::BAD_GATEWAY, "MCP upstream response exceeds 4 MiB limit").into_response();
    }

    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out_headers = HeaderMap::new();
    for (name, val) in upstream_resp.headers() {
        if is_preserved_response_header(name.as_str())
            && let Ok(hname) = HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(hval) = HeaderValue::from_bytes(val.as_bytes())
        {
            out_headers.append(hname, hval);
        }
    }

    let mut buf = Vec::new();
    loop {
        match upstream_resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_MCP_RESPONSE_BYTES {
                    return (StatusCode::BAD_GATEWAY, "MCP upstream response exceeds 4 MiB limit").into_response();
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) if err.is_timeout() => {
                return (StatusCode::GATEWAY_TIMEOUT, "MCP upstream body timed out").into_response();
            }
            Err(_) => return (StatusCode::BAD_GATEWAY, "MCP upstream stream failed").into_response(),
        }
    }

    (status, out_headers, Bytes::from(buf)).into_response()
}
