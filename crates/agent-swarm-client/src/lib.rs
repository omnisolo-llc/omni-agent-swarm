//! SSRF-hardened Protobuf HTTP client for `agent-swarmd`.
//!
//! Speaks binary Protobuf (`application/x-protobuf`) against
//! `/agent_swarm.v1.AgentSwarmService/*` RPC routes and JSON against `/healthz`,
//! enforces bounded response body reads, and fails closed against SSRF targets
//! (cloud metadata endpoints, unspecified/multicast IPs, embedded credentials,
//! and by default public internet hosts).

use agent_swarm_core::{
    SessionCapsule, SessionId, SsrfIpPolicy, TaskId, TaskRequest, TaskResult, check_ssrf_ip, is_forbidden_metadata_host,
};
use agent_swarm_proto::{
    PROTOBUF_CONTENT_TYPE, capsule_from_pb, pb, rpc_paths, task_request_to_pb, task_result_from_pb,
};

pub mod ai;
mod events;
pub use ai::{AiCallRequest, AiCallResponse, DEFAULT_AI_CALL_TIMEOUT, default_harness_order, parse_harness_order};
use bytes::Bytes;
pub use events::SwarmEventStream;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use prost::Message as _;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;
use tower::Service;

/// Default per-request HTTP timeout (60s).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Default poll interval used by [`AgentSwarmClient::await_task_completion`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Maximum HTTP response payload accepted from the daemon (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by [`validate_swarm_endpoint`] and [`AgentSwarmClient`].
#[derive(Debug, Error)]
pub enum SwarmClientError {
    /// Endpoint failed syntax or SSRF policy validation.
    #[error("invalid swarm endpoint: {0}")]
    InvalidEndpoint(String),
    /// Network or HTTP transport failure.
    #[error("swarm transport error: {0}")]
    Transport(String),
    /// Server returned a non-2xx HTTP status.
    #[error("swarm HTTP {status} ({code}): {message}")]
    HttpStatus { status: u16, code: String, message: String },
    /// Failed to decode Protobuf or JSON response body.
    #[error("swarm response decode error: {0}")]
    Decode(String),
    /// Request or task wait timed out.
    #[error("swarm operation timed out after {0:?}")]
    Timeout(Duration),
}

fn validate_ip_policy(ip: IpAddr, label: &str, allow_public_hosts: bool) -> Result<(), SwarmClientError> {
    check_ssrf_ip(ip, SsrfIpPolicy::daemon_client(allow_public_hosts)).map_err(|reason| {
        SwarmClientError::InvalidEndpoint(format!("endpoint IP `{label}` rejected by SSRF guard ({reason})"))
    })
}

fn is_numeric_or_noncanonical_ip_label(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    let is_num_part = |p: &str| {
        !p.is_empty()
            && (p.bytes().all(|b| b.is_ascii_digit())
                || p.strip_prefix("0x").is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_hexdigit())))
    };
    if !h.contains('.') {
        return is_num_part(&h);
    }
    h.split('.').all(is_num_part)
}

fn is_allowed_private_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || is_forbidden_metadata_host(&h) || is_numeric_or_noncanonical_ip_label(&h) {
        return false;
    }
    if h == "localhost"
        || h.ends_with(".localhost")
        || h == "host.docker.internal"
        || h == "gateway.docker.internal"
        || h.ends_with(".internal")
        || h.ends_with(".local")
    {
        return true;
    }
    // Single-label container/compose service name (e.g. `agent-swarm`, `swarmd`).
    !h.contains('.') && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a daemon base URL against SSRF and URL-confusion attacks.
///
/// Always rejects:
/// - non-`http`/`https` schemes,
/// - embedded `user:pass@` authority credentials,
/// - control characters, whitespace, port `0`, non-root paths, query strings, or fragments,
/// - single-label/non-canonical numeric IPv4 literals (decimal/octal/hex),
/// - cloud metadata hostnames (`metadata`, `metadata.*.internal`, `instance-data*`),
/// - unspecified (`0.0.0.0`, `::`), multicast, reserved, link-local/IMDS (`169.254.0.0/16`,
///   `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`), IPv4-compatible, NAT64, and 6to4 IPs
///   wrapping forbidden targets.
///
/// Unless `allow_public_hosts` is `true`, only loopback, RFC1918/ULA private
/// IPs, `localhost`, single-label container service names, `host.docker.internal`,
/// `*.internal`, and `*.local` are permitted.
pub fn validate_swarm_endpoint(raw: &str, allow_public_hosts: bool) -> Result<String, SwarmClientError> {
    if raw.chars().any(char::is_control) {
        return Err(SwarmClientError::InvalidEndpoint("endpoint must not contain control characters".into()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(SwarmClientError::InvalidEndpoint("endpoint must not be empty or contain whitespace".into()));
    }
    if trimmed.contains('#') {
        return Err(SwarmClientError::InvalidEndpoint("endpoint must not contain a URL fragment".into()));
    }
    let uri: Uri =
        trimmed.parse().map_err(|e| SwarmClientError::InvalidEndpoint(format!("malformed URI `{trimmed}`: {e}")))?;
    let scheme = uri.scheme_str().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URL scheme".into()))?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(SwarmClientError::InvalidEndpoint(format!(
            "unsupported scheme `{scheme}` (only http/https allowed)"
        )));
    }
    let authority = uri.authority().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URL host".into()))?;
    if authority.as_str().contains('@') {
        return Err(SwarmClientError::InvalidEndpoint(
            "embedded userinfo credentials in endpoint URL are forbidden".into(),
        ));
    }
    if authority.port_u16() == Some(0) {
        return Err(SwarmClientError::InvalidEndpoint("endpoint port 0 is forbidden".into()));
    }
    if uri.query().is_some() {
        return Err(SwarmClientError::InvalidEndpoint("endpoint URL must not contain a query string".into()));
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return Err(SwarmClientError::InvalidEndpoint(format!("endpoint URL must not contain a sub-path (`{path}`)")));
    }

    let raw_host = authority.host().trim_matches(['[', ']']);
    if raw_host.is_empty() {
        return Err(SwarmClientError::InvalidEndpoint("empty endpoint host".into()));
    }

    if let Ok(ip) = raw_host.parse::<IpAddr>() {
        validate_ip_policy(ip, raw_host, allow_public_hosts)?;
    } else {
        if is_numeric_or_noncanonical_ip_label(raw_host) {
            return Err(SwarmClientError::InvalidEndpoint(format!(
                "non-canonical numeric IP host `{raw_host}` rejected by SSRF guard"
            )));
        }
        if is_forbidden_metadata_host(raw_host) {
            return Err(SwarmClientError::InvalidEndpoint(format!(
                "metadata host `{raw_host}` rejected by SSRF guard"
            )));
        }
        if !allow_public_hosts && !is_allowed_private_hostname(raw_host) {
            return Err(SwarmClientError::InvalidEndpoint(format!(
                "endpoint host `{raw_host}` rejected by fail-closed SSRF guard (only loopback, private IPs, and internal/container hosts allowed)"
            )));
        }
    }

    let port_suffix = authority.port_u16().map(|p| format!(":{p}")).unwrap_or_default();
    let host_formatted = if raw_host.contains(':') { format!("[{raw_host}]") } else { raw_host.to_ascii_lowercase() };
    Ok(format!("{}://{host_formatted}{port_suffix}", scheme.to_ascii_lowercase()))
}

/// Configuration for [`AgentSwarmClient`].
#[derive(Clone)]
pub struct SwarmClientConfig {
    /// Base daemon URL (e.g. `"http://127.0.0.1:7878"`).
    pub endpoint: String,
    /// Optional Bearer authentication token (redacted from `Debug`).
    pub bearer_token: Option<String>,
    /// Per-RPC HTTP timeout.
    pub request_timeout: Duration,
    /// Poll interval used by [`AgentSwarmClient::await_task_completion`].
    pub poll_interval: Duration,
    /// Explicitly allow public internet hosts (default: `false`, fail-closed).
    pub allow_public_hosts: bool,
}

impl fmt::Debug for SwarmClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmClientConfig")
            .field("endpoint", &self.endpoint)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "[REDACTED]"))
            .field("request_timeout", &self.request_timeout)
            .field("poll_interval", &self.poll_interval)
            .field("allow_public_hosts", &self.allow_public_hosts)
            .finish()
    }
}

impl SwarmClientConfig {
    /// Build a default fail-closed client configuration for `endpoint`.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            bearer_token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            allow_public_hosts: false,
        }
    }

    /// Attach a Bearer token.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_owned();
        self.bearer_token = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Override per-request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Override task polling interval.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(10));
        self
    }
}

/// Parsed response from `GET /healthz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthzResponse {
    /// Liveness status string (typically `"ok"`).
    pub status: String,
    /// Server crate version, if reported.
    pub version: Option<String>,
}

/// SSRF-hardened, connect-time IP-pinning connector for [`HyperClient`].
///
/// Every new TCP connection re-resolves DNS and validates every returned address
/// against the shared [`SsrfIpPolicy`] before dialing, while allowing HTTP/1.1
/// keep-alive connection pooling across requests.
#[derive(Clone, Debug)]
struct PinnedSsrfConnector {
    host: Arc<str>,
    port: u16,
    host_header: Arc<str>,
    allow_public_hosts: bool,
}

impl PinnedSsrfConnector {
    async fn resolve_and_connect(self, uri: Uri) -> Result<TokioIo<TcpStream>, SwarmClientError> {
        if uri.scheme_str().is_none_or(|s| !s.eq_ignore_ascii_case("http")) {
            return Err(SwarmClientError::InvalidEndpoint("connector only supports plain http://".into()));
        }
        let authority =
            uri.authority().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URI authority".into()))?;
        if !authority.as_str().eq_ignore_ascii_case(&self.host_header) {
            return Err(SwarmClientError::InvalidEndpoint(format!(
                "connector authority `{}` does not match pinned endpoint `{}`",
                authority.as_str(),
                self.host_header
            )));
        }
        let addrs: Vec<SocketAddr> = if let Ok(ip) = self.host.parse::<IpAddr>() {
            validate_ip_policy(ip, &self.host, self.allow_public_hosts)?;
            vec![SocketAddr::new(ip, self.port)]
        } else {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_ref(), self.port))
                .await
                .map_err(|e| SwarmClientError::Transport(format!("DNS resolution failed for `{}`: {e}", self.host)))?
                .collect();
            if resolved.is_empty() {
                return Err(SwarmClientError::Transport(format!(
                    "DNS resolution returned no addresses for `{}`",
                    self.host
                )));
            }
            for addr in &resolved {
                validate_ip_policy(addr.ip(), &addr.ip().to_string(), self.allow_public_hosts)?;
            }
            resolved
        };
        let stream =
            TcpStream::connect(addrs.as_slice()).await.map_err(|e| SwarmClientError::Transport(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        Ok(TokioIo::new(stream))
    }
}

impl Service<Uri> for PinnedSsrfConnector {
    type Response = TokioIo<TcpStream>;
    type Error = SwarmClientError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(this.resolve_and_connect(uri))
    }
}

/// Async Protobuf RPC client for `agent-swarmd` with pooled HTTP/1.1 keep-alive
/// connections and connect-time IP pinning.
#[derive(Clone)]
pub struct AgentSwarmClient {
    endpoint: String,
    host_header: String,
    bearer_token: Option<String>,
    request_timeout: Duration,
    poll_interval: Duration,
    http_client: HyperClient<PinnedSsrfConnector, Full<Bytes>>,
}

impl fmt::Debug for AgentSwarmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSwarmClient")
            .field("endpoint", &self.endpoint)
            .field("auth", &self.bearer_token.is_some())
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

fn validate_rpc_path(rpc_path: &str) -> Result<(), SwarmClientError> {
    if !rpc_path.starts_with('/')
        || rpc_path.starts_with("//")
        || rpc_path.contains('#')
        || rpc_path.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SwarmClientError::InvalidEndpoint(format!(
            "rpc_path must be a clean absolute path starting with a single '/': `{rpc_path}`"
        )));
    }
    Ok(())
}

fn map_hyper_client_error(err: hyper_util::client::legacy::Error) -> SwarmClientError {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(source) = current {
        if let Some(client_err) = source.downcast_ref::<SwarmClientError>() {
            return match client_err {
                SwarmClientError::InvalidEndpoint(msg) => SwarmClientError::InvalidEndpoint(msg.clone()),
                SwarmClientError::Timeout(d) => SwarmClientError::Timeout(*d),
                SwarmClientError::Transport(msg) => SwarmClientError::Transport(msg.clone()),
                SwarmClientError::Decode(msg) => SwarmClientError::Decode(msg.clone()),
                SwarmClientError::HttpStatus { status, code, message } => {
                    SwarmClientError::HttpStatus { status: *status, code: code.clone(), message: message.clone() }
                }
            };
        }
        current = source.source();
    }
    SwarmClientError::Transport(err.to_string())
}

fn is_stale_pooled_connection_error(err: &hyper_util::client::legacy::Error) -> bool {
    if err.is_connect() {
        return false;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(source) = current {
        if let Some(hyper_err) = source.downcast_ref::<hyper::Error>()
            && (hyper_err.is_incomplete_message() || hyper_err.is_closed() || hyper_err.is_canceled())
        {
            return true;
        }
        current = source.source();
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("connection closed before message completed")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("canceled")
}

fn is_idempotent_rpc_path(rpc_path: &str) -> bool {
    matches!(
        rpc_path,
        rpc_paths::GET_TASK | rpc_paths::GET_POOL_STATUS | rpc_paths::GET_QUOTA_STATUS | rpc_paths::EXPORT_CAPSULE
    )
}

impl AgentSwarmClient {
    /// Validate `config` and construct a ready-to-use client.
    pub fn new(config: SwarmClientConfig) -> Result<Self, SwarmClientError> {
        let endpoint = validate_swarm_endpoint(&config.endpoint, config.allow_public_hosts)?;
        if endpoint.starts_with("https://") {
            return Err(SwarmClientError::InvalidEndpoint(
                "built-in client supports plain http:// on loopback/private links; terminate TLS at a local proxy"
                    .into(),
            ));
        }
        if config.bearer_token.as_deref().is_some_and(|t| t.bytes().any(|b| b.is_ascii_control())) {
            return Err(SwarmClientError::InvalidEndpoint("bearer_token contains control characters".into()));
        }
        let bearer_token = config.bearer_token.and_then(|t| {
            let trimmed = t.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        if config.allow_public_hosts && bearer_token.is_some() {
            return Err(SwarmClientError::InvalidEndpoint(
                "refusing to transmit bearer_token over cleartext http:// when allow_public_hosts is true; terminate TLS at a local proxy"
                    .into(),
            ));
        }
        let uri: Uri =
            endpoint.parse().map_err(|e| SwarmClientError::InvalidEndpoint(format!("malformed URI: {e}")))?;
        let authority = uri.authority().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URL host".into()))?;
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = authority.port_u16().unwrap_or(80);
        let host_header = authority.as_str().to_owned();
        let connector = PinnedSsrfConnector {
            host: Arc::from(host),
            port,
            host_header: Arc::from(host_header.as_str()),
            allow_public_hosts: config.allow_public_hosts,
        };
        let http_client = HyperClient::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .build(connector);
        Ok(Self {
            endpoint,
            host_header,
            bearer_token,
            request_timeout: config.request_timeout,
            poll_interval: config.poll_interval,
            http_client,
        })
    }

    /// Normalized base endpoint URL.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn build_full_uri(&self, path: &str) -> Result<Uri, SwarmClientError> {
        format!("http://{}{}", self.host_header, path)
            .parse::<Uri>()
            .map_err(|e| SwarmClientError::InvalidEndpoint(format!("invalid request URI for `{path}`: {e}")))
    }

    async fn send_pinned(
        &self,
        build_req: impl Fn() -> Result<Request<Full<Bytes>>, SwarmClientError>,
        timeout: Duration,
        retry_stale_connection: bool,
    ) -> Result<(hyper::StatusCode, hyper::HeaderMap, Bytes), SwarmClientError> {
        let deadline = tokio::time::Instant::now().checked_add(timeout).ok_or_else(|| {
            SwarmClientError::InvalidEndpoint("request timeout exceeds maximum representable deadline".into())
        })?;
        tokio::time::timeout_at(deadline, async {
            let mut attempt = 0u8;
            let resp = loop {
                let req = build_req()?;
                match self.http_client.request(req).await {
                    Ok(resp) => break resp,
                    Err(err) if retry_stale_connection && attempt == 0 && is_stale_pooled_connection_error(&err) => {
                        attempt += 1;
                        continue;
                    }
                    Err(err) => return Err(map_hyper_client_error(err)),
                }
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            let limited = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES);
            let collected = limited
                .collect()
                .await
                .map_err(|e| SwarmClientError::Transport(format!("response body read failed: {e}")))?;
            Ok((status, headers, collected.to_bytes()))
        })
        .await
        .map_err(|_| SwarmClientError::Timeout(timeout))?
    }

    /// Probe `GET /healthz`.
    pub async fn healthz(&self) -> Result<HealthzResponse, SwarmClientError> {
        let uri = self.build_full_uri("/healthz")?;
        let (status, _headers, body) = self
            .send_pinned(
                || {
                    Request::builder()
                        .method(Method::GET)
                        .uri(uri.clone())
                        .header(HOST, &self.host_header)
                        .header(ACCEPT, "application/json")
                        .body(Full::new(Bytes::new()))
                        .map_err(|e| SwarmClientError::InvalidEndpoint(e.to_string()))
                },
                self.request_timeout,
                true,
            )
            .await?;
        if !status.is_success() {
            return Err(SwarmClientError::HttpStatus {
                status: status.as_u16(),
                code: "HEALTHZ_FAILED".into(),
                message: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        let val: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| SwarmClientError::Decode(e.to_string()))?;
        let status_str = val.get("status").and_then(|v| v.as_str()).unwrap_or("ok").to_owned();
        let version = val.get("version").and_then(|v| v.as_str()).map(ToOwned::to_owned);
        Ok(HealthzResponse { status: status_str, version })
    }

    fn rpc_request(&self, uri: Uri, body: Bytes) -> Result<Request<Full<Bytes>>, SwarmClientError> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(HOST, &self.host_header)
            .header(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)
            .header(ACCEPT, PROTOBUF_CONTENT_TYPE);
        if let Some(ref token) = self.bearer_token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Full::new(body)).map_err(|e| SwarmClientError::InvalidEndpoint(e.to_string()))
    }

    fn rpc_error(status: hyper::StatusCode, headers: &hyper::HeaderMap, raw: &[u8]) -> SwarmClientError {
        let is_pb = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|ct| {
            ct.to_ascii_lowercase().starts_with(PROTOBUF_CONTENT_TYPE)
                || ct.to_ascii_lowercase().starts_with("application/protobuf")
        });

        if is_pb {
            if let Ok(api_err) = pb::ApiError::decode(raw) {
                return SwarmClientError::HttpStatus {
                    status: status.as_u16(),
                    code: api_err.code,
                    message: api_err.message,
                };
            }
        }
        SwarmClientError::HttpStatus {
            status: status.as_u16(),
            code: "HTTP_ERROR".into(),
            message: String::from_utf8_lossy(raw).into_owned(),
        }
    }

    async fn call_rpc_with_timeout<Req, Resp>(
        &self,
        rpc_path: &str,
        request: &Req,
        timeout: Duration,
    ) -> Result<Resp, SwarmClientError>
    where
        Req: prost::Message,
        Resp: prost::Message + Default,
    {
        validate_rpc_path(rpc_path)?;
        let uri = self.build_full_uri(rpc_path)?;
        let body_bytes = Bytes::from(request.encode_to_vec());
        let (status, headers, raw) = self
            .send_pinned(
                || self.rpc_request(uri.clone(), body_bytes.clone()),
                timeout,
                is_idempotent_rpc_path(rpc_path),
            )
            .await?;
        if !status.is_success() {
            return Err(Self::rpc_error(status, &headers, &raw));
        }
        Resp::decode(raw.as_ref()).map_err(|e| SwarmClientError::Decode(format!("{rpc_path}: {e}")))
    }

    /// Execute a unary Protobuf RPC against `rpc_path`.
    pub async fn call_rpc<Req, Resp>(&self, rpc_path: &str, request: &Req) -> Result<Resp, SwarmClientError>
    where
        Req: prost::Message,
        Resp: prost::Message + Default,
    {
        self.call_rpc_with_timeout(rpc_path, request, self.request_timeout).await
    }

    /// Submit a [`TaskRequest`] (`wait = false` returns immediately; `wait = true` blocks on the server).
    pub async fn submit_task(
        &self,
        request: &TaskRequest,
        wait: bool,
    ) -> Result<pb::SubmitTaskResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::SUBMIT_TASK, &pb::SubmitTaskRequest { task: Some(task_request_to_pb(request)), wait })
            .await
    }

    /// Fetch the current status snapshot for `task_id`.
    pub async fn get_task(&self, task_id: &TaskId) -> Result<pb::TaskStatusResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_TASK, &pb::GetTaskRequest { task_id: task_id.0.clone() }).await
    }

    /// Cancel a queued or running task.
    pub async fn cancel_task(&self, task_id: &TaskId) -> Result<bool, SwarmClientError> {
        let resp: pb::CancelResponse =
            self.call_rpc(rpc_paths::CANCEL_TASK, &pb::CancelTaskRequest { task_id: task_id.0.clone() }).await?;
        Ok(resp.cancelled)
    }

    /// Cancel the in-flight turn on a live session.
    pub async fn cancel_session(&self, session_id: &SessionId) -> Result<bool, SwarmClientError> {
        let resp: pb::CancelResponse = self
            .call_rpc(rpc_paths::CANCEL_SESSION, &pb::CancelSessionRequest { session_id: session_id.0.clone() })
            .await?;
        Ok(resp.cancelled)
    }

    /// Close a live session and release its warm slot.
    pub async fn close_session(&self, session_id: &SessionId) -> Result<bool, SwarmClientError> {
        let resp: pb::CloseSessionResponse = self
            .call_rpc(rpc_paths::CLOSE_SESSION, &pb::CloseSessionRequest { session_id: session_id.0.clone() })
            .await?;
        Ok(resp.closed)
    }

    /// Export a portable [`SessionCapsule`] for `session_id`.
    pub async fn export_capsule(&self, session_id: &SessionId) -> Result<SessionCapsule, SwarmClientError> {
        let pb_cap: pb::SessionCapsule = self
            .call_rpc(rpc_paths::EXPORT_CAPSULE, &pb::ExportCapsuleRequest { session_id: session_id.0.clone() })
            .await?;
        capsule_from_pb(pb_cap).map_err(SwarmClientError::Decode)
    }

    /// Query the daemon's warm pool status.
    pub async fn get_pool_status(&self) -> Result<pb::PoolStatus, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_POOL_STATUS, &pb::GetPoolStatusRequest {}).await
    }

    /// Query the daemon's credential pool and budget ledger status.
    pub async fn get_quota_status(&self) -> Result<pb::QuotaStatus, SwarmClientError> {
        let resp = self.call_rpc(rpc_paths::GET_QUOTA_STATUS, &pb::GetQuotaStatusRequest {}).await?;
        Ok(resp)
    }

    /// Fetch the projected trajectory document for `task_id`.
    pub async fn get_task_trajectory(
        &self,
        task_id: &TaskId,
    ) -> Result<pb::TrajectoryDocumentResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_TASK_TRAJECTORY, &pb::GetTaskTrajectoryRequest { task_id: task_id.0.clone() })
            .await
    }

    /// Query model tiers (`L1`..`L4`) and utilization via Protobuf RPC.
    pub async fn get_model_tiers(&self) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_MODEL_TIERS, &pb::GetModelTiersRequest {}).await
    }

    /// Select a model for a tier or workflow role via Protobuf RPC.
    pub async fn select_model(
        &self,
        req: &pb::SelectModelRequest,
    ) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::SELECT_MODEL, req).await
    }

    /// Plan an Orchestrator Mode workflow pipeline via Protobuf RPC.
    pub async fn plan_workflow(&self, executor_count: u32) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::PLAN_WORKFLOW, &pb::PlanWorkflowRequest { executor_count }).await
    }

    /// Replace live plan quota buckets and return their utilization (admin only).
    pub async fn update_buckets(
        &self,
        req: &pb::UpdateBucketsRequest,
    ) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::UPDATE_BUCKETS, req).await
    }

    /// Evaluate the quota scheduler using the daemon clock (admin only).
    pub async fn scheduler_tick(&self) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::SCHEDULER_TICK, &pb::SchedulerTickRequest {}).await
    }

    /// Apply a recovery probe's tagged JSON evaluation (admin only).
    pub async fn record_probe_result(
        &self,
        req: &pb::RecordProbeResultRequest,
    ) -> Result<pb::JsonPayloadResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::RECORD_PROBE_RESULT, req).await
    }

    /// Create a durable multi-agent run.
    pub async fn create_run(&self, req: &pb::CreateRunRequest) -> Result<pb::RunRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::CREATE_RUN, req).await
    }

    /// Validate and enqueue a task DAG into SQLite.
    pub async fn submit_dag(&self, req: &pb::SubmitDagRequest) -> Result<pb::PlanProgress, SwarmClientError> {
        self.call_rpc(rpc_paths::SUBMIT_DAG, req).await
    }

    /// Claim the next ready workflow task.
    pub async fn claim_task(&self, req: &pb::ClaimTaskRequest) -> Result<pb::ClaimTaskResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::CLAIM_TASK, req).await
    }

    /// Complete, fail, or abandon a claimed workflow task.
    pub async fn update_workflow_task(
        &self,
        req: &pb::UpdateWorkflowTaskRequest,
    ) -> Result<pb::WorkflowTaskRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::UPDATE_WORKFLOW_TASK, req).await
    }

    /// Abandon an active dispatch (advancing `FenceToken` into `stop_unknown`).
    pub async fn abandon_dispatch(
        &self,
        req: &pb::AbandonDispatchRequest,
    ) -> Result<pb::AbandonDispatchResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::ABANDON_DISPATCH, req).await
    }

    /// Release a slot (requiring trajectory archival and proven `Destroyed` before worktree delete).
    pub async fn release_slot(
        &self,
        req: &pb::ReleaseSlotRequest,
    ) -> Result<pb::ReleaseSlotResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::RELEASE_SLOT, req).await
    }

    /// Post a message to the teammate mesh board.
    pub async fn post_message(&self, req: &pb::PostMessageRequest) -> Result<pb::BoardMessage, SwarmClientError> {
        self.call_rpc(rpc_paths::POST_MESSAGE, req).await
    }

    /// Read messages from the teammate mesh board.
    pub async fn read_board(
        &self,
        topic: impl Into<String>,
        limit: u32,
    ) -> Result<pb::ReadBoardResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::READ_BOARD, &pb::ReadBoardRequest { topic: topic.into(), limit }).await
    }

    /// Create a durable human decision gate / question.
    pub async fn create_decision_gate(
        &self,
        req: &pb::CreateDecisionGateRequest,
    ) -> Result<pb::DecisionGateRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::CREATE_DECISION_GATE, req).await
    }

    /// Start a bounded multi-agent deliberation session.
    pub async fn start_deliberation(
        &self,
        req: &pb::StartDeliberationRequest,
    ) -> Result<pb::DeliberationSnapshotRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::START_DELIBERATION, req).await
    }

    /// Submit a DAG proposal to a deliberation session.
    pub async fn propose_deliberation(
        &self,
        req: &pb::ProposeDeliberationRequest,
    ) -> Result<pb::DeliberationSnapshotRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::PROPOSE_DELIBERATION, req).await
    }

    /// Submit a critic verdict on a deliberation session.
    pub async fn critique_deliberation(
        &self,
        req: &pb::CritiqueDeliberationRequest,
    ) -> Result<pb::DeliberationSnapshotRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::CRITIQUE_DELIBERATION, req).await
    }

    /// Materialize an approved deliberation's DAG into the durable SQLite queue.
    pub async fn execute_deliberation(
        &self,
        deliberation_id: impl Into<String>,
    ) -> Result<pb::DeliberationSnapshotRecord, SwarmClientError> {
        self.call_rpc(
            rpc_paths::EXECUTE_DELIBERATION,
            &pb::ExecuteDeliberationRequest { deliberation_id: deliberation_id.into() },
        )
        .await
    }

    /// List pending async HITL permission requests.
    pub async fn list_pending_permissions(
        &self,
        session_id: Option<String>,
    ) -> Result<pb::ListPendingPermissionsResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::LIST_PENDING_PERMISSIONS, &pb::ListPendingPermissionsRequest { session_id }).await
    }

    /// Resolve a pending async HITL permission request (`HumanUi` approves; `Coordinator` may only deny with reason).
    pub async fn resolve_permission(
        &self,
        req: &pb::ResolvePermissionRequest,
    ) -> Result<pb::ResolvePermissionResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::RESOLVE_PERMISSION, req).await
    }

    /// Queue a mid-turn steering message (`DeliverOnNextStep`) for a live session.
    pub async fn steer_session(
        &self,
        session_id: &SessionId,
        content: impl Into<String>,
    ) -> Result<pb::QueuedMessageResponse, SwarmClientError> {
        self.call_rpc(
            rpc_paths::STEER_SESSION,
            &pb::SteerSessionRequest { session_id: session_id.0.clone(), content: content.into() },
        )
        .await
    }

    /// Queue a follow-up message (`DeliverWhenIdle`) for a live session.
    pub async fn queue_follow_up(
        &self,
        session_id: &SessionId,
        content: impl Into<String>,
    ) -> Result<pb::QueuedMessageResponse, SwarmClientError> {
        self.call_rpc(
            rpc_paths::QUEUE_FOLLOW_UP,
            &pb::QueueFollowUpRequest { session_id: session_id.0.clone(), content: content.into() },
        )
        .await
    }

    /// Answer an open human question / decision gate.
    pub async fn answer_question(
        &self,
        req: &pb::AnswerQuestionRequest,
    ) -> Result<pb::DecisionGateRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::ANSWER_QUESTION, req).await
    }

    /// Fork a session checkpoint into a child session (enforcing depth cap `<= 4`).
    pub async fn fork_session(
        &self,
        req: &pb::ForkSessionRequest,
    ) -> Result<pb::SessionCheckpointRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::FORK_SESSION, req).await
    }

    /// Rewind a session checkpoint.
    pub async fn rewind_session(
        &self,
        req: &pb::RewindSessionRequest,
    ) -> Result<pb::SessionCheckpointRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::REWIND_SESSION, req).await
    }

    /// Query durable bi-temporal memory.
    pub async fn query_memory(
        &self,
        req: &pb::QueryMemoryRequest,
    ) -> Result<pb::QueryMemoryResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::QUERY_MEMORY, req).await
    }

    /// Propose a secret-scanned durable memory entry.
    pub async fn propose_memory(
        &self,
        req: &pb::ProposeMemoryRequest,
    ) -> Result<pb::MemoryProposalRecord, SwarmClientError> {
        self.call_rpc(rpc_paths::PROPOSE_MEMORY, req).await
    }

    /// List durable federated dispatches.
    pub async fn list_federated_dispatches(&self) -> Result<pb::ListFederatedDispatchesResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::LIST_FEDERATED_DISPATCHES, &pb::ListFederatedDispatchesRequest {}).await
    }

    /// Construct a client from standard environment variables (`AGENT_SWARM_ENDPOINT` and
    /// optional `AGENT_SWARM_TOKEN`). Returns `Ok(None)` when `AGENT_SWARM_ENDPOINT` is unset.
    pub fn from_env() -> Result<Option<Self>, SwarmClientError> {
        let Some(endpoint) =
            std::env::var("AGENT_SWARM_ENDPOINT").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let mut cfg = SwarmClientConfig::new(endpoint);
        if let Ok(tok) = std::env::var("AGENT_SWARM_TOKEN")
            && !tok.trim().is_empty()
        {
            cfg = cfg.with_bearer_token(tok);
        }
        Self::new(cfg).map(Some)
    }

    /// Poll [`Self::get_task`] until `task_id` reaches a terminal state or `overall_timeout` elapses.
    pub async fn await_task_completion(
        &self,
        task_id: &TaskId,
        overall_timeout: Duration,
    ) -> Result<TaskResult, SwarmClientError> {
        let deadline = tokio::time::Instant::now().checked_add(overall_timeout).ok_or_else(|| {
            SwarmClientError::InvalidEndpoint("overall_timeout exceeds maximum representable deadline".into())
        })?;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let poll_timeout = remaining.min(self.request_timeout);
            let snap: pb::TaskStatusResponse = self
                .call_rpc_with_timeout(
                    rpc_paths::GET_TASK,
                    &pb::GetTaskRequest { task_id: task_id.0.clone() },
                    poll_timeout,
                )
                .await
                .map_err(|e| match e {
                    SwarmClientError::Timeout(_) => SwarmClientError::Timeout(overall_timeout),
                    other => other,
                })?;
            let state = pb::TaskState::try_from(snap.state).unwrap_or(pb::TaskState::Unspecified);
            match state {
                pb::TaskState::Completed => {
                    let pb_res =
                        snap.result.ok_or_else(|| SwarmClientError::Decode("completed task missing result".into()))?;
                    return task_result_from_pb(pb_res).map_err(SwarmClientError::Decode);
                }
                pb::TaskState::Failed | pb::TaskState::Cancelled => {
                    if let Some(err) = snap.error {
                        return Err(SwarmClientError::HttpStatus { status: 500, code: err.code, message: err.message });
                    }
                    if let Some(pb_res) = snap.result {
                        return task_result_from_pb(pb_res).map_err(SwarmClientError::Decode);
                    }
                    return Err(SwarmClientError::HttpStatus {
                        status: 500,
                        code: format!("{state:?}"),
                        message: "task ended without error details".into(),
                    });
                }
                pb::TaskState::Queued | pb::TaskState::Running | pb::TaskState::Unspecified => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(SwarmClientError::Timeout(overall_timeout));
                    }
                    let sleep_for = self.poll_interval.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_for).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::{HarnessKind, SandboxTier, SessionPolicy};
    use agent_swarm_harnesses::HarnessRegistry;
    use agent_swarm_harnesses::custom::CustomCliDriver;
    use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
    use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
    use agent_swarm_server::{AppState, router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_guard_rejects_imds_public_and_credentials_but_allows_private_and_compose() {
        assert_eq!(validate_swarm_endpoint("http://127.0.0.1:7878/", false).unwrap(), "http://127.0.0.1:7878");
        assert_eq!(validate_swarm_endpoint("http://agent-swarm:7878", false).unwrap(), "http://agent-swarm:7878");
        assert_eq!(validate_swarm_endpoint("http://10.0.0.12:7878", false).unwrap(), "http://10.0.0.12:7878");
        assert_eq!(
            validate_swarm_endpoint("http://host.docker.internal:7878", false).unwrap(),
            "http://host.docker.internal:7878"
        );
        assert!(validate_swarm_endpoint("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_swarm_endpoint("http://169.254.169.254:80", true).is_err());
        assert!(validate_swarm_endpoint("http://0.0.0.0:7878", true).is_err());
        assert!(validate_swarm_endpoint("http://8.8.8.8:7878", false).is_err());
        assert!(validate_swarm_endpoint("http://user:pass@127.0.0.1:7878", false).is_err());
        assert!(validate_swarm_endpoint("http://127.0.0.1:7878/extra", false).is_err());
        assert!(validate_swarm_endpoint("file:///etc/passwd", false).is_err());
        for bad in [
            "http://2130706433",
            "http://0x7f000001",
            "http://0251.0376.0251.0376",
            "http://metadata",
            "http://metadata.internal",
            "http://metadata.goog",
            "http://sub.metadata.goog.",
            "http://metadata.google.internal",
            "http://instance-data",
            "http://168.63.129.16",
            "http://[::ffff:168.63.129.16]",
            "http://[::ffff:169.254.169.254]",
            "http://[64:ff9b::169.254.169.254]",
            "http://[64:ff9b::1.1.1.1]",
            "http://[2002:a9fe:a9fe::1]",
            "http://[2002:0101:0101::1]",
            "http://[::169.254.169.254]",
            "http://[fd00:ec2::254]",
            "http://100.100.100.200",
            "http://100.64.0.1",
            "http://[::ffff:100.64.0.1]",
            "http://192.0.2.1",
            "http://198.51.100.1",
            "http://203.0.113.1",
            "http://127.0.0.1:0",
        ] {
            assert!(validate_swarm_endpoint(bad, false).is_err(), "expected {bad} rejected (public=false)");
            assert!(validate_swarm_endpoint(bad, true).is_err(), "expected {bad} rejected (public=true)");
        }
        // Public hosts allowed only when allow_public_hosts = true.
        assert!(validate_swarm_endpoint("http://1.1.1.1:7878", true).is_ok());
        assert!(validate_swarm_endpoint("http://100.128.0.1:7878", true).is_ok());
        assert!(validate_rpc_path("@evil.example.com/x").is_err());
        assert!(validate_rpc_path("//evil.example.com/x").is_err());
        assert!(validate_rpc_path("/ok#frag").is_err());
        assert!(validate_rpc_path("/agent_swarm.v1.AgentSwarmService/GetTask").is_ok());
        let mut pub_cfg = SwarmClientConfig::new("http://example.com").with_bearer_token("secret-token-0123456789");
        pub_cfg.allow_public_hosts = true;
        assert!(AgentSwarmClient::new(pub_cfg).is_err(), "cleartext http public bearer token must be rejected");
    }

    #[tokio::test]
    async fn client_end_to_end_against_real_server() {
        let dir = tempfile::tempdir().unwrap();
        let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let kind = HarnessKind::Custom("mock".into());
        let cfg = OrchestratorConfig {
            warm_pools: vec![WarmPoolSpec {
                harness: kind.clone(),
                tier: SandboxTier::LocalProcess,
                min_warm: 1,
                max_slots: 2,
            }],
            ..OrchestratorConfig::default()
        };
        let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
        orch.warm_up().await.unwrap();

        let token = "canary-client-bearer-token-012345";
        let app = router(AppState { orchestrator: orch.clone(), token: Some(Arc::from(token)) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = AgentSwarmClient::new(
            SwarmClientConfig::new(format!("http://{addr}"))
                .with_bearer_token(token)
                .with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap();

        let hz = client.healthz().await.unwrap();
        assert_eq!(hz.status, "ok");

        let pool = client.get_pool_status().await.unwrap();
        assert_eq!(pool.slots.len(), 1);

        let sub = client
            .submit_task(&TaskRequest::new(kind, "remember mango").with_policy(SessionPolicy::fresh_session()), false)
            .await
            .unwrap();
        let result = client.await_task_completion(&TaskId::new(sub.task_id), Duration::from_secs(10)).await.unwrap();
        assert_eq!(result.output, "stored");

        let cap = client.export_capsule(&result.session_id).await.unwrap();
        assert_eq!(cap.session_id, result.session_id);

        let quota = client.get_quota_status().await.unwrap();
        assert!(quota.auth_slots.is_empty());

        assert!(client.close_session(&result.session_id).await.unwrap());

        server_task.abort();
        orch.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn call_ai_fails_over_from_unavailable_acp_to_direct_api_end_to_end() {
        use agent_swarm_harnesses::{AcpV1Config, AcpV1Driver, DirectApiConfig, DirectApiDriver};
        use axum::Json;
        use axum::routing::post;

        // Real loopback OpenAI-compatible server for DirectApiDriver.
        let openai_app = axum::Router::new().route(
            "/v1/responses",
            post(|Json(body): Json<serde_json::Value>| async move {
                assert_eq!(body["instructions"], "Return strict JSON.");
                assert_eq!(body["reasoning"]["effort"], "medium");
                assert_eq!(body["text"]["format"]["name"], "triage_v1");
                Json(serde_json::json!({
                    "status": "completed",
                    "output_text": "{\"decisions\":[{\"event_id\":\"ev1\",\"should_push\":true}]}",
                    "usage": {"input_tokens": 55, "output_tokens": 18}
                }))
            }),
        );
        let openai_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let openai_addr = openai_listener.local_addr().unwrap();
        let openai_task = tokio::spawn(async move {
            let _ = axum::serve(openai_listener, openai_app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let mut reg = HarnessRegistry::new();
        // Register an ACP driver pointing at a non-existent binary so primary fails cleanly,
        // plus DirectApiDriver pointing at our real loopback OpenAI server.
        reg.register(Arc::new(AcpV1Driver::new(AcpV1Config::new(
            "/nonexistent/agent-swarm-test-acp-bin",
            Vec::<String>::new(),
        ))));
        reg.register(Arc::new(DirectApiDriver::new(DirectApiConfig {
            base_url: Some(format!("http://{openai_addr}/v1")),
            default_model: Some("test-direct-model".into()),
            ..DirectApiConfig::default()
        })));
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let orch = SwarmOrchestrator::builder()
            .registry(reg)
            .provider(provider)
            .config(OrchestratorConfig::default())
            .build()
            .unwrap();

        let token = "canary-call-ai-token-987654";
        let app = router(AppState { orchestrator: orch.clone(), token: Some(Arc::from(token)) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = AgentSwarmClient::new(
            SwarmClientConfig::new(format!("http://{addr}"))
                .with_bearer_token(token)
                .with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap();

        let ai_req = AiCallRequest::new("Evaluate headline: Fed cuts 50bps")
            .with_system_prompt("Return strict JSON.")
            .with_json_schema("triage_v1", serde_json::json!({"type": "object"}))
            .with_reasoning_effort("medium")
            .with_harness_order(parse_harness_order("agy_acp,codex,direct_api"))
            .with_timeout(Duration::from_secs(15));

        let resp = client.call_ai(&ai_req).await.unwrap();
        assert_eq!(resp.harness, HarnessKind::DirectApi);
        assert_eq!(resp.output, r#"{"decisions":[{"event_id":"ev1","should_push":true}]}"#);
        assert_eq!(resp.usage.input_tokens, 55);
        assert_eq!(resp.usage.output_tokens, 18);

        server_task.abort();
        openai_task.abort();
        orch.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn call_ai_daemon_config_three_harness_acp_codex_direct_api_e2e() {
        use agent_swarm_server::config::DaemonConfig;
        use axum::Json;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;

        // Real loopback OpenAI server: /v1/responses returns 404 to also prove automatic
        // chat/completions fallback inside DirectApiDriver during 3-harness failover!
        let openai_app = axum::Router::new()
            .route(
                "/v1/responses",
                post(|| async { (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "use chat"}))) }),
            )
            .route(
                "/v1/chat/completions",
                post(|headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                    assert_eq!(auth, "Bearer canary-e2e-direct-key");
                    assert_eq!(body["model"], "test-news-model");
                    assert_eq!(body["reasoning_effort"], "medium");
                    assert_eq!(body["messages"][0]["role"], "system");
                    assert_eq!(body["messages"][0]["content"], "News triage system prompt.");
                    assert_eq!(body["response_format"]["json_schema"]["name"], "news_push_triage");
                    Json(serde_json::json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": "{\"decisions\":[{\"event_id\":\"ev-42\",\"should_push\":true}]}"
                            }
                        }],
                        "usage": {"prompt_tokens": 77, "completion_tokens": 23}
                    }))
                }),
            );
        let openai_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let openai_addr = openai_listener.local_addr().unwrap();
        let openai_task = tokio::spawn(async move {
            let _ = axum::serve(openai_listener, openai_app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg_json = serde_json::json!({
            "state_dir": dir.path().join("state"),
            "max_concurrent": 4,
            "harnesses": [
                {"type": "acp_v1", "program": "/nonexistent/test-agy-bin", "args": ["acp"]},
                {"type": "codex", "program": "/nonexistent/test-codex-bin"},
                {
                    "type": "direct_api",
                    "base_url": format!("http://{openai_addr}/v1"),
                    "default_model": "test-news-model",
                    "wire_api": "auto"
                }
            ],
            "auth_slots": [
                {"id": "agy4", "provider": "acp_v1", "account": "agy4"},
                {"id": "news-codex", "provider": "codex", "account": "news-codex"},
                {
                    "id": "news-direct-api",
                    "provider": "direct_api",
                    "account": "news-direct-api",
                    "env": {"OPENAI_API_KEY": "canary-e2e-direct-key"}
                }
            ]
        });
        let daemon_cfg: DaemonConfig = serde_json::from_value(cfg_json).unwrap();
        let orch = daemon_cfg.build().await.unwrap();

        let token = "canary-three-harness-token-123456";
        let app = router(AppState { orchestrator: orch.clone(), token: Some(Arc::from(token)) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = AgentSwarmClient::new(
            SwarmClientConfig::new(format!("http://{addr}"))
                .with_bearer_token(token)
                .with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap();

        let resp = client
            .call_ai(
                &AiCallRequest::new("NVDA announces surprise guidance hike")
                    .with_system_prompt("News triage system prompt.")
                    .with_json_schema("news_push_triage", serde_json::json!({"type": "object"}))
                    .with_reasoning_effort("medium")
                    .with_harness_order(parse_harness_order("agy_acp,codex,direct_api"))
                    .with_timeout(Duration::from_secs(20)),
            )
            .await
            .unwrap();

        assert_eq!(resp.harness, HarnessKind::DirectApi);
        assert_eq!(resp.auth_slot.as_deref(), Some("news-direct-api"));
        assert_eq!(resp.output, r#"{"decisions":[{"event_id":"ev-42","should_push":true}]}"#);
        assert_eq!(resp.usage.input_tokens, 77);
        assert_eq!(resp.usage.output_tokens, 23);

        server_task.abort();
        openai_task.abort();
        orch.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn client_reuses_pooled_http1_keepalive_connections_across_clones() {
        use hyper::server::conn::http1 as server_http1;
        use hyper::service::service_fn;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let accepted = Arc::new(AtomicUsize::new(0));
        let handled = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accepted_srv = Arc::clone(&accepted);
        let handled_srv = Arc::clone(&handled);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let handled_conn = Arc::clone(&handled_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                        handled_conn.fetch_add(1, Ordering::SeqCst);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(br#"{"status":"ok","version":"0.3.0"}"#)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ =
                        server_http1::Builder::new().keep_alive(true).serve_connection(TokioIo::new(stream), svc).await;
                });
            }
        });

        let client = AgentSwarmClient::new(SwarmClientConfig::new(format!("http://{addr}"))).unwrap();
        let cloned = client.clone();

        for i in 0..5 {
            let c = if i % 2 == 0 { &client } else { &cloned };
            let hz = c.healthz().await.unwrap();
            assert_eq!(hz.status, "ok");
        }

        assert_eq!(handled.load(Ordering::SeqCst), 5);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "sequential requests across AgentSwarmClient and its clones must reuse a single pooled TCP connection"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn client_recovers_transparently_when_server_drops_idle_keepalive_socket() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let accepted = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accepted_srv = Arc::clone(&accepted);
        let server_task = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = br#"{"status":"ok","version":"0.3.0"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.flush().await;
                if idx == 0 {
                    // Wait for the client to reuse this pooled keep-alive socket for request #2,
                    // then abruptly drop without responding (simulating a mid-flight keep-alive timeout).
                    let _ = stream.read(&mut buf).await;
                    drop(stream);
                } else {
                    let _ = stream.read(&mut buf).await;
                }
            }
        });

        let client = AgentSwarmClient::new(SwarmClientConfig::new(format!("http://{addr}"))).unwrap();
        assert_eq!(client.healthz().await.unwrap().status, "ok");
        // Second healthz reuses conn #1, hits mid-flight EOF, and must transparently retry on conn #2.
        assert_eq!(client.healthz().await.unwrap().status, "ok");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        server_task.abort();
    }

    #[tokio::test]
    async fn connect_time_ssrf_rejection_preserves_invalid_endpoint_error_variant() {
        let connector = PinnedSsrfConnector {
            host: Arc::from("168.63.129.16"),
            port: 80,
            host_header: Arc::from("168.63.129.16"),
            allow_public_hosts: true,
        };
        let http_client: HyperClient<PinnedSsrfConnector, Full<Bytes>> =
            HyperClient::builder(TokioExecutor::new()).build(connector);
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://168.63.129.16/healthz")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let err = http_client.request(req).await.unwrap_err();
        let mapped = map_hyper_client_error(err);
        assert!(
            matches!(mapped, SwarmClientError::InvalidEndpoint(_)),
            "connect-time SSRF guard error must preserve InvalidEndpoint variant, got: {mapped:?}"
        );
    }

    #[tokio::test]
    async fn non_idempotent_rpc_does_not_retry_on_dropped_idle_socket() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let accepted = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accepted_srv = Arc::clone(&accepted);
        let server_task = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = br#"{"status":"ok","version":"0.3.0"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.flush().await;
                if idx == 0 {
                    // Wait for the client to reuse conn #1 for SUBMIT_TASK, then drop without replying.
                    let _ = stream.read(&mut buf).await;
                    drop(stream);
                }
            }
        });

        let client = AgentSwarmClient::new(SwarmClientConfig::new(format!("http://{addr}"))).unwrap();
        assert_eq!(client.healthz().await.unwrap().status, "ok");

        // Non-idempotent SUBMIT_TASK reuses conn #1, hits EOF, and must NOT retry on a second connection.
        let req = pb::SubmitTaskRequest::default();
        let err = client.call_rpc::<_, pb::SubmitTaskResponse>(rpc_paths::SUBMIT_TASK, &req).await.unwrap_err();
        assert!(matches!(err, SwarmClientError::Transport(_)), "expected Transport error, got: {err:?}");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "non-idempotent RPC must not open a second retry connection after stale socket failure"
        );

        server_task.abort();
    }
}
