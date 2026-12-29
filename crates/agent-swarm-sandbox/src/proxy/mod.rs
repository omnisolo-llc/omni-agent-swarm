//! Sentinel egress proxy: a lightweight HTTP/1.1 forward proxy that enforces
//! an [`EgressPolicy`] (private / link-local / metadata ranges and blocked
//! domains), swaps surrogate tokens for real credentials just-in-time on
//! plain `http://` requests, and masks real credentials echoed back in
//! responses.
//!
//! * `CONNECT host:port` tunnels are policy-checked, then relayed opaquely
//!   (no swapping inside TLS).
//! * Absolute-form `http://` requests are rewritten to origin-form, stripped
//!   of hop-by-hop headers and `Proxy-Authorization`, and sent with
//!   `Connection: close` (one request per connection).
//! * DNS is resolved once by the proxy and every resolved address must pass
//!   the policy; the connection is made to exactly those checked addresses
//!   (no re-resolution, so DNS rebinding cannot bypass the check).
//! * A surrogate is only swapped when the target host is in its scope
//!   (`surrogate_scopes`), or, for unscoped surrogates, when an
//!   `allowed_hosts` allowlist is configured; otherwise the surrogate is
//!   forwarded untouched and is worthless to the receiver.

use crate::redact::{LeakRedactor, MIN_SECRET_LEN};
use agent_swarm_core::{Result, SwarmError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

/// Domains blocked by default (restricted example domains, internal service/worker
/// gateways, and generic cloud metadata host names). Subdomains are blocked too.
pub const DEFAULT_BLOCKED_DOMAINS: &[&str] = &[
    "broker.example.com",
    "paper-api.broker.example.com",
    "internal-api.example.com",
    "api-gateway",
    "*-api-gateway",
    "worker-gateway",
    "*-worker-gateway",
    "service-router",
    "*-service-router",
    "metadata",
    "metadata.internal",
    "instance-data",
    "localhost",
];

/// Built-in per-provider loopback reverse-proxy `(prefix, upstream_base_url)`
/// pairs used by [`SentinelConfig::with_default_provider_routes`].
pub const DEFAULT_PROVIDER_ROUTES: &[(&str, &str)] = &[
    ("/openai", "https://api.openai.com"),
    ("/anthropic", "https://api.anthropic.com"),
    ("/gemini", "https://generativelanguage.googleapis.com"),
];

fn default_true() -> bool {
    true
}

/// Per-provider loopback reverse-proxy endpoint on [`SentinelProxy`].
///
/// Sandboxed agents send plain HTTP requests to
/// `http://127.0.0.1:<port><prefix>/...` (for example
/// `OPENAI_BASE_URL=http://127.0.0.1:<port>/openai/v1`). Sentinel terminates
/// plain HTTP locally, enforces [`EgressPolicy`], swaps scoped surrogate tokens
/// for real credentials against the upstream host, opens a real TLS connection
/// upstream (`https://`), and masks any echoed real credentials on the response
/// stream — eliminating the TLS `CONNECT` surrogate-swap blind spot without
/// MITM certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRoute {
    /// Segment-boundary path prefix on the loopback listener (e.g. `"/openai"`).
    pub prefix: String,
    /// Upstream base URL (`https://api.openai.com` or `http://...` in tests).
    pub upstream_base_url: String,
    /// Strip `prefix` before forwarding to `upstream_base_url` (default `true`).
    #[serde(default = "default_true")]
    pub strip_prefix: bool,
}

impl ProviderRoute {
    /// Construct a provider reverse-proxy route that strips `prefix` before forwarding.
    pub fn new(prefix: impl Into<String>, upstream_base_url: impl Into<String>) -> Self {
        Self { prefix: prefix.into(), upstream_base_url: upstream_base_url.into(), strip_prefix: true }
    }
}

#[derive(Debug, Clone)]
pub(super) struct CompiledProviderRoute {
    pub(super) prefix: String,
    pub(super) tls: bool,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) base_path: String,
    pub(super) strip_prefix: bool,
}

fn compile_provider_route(route: &ProviderRoute) -> Result<CompiledProviderRoute> {
    let trimmed = route.prefix.trim();
    if !trimmed.starts_with('/') {
        return Err(SwarmError::InvalidRequest(format!("provider route prefix `{trimmed}` must start with `/`")));
    }
    if trimmed.contains(['?', '#', '\\']) || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid provider route prefix `{trimmed}`")));
    }
    let normalized = trimmed.trim_end_matches('/').to_owned();
    if normalized.is_empty() || normalized.split('/').any(|seg| seg == "..") {
        return Err(SwarmError::InvalidRequest(format!(
            "provider route prefix `{trimmed}` must contain a non-empty safe path segment"
        )));
    }

    let parsed = url::Url::parse(route.upstream_base_url.trim()).map_err(|e| {
        SwarmError::InvalidRequest(format!("invalid provider upstream URL `{}`: {e}", route.upstream_base_url))
    })?;
    let tls = match parsed.scheme() {
        "https" => true,
        "http" => false,
        other => {
            return Err(SwarmError::InvalidRequest(format!(
                "provider upstream URL scheme `{other}` must be http or https"
            )));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SwarmError::InvalidRequest("provider upstream URL must not contain userinfo".into()));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SwarmError::InvalidRequest("provider upstream URL must not contain query or fragment".into()));
    }
    let raw_host =
        parsed.host_str().ok_or_else(|| SwarmError::InvalidRequest("provider upstream URL missing host".into()))?;
    let host = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_host).to_owned();
    let port = parsed.port_or_known_default().unwrap_or(if tls { 443 } else { 80 });
    let base_path = parsed.path().trim_end_matches('/').to_owned();

    Ok(CompiledProviderRoute { prefix: normalized, tls, host, port, base_path, strip_prefix: route.strip_prefix })
}

fn build_tls_client_config(custom_root_certs_der: &[Vec<u8>]) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in custom_root_certs_der {
        roots
            .add(rustls_pki_types::CertificateDer::from(der.clone()))
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid custom TLS root certificate: {e}")))?;
    }
    // Explicitly select the workspace's `ring` provider so no global crypto provider
    // installation is required and no `aws-lc-rs`/CMake dependency is introduced.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SwarmError::Sandbox(format!("failed to build rustls client config: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
];

// ---------------------------------------------------------------------------
// CIDR + address classification
// ---------------------------------------------------------------------------

/// An IPv4 or IPv6 network in CIDR notation (`10.0.0.0/8`, `::1/128`), backed by [`ipnet::IpNet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    net: ipnet::IpNet,
}

impl Cidr {
    /// Construct, validating the prefix length.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self> {
        let net = ipnet::IpNet::new(addr, prefix)
            .map_err(|_| SwarmError::InvalidRequest(format!("invalid prefix /{prefix} for {addr}")))?;
        Ok(Self { net })
    }

    /// Whether `ip` (IPv4-mapped IPv6 is canonicalised) lies in this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.net.contains(&ip.to_canonical())
    }
}

impl FromStr for Cidr {
    type Err = SwarmError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let net = if s.contains('/') {
            s.parse::<ipnet::IpNet>().map_err(|_| SwarmError::InvalidRequest(format!("invalid CIDR `{s}`")))?
        } else {
            let addr: IpAddr =
                s.parse().map_err(|_| SwarmError::InvalidRequest(format!("invalid CIDR address `{s}`")))?;
            ipnet::IpNet::from(addr)
        };
        Ok(Self { net })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.net.fmt(f)
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

fn v4_forbidden(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    match o {
        [0, ..] => Some("this-network range 0.0.0.0/8"),
        [10, ..] => Some("private range 10.0.0.0/8"),
        [100, b, ..] if (b & 0xC0) == 64 => Some("carrier-grade NAT range 100.64.0.0/10"),
        [127, ..] => Some("loopback range 127.0.0.0/8"),
        [169, 254, ..] => Some("link-local / instance-metadata range 169.254.0.0/16"),
        [172, b, ..] if (b & 0xF0) == 16 => Some("private range 172.16.0.0/12"),
        [192, 168, ..] => Some("private range 192.168.0.0/16"),
        [192, 0, 0, _] => Some("protocol-assignment range 192.0.0.0/24"),
        [198, b, ..] if (b & 0xFE) == 18 => Some("benchmarking range 198.18.0.0/15"),
        [a, ..] if a >= 224 => Some("multicast / reserved range"),
        _ => None,
    }
}

fn v6_forbidden(ip: Ipv6Addr) -> Option<&'static str> {
    let seg = ip.segments();
    if ip.is_unspecified() {
        return Some("unspecified address ::");
    }
    if ip.is_loopback() {
        return Some("loopback address ::1");
    }
    if (seg[0] & 0xFE00) == 0xFC00 {
        return Some("unique-local range fc00::/7");
    }
    if (seg[0] & 0xFFC0) == 0xFE80 {
        return Some("link-local range fe80::/10");
    }
    if (seg[0] & 0xFFC0) == 0xFEC0 {
        return Some("site-local range fec0::/10");
    }
    if (seg[0] & 0xFF00) == 0xFF00 {
        return Some("multicast range ff00::/8");
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215).
    if seg[0] == 0x64 && seg[1] == 0xFF9B && seg[2] == 1 {
        return Some("local-use NAT64 range 64:ff9b:1::/48");
    }
    // Teredo 2001::/32 and documentation 2001:db8::/32.
    if seg[0] == 0x2001 && seg[1] == 0 {
        return Some("Teredo range 2001::/32");
    }
    if seg[0] == 0x2001 && seg[1] == 0x0DB8 {
        return Some("documentation range 2001:db8::/32");
    }
    // Discard-only 100::/64 (RFC 6666).
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return Some("discard-only range 100::/64");
    }
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    // NAT64 well-known prefix 64:ff9b::/96 and IPv4-compatible ::/96.
    if (seg[0] == 0x64 && seg[1] == 0xFF9B && seg[2..6].iter().all(|s| *s == 0)) || seg[..6].iter().all(|s| *s == 0) {
        return v4_forbidden(embedded(seg[6], seg[7])).map(|_| "IPv6-embedded forbidden IPv4 address");
    }
    // 6to4 2002::/16 embeds an IPv4 address in bits 16..48.
    if seg[0] == 0x2002 {
        return v4_forbidden(embedded(seg[1], seg[2])).map(|_| "6to4-embedded forbidden IPv4 address");
    }
    None
}

/// Why `ip` is never a legitimate egress target, or `None` when it is public.
///
/// IPv4-mapped IPv6 addresses are classified by their IPv4 address.
pub fn forbidden_ip_reason(ip: IpAddr) -> Option<&'static str> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4_forbidden(v4),
        IpAddr::V6(v6) => v6_forbidden(v6),
    }
}

// ---------------------------------------------------------------------------
// Egress policy
// ---------------------------------------------------------------------------

/// Trim whitespace, optional `[...]` brackets, and trailing dots without allocating.
fn trim_host_slice(host: &str) -> &str {
    let h = host.trim();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    h.trim_end_matches('.')
}

/// Lower-case, strip brackets / trailing dot.
pub fn normalize_host(host: &str) -> String {
    crate::process_utils::normalize_host(host)
}

/// Strict allowlist host matcher: exact host unless an explicit `*.` wildcard is given.
pub(crate) fn host_matches_exact_or_wildcard(host: &str, pattern: &str) -> bool {
    let h = trim_host_slice(host);
    let p = trim_host_slice(pattern);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(sub) = p.strip_prefix("*.") {
        if sub.is_empty() {
            return false;
        }
        let hb = h.as_bytes();
        let pb = sub.as_bytes();
        return hb.len() > pb.len()
            && hb[hb.len() - pb.len() - 1] == b'.'
            && hb[hb.len() - pb.len()..].eq_ignore_ascii_case(pb);
    }
    h.eq_ignore_ascii_case(p)
}

/// Whether `host` equals `pattern`, is a subdomain of it (`*.` prefix
/// optional), or matches a leading-wildcard label suffix (`*-suffix`).
pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = trim_host_slice(host);
    let p = trim_host_slice(pattern);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(sub) = p.strip_prefix("*.") {
        if sub.is_empty() {
            return false;
        }
        let hb = h.as_bytes();
        let pb = sub.as_bytes();
        return (hb.len() == pb.len() && hb.eq_ignore_ascii_case(pb))
            || (hb.len() > pb.len()
                && hb[hb.len() - pb.len() - 1] == b'.'
                && hb[hb.len() - pb.len()..].eq_ignore_ascii_case(pb));
    }
    if let Some(tail) = p.strip_prefix('*') {
        if tail.is_empty() {
            return false;
        }
        let tb = tail.as_bytes();
        let ends_ic = |s: &str| {
            let sb = s.as_bytes();
            sb.len() >= tb.len() && sb[sb.len() - tb.len()..].eq_ignore_ascii_case(tb)
        };
        return ends_ic(h) || h.split('.').any(ends_ic);
    }
    let hb = h.as_bytes();
    let pb = p.as_bytes();
    (hb.len() == pb.len() && hb.eq_ignore_ascii_case(pb))
        || (hb.len() > pb.len()
            && hb[hb.len() - pb.len() - 1] == b'.'
            && hb[hb.len() - pb.len()..].eq_ignore_ascii_case(pb))
}

/// Pure egress decision function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Blocked domains (subdomains included).
    pub blocked_domains: Vec<String>,
    /// Optional allowlist; when set only matching hosts are reachable.
    pub allowed_hosts: Option<Vec<String>>,
    /// Hosts restricted to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
    #[serde(default)]
    pub read_only_hosts: Vec<String>,
    /// Networks exempt from the forbidden-address check (tests only).
    pub allow_private: Vec<Cidr>,
}

impl EgressPolicy {
    /// Policy with [`DEFAULT_BLOCKED_DOMAINS`].
    pub fn with_defaults() -> Self {
        Self { blocked_domains: DEFAULT_BLOCKED_DOMAINS.iter().map(|s| (*s).to_owned()).collect(), ..Self::default() }
    }

    /// Host-name level checks (run before any DNS lookup).
    pub fn check_host(&self, host: &str) -> Result<()> {
        let h = normalize_host(host);
        if h.is_empty() {
            return Err(SwarmError::EgressBlocked("empty host".into()));
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            self.check_ip(ip)?;
        }
        if let Some(d) = self.blocked_domains.iter().find(|d| domain_matches(&h, d)) {
            return Err(SwarmError::EgressBlocked(format!("host `{h}` matches blocked domain `{d}`")));
        }
        if let Some(allow) = &self.allowed_hosts {
            let matched = allow.iter().any(|a| host_matches_exact_or_wildcard(&h, a));
            crate::cedar_guard::check_default_egress(&h, matched)?;
        }
        Ok(())
    }

    /// Address-level check.
    pub fn check_ip(&self, ip: IpAddr) -> Result<()> {
        if self.allow_private.iter().any(|c| c.contains(ip)) {
            return Ok(());
        }
        match forbidden_ip_reason(ip) {
            Some(reason) => Err(SwarmError::EgressBlocked(format!("address {ip} is in {reason}"))),
            None => Ok(()),
        }
    }

    /// Enforce read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`) on any host
    /// listed in `read_only_hosts`.
    pub fn check_method(&self, host: &str, method: &str) -> Result<()> {
        let h = normalize_host(host);
        if self.read_only_hosts.iter().any(|p| domain_matches(&h, p)) {
            let upper = method.to_ascii_uppercase();
            if !matches!(upper.as_str(), "GET" | "HEAD" | "OPTIONS") {
                return Err(SwarmError::EgressBlocked(format!(
                    "host `{h}` is read-only; HTTP method `{upper}` is forbidden"
                )));
            }
        }
        Ok(())
    }

    /// Full decision for `host:port` resolving to `resolved` (all must pass).
    pub fn check(&self, host: &str, port: u16, resolved: &[IpAddr]) -> Result<()> {
        if port == 0 {
            return Err(SwarmError::EgressBlocked("port 0".into()));
        }
        self.check_host(host)?;
        let literal = normalize_host(host).parse::<IpAddr>().ok();
        if resolved.is_empty() && literal.is_none() {
            return Err(SwarmError::EgressBlocked(format!("host `{host}` resolved to no addresses")));
        }
        for ip in resolved {
            self.check_ip(*ip)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Sentinel proxy configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SentinelConfig {
    /// Listen address (`127.0.0.1:0` picks a free port).
    pub listen: SocketAddr,
    /// Surrogate token -> real credential. Redacted from `Debug` and omitted
    /// during serialization.
    #[serde(default, skip_serializing)]
    pub surrogates: BTreeMap<String, String>,
    /// Surrogate token -> hosts (exact or `*.domain`) where it may be swapped.
    pub surrogate_scopes: BTreeMap<String, Vec<String>>,
    /// Optional revocable bearer tokens required via `Proxy-Authorization`.
    #[serde(default, skip_serializing)]
    pub proxy_auth_tokens: Vec<String>,
    /// Blocked domains (subdomains included).
    pub blocked_domains: Vec<String>,
    /// Optional egress allowlist (exact or `*.domain`).
    pub allowed_hosts: Option<Vec<String>>,
    /// Hosts restricted to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
    #[serde(default)]
    pub read_only_hosts: Vec<String>,
    /// Destination ports permitted for `CONNECT` tunnels (default `[443]`).
    #[serde(default = "default_connect_ports")]
    pub allowed_connect_ports: Vec<u16>,
    /// Whether to allow surrogate replacement inside URL paths/queries (default `false`).
    #[serde(default)]
    pub swap_in_url: bool,
    /// Per-provider loopback reverse-proxy routes (e.g. `/openai` -> `https://api.openai.com`).
    #[serde(default)]
    pub provider_routes: Vec<ProviderRoute>,
    /// Whether `proxy_auth_tokens` are also required on matched `provider_routes`
    /// (default `false`, since SDK base-URL clients present scoped surrogate tokens
    /// in `Authorization` / `x-api-key` rather than `Proxy-Authorization`).
    #[serde(default)]
    pub require_proxy_auth_for_provider_routes: bool,
    /// Additional DER-encoded CA root certificates trusted for upstream TLS
    /// connections on `provider_routes` (enterprise CAs or hermetic tests).
    #[serde(default, skip_serializing, skip_deserializing)]
    pub custom_root_certs_der: Vec<Vec<u8>>,
    /// Networks exempt from the private-address block (tests only; ignored in JSON).
    #[serde(default, skip_deserializing)]
    pub allow_private_for_tests: Vec<Cidr>,
    /// Upstream connect timeout.
    pub connect_timeout_ms: u64,
    /// Timeout for reading a request/response head.
    pub header_timeout_ms: u64,
    /// Idle read timeout on active tunnels and streamed bodies.
    pub idle_timeout_ms: u64,
    /// Hard upper bound on total tunnel/stream duration.
    pub max_tunnel_duration_ms: u64,
    /// Maximum concurrent client connections.
    pub max_connections: usize,
}

fn default_connect_ports() -> Vec<u16> {
    vec![443]
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            surrogates: BTreeMap::new(),
            surrogate_scopes: BTreeMap::new(),
            proxy_auth_tokens: Vec::new(),
            blocked_domains: DEFAULT_BLOCKED_DOMAINS.iter().map(|s| (*s).to_owned()).collect(),
            allowed_hosts: None,
            read_only_hosts: Vec::new(),
            allowed_connect_ports: default_connect_ports(),
            swap_in_url: false,
            provider_routes: Vec::new(),
            require_proxy_auth_for_provider_routes: false,
            custom_root_certs_der: Vec::new(),
            allow_private_for_tests: Vec::new(),
            connect_timeout_ms: 10_000,
            header_timeout_ms: 30_000,
            idle_timeout_ms: 60_000,
            max_tunnel_duration_ms: 3_600_000,
            max_connections: 1024,
        }
    }
}

impl fmt::Debug for SentinelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelConfig")
            .field("listen", &self.listen)
            .field("surrogates", &format_args!("<{} redacted>", self.surrogates.len()))
            .field("surrogate_scopes", &self.surrogate_scopes.keys().count())
            .field("proxy_auth_tokens", &format_args!("<{} redacted>", self.proxy_auth_tokens.len()))
            .field("blocked_domains", &self.blocked_domains)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("read_only_hosts", &self.read_only_hosts)
            .field("allowed_connect_ports", &self.allowed_connect_ports)
            .field("swap_in_url", &self.swap_in_url)
            .field("provider_routes", &self.provider_routes)
            .field("require_proxy_auth_for_provider_routes", &self.require_proxy_auth_for_provider_routes)
            .field("custom_root_certs_der_count", &self.custom_root_certs_der.len())
            .field("allow_private_for_tests", &self.allow_private_for_tests)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("header_timeout_ms", &self.header_timeout_ms)
            .field("idle_timeout_ms", &self.idle_timeout_ms)
            .field("max_tunnel_duration_ms", &self.max_tunnel_duration_ms)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl SentinelConfig {
    /// Register a surrogate for `real`, swappable only towards `hosts`.
    #[must_use]
    pub fn with_surrogate(
        mut self,
        surrogate: impl Into<String>,
        real: impl Into<String>,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let surrogate = surrogate.into();
        self.surrogate_scopes.insert(surrogate.clone(), hosts.into_iter().map(Into::into).collect());
        self.surrogates.insert(surrogate, real.into());
        self
    }

    /// Add a per-provider loopback reverse-proxy route (e.g. `"/openai"`, `"https://api.openai.com"`).
    #[must_use]
    pub fn with_provider_route(mut self, prefix: impl Into<String>, upstream_base_url: impl Into<String>) -> Self {
        self.provider_routes.push(ProviderRoute::new(prefix, upstream_base_url));
        self
    }

    /// Register [`DEFAULT_PROVIDER_ROUTES`] (`/openai`, `/anthropic`, `/gemini`).
    #[must_use]
    pub fn with_default_provider_routes(mut self) -> Self {
        for &(prefix, upstream) in DEFAULT_PROVIDER_ROUTES {
            self.provider_routes.push(ProviderRoute::new(prefix, upstream));
        }
        self
    }

    /// Trust an additional DER-encoded root CA certificate for upstream TLS
    /// connections opened by `provider_routes`.
    #[must_use]
    pub fn with_custom_root_cert_der(mut self, cert_der: Vec<u8>) -> Self {
        self.custom_root_certs_der.push(cert_der);
        self
    }

    /// The pure egress policy derived from this configuration.
    pub fn policy(&self) -> EgressPolicy {
        EgressPolicy {
            blocked_domains: self.blocked_domains.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            read_only_hosts: self.read_only_hosts.clone(),
            allow_private: self.allow_private_for_tests.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        let bad = |s: &str| s.bytes().any(|b| b.is_ascii_control() || b == b' ');
        for (sur, real) in &self.surrogates {
            if sur.len() < MIN_SECRET_LEN || real.len() < MIN_SECRET_LEN {
                return Err(SwarmError::InvalidRequest(format!(
                    "surrogates and credentials must be at least {MIN_SECRET_LEN} bytes"
                )));
            }
            if bad(sur) || bad(real) {
                return Err(SwarmError::InvalidRequest(
                    "surrogates/credentials must not contain whitespace or control bytes".into(),
                ));
            }
            if sur == real {
                return Err(SwarmError::InvalidRequest("surrogate must differ from the real credential".into()));
            }
        }
        if self.max_connections == 0 {
            return Err(SwarmError::InvalidRequest("max_connections must be > 0".into()));
        }
        let mut seen_prefixes = std::collections::BTreeSet::new();
        for route in &self.provider_routes {
            let compiled = compile_provider_route(route)?;
            if !seen_prefixes.insert(compiled.prefix.clone()) {
                return Err(SwarmError::InvalidRequest(format!(
                    "duplicate provider route prefix `{}`",
                    compiled.prefix
                )));
            }
        }
        Ok(())
    }
}

/// Generate a fresh random surrogate token.
pub fn new_surrogate_token() -> String {
    format!("swarm_sur_{}", uuid::Uuid::new_v4().simple())
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/// Counters exposed by a running proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SentinelStats {
    /// Requests / tunnels forwarded upstream.
    pub forwarded: u64,
    /// Requests / tunnels rejected by policy.
    pub blocked: u64,
    /// Surrogate occurrences swapped for real credentials.
    pub swapped: u64,
}

#[derive(Debug, Default)]
struct Counters {
    forwarded: AtomicU64,
    blocked: AtomicU64,
    swapped: AtomicU64,
}

#[derive(Debug, Clone)]
struct SwapRule {
    surrogate: Vec<u8>,
    real: Vec<u8>,
    scope: Option<Vec<String>>,
}

#[derive(Debug)]
struct Inner {
    local_addr: SocketAddr,
    policy: EgressPolicy,
    surrogates: parking_lot::RwLock<Vec<SwapRule>>,
    auth_tokens: parking_lot::RwLock<Vec<String>>,
    auth_enforced: bool,
    require_proxy_auth_for_provider_routes: bool,
    provider_routes: Vec<CompiledProviderRoute>,
    tls_client_config: Arc<rustls::ClientConfig>,
    allowed_connect_ports: Vec<u16>,
    swap_in_url: bool,
    allowlisted: bool,
    header_redactor: parking_lot::RwLock<LeakRedactor>,
    error_redactor: parking_lot::RwLock<LeakRedactor>,
    reals: parking_lot::RwLock<Arc<Vec<Vec<u8>>>>,
    connect_timeout: Duration,
    header_timeout: Duration,
    idle_timeout: Duration,
    max_tunnel_duration: Duration,
    counters: Counters,
}

/// Entry point for starting the proxy.
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelProxy;

/// A running proxy; dropping it also stops the proxy.
#[derive(Debug)]
pub struct SentinelHandle {
    /// Bound listen address.
    pub local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    inner: Arc<Inner>,
}

impl SentinelHandle {
    /// `http://host:port` URL for `HTTP_PROXY` / `NetworkMode::ProxyOnly`.
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Base URL for a configured provider reverse-proxy prefix (e.g.
    /// `http://127.0.0.1:<port>/openai`), suitable for `OPENAI_BASE_URL` /
    /// `ANTHROPIC_BASE_URL`.
    pub fn provider_base_url(&self, prefix: &str) -> String {
        let trimmed = prefix.trim().trim_end_matches('/');
        if trimmed.starts_with('/') {
            format!("http://{}{}", self.local_addr, trimmed)
        } else {
            format!("http://{}/{}", self.local_addr, trimmed)
        }
    }

    /// Snapshot of the proxy counters.
    pub fn stats(&self) -> SentinelStats {
        let c = &self.inner.counters;
        SentinelStats {
            forwarded: c.forwarded.load(Ordering::Relaxed),
            blocked: c.blocked.load(Ordering::Relaxed),
            swapped: c.swapped.load(Ordering::Relaxed),
        }
    }

    /// Register a `Proxy-Authorization` bearer token at runtime.
    pub fn add_auth_token(&self, token: impl Into<String>) {
        let tok = token.into();
        if !tok.is_empty() {
            let mut g = self.inner.auth_tokens.write();
            if !g.contains(&tok) {
                g.push(tok);
            }
        }
    }

    /// Revoke a previously registered `Proxy-Authorization` token.
    pub fn revoke_auth_token(&self, token: &str) {
        self.inner.auth_tokens.write().retain(|t| t != token);
    }

    /// Revoke a surrogate token immediately (stops swapping for new requests).
    pub fn revoke_surrogate(&self, surrogate: &str) {
        self.inner.surrogates.write().retain(|r| r.surrogate != surrogate.as_bytes());
    }

    /// Stop accepting, abort live connections and wait for the accept loop.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SentinelHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl SentinelProxy {
    /// Validate `cfg`, bind the listener and start serving.
    pub async fn bind(cfg: SentinelConfig) -> Result<SentinelHandle> {
        cfg.validate()?;
        let listener = TcpListener::bind(cfg.listen).await?;
        Self::serve_listener(cfg, listener)
    }

    /// Synchronous variant of [`SentinelProxy::bind`] for builders running inside
    /// an active Tokio runtime.
    pub fn bind_in_runtime(cfg: SentinelConfig) -> Result<SentinelHandle> {
        cfg.validate()?;
        let std_listener = std::net::TcpListener::bind(cfg.listen)?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        Self::serve_listener(cfg, listener)
    }

    fn serve_listener(cfg: SentinelConfig, listener: TcpListener) -> Result<SentinelHandle> {
        let local_addr = listener.local_addr()?;
        let mut provider_routes = Vec::with_capacity(cfg.provider_routes.len());
        for route in &cfg.provider_routes {
            provider_routes.push(compile_provider_route(route)?);
        }
        // Longest prefix first so more specific routes take precedence.
        provider_routes.sort_by(|a, b| b.prefix.len().cmp(&a.prefix.len()).then(a.prefix.cmp(&b.prefix)));
        let tls_client_config = build_tls_client_config(&cfg.custom_root_certs_der)?;
        let reals: Vec<Vec<u8>> = cfg.surrogates.values().map(|r| r.as_bytes().to_vec()).collect();
        let auth_enforced = !cfg.proxy_auth_tokens.is_empty();
        let inner = Arc::new(Inner {
            local_addr,
            policy: cfg.policy(),
            surrogates: parking_lot::RwLock::new(
                cfg.surrogates
                    .iter()
                    .map(|(s, r)| SwapRule {
                        surrogate: s.as_bytes().to_vec(),
                        real: r.as_bytes().to_vec(),
                        scope: cfg.surrogate_scopes.get(s).cloned(),
                    })
                    .collect(),
            ),
            auth_tokens: parking_lot::RwLock::new(cfg.proxy_auth_tokens.clone()),
            auth_enforced,
            require_proxy_auth_for_provider_routes: cfg.require_proxy_auth_for_provider_routes,
            provider_routes,
            tls_client_config,
            allowed_connect_ports: cfg.allowed_connect_ports.clone(),
            swap_in_url: cfg.swap_in_url,
            allowlisted: cfg.allowed_hosts.is_some(),
            header_redactor: parking_lot::RwLock::new(LeakRedactor::exact_only(cfg.surrogates.values())),
            error_redactor: parking_lot::RwLock::new(LeakRedactor::new(
                cfg.surrogates.values().chain(cfg.surrogates.keys()).chain(cfg.proxy_auth_tokens.iter()),
            )),
            reals: parking_lot::RwLock::new(Arc::new(reals)),
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms.max(1)),
            header_timeout: Duration::from_millis(cfg.header_timeout_ms.max(1)),
            idle_timeout: Duration::from_millis(cfg.idle_timeout_ms.max(1)),
            max_tunnel_duration: Duration::from_millis(cfg.max_tunnel_duration_ms.max(1)),
            counters: Counters::default(),
        });
        let (stop, mut stop_rx) = watch::channel(false);
        let limit = Arc::new(Semaphore::new(cfg.max_connections));
        let reject_limit = Arc::new(Semaphore::new(64));
        let served = Arc::clone(&inner);
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { continue };
                        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                            if let Ok(rpermit) = Arc::clone(&reject_limit).try_acquire_owned() {
                                tokio::spawn(async move {
                                    let _rpermit = rpermit;
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        write_error(&mut stream, 503, "proxy at connection capacity"),
                                    )
                                    .await;
                                });
                            }
                            continue;
                        };
                        let inner = Arc::clone(&served);
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_conn(&inner, stream).await {
                                let safe = inner.redact_error(&e.to_string());
                                tracing::debug!(error = %safe, "sentinel connection ended with error");
                            }
                        });
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
            conns.shutdown().await;
        });
        Ok(SentinelHandle { local_addr, stop, task: Some(task), inner })
    }
}

mod http;
#[cfg(test)]
mod tests;

use self::http::{handle_conn, write_error};
