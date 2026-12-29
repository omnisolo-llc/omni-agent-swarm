//! Endpoint resolution, URL validation, IP classification, and DNS-pinning resolver for
//! [`super::DirectApiDriver`].

use agent_swarm_core::{Result, SsrfIpPolicy, SwarmError, check_ssrf_ip, is_forbidden_metadata_host};
use agent_swarm_sandbox::{is_explicit_loopback_host, normalize_host};
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use url::Url;

#[derive(Debug)]
struct EgressBlockedDnsError(String);

impl fmt::Display for EgressBlockedDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for EgressBlockedDnsError {}

/// DNS resolver that validates every resolved IP before `reqwest` connects (prevents DNS rebinding).
#[derive(Debug, Clone, Copy)]
pub(super) struct ValidatingResolver {
    allow_private: bool,
    allow_loopback: bool,
}

impl ValidatingResolver {
    pub(super) const fn new(allow_private: bool, allow_loopback: bool) -> Self {
        Self { allow_private, allow_loopback }
    }
}

impl reqwest::dns::Resolve for ValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let allow_private = self.allow_private;
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let norm = normalize_host(&host);
            if is_blocked_metadata_host(&norm) {
                return Err(Box::new(EgressBlockedDnsError(format!("direct_api metadata host `{norm}` blocked"))) as _);
            }
            let allow_loopback_for_host = allow_private || (allow_loopback && is_explicit_loopback_host(&norm));
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS resolution returned no addresses",
                )) as _);
            }
            for addr in &addrs {
                if let Err(err) = validate_upstream_ip(addr.ip(), &norm, allow_private, allow_loopback_for_host) {
                    return Err(Box::new(EgressBlockedDnsError(err.to_string())) as _);
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Return `true` if `err` wraps an [`EgressBlockedDnsError`] emitted by [`ValidatingResolver`].
pub(super) fn error_is_egress_blocked(err: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<EgressBlockedDnsError>() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Trim surrounding whitespace, then reject any remaining ASCII or Unicode control character
/// (`<= 0x1f`, `0x7f`, C1) so values can never smuggle header, JSON, or URL separators.
pub(super) fn sanitize_single_line(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(SwarmError::InvalidRequest(format!("direct_api {label} must not contain control characters")));
    }
    Ok(trimmed.to_owned())
}

fn first_set(mut lookup: impl FnMut(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| lookup(key).filter(|v| !v.trim().is_empty()))
}

/// First non-blank value for `keys` in the per-session environment only.
pub(super) fn session_env_value(session_env: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    first_set(|key| session_env.get(key).cloned(), keys)
}

/// First non-blank value for `keys`, preferring the per-session environment over the host process.
pub(super) fn env_value<F: Fn(&str) -> Option<String>>(
    session_env: &BTreeMap<String, String>,
    host_env: &F,
    keys: &[&str],
) -> Option<String> {
    session_env_value(session_env, keys).or_else(|| first_set(host_env, keys))
}

/// Resolve an endpoint URL as `(raw, came_from_session_env)`: operator config first, then
/// (only when `allow_env_url_override`) the per-session environment, then the host process.
pub(super) fn resolve_url_candidate<F: Fn(&str) -> Option<String>>(
    configured: Option<&str>,
    session_env: &BTreeMap<String, String>,
    host_env: &F,
    keys: &[&str],
    allow_env_url_override: bool,
) -> Option<(String, bool)> {
    if let Some(raw) = configured.filter(|s| !s.trim().is_empty()) {
        return Some((raw.to_owned(), false));
    }
    if allow_env_url_override && let Some(raw) = session_env_value(session_env, keys) {
        return Some((raw, true));
    }
    first_set(host_env, keys).map(|raw| (raw, false))
}

/// Join a base URL and path suffix while preserving any `?query` on the base.
pub(super) fn join_endpoint(base: &str, suffix: &str) -> String {
    let (path, query) = base.trim().split_once('?').map_or((base.trim(), None), |(p, q)| (p, Some(q)));
    let joined = format!("{}/{}", path.trim_end_matches('/'), suffix.trim_start_matches('/'));
    match query {
        Some(q) => format!("{joined}?{q}"),
        None => joined,
    }
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    let norm = normalize_host(host);
    if is_explicit_loopback_host(&norm) {
        return true;
    }
    norm.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
}

pub(super) fn is_loopback_url(url_str: &str) -> bool {
    Url::parse(url_str).ok().and_then(|parsed| parsed.host_str().map(is_loopback_host)).unwrap_or(false)
}

pub(super) fn is_blocked_metadata_host(norm: &str) -> bool {
    is_forbidden_metadata_host(norm)
}

/// Validate a resolved or literal upstream IP address against the shared SSRF policy.
pub(super) fn validate_upstream_ip(ip: IpAddr, label: &str, allow_private: bool, allow_loopback: bool) -> Result<()> {
    check_ssrf_ip(ip, SsrfIpPolicy::direct_api(allow_private, allow_loopback))
        .map_err(|reason| SwarmError::EgressBlocked(format!("direct_api endpoint `{label}` blocked ({reason})")))
}

/// Validate an upstream DirectApi HTTP(S) URL against syntax confusion and SSRF targets.
pub(super) fn validate_upstream_url(raw: &str, allow_private_endpoints: bool, allow_loopback: bool) -> Result<String> {
    let trimmed = sanitize_single_line(raw, "URL")?;
    let trimmed = trimmed.as_str();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) || trimmed.contains('\\') {
        return Err(SwarmError::InvalidRequest(
            "direct_api URL must not be empty or contain whitespace/backslashes".into(),
        ));
    }
    if trimmed.contains('#') {
        return Err(SwarmError::InvalidRequest("direct_api URL must not contain a fragment".into()));
    }
    let parsed = Url::parse(trimmed).map_err(|e| SwarmError::InvalidRequest(format!("invalid direct_api URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SwarmError::InvalidRequest(format!(
            "direct_api URL scheme `{}` must be http or https",
            parsed.scheme()
        )));
    }
    let authority = trimmed.split_once("://").map_or("", |(_, rest)| rest).split(['/', '?']).next().unwrap_or("");
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(SwarmError::InvalidRequest("direct_api URL must not contain embedded credentials".into()));
    }
    if parsed.port() == Some(0) {
        return Err(SwarmError::InvalidRequest("direct_api URL port 0 is forbidden".into()));
    }
    let host = parsed
        .host_str()
        .map(normalize_host)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| SwarmError::InvalidRequest("direct_api URL missing host".into()))?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_upstream_ip(ip, &host, allow_private_endpoints, allow_loopback)?;
    } else {
        if is_blocked_metadata_host(&host) {
            return Err(SwarmError::EgressBlocked(format!("direct_api metadata host `{host}` blocked")));
        }
        if is_loopback_host(&host) && !allow_loopback && !allow_private_endpoints {
            return Err(SwarmError::EgressBlocked(format!(
                "direct_api loopback endpoint `{host}` blocked unless allow_private_endpoints=true"
            )));
        }
    }

    if parsed.scheme() == "http" && !is_loopback_host(&host) && !allow_private_endpoints {
        return Err(SwarmError::InvalidRequest(
            "direct_api requires https:// for non-loopback endpoints (or allow_private_endpoints=true)".into(),
        ));
    }

    Ok(parsed.to_string())
}
