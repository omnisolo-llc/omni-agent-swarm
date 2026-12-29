use super::{
    CompiledProviderRoute, HOP_BY_HOP, Inner, MAX_HEAD_BYTES, MAX_HEADERS, domain_matches,
    host_matches_exact_or_wildcard, normalize_host,
};
use agent_swarm_core::{Result, SwarmError};
use rustls_pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_SWAP_OUTPUT_BYTES: usize = MAX_HEAD_BYTES * 2;
const SWAPPABLE_AUTH_HEADERS: &[&str] =
    &["authorization", "x-api-key", "api-key", "x-goog-api-key", "anthropic-api-key", "x-auth-token", "x-api-token"];

fn status_text(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

pub(super) async fn write_error<W: AsyncWrite + Unpin>(w: &mut W, code: u16, msg: &str) -> std::io::Result<()> {
    let body = format!("{msg}\n");
    let extra = if code == 407 { "Proxy-Authenticate: Bearer realm=\"sentinel\"\r\n" } else { "" };
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n{extra}X-Swarm-Egress: {}\r\n\r\n",
        status_text(code),
        body.len(),
        if code == 403 { "blocked" } else { "error" },
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body.as_bytes()).await?;
    w.flush().await?;
    let _ = w.shutdown().await;
    Ok(())
}

fn find_head_end_from(buf: &[u8], start: usize) -> Option<usize> {
    let offset = start.min(buf.len());
    buf[offset..].windows(4).position(|w| w == b"\r\n\r\n").map(|p| offset + p + 4)
}

/// Read until the end of an HTTP head in `O(N)`; returns `(head, leftover)`.
async fn read_head<R: AsyncRead + Unpin>(r: &mut R, mut buf: Vec<u8>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 8192];
    let mut scan_from = 0usize;
    loop {
        if let Some(end) = find_head_end_from(&buf, scan_from) {
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        scan_from = buf.len().saturating_sub(3);
        if buf.len() > MAX_HEAD_BYTES {
            return Err(SwarmError::InvalidRequest("HTTP head too large".into()));
        }
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Err(SwarmError::Protocol("connection closed before end of HTTP head".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct Request {
    method: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
}

fn parse_request(head: &[u8]) -> Result<Request> {
    let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hdrs);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err(SwarmError::InvalidRequest("incomplete request head".into())),
        Err(e) => return Err(SwarmError::InvalidRequest(format!("malformed request: {e}"))),
    }
    Ok(Request {
        method: req.method.unwrap_or_default().to_owned(),
        target: req.path.unwrap_or_default().to_owned(),
        headers: req.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect(),
    })
}

/// Split `host:port` / `[v6]:port`; `default_port` applies when absent.
pub(super) fn split_authority(auth: &str, default_port: Option<u16>) -> Result<(String, u16)> {
    let bad = || SwarmError::InvalidRequest(format!("invalid authority `{auth}`"));
    if auth.contains('@') || auth.is_empty() {
        return Err(bad());
    }
    let (host, port) = if let Some(rest) = auth.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(bad)?;
        match tail.strip_prefix(':') {
            Some(p) => (h.to_owned(), Some(p)),
            None if tail.is_empty() => (h.to_owned(), None),
            None => return Err(bad()),
        }
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_owned(), Some(p)),
            Some(_) => return Err(bad()),
            None => (auth.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| bad())?,
        None => default_port.ok_or_else(bad)?,
    };
    if host.is_empty() || port == 0 {
        return Err(bad());
    }
    Ok((host, port))
}

/// Parse an absolute `http://` URL into `(host, port, origin-form target)`.
pub(super) fn split_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest =
        url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &url[7..]).ok_or_else(|| {
            SwarmError::InvalidRequest("only http:// targets are proxied; use CONNECT for TLS".into())
        })?;
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(split);
    let (host, port) = split_authority(auth, Some(80))?;
    let path = path.split('#').next().unwrap_or("");
    let path = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Ok((host, port, path))
}

/// Single-pass bounded replacement across all active `(needle, repl)` pairs so
/// neither chained substitution nor unbounded expansion is possible.
fn replace_single_pass_bounded(hay: &[u8], pairs: &[(&[u8], &[u8])], max_out: usize) -> Result<(Vec<u8>, u64)> {
    if pairs.is_empty() || hay.is_empty() {
        return Ok((hay.to_vec(), 0));
    }
    let mut out = Vec::with_capacity(hay.len().min(max_out));
    let mut i = 0usize;
    let mut n = 0u64;
    while i < hay.len() {
        let mut matched: Option<(&[u8], &[u8])> = None;
        for &(needle, repl) in pairs {
            if !needle.is_empty()
                && hay.len() - i >= needle.len()
                && &hay[i..i + needle.len()] == needle
                && matched.is_none_or(|(prev, _)| needle.len() > prev.len())
            {
                matched = Some((needle, repl));
            }
        }
        if let Some((needle, repl)) = matched {
            if out.len().saturating_add(repl.len()) > max_out {
                return Err(SwarmError::InvalidRequest("header expansion exceeds safety limit".into()));
            }
            out.extend_from_slice(repl);
            i += needle.len();
            n += 1;
        } else {
            if out.len() >= max_out {
                return Err(SwarmError::InvalidRequest("header expansion exceeds safety limit".into()));
            }
            out.push(hay[i]);
            i += 1;
        }
    }
    Ok((out, n))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Same-length streaming masker for real credentials in response bodies.
pub(super) struct ByteMasker {
    pub(super) needles: Arc<Vec<Vec<u8>>>,
    pub(super) pending: Vec<u8>,
}

impl ByteMasker {
    fn mask(&self, buf: &mut [u8]) {
        if self.needles.is_empty() {
            return;
        }
        let mut mask_bits = vec![false; buf.len()];
        let mut any = false;
        for needle in self.needles.iter().filter(|n| !n.is_empty()) {
            let mut i = 0;
            while i + needle.len() <= buf.len() {
                if &buf[i..i + needle.len()] == needle.as_slice() {
                    mask_bits[i..i + needle.len()].fill(true);
                    any = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }
        }
        if any {
            for (b, m) in buf.iter_mut().zip(mask_bits) {
                if m {
                    *b = b'*';
                }
            }
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);
        self.mask(&mut buf);
        let view = &buf;
        let keep =
            self.needles.iter().flat_map(|n| (1..n.len()).filter(move |k| view.ends_with(&n[..*k]))).max().unwrap_or(0);
        self.pending = buf.split_off(buf.len() - keep);
        buf
    }

    pub(super) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

impl Inner {
    pub(super) fn redact_error(&self, msg: &str) -> String {
        self.error_redactor.read().redact(msg)
    }

    fn block(&self, e: SwarmError) -> SwarmError {
        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        e
    }

    fn check_proxy_auth(&self, headers: &[(String, Vec<u8>)]) -> bool {
        let tokens = self.auth_tokens.read();
        if !self.auth_enforced && tokens.is_empty() {
            return true;
        }
        if tokens.is_empty() {
            return false;
        }
        for (name, val) in headers {
            if !name.eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            let Ok(s) = std::str::from_utf8(val) else { continue };
            let trimmed = s.trim();
            let candidate = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")).map(str::trim);
            if let Some(tok) = candidate {
                if tokens.iter().any(|t| ct_eq(t.as_bytes(), tok.as_bytes())) {
                    return true;
                }
            }
        }
        false
    }

    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let h = normalize_host(host);
        self.policy.check_host(&h).map_err(|e| self.block(e))?;
        let ips: Vec<IpAddr> = if let Ok(ip) = h.parse::<IpAddr>() {
            vec![ip]
        } else {
            let found = tokio::time::timeout(self.connect_timeout, tokio::net::lookup_host((h.as_str(), port)))
                .await
                .map_err(|_| SwarmError::Timeout(u64::try_from(self.connect_timeout.as_millis()).unwrap_or(u64::MAX)))?
                .map_err(|e| SwarmError::Sandbox(format!("DNS lookup for `{h}` failed: {e}")))?;
            found.map(|sa| sa.ip()).collect()
        };
        self.policy.check(&h, port, &ips).map_err(|e| self.block(e))?;
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
    }

    async fn connect(&self, addrs: &[SocketAddr]) -> Result<TcpStream> {
        let mut last = None;
        for addr in addrs {
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                    return Ok(s);
                }
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("connect timed out".into()),
            }
        }
        Err(SwarmError::Sandbox(format!("upstream connect failed: {}", last.unwrap_or_else(|| "no address".into()))))
    }

    async fn connect_tls(&self, tcp: TcpStream, host: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| SwarmError::InvalidRequest(format!("invalid TLS SNI server name `{host}`")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_client_config));
        tokio::time::timeout(self.connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| SwarmError::Timeout(u64::try_from(self.connect_timeout.as_millis()).unwrap_or(u64::MAX)))?
            .map_err(|e| SwarmError::Sandbox(format!("upstream TLS handshake for `{host}` failed: {e}")))
    }

    fn is_self_authority(&self, host: &str, port: u16) -> bool {
        let norm = normalize_host(host);
        if self.self_authorities.iter().any(|(h, p)| *p == port && h == &norm) {
            return true;
        }
        if port != self.local_addr.port() {
            return false;
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            let local_ip = self.local_addr.ip().to_canonical();
            let req_ip = ip.to_canonical();
            return req_ip == local_ip || (local_ip.is_unspecified() && req_ip.is_loopback());
        }
        norm == "localhost" && (self.local_addr.ip().is_loopback() || self.local_addr.ip().is_unspecified())
    }

    fn match_provider_route(&self, target: &str) -> Result<Option<(&CompiledProviderRoute, String)>> {
        if self.provider_routes.is_empty() {
            return Ok(None);
        }
        let owned_origin: String;
        let origin_target: &str = if target.starts_with('/') {
            target
        } else if let Ok((host, port, path)) = split_http_url(target) {
            if !self.is_self_authority(&host, port) {
                return Ok(None);
            }
            owned_origin = path;
            &owned_origin
        } else {
            return Ok(None);
        };
        let (raw_path, raw_query) = match origin_target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (origin_target, None),
        };
        let matched = self.provider_routes.iter().find(|r| {
            raw_path == r.prefix
                || (raw_path.starts_with(&r.prefix) && raw_path.as_bytes().get(r.prefix.len()) == Some(&b'/'))
        });
        let Some(route) = matched else {
            return Ok(None);
        };
        validate_provider_route_path(raw_path)?;
        let suffix = if route.strip_prefix { &raw_path[route.prefix.len()..] } else { raw_path };
        if suffix.starts_with("//") {
            return Err(SwarmError::InvalidRequest("scheme-relative path is forbidden on provider routes".into()));
        }
        let mut rewritten = String::with_capacity(route.base_path.len() + suffix.len() + 16);
        rewritten.push_str(&route.base_path);
        rewritten.push_str(suffix);
        if rewritten.is_empty() {
            rewritten.push('/');
        } else if !rewritten.starts_with('/') {
            rewritten.insert(0, '/');
        }
        if let Some(q) = raw_query {
            rewritten.push('?');
            rewritten.push_str(q);
        }
        Ok(Some((route, rewritten)))
    }

    fn swap(&self, value: &[u8], host: &str) -> Result<Vec<u8>> {
        let rules = self.surrogates.read();
        let active: Vec<(&[u8], &[u8])> = rules
            .iter()
            .filter(|r| match &r.scope {
                Some(hosts) => hosts.iter().any(|p| host_matches_exact_or_wildcard(host, p)),
                None => self.allowlisted,
            })
            .map(|r| (r.surrogate.as_slice(), r.real.as_slice()))
            .collect();
        let (out, n) = replace_single_pass_bounded(value, &active, MAX_SWAP_OUTPUT_BYTES)?;
        if n > 0 {
            self.counters.swapped.fetch_add(n, Ordering::Relaxed);
        }
        Ok(out)
    }

    fn redact_header(&self, value: &[u8]) -> Vec<u8> {
        match std::str::from_utf8(value) {
            Ok(s) => match self.header_redactor.read().redact_cow(s) {
                std::borrow::Cow::Borrowed(_) => value.to_vec(),
                std::borrow::Cow::Owned(red) => red.into_bytes(),
            },
            Err(_) => {
                let reals = Arc::clone(&self.reals.read());
                let pairs: Vec<(&[u8], &[u8])> =
                    reals.iter().map(|r| (r.as_slice(), crate::redact::REDACTED.as_bytes())).collect();
                replace_single_pass_bounded(value, &pairs, MAX_SWAP_OUTPUT_BYTES)
                    .map_or_else(|_| crate::redact::REDACTED.as_bytes().to_vec(), |(v, _)| v)
            }
        }
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Fail-closed validation for reverse-proxy provider route paths: rejects raw
/// or percent-encoded traversal (`..`, `%2e%2e`), encoded path separators
/// (`%2f`, `%5c`), backslashes, malformed `%` escapes, and control bytes.
fn validate_provider_route_path(raw_path: &str) -> Result<()> {
    if raw_path.contains('\\') || raw_path.bytes().any(|b| b.is_ascii_control()) {
        return Err(SwarmError::InvalidRequest("invalid characters in provider route path".into()));
    }
    for segment in raw_path.split('/') {
        let bytes = segment.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(SwarmError::InvalidRequest("malformed percent-encoding in provider route path".into()));
                }
                let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                    return Err(SwarmError::InvalidRequest("malformed percent-encoding in provider route path".into()));
                };
                let b = (hi << 4) | lo;
                if b == b'/' || b == b'\\' || b.is_ascii_control() {
                    return Err(SwarmError::InvalidRequest(
                        "encoded path separator or control byte is forbidden on provider routes".into(),
                    ));
                }
                decoded.push(b);
                i += 3;
            } else {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
        if decoded.as_slice() == b".." {
            return Err(SwarmError::InvalidRequest("path traversal (`..`) is forbidden on provider routes".into()));
        }
    }
    Ok(())
}

fn error_status(e: &SwarmError) -> u16 {
    match e {
        SwarmError::EgressBlocked(_) => 403,
        SwarmError::InvalidRequest(_) | SwarmError::Protocol(_) => 400,
        SwarmError::Timeout(_) => 504,
        _ => 502,
    }
}

fn connection_tokens(headers: &[(String, Vec<u8>)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection") || n.eq_ignore_ascii_case("proxy-connection"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v).split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_hop(name: &str, extra: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&lower.as_str()) || extra.contains(&lower)
}

fn is_swappable_header(name: &str) -> bool {
    SWAPPABLE_AUTH_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn is_method_override_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-http-method-override")
        || name.eq_ignore_ascii_case("x-method-override")
        || name.eq_ignore_ascii_case("x-http-method")
}

fn validate_framing_headers(headers: &[(String, Vec<u8>)]) -> Result<()> {
    let mut cl_count = 0usize;
    let mut has_te = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            cl_count += 1;
            let s = std::str::from_utf8(value)
                .map_err(|_| SwarmError::InvalidRequest("invalid Content-Length header".into()))?
                .trim();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(SwarmError::InvalidRequest("malformed Content-Length header".into()));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
    }
    if cl_count > 1 {
        return Err(SwarmError::InvalidRequest("duplicate Content-Length headers are forbidden".into()));
    }
    if cl_count > 0 && has_te {
        return Err(SwarmError::InvalidRequest("conflicting Content-Length and Transfer-Encoding headers".into()));
    }
    Ok(())
}

fn has_chunked_te(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v).split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"))
    })
}

async fn pump_idle<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    idle: std::time::Duration,
    shutdown_on_eof: bool,
) -> std::io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = match tokio::time::timeout(idle, r.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout")),
        };
        if n == 0 {
            if shutdown_on_eof {
                let _ = w.shutdown().await;
            } else {
                let _ = w.flush().await;
            }
            return Ok(());
        }
        match tokio::time::timeout(idle, async {
            w.write_all(&buf[..n]).await?;
            w.flush().await
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout")),
        }
    }
}

pub(super) async fn handle_conn(inner: &Inner, mut client: TcpStream) -> Result<()> {
    let _ = client.set_nodelay(true);
    let head = tokio::time::timeout(inner.header_timeout, read_head(&mut client, Vec::new())).await;
    let (head, rest) = match head {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            let safe = inner.redact_error(&e.to_string());
            let _ = tokio::time::timeout(inner.header_timeout, write_error(&mut client, 400, &safe)).await;
            return Err(e);
        }
        Err(_) => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                write_error(&mut client, 408, "request head timeout"),
            )
            .await;
            return Ok(());
        }
    };
    let req = match parse_request(&head) {
        Ok(r) => r,
        Err(e) => {
            let safe = inner.redact_error(&e.to_string());
            let _ = tokio::time::timeout(inner.header_timeout, write_error(&mut client, 400, &safe)).await;
            return Err(e);
        }
    };
    let is_provider_route =
        !req.method.eq_ignore_ascii_case("CONNECT") && inner.match_provider_route(&req.target).ok().flatten().is_some();
    let enforce_auth = !is_provider_route || inner.require_proxy_auth_for_provider_routes;
    if enforce_auth && !inner.check_proxy_auth(&req.headers) {
        inner.counters.blocked.fetch_add(1, Ordering::Relaxed);
        let _ =
            tokio::time::timeout(inner.header_timeout, write_error(&mut client, 407, "proxy authentication required"))
                .await;
        return Err(SwarmError::Unauthorized);
    }
    let outcome = if req.method.eq_ignore_ascii_case("CONNECT") {
        tunnel(inner, &mut client, &req, rest).await
    } else {
        forward(inner, client, req, rest).await
    };
    match outcome {
        Ok(()) => Ok(()),
        Err((client, e)) => {
            if let Some(mut c) = client {
                let safe = inner.redact_error(&e.to_string());
                let _ = tokio::time::timeout(inner.header_timeout, write_error(&mut c, error_status(&e), &safe)).await;
            }
            Err(e)
        }
    }
}

/// On failure, carries the client stream when no response was written yet.
type Outcome = std::result::Result<(), (Option<TcpStream>, SwarmError)>;

async fn tunnel(inner: &Inner, client: &mut TcpStream, req: &Request, rest: Vec<u8>) -> Outcome {
    let fail = |e: SwarmError| (None, e);
    let run = async {
        let (host, port) = split_authority(&req.target, None)?;
        if !inner.allowed_connect_ports.contains(&port) {
            return Err(inner.block(SwarmError::EgressBlocked(format!("CONNECT port {port} is not allowed"))));
        }
        inner.policy.check_method(&host, &req.method).map_err(|e| inner.block(e))?;
        let addrs = inner.resolve_checked(&host, port).await?;
        inner.connect(&addrs).await
    };
    let mut upstream = match run.await {
        Ok(u) => u,
        Err(e) => {
            let safe = inner.redact_error(&e.to_string());
            let _ = tokio::time::timeout(inner.header_timeout, write_error(client, error_status(&e), &safe)).await;
            return Err(fail(e));
        }
    };
    let established = async {
        tokio::time::timeout(inner.header_timeout, client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "client write timeout"))??;
        if !rest.is_empty() {
            tokio::time::timeout(inner.header_timeout, upstream.write_all(&rest))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream write timeout"))??;
        }
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = upstream.split();
        let idle = inner.idle_timeout;
        let _ = tokio::join!(pump_idle(&mut cr, &mut uw, idle, true), pump_idle(&mut ur, &mut cw, idle, true));
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(inner.max_tunnel_duration, established).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(fail(SwarmError::Io(e))),
        Err(_) => {
            Err(fail(SwarmError::Timeout(u64::try_from(inner.max_tunnel_duration.as_millis()).unwrap_or(u64::MAX))))
        }
    }
}

async fn forward(inner: &Inner, client: TcpStream, req: Request, rest: Vec<u8>) -> Outcome {
    let prepared = async {
        validate_framing_headers(&req.headers)?;
        let (use_tls, host, port, path, rewrite_host) =
            if let Some((route, rewritten_path)) = inner.match_provider_route(&req.target)? {
                (route.tls, route.host.clone(), route.port, rewritten_path, true)
            } else if req.target.starts_with('/') {
                let mut host_hdrs = req
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
                let host_hdr = host_hdrs
                    .next()
                    .ok_or_else(|| SwarmError::InvalidRequest("origin-form request without Host header".into()))?;
                if host_hdrs.next().is_some() {
                    return Err(SwarmError::InvalidRequest("multiple Host headers are not permitted".into()));
                }
                let (h, p) = split_authority(host_hdr.trim(), Some(80))?;
                (false, h, p, req.target.clone(), false)
            } else {
                let (h, p, path) = split_http_url(&req.target)?;
                (false, h, p, path, true)
            };
        inner.policy.check_method(&host, &req.method).map_err(|e| inner.block(e))?;
        let addrs = inner.resolve_checked(&host, port).await?;
        let norm = normalize_host(&host);
        let is_read_only = inner.policy.read_only_hosts.iter().any(|p| domain_matches(&norm, p));
        let masking_active = !inner.reals.read().is_empty();
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(req.method.as_bytes());
        out.push(b' ');
        if inner.swap_in_url {
            out.extend_from_slice(&inner.swap(path.as_bytes(), &norm)?);
        } else {
            out.extend_from_slice(path.as_bytes());
        }
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let extra = connection_tokens(&req.headers);
        let mut has_host = false;
        for (name, value) in &req.headers {
            if is_hop(name, &extra) {
                continue;
            }
            if is_read_only && is_method_override_header(name) {
                continue;
            }
            if masking_active && name.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            if name.eq_ignore_ascii_case("host") {
                if rewrite_host {
                    continue;
                }
                has_host = true;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            if is_swappable_header(name) {
                out.extend_from_slice(&inner.swap(value, &norm)?);
            } else {
                out.extend_from_slice(value);
            }
            out.extend_from_slice(b"\r\n");
        }
        if !has_host {
            let default_port = if use_tls { 443 } else { 80 };
            let host_line = if host.contains(':') { format!("[{host}]") } else { host.clone() };
            let host_line = if port == default_port { host_line } else { format!("{host_line}:{port}") };
            out.extend_from_slice(format!("Host: {host_line}\r\n").as_bytes());
        }
        if masking_active {
            out.extend_from_slice(b"Accept-Encoding: identity\r\n");
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        let tcp = inner.connect(&addrs).await?;
        Ok::<_, SwarmError>((use_tls, host, tcp, out))
    };
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let (use_tls, host, tcp, out) = match prepared.await {
        Ok(v) => v,
        Err(e) => return Err((Some(client), e)),
    };
    if use_tls {
        let tls_stream = match inner.connect_tls(tcp, &host).await {
            Ok(s) => s,
            Err(e) => return Err((Some(client), e)),
        };
        relay_upstream(inner, client, tls_stream, out, rest, is_head).await
    } else {
        relay_upstream(inner, client, tcp, out, rest, is_head).await
    }
}

async fn relay_upstream<U>(
    inner: &Inner,
    client: TcpStream,
    upstream: U,
    out: Vec<u8>,
    rest: Vec<u8>,
    is_head: bool,
) -> Outcome
where
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = tokio::io::split(upstream);
    match tokio::time::timeout(inner.header_timeout, async {
        uw.write_all(&out).await?;
        uw.write_all(&rest).await?;
        uw.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(io_err)) => {
            let mut c = cr.reunite(cw).map_err(|_| (None, SwarmError::Sandbox("socket reunite failed".into())))?;
            let err = SwarmError::Sandbox(format!("upstream write failed: {io_err}"));
            let safe = inner.redact_error(&err.to_string());
            let _ = tokio::time::timeout(inner.header_timeout, write_error(&mut c, 502, &safe)).await;
            return Err((None, err));
        }
        Err(_) => {
            let mut c = cr.reunite(cw).map_err(|_| (None, SwarmError::Sandbox("socket reunite failed".into())))?;
            let err = SwarmError::Timeout(u64::try_from(inner.header_timeout.as_millis()).unwrap_or(u64::MAX));
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                write_error(&mut c, 504, "upstream write timed out"),
            )
            .await;
            return Err((None, err));
        }
    }
    let idle = inner.idle_timeout;
    // Do NOT send TLS `close_notify` / TCP FIN to upstream when client half-closes its write half;
    // HTTP framing terminates the request while upstream may still be generating the response.
    let body_pump = tokio::spawn(async move {
        let _ = pump_idle(&mut cr, &mut uw, idle, false).await;
    });
    let relayed =
        tokio::time::timeout(inner.max_tunnel_duration, relay_response(inner, &mut ur, &mut cw, is_head)).await;
    body_pump.abort();
    let result = match relayed {
        Ok(Ok(())) => Ok(()),
        Ok(Err(RelayError::BeforeHead(e))) => {
            let safe = inner.redact_error(&e.to_string());
            let _ = tokio::time::timeout(inner.header_timeout, write_error(&mut cw, error_status(&e), &safe)).await;
            Err((None, e))
        }
        Ok(Err(RelayError::Midstream(e))) => Err((None, e)),
        Err(_) => {
            Err((None, SwarmError::Timeout(u64::try_from(inner.max_tunnel_duration.as_millis()).unwrap_or(u64::MAX))))
        }
    };
    let _ = cw.shutdown().await;
    result
}

enum RelayError {
    BeforeHead(SwarmError),
    Midstream(SwarmError),
}

async fn read_crlf_line<R: AsyncRead + Unpin>(
    up: &mut R,
    buf: &mut Vec<u8>,
    idle: std::time::Duration,
) -> std::result::Result<Vec<u8>, RelayError> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = buf.drain(..pos).collect();
            buf.drain(..2);
            return Ok(line);
        }
        if buf.len() > 8192 {
            return Err(RelayError::Midstream(SwarmError::Protocol("chunk header line too long".into())));
        }
        let n = tokio::time::timeout(idle, up.read(&mut tmp))
            .await
            .map_err(|_| RelayError::Midstream(SwarmError::Timeout(idle.as_millis() as u64)))?
            .map_err(|e| RelayError::Midstream(e.into()))?;
        if n == 0 {
            return Err(RelayError::Midstream(SwarmError::Protocol("truncated chunked response".into())));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn relay_dechunked_masked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut R,
    client: &mut W,
    mut buf: Vec<u8>,
    masker: &mut ByteMasker,
    idle: std::time::Duration,
) -> std::result::Result<(), RelayError> {
    let mid = |e: std::io::Error| RelayError::Midstream(e.into());
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let line = read_crlf_line(up, &mut buf, idle).await?;
        let line_s = std::str::from_utf8(&line)
            .map_err(|_| RelayError::Midstream(SwarmError::Protocol("invalid chunk size encoding".into())))?;
        let hex = line_s.split(';').next().unwrap_or("").trim();
        let mut remaining = usize::from_str_radix(hex, 16)
            .map_err(|_| RelayError::Midstream(SwarmError::Protocol("invalid chunk size".into())))?;
        if remaining == 0 {
            break;
        }
        while remaining > 0 {
            if buf.is_empty() {
                let n = tokio::time::timeout(idle, up.read(&mut tmp))
                    .await
                    .map_err(|_| RelayError::Midstream(SwarmError::Timeout(idle.as_millis() as u64)))?
                    .map_err(mid)?;
                if n == 0 {
                    return Err(RelayError::Midstream(SwarmError::Protocol("truncated chunk payload".into())));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = remaining.min(buf.len());
            let out = masker.push(&buf[..take]);
            buf.drain(..take);
            remaining -= take;
            if !out.is_empty() {
                tokio::time::timeout(idle, client.write_all(&out))
                    .await
                    .map_err(|_| RelayError::Midstream(SwarmError::Timeout(idle.as_millis() as u64)))?
                    .map_err(mid)?;
                client.flush().await.map_err(mid)?;
            }
        }
        // Consume trailing CRLF after chunk payload and fail closed on framing garbage.
        let trail = read_crlf_line(up, &mut buf, idle).await?;
        if !trail.is_empty() {
            return Err(RelayError::Midstream(SwarmError::Protocol("malformed chunk terminator".into())));
        }
    }
    let tail = masker.finish();
    if !tail.is_empty() {
        tokio::time::timeout(idle, client.write_all(&tail))
            .await
            .map_err(|_| RelayError::Midstream(SwarmError::Timeout(idle.as_millis() as u64)))?
            .map_err(mid)?;
    }
    tokio::time::timeout(idle, client.flush())
        .await
        .map_err(|_| RelayError::Midstream(SwarmError::Timeout(idle.as_millis() as u64)))?
        .map_err(mid)
}

async fn relay_response<R, W>(
    inner: &Inner,
    up: &mut R,
    client: &mut W,
    is_head: bool,
) -> std::result::Result<(), RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut leftover = Vec::new();
    let reals = Arc::clone(&inner.reals.read());
    let masking_active = !reals.is_empty();
    let (body_start, dechunk, no_body) = loop {
        let (head, rest) = tokio::time::timeout(inner.header_timeout, read_head(up, leftover))
            .await
            .map_err(|_| {
                RelayError::BeforeHead(SwarmError::Timeout(
                    u64::try_from(inner.header_timeout.as_millis()).unwrap_or(u64::MAX),
                ))
            })?
            .map_err(RelayError::BeforeHead)?;
        let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(RelayError::BeforeHead(SwarmError::Protocol("malformed upstream response".into()))),
        }
        let code = resp.code.unwrap_or(502);
        let headers: Vec<(String, Vec<u8>)> =
            resp.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect();
        let extra = connection_tokens(&headers);
        let no_body = is_head || code == 204 || code == 304;
        let chunked = has_chunked_te(&headers);
        let dechunk = masking_active && chunked && !no_body;
        let mut out = format!("HTTP/1.1 {code} {}\r\n", resp.reason.unwrap_or("")).into_bytes();
        for (name, value) in &headers {
            if is_hop(name, &extra) {
                continue;
            }
            if dechunk
                && (name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("content-length"))
            {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&inner.redact_header(value));
            out.extend_from_slice(b"\r\n");
        }
        let informational = (100..200).contains(&code) && code != 101;
        if !informational {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        tokio::time::timeout(inner.header_timeout, client.write_all(&out))
            .await
            .map_err(|_| RelayError::Midstream(SwarmError::Timeout(inner.header_timeout.as_millis() as u64)))?
            .map_err(|e| RelayError::Midstream(e.into()))?;
        if informational {
            leftover = rest;
            continue;
        }
        break (rest, dechunk, no_body);
    };
    if no_body {
        client.flush().await.map_err(|e| RelayError::Midstream(e.into()))?;
        return Ok(());
    }
    let mut masker = ByteMasker { needles: reals, pending: Vec::new() };
    if dechunk {
        return relay_dechunked_masked(up, client, body_start, &mut masker, inner.idle_timeout).await;
    }
    let mid = |e: std::io::Error| RelayError::Midstream(e.into());
    let first = masker.push(&body_start);
    if !first.is_empty() {
        client.write_all(&first).await.map_err(mid)?;
    }
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let n = tokio::time::timeout(inner.idle_timeout, up.read(&mut chunk))
            .await
            .map_err(|_| RelayError::Midstream(SwarmError::Timeout(inner.idle_timeout.as_millis() as u64)))?
            .map_err(mid)?;
        if n == 0 {
            break;
        }
        let out = masker.push(&chunk[..n]);
        if !out.is_empty() {
            tokio::time::timeout(inner.idle_timeout, client.write_all(&out))
                .await
                .map_err(|_| RelayError::Midstream(SwarmError::Timeout(inner.idle_timeout.as_millis() as u64)))?
                .map_err(mid)?;
            client.flush().await.map_err(mid)?;
        }
    }
    let tail = masker.finish();
    if !tail.is_empty() {
        tokio::time::timeout(inner.idle_timeout, client.write_all(&tail))
            .await
            .map_err(|_| RelayError::Midstream(SwarmError::Timeout(inner.idle_timeout.as_millis() as u64)))?
            .map_err(mid)?;
    }
    tokio::time::timeout(inner.idle_timeout, client.flush())
        .await
        .map_err(|_| RelayError::Midstream(SwarmError::Timeout(inner.idle_timeout.as_millis() as u64)))?
        .map_err(mid)
}
