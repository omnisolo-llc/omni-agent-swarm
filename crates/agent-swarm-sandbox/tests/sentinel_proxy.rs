//! Sentinel proxy end-to-end tests against local upstreams.

use agent_swarm_sandbox::proxy::{SentinelConfig, SentinelProxy};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SURROGATE: &str = "swarm_sur_0123456789abcdef";
const REAL: &str = "real-credential-value-42";

#[derive(Clone, Default)]
struct Upstream {
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

/// HTTP upstream that echoes the received `Authorization` header back in a
/// response header and the body.
async fn spawn_echo_upstream() -> (SocketAddr, Upstream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let up = Upstream::default();
    let state = up.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            state.hits.fetch_add(1, Ordering::SeqCst);
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: ")).unwrap_or("").trim().to_owned();
                state.heads.lock().push(head);
                let body = format!("auth={auth}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Echo-Auth: {auth}\r\nKeep-Alive: timeout=5\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, up)
}

async fn spawn_tcp_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, hits)
}

async fn send_raw(proxy: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .expect("proxy response timed out")
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn test_cfg() -> SentinelConfig {
    SentinelConfig { allow_private_for_tests: vec!["127.0.0.0/8".parse().unwrap()], ..SentinelConfig::default() }
        .with_surrogate(SURROGATE, REAL, ["127.0.0.1"])
}

#[tokio::test]
async fn swaps_surrogate_just_in_time_and_never_echoes_real_credential() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let req = format!(
        "GET http://{up_addr}/v1/models?key={SURROGATE} HTTP/1.1\r\nHost: {up_addr}\r\nAuthorization: Bearer {SURROGATE}\r\nx-api-key: {SURROGATE}\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: keep-alive, X-Drop-Me\r\nX-Drop-Me: 1\r\n\r\n"
    );
    let resp = send_raw(proxy.local_addr, &req).await;

    let heads = up.heads.lock().clone();
    assert_eq!(heads.len(), 1);
    let head = &heads[0];
    assert!(head.starts_with(&format!("GET /v1/models?key={SURROGATE} HTTP/1.1\r\n")), "{head}");
    assert!(head.contains(&format!("Authorization: Bearer {REAL}\r\n")));
    assert!(head.contains(&format!("x-api-key: {REAL}\r\n")));
    assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(!head.contains("X-Drop-Me"));
    assert!(head.contains("Connection: close\r\n"));

    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(!resp.contains(REAL), "real credential leaked back to the agent: {resp}");
    assert!(resp.contains("X-Echo-Auth: Bearer [REDACTED]\r\n"));
    assert!(!resp.contains("Keep-Alive"));
    let masked = format!("auth=Bearer {}", "*".repeat(REAL.len()));
    assert!(resp.ends_with(&masked), "{resp}");
    let stats = proxy.stats();
    assert_eq!(stats.swapped, 2);
    assert_eq!(stats.forwarded, 1);
    assert_eq!(stats.blocked, 0);
    proxy.shutdown().await;
}

#[tokio::test]
async fn surrogate_outside_its_scope_is_forwarded_untouched() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let cfg =
        SentinelConfig { allow_private_for_tests: vec!["127.0.0.0/8".parse().unwrap()], ..SentinelConfig::default() }
            .with_surrogate(SURROGATE, REAL, ["api.example.com"]);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();
    let resp = send_raw(
        proxy.local_addr,
        &format!("GET http://{up_addr}/ HTTP/1.1\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));
    let head = up.heads.lock()[0].clone();
    assert!(head.contains(&format!("Authorization: Bearer {SURROGATE}")));
    assert!(!head.contains(REAL));
    assert!(head.contains(&format!("Host: {up_addr}\r\n")), "Host header must be synthesised: {head}");
    assert_eq!(proxy.stats().swapped, 0);
}

#[tokio::test]
async fn blocks_metadata_private_ranges_and_broker_domains_without_upstream_contact() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let proxy =
        SentinelProxy::bind(SentinelConfig::default().with_surrogate(SURROGATE, REAL, ["127.0.0.1"])).await.unwrap();
    let requests = [
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n".to_owned(),
        "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n".to_owned(),
        "GET http://10.0.0.1/ HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://192.168.1.1/admin HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT broker.example.com:443 HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://paper-api.broker.example.com/v2/account HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://metadata.internal/computeMetadata/v1/ HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://[::ffff:169.254.169.254]/ HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://[fd00::1]/ HTTP/1.1\r\n\r\n".to_owned(),
        format!("GET http://{up_addr}/ HTTP/1.1\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: {up_addr}\r\n\r\n"),
    ];
    for req in &requests {
        let resp = send_raw(proxy.local_addr, req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "expected 403 for {req:?}, got {resp:?}");
        assert!(resp.contains("X-Swarm-Egress: blocked"));
        assert!(!resp.contains(REAL));
    }
    assert_eq!(up.hits.load(Ordering::SeqCst), 0, "blocked requests must never reach the upstream");
    let stats = proxy.stats();
    assert_eq!(stats.blocked, requests.len() as u64);
    assert_eq!((stats.forwarded, stats.swapped), (0, 0));
}

#[tokio::test]
async fn connect_tunnel_relays_opaque_bytes() {
    let (echo, hits) = spawn_tcp_echo().await;
    // Default config denies non-443 CONNECT ports.
    let default_proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let denied = send_raw(default_proxy.local_addr, &format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n")).await;
    assert!(denied.starts_with("HTTP/1.1 403"), "expected 403 for non-443 CONNECT, got {denied}");
    default_proxy.shutdown().await;

    let mut cfg = test_cfg();
    cfg.allowed_connect_ports = vec![443, echo.port()];
    let proxy = SentinelProxy::bind(cfg).await.unwrap();
    let mut s = TcpStream::connect(proxy.local_addr).await.unwrap();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 39];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    s.write_all(format!("opaque {SURROGATE}").as_bytes()).await.unwrap();
    let mut echoed = vec![0u8; 7 + SURROGATE.len()];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(String::from_utf8(echoed).unwrap(), format!("opaque {SURROGATE}"), "no swapping inside tunnels");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.stats().swapped, 0);
}

#[tokio::test]
async fn rejects_malformed_and_tls_absolute_requests_and_shuts_down() {
    let proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let resp = send_raw(proxy.local_addr, "GET https://example.com/ HTTP/1.1\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let resp = send_raw(proxy.local_addr, "NOT AN HTTP REQUEST\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let resp = send_raw(proxy.local_addr, "CONNECT nohostport HTTP/1.1\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let addr = proxy.local_addr;
    proxy.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(addr).await.is_err(), "listener must be closed after shutdown");
}

#[tokio::test]
async fn bind_rejects_invalid_credentials() {
    let bad = SentinelConfig::default().with_surrogate("short", REAL, ["x"]);
    assert!(SentinelProxy::bind(bad).await.is_err());
    let same = SentinelConfig::default().with_surrogate(REAL, REAL, ["x"]);
    assert!(SentinelProxy::bind(same).await.is_err());
}

fn generate_ephemeral_loopback_tls_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let ca_key = dir.path().join("ca.key.pem");
    let ca_pem = dir.path().join("ca.pem");
    let ca_der = dir.path().join("ca.der");
    let leaf_key = dir.path().join("leaf.key.pem");
    let leaf_key_der = dir.path().join("leaf.key.der");
    let leaf_csr = dir.path().join("leaf.csr");
    let leaf_der = dir.path().join("leaf.der");
    let ext_cfg = dir.path().join("leaf.ext");

    let run = |args: &[&str]| {
        let out = std::process::Command::new("openssl").args(args).output().expect("openssl failed");
        assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    };

    // 1. Ephemeral CA certificate (`CA:TRUE`).
    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        "/CN=Sentinel Test Root CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-days",
        "1",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_pem.to_str().unwrap(),
    ]);
    run(&["x509", "-in", ca_pem.to_str().unwrap(), "-outform", "DER", "-out", ca_der.to_str().unwrap()]);

    // 2. End-entity leaf certificate (`CA:FALSE`, `SAN=IP:127.0.0.1`, `serverAuth`) signed by the CA.
    run(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
        "-keyout",
        leaf_key.to_str().unwrap(),
        "-out",
        leaf_csr.to_str().unwrap(),
    ]);
    std::fs::write(
        &ext_cfg,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .unwrap();
    run(&[
        "x509",
        "-req",
        "-in",
        leaf_csr.to_str().unwrap(),
        "-CA",
        ca_pem.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        ext_cfg.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        leaf_der.to_str().unwrap(),
    ]);
    run(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        leaf_key.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        leaf_key_der.to_str().unwrap(),
    ]);

    (std::fs::read(&ca_der).unwrap(), std::fs::read(&leaf_der).unwrap(), std::fs::read(&leaf_key_der).unwrap())
}

async fn spawn_tls_echo_upstream(cert_der: Vec<u8>, key_der: Vec<u8>) -> (SocketAddr, Upstream) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls_pki_types::CertificateDer::from(cert_der)],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let up = Upstream::default();
    let state = up.clone();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                state.hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = tls.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + content_len {
                    let n = tls.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let req_body = String::from_utf8_lossy(&buf[head_end..head_end + content_len]).into_owned();
                let auth = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                state.heads.lock().push(format!("{head}BODY:{req_body}"));
                let body = format!("tls_ok auth={auth} body={req_body}");
                let resp =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Echo-Auth: {auth}\r\n\r\n{body}", body.len());
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, up)
}

#[tokio::test]
async fn provider_reverse_proxy_terminates_http_swaps_surrogate_and_opens_real_tls_upstream() {
    let (ca_der, leaf_der, key_der) = generate_ephemeral_loopback_tls_cert();
    let (tls_addr, up) = spawn_tls_echo_upstream(leaf_der, key_der).await;

    let cfg = test_cfg()
        .with_provider_route("/openai", format!("https://{tls_addr}"))
        .with_provider_route("/anthropic", format!("https://{tls_addr}/prefix"))
        .with_custom_root_cert_der(ca_der);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();
    assert_eq!(proxy.provider_base_url("/openai"), format!("http://{}/openai", proxy.local_addr));

    // 1. Plain HTTP POST to loopback `/openai/v1/chat/completions` -> swapped & sent over REAL TLS!
    let json_body = r#"{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /openai/v1/chat/completions?stream=false HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json_body}",
        proxy.local_addr,
        json_body.len()
    );
    let resp = send_raw(proxy.local_addr, &req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {resp}");
    assert!(!resp.contains(REAL), "real credential leaked back from TLS upstream: {resp}");
    assert!(resp.contains("X-Echo-Auth: Bearer [REDACTED]\r\n"), "header must be redacted: {resp}");
    let masked = "*".repeat(REAL.len());
    assert!(resp.contains(&format!("tls_ok auth=Bearer {masked} body={json_body}")), "body must be masked: {resp}");

    let heads = up.heads.lock().clone();
    assert_eq!(heads.len(), 1);
    assert!(heads[0].starts_with("POST /v1/chat/completions?stream=false HTTP/1.1\r\n"), "{}", heads[0]);
    assert!(heads[0].contains(&format!("Host: {tls_addr}\r\n")), "Host must be rewritten to upstream: {}", heads[0]);
    assert!(heads[0].contains(&format!("Authorization: Bearer {REAL}\r\n")), "surrogate must be swapped: {}", heads[0]);
    assert_eq!(proxy.stats().swapped, 1);

    // 2. Upstream base path (`/prefix`) is preserved when stripping `/anthropic`.
    let req2 = format!(
        "GET /anthropic/v1/messages HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n",
        proxy.local_addr
    );
    let resp2 = send_raw(proxy.local_addr, &req2).await;
    assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"), "{resp2}");
    let head2 = up.heads.lock()[1].clone();
    assert!(head2.starts_with("GET /prefix/v1/messages HTTP/1.1\r\n"), "{head2}");

    // 3. Raw and percent-encoded path traversal (`..`, `%2e%2e`, `%2f`, `%5c`, `%00`) on a provider route MUST fail closed with 400.
    for bad_path in [
        "/openai/../secret",
        "/anthropic/%2e%2e/secret",
        "/anthropic/.%2E/secret",
        "/anthropic/v1%2f..%2fsecret",
        "/anthropic/%5csecret",
        "/anthropic/bad%00path",
        "/anthropic/bad%2",
    ] {
        let trav =
            send_raw(proxy.local_addr, &format!("GET {bad_path} HTTP/1.1\r\nHost: {}\r\n\r\n", proxy.local_addr)).await;
        assert!(trav.starts_with("HTTP/1.1 400"), "expected 400 for {bad_path}, got {trav}");
    }

    // 4. Absolute-form request targeting Sentinel's own loopback provider route
    // (as sent by HTTP clients when both `HTTP_PROXY` and `OPENAI_BASE_URL` point at Sentinel)
    // MUST match the provider route and swap surrogates over TLS rather than self-looping or 403ing.
    let abs_req = format!(
        "GET http://{}/openai/v1/models HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n",
        proxy.local_addr, proxy.local_addr
    );
    let abs_resp = send_raw(proxy.local_addr, &abs_req).await;
    assert!(abs_resp.starts_with("HTTP/1.1 200 OK\r\n"), "absolute-form self route failed: {abs_resp}");
    assert!(!abs_resp.contains(REAL), "real credential leaked on absolute-form provider route: {abs_resp}");
    let head3 = up.heads.lock()[2].clone();
    assert!(head3.starts_with("GET /v1/models HTTP/1.1\r\n"), "{head3}");
    assert!(head3.contains(&format!("Authorization: Bearer {REAL}\r\n")), "{head3}");

    proxy.shutdown().await;
}

#[tokio::test]
async fn provider_reverse_proxy_streams_chunked_sse_and_masks_split_credentials_over_tls() {
    let (ca_der, leaf_der, key_der) = generate_ephemeral_loopback_tls_cert();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls_pki_types::CertificateDer::from(leaf_der)],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();

    // Real TLS SSE upstream that splits the echoed real credential RIGHT ACROSS two HTTP chunk boundaries!
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else { return };
        let Ok(mut tls) = acceptor.accept(tcp).await else { return };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let head = String::from_utf8_lossy(&buf);
        let auth = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_owned())
            })
            .unwrap_or_default();
        let real_part = auth.strip_prefix("Bearer ").unwrap_or(&auth);
        let mid = real_part.len() / 2;
        let part1 = format!("data: {{\"echo\":\"{}", &real_part[..mid]);
        let part2 = format!("{}\"}}\n\ndata: [DONE]\n\n", &real_part[mid..]);

        let resp_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        let _ = tls.write_all(resp_head.as_bytes()).await;
        let _ = tls.write_all(format!("{:x}\r\n{part1}\r\n", part1.len()).as_bytes()).await;
        let _ = tls.flush().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = tls.write_all(format!("{:x}\r\n{part2}\r\n0\r\n\r\n", part2.len()).as_bytes()).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
    });

    let cfg =
        test_cfg().with_provider_route("/openai", format!("https://{tls_addr}")).with_custom_root_cert_der(ca_der);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();

    let req = format!(
        "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\nContent-Length: 0\r\n\r\n",
        proxy.local_addr
    );
    let resp = send_raw(proxy.local_addr, &req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.contains("Content-Type: text/event-stream\r\n"), "{resp}");
    assert!(!resp.contains(REAL), "credential split across SSE chunks leaked: {resp}");
    assert!(!resp.contains(&REAL[..REAL.len() / 2 + 4]), "partial split credential leaked: {resp}");
    let masked = "*".repeat(REAL.len());
    assert!(resp.contains(&format!("data: {{\"echo\":\"{masked}\"}}\n\ndata: [DONE]\n\n")), "{resp}");
    proxy.shutdown().await;
}

#[tokio::test]
async fn provider_reverse_proxy_enforces_egress_policy_and_route_validation() {
    // Route pointing to a blocked domain or metadata IP MUST still be blocked by EgressPolicy!
    let cfg = SentinelConfig::default()
        .with_default_provider_routes()
        .with_provider_route("/meta", "http://169.254.169.254")
        .with_provider_route("/broker", "https://broker.example.com");
    let proxy = SentinelProxy::bind(cfg).await.unwrap();

    for path in ["/meta/latest/meta-data/", "/broker/v2/account"] {
        let resp =
            send_raw(proxy.local_addr, &format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", proxy.local_addr)).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "expected 403 for {path}, got {resp}");
        assert!(resp.contains("X-Swarm-Egress: blocked"));
    }

    // Segment boundary: `/openai-evil/v1` does NOT match `/openai`, hits Host=127.0.0.1 -> blocked 403!
    let evil =
        send_raw(proxy.local_addr, &format!("GET /openai-evil/v1 HTTP/1.1\r\nHost: {}\r\n\r\n", proxy.local_addr))
            .await;
    assert!(evil.starts_with("HTTP/1.1 403 Forbidden\r\n"), "expected 403 for non-matching prefix, got {evil}");

    // Invalid route configurations must be rejected at bind time.
    assert!(
        SentinelProxy::bind(SentinelConfig::default().with_provider_route("no-slash", "https://api.openai.com"))
            .await
            .is_err()
    );
    assert!(
        SentinelProxy::bind(SentinelConfig::default().with_provider_route("/", "https://api.openai.com"))
            .await
            .is_err()
    );
    assert!(
        SentinelProxy::bind(
            SentinelConfig::default()
                .with_provider_route("/openai", "https://api.openai.com")
                .with_provider_route("/openai/", "https://api.openai.com")
        )
        .await
        .is_err()
    );
    assert!(
        SentinelProxy::bind(SentinelConfig::default().with_provider_route("/bad", "ftp://api.openai.com"))
            .await
            .is_err()
    );

    proxy.shutdown().await;
}

#[tokio::test]
async fn provider_reverse_proxy_handles_head_chunked_client_half_close_and_cross_provider_scope() {
    let (ca_der, leaf_der, key_der) = generate_ephemeral_loopback_tls_cert();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls_pki_types::CertificateDer::from(leaf_der)],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();

    // Real TLS upstream handling:
    // - `HEAD`: returns `Transfer-Encoding: chunked` with 0 body bytes (RFC 9112 §6.3).
    // - `POST`: waits 40ms (so client half-close arrives first) then replies with echoed Authorization.
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf);
                let auth = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                if head.starts_with("HEAD ") {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Head-Ok: yes\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                let body = format!("delayed_ok auth={auth}");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    const OTHER_SUR: &str = "swarm_sur_other_provider_9999";
    const OTHER_REAL: &str = "other-provider-real-secret-99";

    let cfg = test_cfg()
        .with_surrogate(OTHER_SUR, OTHER_REAL, ["api.other.example.com"])
        .with_provider_route("/openai", format!("https://{tls_addr}"))
        .with_custom_root_cert_der(ca_der);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();

    // 1. HEAD with Transfer-Encoding: chunked while masking is active must succeed cleanly with 0 body bytes.
    let head_resp = send_raw(
        proxy.local_addr,
        &format!(
            "HEAD /openai/v1/models HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n",
            proxy.local_addr
        ),
    )
    .await;
    assert!(head_resp.starts_with("HTTP/1.1 200 OK\r\n"), "HEAD chunked failed: {head_resp}");
    assert!(head_resp.contains("X-Head-Ok: yes\r\n"), "{head_resp}");

    // 2. Client half-closing its write side immediately after POST must NOT send TLS close_notify
    //    or abort the delayed TLS response!
    let mut s = TcpStream::connect(proxy.local_addr).await.unwrap();
    let post_req = format!(
        "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\nContent-Length: 2\r\n\r\n{{}}",
        proxy.local_addr
    );
    s.write_all(post_req.as_bytes()).await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let post_resp = String::from_utf8_lossy(&out);
    assert!(post_resp.starts_with("HTTP/1.1 200 OK\r\n"), "half-close aborted TLS response: {post_resp}");
    assert!(!post_resp.contains(REAL), "real credential leaked: {post_resp}");
    assert!(post_resp.contains(&format!("delayed_ok auth=Bearer {}", "*".repeat(REAL.len()))), "{post_resp}");

    // 3. Cross-provider scope isolation: surrogate scoped to `api.other.example.com` sent to
    //    `/openai` (upstream `127.0.0.1`) MUST NOT be swapped!
    let scoped_resp = send_raw(
        proxy.local_addr,
        &format!(
            "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {OTHER_SUR}\r\nContent-Length: 0\r\n\r\n",
            proxy.local_addr
        ),
    )
    .await;
    assert!(scoped_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{scoped_resp}");
    assert!(!scoped_resp.contains(OTHER_REAL), "cross-provider surrogate leaked: {scoped_resp}");
    assert!(scoped_resp.contains(&format!("delayed_ok auth=Bearer {OTHER_SUR}")), "{scoped_resp}");

    // 4. Large multi-chunk POST body (128 KiB) sent over TLS reverse-proxy WITHOUT
    //    client half-close (standard HTTP/1.1 keep-open-until-response behavior) MUST flush
    //    every TLS record upstream and return 200 without timing out.
    let (ca_der2, leaf_der2, key_der2) = generate_ephemeral_loopback_tls_cert();
    let (large_tls_addr, large_up) = spawn_tls_echo_upstream(leaf_der2, key_der2).await;
    let large_cfg = test_cfg()
        .with_provider_route("/openai", format!("https://{large_tls_addr}"))
        .with_custom_root_cert_der(ca_der2);
    let large_proxy = SentinelProxy::bind(large_cfg).await.unwrap();

    let large_body = "A".repeat(128 * 1024);
    let mut s_large = TcpStream::connect(large_proxy.local_addr).await.unwrap();
    let req_head = format!(
        "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SURROGATE}\r\nContent-Length: {}\r\n\r\n",
        large_proxy.local_addr,
        large_body.len()
    );
    s_large.write_all(req_head.as_bytes()).await.unwrap();
    for chunk in large_body.as_bytes().chunks(8192) {
        s_large.write_all(chunk).await.unwrap();
        s_large.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Intentionally do NOT call `s_large.shutdown()`: read response while write side stays open.
    let mut large_out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s_large.read_to_end(&mut large_out))
        .await
        .expect("large multi-chunk TLS POST without half-close timed out")
        .unwrap();
    let large_resp = String::from_utf8_lossy(&large_out);
    assert!(large_resp.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {large_resp}");
    assert!(!large_resp.contains(REAL), "real credential leaked on large TLS POST");
    assert!(large_resp.contains(&large_body), "large TLS POST body was truncated or corrupted");
    assert_eq!(large_up.hits.load(Ordering::SeqCst), 1);

    large_proxy.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn provider_reverse_proxy_matches_configured_self_authority_for_advertised_proxy_url() {
    let (ca_der, leaf_der, key_der) = generate_ephemeral_loopback_tls_cert();
    let (tls_addr, up) = spawn_tls_echo_upstream(leaf_der, key_der).await;

    // Container/bridge deployment where Sentinel listens on loopback/0.0.0.0
    // but advertises itself to sandboxes as `http://agent-swarmd:3128`.
    let cfg = test_cfg()
        .with_provider_route("/openai", format!("https://{tls_addr}"))
        .with_self_authority("http://agent-swarmd:3128")
        .with_custom_root_cert_der(ca_der);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();

    // Standard HTTP_PROXY clients send absolute-form requests targeting the advertised proxy URL.
    let abs_req = format!(
        "GET http://agent-swarmd:3128/openai/v1/models HTTP/1.1\r\nHost: agent-swarmd:3128\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"
    );
    let resp = send_raw(proxy.local_addr, &abs_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "advertised self authority failed: {resp}");
    assert!(!resp.contains(REAL), "real credential leaked back: {resp}");
    let heads = up.heads.lock().clone();
    assert_eq!(heads.len(), 1);
    assert!(heads[0].starts_with("GET /v1/models HTTP/1.1\r\n"), "{}", heads[0]);
    assert!(heads[0].contains(&format!("Authorization: Bearer {REAL}\r\n")), "{}", heads[0]);

    // An unrelated authority with a `/openai` path MUST NOT match the provider route (still SSRF-blocked).
    let other_req = format!(
        "GET http://other-internal-host:3128/openai/v1/models HTTP/1.1\r\nHost: other-internal-host:3128\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"
    );
    let other_resp = send_raw(proxy.local_addr, &other_req).await;
    assert!(
        other_resp.starts_with("HTTP/1.1 403") || other_resp.starts_with("HTTP/1.1 502"),
        "unrelated authority must not match provider route: {other_resp}"
    );
    assert_eq!(up.heads.lock().len(), 1, "unrelated host must not reach upstream");

    proxy.shutdown().await;
}
