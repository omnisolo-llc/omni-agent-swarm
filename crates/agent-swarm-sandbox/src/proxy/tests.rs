use super::http::*;
use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn forbidden_ranges() {
    for bad in [
        "10.0.0.1",
        "172.16.5.4",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "168.63.129.16",
        "::ffff:168.63.129.16",
        "169.254.169.254",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::ffff:10.1.2.3",
        "64:ff9b::a9fe:a9fe",
        "2002:c0a8:0101::1",
    ] {
        assert!(forbidden_ip_reason(ip(bad)).is_some(), "{bad} must be forbidden");
    }
    for good in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.4.4"] {
        assert!(forbidden_ip_reason(ip(good)).is_none(), "{good} must be allowed");
    }
}

#[test]
fn cidr_parse_and_contains() {
    let c: Cidr = "127.0.0.0/8".parse().unwrap();
    assert!(c.contains(ip("127.1.2.3")));
    assert!(c.contains(ip("::ffff:127.0.0.1")));
    assert!(!c.contains(ip("128.0.0.1")));
    let v6: Cidr = "fd00::/8".parse().unwrap();
    assert!(v6.contains(ip("fd12::1")));
    assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    assert_eq!(serde_json::to_string(&c).unwrap(), "\"127.0.0.0/8\"");
    let back: Cidr = serde_json::from_str("\"10.0.0.0/8\"").unwrap();
    assert!(back.contains(ip("10.9.9.9")));
    // Bare IPs default to /32 and /128; /0 covers all addresses; /129 and malformed strings fail.
    let bare4: Cidr = " 192.0.2.5 ".parse().unwrap();
    assert!(bare4.contains(ip("192.0.2.5")) && !bare4.contains(ip("192.0.2.6")));
    assert!(bare4.contains(ip("::ffff:192.0.2.5")));
    assert_eq!(bare4.to_string(), "192.0.2.5/32");
    let bare6: Cidr = "2001:db8::1".parse().unwrap();
    assert!(bare6.contains(ip("2001:db8::1")) && !bare6.contains(ip("2001:db8::2")));
    assert_eq!(bare6.to_string(), "2001:db8::1/128");
    assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(ip("203.0.113.9")));
    assert!("::/0".parse::<Cidr>().unwrap().contains(ip("2001:db8::9")));
    assert!("::1/129".parse::<Cidr>().is_err());
    assert!("not-an-ip/8".parse::<Cidr>().is_err());
    assert!("10.0.0.1/abc".parse::<Cidr>().is_err());
    assert!(Cidr::new(ip("10.0.0.1"), 33).is_err());
}

#[test]
fn policy_domains_allowlist_and_exemptions() {
    let p = EgressPolicy::with_defaults();
    assert!(p.check("broker.example.com", 443, &[ip("1.2.3.4")]).is_err());
    assert!(p.check("x.paper-api.broker.example.com.", 443, &[ip("1.2.3.4")]).is_err());
    assert!(p.check("metadata.internal", 80, &[ip("1.2.3.4")]).is_err());
    assert!(p.check("metadata.goog", 80, &[ip("1.2.3.4")]).is_err());
    assert!(p.check("sub.metadata.goog.", 80, &[ip("1.2.3.4")]).is_err());
    assert!(p.check("168.63.129.16", 80, &[]).is_err());
    assert!(p.check("[::ffff:168.63.129.16]", 80, &[]).is_err());
    assert!(p.check("example.com", 443, &[ip("93.184.216.34")]).is_ok());
    assert!(p.check("example.com", 443, &[ip("93.184.216.34"), ip("10.0.0.1")]).is_err());
    assert!(p.check("example.com", 443, &[]).is_err());
    assert!(p.check("example.com", 0, &[ip("93.184.216.34")]).is_err());
    assert!(p.check("notbroker.example.com", 443, &[ip("1.2.3.4")]).is_ok());
    let err = p.check("169.254.169.254", 80, &[]).unwrap_err();
    assert_eq!(err.code(), "EGRESS_BLOCKED");
    let allow = EgressPolicy { allowed_hosts: Some(vec!["example.com".into()]), ..EgressPolicy::with_defaults() };
    assert!(allow.check("example.com", 443, &[ip("1.2.3.4")]).is_ok());
    assert!(allow.check("api.example.com", 443, &[ip("1.2.3.4")]).is_err());
    assert!(allow.check("other.org", 443, &[ip("1.2.3.4")]).is_err());
    let allow_wc = EgressPolicy { allowed_hosts: Some(vec!["*.example.com".into()]), ..EgressPolicy::with_defaults() };
    assert!(allow_wc.check("api.example.com", 443, &[ip("1.2.3.4")]).is_ok());
    let exempt = EgressPolicy { allow_private: vec!["127.0.0.0/8".parse().unwrap()], ..EgressPolicy::default() };
    assert!(exempt.check("127.0.0.1", 8080, &[]).is_ok());
    assert!(exempt.check("10.0.0.1", 8080, &[]).is_err());
}

#[test]
fn url_and_authority_parsing() {
    assert_eq!(split_http_url("http://Example.com:8080/a?b=1").unwrap(), ("Example.com".into(), 8080, "/a?b=1".into()));
    assert_eq!(split_http_url("http://h").unwrap(), ("h".into(), 80, "/".into()));
    assert_eq!(split_http_url("http://h?q").unwrap(), ("h".into(), 80, "/?q".into()));
    assert_eq!(split_authority("[::1]:443", None).unwrap(), ("::1".into(), 443));
    assert!(split_http_url("https://h/").is_err());
    assert!(split_http_url("http://user:pw@h/").is_err());
    assert!(split_authority("h", None).is_err());
}

#[test]
fn byte_masker_handles_split_needles() {
    let mut m = ByteMasker { needles: Arc::new(vec![b"REALSECRET".to_vec()]), pending: Vec::new() };
    let mut out = m.push(b"xxREAL");
    out.extend(m.push(b"SECRETyy RE"));
    out.extend(m.push(b"ALSECRET"));
    out.extend(m.finish());
    assert_eq!(out, b"xx**********yy **********".to_vec());
    let mut plain = ByteMasker { needles: Arc::new(vec![b"REALSECRET".to_vec()]), pending: Vec::new() };
    assert_eq!(plain.push(b"data: hello\n\n"), b"data: hello\n\n".to_vec());
}

#[test]
fn config_validation_and_debug_redaction() {
    let cfg = SentinelConfig::default().with_surrogate("swarm_sur_x1", "real-credential-1", ["api.example.com"]);
    assert!(cfg.validate().is_ok());
    assert!(!format!("{cfg:?}").contains("real-credential-1"));
    assert!(!serde_json::to_string(&cfg).unwrap().contains("real-credential-1"));
    let short = SentinelConfig::default().with_surrogate("s", "r", ["x"]);
    assert!(short.validate().is_err());
    let crlf = SentinelConfig::default().with_surrogate("swarm_sur_x1", "abc\r\ndef", ["x"]);
    assert!(crlf.validate().is_err());
}

#[test]
fn domain_matches_zero_alloc_handles_case_wildcards_brackets_dots_and_boundaries() {
    assert!(domain_matches("example.com", "example.com"));
    assert!(domain_matches("API.EXAMPLE.COM.", "  *.Example.Com.  "));
    assert!(domain_matches("sub.api.example.com", "*.example.com"));
    assert!(domain_matches("example.com", "*.example.com"));
    assert!(domain_matches("acme-api-gateway", "*-api-gateway"));
    assert!(domain_matches("ACME-API-GATEWAY.svc.cluster.local.", "*-api-gateway"));
    assert!(!domain_matches("api-gateway-other", "*-api-gateway"));
    assert!(domain_matches("[::1]", " [::1] "));
    assert!(domain_matches("café.example.com", "EXAMPLE.COM"));
    assert!(!domain_matches("notexample.com", "example.com"));
    assert!(!domain_matches("notexample.com", "*.example.com"));
    assert!(!domain_matches("example.com", "*."));
    assert!(!domain_matches("example.com", "   "));
    assert!(!domain_matches("", "example.com"));
    assert!(!domain_matches("com", "example.com"));
}
