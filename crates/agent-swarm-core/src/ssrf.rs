//! Canonical SSRF IP-address and metadata-hostname classification shared across
//! `agent-swarm-client`, `agent-swarm-sandbox`, and `agent-swarm-harnesses`.
//!
//! Every IP check normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) via
//! [`IpAddr::to_canonical`] so mapped addresses can never bypass IPv4 rules.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// AWS IPv6 instance-metadata endpoint (`fd00:ec2::254`).
pub const AWS_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Azure WireServer / metadata endpoint (`168.63.129.16`).
pub const AZURE_WIRESERVER_IPV4: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Cloud metadata endpoint in CGNAT space (`100.100.100.200`).
pub const CLOUD_META_CGNAT_IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Policy controlling which non-forbidden IP address classes are accepted by
/// [`check_ssrf_ip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfIpPolicy {
    /// Allow globally routable public unicast IPv4/IPv6 addresses.
    pub allow_public: bool,
    /// Allow RFC 1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`) and IPv6 ULA
    /// (`fc00::/7`, excluding [`AWS_IPV6_IMDS`]).
    pub allow_private: bool,
    /// Allow loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`).
    pub allow_loopback: bool,
    /// Allow carrier-grade NAT (`100.64.0.0/10`, excluding [`CLOUD_META_CGNAT_IPV4`]).
    pub allow_cgnat: bool,
}

impl SsrfIpPolicy {
    /// Strictly public globally-routable unicast targets only (used by Sentinel egress proxy).
    pub const PUBLIC_ONLY: Self =
        Self { allow_public: true, allow_private: false, allow_loopback: false, allow_cgnat: false };

    /// Daemon client policy: loopback + RFC 1918/ULA always permitted; public hosts
    /// permitted only when `allow_public_hosts` is `true`; CGNAT, TEST-NET, and all
    /// metadata/special-use ranges always blocked.
    #[must_use]
    pub const fn daemon_client(allow_public_hosts: bool) -> Self {
        Self { allow_public: allow_public_hosts, allow_private: true, allow_loopback: true, allow_cgnat: false }
    }

    /// Direct upstream API policy: public hosts permitted; loopback permitted when
    /// `allow_loopback || allow_private`; RFC 1918/ULA and CGNAT (excluding IMDS)
    /// permitted only when `allow_private` is `true`.
    #[must_use]
    pub const fn direct_api(allow_private: bool, allow_loopback: bool) -> Self {
        Self {
            allow_public: true,
            allow_private,
            allow_loopback: allow_loopback || allow_private,
            allow_cgnat: allow_private,
        }
    }
}

/// Normalize a host string by trimming whitespace, optional `[...]` brackets,
/// trailing DNS root dots, and lowercasing ASCII characters.
#[must_use]
pub fn normalize_ssrf_host(raw: &str) -> String {
    raw.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

/// Return `true` when `host` is a cloud metadata hostname that must never be
/// contacted regardless of public/private endpoint settings.
#[must_use]
pub fn is_forbidden_metadata_host(host: &str) -> bool {
    let norm = normalize_ssrf_host(host);
    norm == "metadata"
        || norm == "metadata.internal"
        || norm.ends_with(".metadata.internal")
        || norm == "metadata.google.internal"
        || norm.ends_with(".metadata.google.internal")
        || norm == "metadata.goog"
        || norm.ends_with(".metadata.goog")
        || norm == "instance-data"
        || norm.ends_with(".instance-data")
        || norm == "instance-data.ec2.internal"
        || norm.ends_with(".instance-data.ec2.internal")
        || (norm.starts_with("metadata.") && (norm.ends_with(".internal") || norm.ends_with(".local")))
}

/// Return `true` when `ip` is in RFC 1918 private IPv4 space (`10/8`, `172.16/12`, `192.168/16`).
#[must_use]
pub const fn is_rfc1918_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (o[1] & 0xf0) == 16) || (o[0] == 192 && o[1] == 168)
}

/// Return `true` when `ip` is in carrier-grade NAT `100.64.0.0/10`.
#[must_use]
pub const fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

/// Return `true` when `ip` is IPv6 unique-local (`fc00::/7`).
#[must_use]
pub const fn is_ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Reason `v4` is unconditionally forbidden regardless of private/public policy.
#[must_use]
pub fn always_forbidden_v4_reason(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if v4 == AZURE_WIRESERVER_IPV4 {
        return Some("Azure WireServer metadata address 168.63.129.16");
    }
    if v4 == CLOUD_META_CGNAT_IPV4 {
        return Some("cloud instance-metadata address 100.100.100.200");
    }
    match o {
        [0, ..] => Some("this-network / unspecified range 0.0.0.0/8"),
        [169, 254, ..] => Some("link-local / instance-metadata range 169.254.0.0/16"),
        [192, 0, 0, _] => Some("protocol-assignment range 192.0.0.0/24"),
        [192, 0, 2, _] => Some("documentation range 192.0.2.0/24 (TEST-NET-1)"),
        [192, 88, 99, _] => Some("6to4 relay range 192.88.99.0/24"),
        [198, b, ..] if (b & 0xfe) == 18 => Some("benchmarking range 198.18.0.0/15"),
        [198, 51, 100, _] => Some("documentation range 198.51.100.0/24 (TEST-NET-2)"),
        [203, 0, 113, _] => Some("documentation range 203.0.113.0/24 (TEST-NET-3)"),
        [a, ..] if a >= 224 => Some("multicast / reserved range 224.0.0.0/4+"),
        _ => None,
    }
}

/// Reason `v6` (already canonicalized so not IPv4-mapped) is unconditionally
/// forbidden regardless of private/public policy.
#[must_use]
pub fn always_forbidden_v6_reason(v6: Ipv6Addr) -> Option<&'static str> {
    let s = v6.segments();
    if v6.is_unspecified() {
        return Some("unspecified address ::");
    }
    if v6 == AWS_IPV6_IMDS {
        return Some("AWS IPv6 instance-metadata address fd00:ec2::254");
    }
    if v6.is_loopback() || is_ula_v6(v6) {
        return None;
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Some("link-local range fe80::/10");
    }
    if (s[0] & 0xffc0) == 0xfec0 {
        return Some("site-local range fec0::/10");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Some("multicast range ff00::/8");
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return Some("discard-only range 100::/64");
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1 {
        return Some("local-use NAT64 range 64:ff9b:1::/48");
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0) {
        return Some("NAT64 well-known range 64:ff9b::/96");
    }
    if s[..6].iter().all(|&x| x == 0) {
        return Some("deprecated IPv4-compatible range ::/96");
    }
    if s[0] == 0x2001 && s[1] == 0 {
        return Some("Teredo range 2001::/32");
    }
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0 {
        return Some("benchmarking range 2001:2::/48");
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010 {
        return Some("ORCHID range 2001:10::/28");
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020 {
        return Some("ORCHIDv2 range 2001:20::/28");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return Some("documentation range 2001:db8::/32");
    }
    if s[0] == 0x2002 {
        return Some("6to4 range 2002::/16");
    }
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0 {
        return Some("documentation range 3fff::/20");
    }
    // Only global unicast 2000::/3 is eligible beyond loopback/ULA.
    if (s[0] & 0xe000) != 0x2000 {
        return Some("non-global IPv6 range");
    }
    None
}

/// Validate `ip` against `policy` after normalizing IPv4-mapped IPv6 via
/// [`IpAddr::to_canonical`].
///
/// Returns `Ok(())` if allowed, or `Err(reason)` describing the blocked range.
pub fn check_ssrf_ip(ip: IpAddr, policy: SsrfIpPolicy) -> Result<(), &'static str> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if let Some(reason) = always_forbidden_v4_reason(v4) {
                return Err(reason);
            }
            if v4.is_loopback() {
                return if policy.allow_loopback { Ok(()) } else { Err("loopback range 127.0.0.0/8") };
            }
            if is_rfc1918_v4(v4) {
                return if policy.allow_private {
                    Ok(())
                } else {
                    Err("private RFC1918 range (10/8, 172.16/12, 192.168/16)")
                };
            }
            if is_cgnat_v4(v4) {
                return if policy.allow_cgnat { Ok(()) } else { Err("carrier-grade NAT range 100.64.0.0/10") };
            }
            if policy.allow_public { Ok(()) } else { Err("public IPv4 address blocked by fail-closed policy") }
        }
        IpAddr::V6(v6) => {
            if let Some(reason) = always_forbidden_v6_reason(v6) {
                return Err(reason);
            }
            if v6.is_loopback() {
                return if policy.allow_loopback { Ok(()) } else { Err("loopback address ::1") };
            }
            if is_ula_v6(v6) {
                return if policy.allow_private { Ok(()) } else { Err("unique-local range fc00::/7") };
            }
            if policy.allow_public { Ok(()) } else { Err("public IPv6 address blocked by fail-closed policy") }
        }
    }
}

/// Convenience helper returning `Some(reason)` when `ip` is NOT a globally
/// routable public unicast address (equivalent to [`SsrfIpPolicy::PUBLIC_ONLY`]).
#[must_use]
pub fn forbidden_public_ip_reason(ip: IpAddr) -> Option<&'static str> {
    check_ssrf_ip(ip, SsrfIpPolicy::PUBLIC_ONLY).err()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn always_blocks_azure_wireserver_imds_testnet_and_mapped_v6_across_all_policies() {
        let always_bad = [
            "0.0.0.0",
            "0.1.2.3",
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "192.0.0.1",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "64:ff9b::1.1.1.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "::169.254.169.254",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:0101:0101::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
        ];
        let policies = [
            SsrfIpPolicy::PUBLIC_ONLY,
            SsrfIpPolicy::daemon_client(false),
            SsrfIpPolicy::daemon_client(true),
            SsrfIpPolicy::direct_api(false, false),
            SsrfIpPolicy::direct_api(true, true),
        ];
        for raw in always_bad {
            let addr = ip(raw);
            for policy in policies {
                assert!(check_ssrf_ip(addr, policy).is_err(), "{raw} must be blocked under {policy:?}");
            }
        }
    }

    #[test]
    fn cgnat_and_private_and_public_respect_policy_boundaries() {
        // CGNAT blocked for PUBLIC_ONLY and daemon_client(true), allowed only for direct_api(allow_private=true).
        for cgnat in ["100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1"] {
            assert!(check_ssrf_ip(ip(cgnat), SsrfIpPolicy::PUBLIC_ONLY).is_err());
            assert!(check_ssrf_ip(ip(cgnat), SsrfIpPolicy::daemon_client(false)).is_err());
            assert!(check_ssrf_ip(ip(cgnat), SsrfIpPolicy::daemon_client(true)).is_err());
            assert!(check_ssrf_ip(ip(cgnat), SsrfIpPolicy::direct_api(false, false)).is_err());
            assert!(check_ssrf_ip(ip(cgnat), SsrfIpPolicy::direct_api(true, false)).is_ok());
        }
        // Public 100.x outside 100.64.0.0/10 remains allowed when public is permitted.
        for public in ["1.1.1.1", "100.0.0.1", "100.128.0.1", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.4.4"] {
            assert!(check_ssrf_ip(ip(public), SsrfIpPolicy::PUBLIC_ONLY).is_ok(), "{public}");
            assert!(check_ssrf_ip(ip(public), SsrfIpPolicy::daemon_client(true)).is_ok(), "{public}");
            assert!(check_ssrf_ip(ip(public), SsrfIpPolicy::daemon_client(false)).is_err(), "{public}");
        }
        // Loopback & private mapped v6
        assert!(check_ssrf_ip(ip("::ffff:127.0.0.1"), SsrfIpPolicy::daemon_client(false)).is_ok());
        assert!(check_ssrf_ip(ip("::ffff:10.0.0.1"), SsrfIpPolicy::daemon_client(false)).is_ok());
        assert!(check_ssrf_ip(ip("::ffff:127.0.0.1"), SsrfIpPolicy::PUBLIC_ONLY).is_err());
        assert!(check_ssrf_ip(ip("::ffff:10.0.0.1"), SsrfIpPolicy::PUBLIC_ONLY).is_err());
    }

    #[test]
    fn metadata_hosts_are_consistently_blocked() {
        for host in [
            "metadata",
            "METADATA.",
            "metadata.goog",
            "sub.metadata.goog.",
            "metadata.google.internal",
            "metadata.internal",
            "a.metadata.internal",
            "instance-data",
            "instance-data.ec2.internal",
            "metadata.azure.local",
        ] {
            assert!(is_forbidden_metadata_host(host), "{host} must be forbidden");
        }
        for ok in ["example.com", "api.openai.com", "localhost", "agent-swarm"] {
            assert!(!is_forbidden_metadata_host(ok), "{ok} must not be forbidden metadata host");
        }
    }
}
