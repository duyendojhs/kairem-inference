//! SSRF and DNS-rebinding defense-in-depth (ADR-008, invariant I-04).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::{Host, Url};

/// Errors returned when rejecting an unsafe URL, DNS response, or redirect hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    InvalidUrl,
    DisallowedScheme,
    EmbeddedCredentials,
    MissingHost,
    DisallowedPort(u16),
    DnsResolutionFailed,
    EmptyDnsResult,
    BlockedIp(IpAddr),
    RedirectNotAllowed,
    TooManyRedirects { max_hops: usize },
    InvalidRedirectLocation,
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("invalid target URL"),
            Self::DisallowedScheme => f.write_str("URL scheme must be https"),
            Self::EmbeddedCredentials => f.write_str("embedded URL credentials are not allowed"),
            Self::MissingHost => f.write_str("target URL is missing a host"),
            Self::DisallowedPort(port) => write!(f, "target port {port} is not allowlisted"),
            Self::DnsResolutionFailed => f.write_str("DNS resolution failed"),
            Self::EmptyDnsResult => f.write_str("DNS resolution returned no addresses"),
            Self::BlockedIp(ip) => write!(f, "resolved IP address {ip} is blocked"),
            Self::RedirectNotAllowed => f.write_str("HTTP redirects are disallowed by policy"),
            Self::TooManyRedirects { max_hops } => {
                write!(f, "redirect hop count exceeded limit of {max_hops}")
            }
            Self::InvalidRedirectLocation => f.write_str("invalid redirect Location header"),
        }
    }
}

impl std::error::Error for SsrfError {}

/// Returns `true` if `ip` falls inside any private, loopback, link-local,
/// metadata, CGNAT, ULA, NAT64, documentation, benchmark, multicast, reserved,
/// or IPv4-mapped IPv6 range per ADR-008.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (this network), 10.0.0.0/8 (RFC1918), 127.0.0.0/8 (loopback)
    o[0] == 0
        || o[0] == 10
        || o[0] == 127
        // 100.64.0.0/10 (CGNAT)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.0.0.0/24 (IETF protocol) & 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        // 192.168.0.0/16 (RFC1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (benchmark)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        // 203.0.113.0/24 (TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved), 255.255.255.255/32 (broadcast)
        || o[0] >= 224
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Unspecified (::), loopback (::1), and deprecated IPv4-compatible (::/96)
    matches!(s, [0, 0, 0, 0, 0, 0, _, _])
        // IPv4-mapped IPv6 (::ffff:0:0/96) unconditionally blocked per ADR-008
        || matches!(s, [0, 0, 0, 0, 0, 0xffff, _, _])
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
        || matches!(s, [0x0064, 0xff9b, 0, 0, 0, 0, _, _])
        || matches!(s, [0x0064, 0xff9b, 0x0001, _, _, _, _, _])
        // Discard-only (100::/64)
        || matches!(s, [0x0100, 0, 0, 0, _, _, _, _])
        // Documentation (2001:db8::/32)
        || matches!(s, [0x2001, 0x0db8, _, _, _, _, _, _])
        // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xff00) == 0xff00
}

/// Pure host-to-IP resolver boundary so SSRF validation stays offline-testable.
pub trait DnsResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError>;
}

/// Policy governing HTTP redirect handling after initial target validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RedirectPolicy {
    #[default]
    Deny,
    Revalidate {
        max_hops: usize,
    },
}

/// Connect-time validated egress target with pinned socket addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    url: String,
    host_header: String,
    tls_sni: String,
    port: u16,
    path_and_query: String,
    pinned_addrs: Vec<SocketAddr>,
}

impl ValidatedTarget {
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    pub fn tls_sni(&self) -> &str {
        &self.tls_sni
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    pub fn pinned_addrs(&self) -> &[SocketAddr] {
        &self.pinned_addrs
    }
}

/// Egress URL validation policy enforcing scheme, port, IP blocklist, and redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfPolicy {
    allowed_ports: Vec<u16>,
    redirect_policy: RedirectPolicy,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl SsrfPolicy {
    /// Strict ADR-008 default: HTTPS only, port 443 only, redirects denied.
    pub fn strict() -> Self {
        Self {
            allowed_ports: vec![443],
            redirect_policy: RedirectPolicy::Deny,
        }
    }

    pub fn with_allowed_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.allowed_ports = ports.into_iter().collect();
        self
    }

    pub fn with_redirect_policy(mut self, redirect_policy: RedirectPolicy) -> Self {
        self.redirect_policy = redirect_policy;
        self
    }

    pub fn allowed_ports(&self) -> &[u16] {
        &self.allowed_ports
    }

    pub fn redirect_policy(&self) -> RedirectPolicy {
        self.redirect_policy
    }

    pub fn validate_url(
        &self,
        raw_url: &str,
        resolver: &dyn DnsResolver,
    ) -> Result<ValidatedTarget, SsrfError> {
        let parsed = Url::parse(raw_url).map_err(|_| SsrfError::InvalidUrl)?;
        if parsed.scheme() != "https" {
            return Err(SsrfError::DisallowedScheme);
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SsrfError::EmbeddedCredentials);
        }

        let port = parsed
            .port_or_known_default()
            .ok_or(SsrfError::InvalidUrl)?;
        if !self.allowed_ports.contains(&port) {
            return Err(SsrfError::DisallowedPort(port));
        }

        let (tls_sni, bracketed_host, ips) = match parsed.host().ok_or(SsrfError::MissingHost)? {
            Host::Domain(domain) => {
                if domain.is_empty() {
                    return Err(SsrfError::MissingHost);
                }
                let resolved = resolver.resolve(domain)?;
                if resolved.is_empty() {
                    return Err(SsrfError::EmptyDnsResult);
                }
                (domain.to_owned(), domain.to_owned(), resolved)
            }
            Host::Ipv4(v4) => {
                let literal = v4.to_string();
                (literal.clone(), literal, vec![IpAddr::V4(v4)])
            }
            Host::Ipv6(v6) => {
                let unbracketed = v6.to_string();
                let bracketed = format!("[{unbracketed}]");
                (unbracketed, bracketed, vec![IpAddr::V6(v6)])
            }
        };

        for &ip in &ips {
            if is_blocked_ip(ip) {
                return Err(SsrfError::BlockedIp(ip));
            }
        }

        let host_header = if port == 443 {
            bracketed_host
        } else {
            format!("{bracketed_host}:{port}")
        };
        let path_and_query = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        let pinned_addrs = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect();

        Ok(ValidatedTarget {
            url: parsed.into(),
            host_header,
            tls_sni,
            port,
            path_and_query,
            pinned_addrs,
        })
    }

    pub fn validate_redirect(
        &self,
        current: &ValidatedTarget,
        location: &str,
        hop_index: usize,
        resolver: &dyn DnsResolver,
    ) -> Result<ValidatedTarget, SsrfError> {
        let max_hops = match self.redirect_policy {
            RedirectPolicy::Deny => return Err(SsrfError::RedirectNotAllowed),
            RedirectPolicy::Revalidate { max_hops } => max_hops,
        };
        if hop_index >= max_hops {
            return Err(SsrfError::TooManyRedirects { max_hops });
        }
        if location.trim().is_empty() {
            return Err(SsrfError::InvalidRedirectLocation);
        }
        let base = Url::parse(&current.url).map_err(|_| SsrfError::InvalidUrl)?;
        let next = base
            .join(location)
            .map_err(|_| SsrfError::InvalidRedirectLocation)?;
        self.validate_url(next.as_str(), resolver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet, VecDeque};

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid IP literal in test")
    }

    struct MapResolver {
        records: HashMap<String, Result<Vec<IpAddr>, SsrfError>>,
    }

    impl MapResolver {
        fn new(
            entries: impl IntoIterator<Item = (&'static str, Result<Vec<IpAddr>, SsrfError>)>,
        ) -> Self {
            Self {
                records: entries
                    .into_iter()
                    .map(|(host, result)| (host.to_owned(), result))
                    .collect(),
            }
        }
    }

    impl DnsResolver for MapResolver {
        fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
            self.records
                .get(host)
                .cloned()
                .unwrap_or(Err(SsrfError::DnsResolutionFailed))
        }
    }

    struct PanicResolver;

    impl DnsResolver for PanicResolver {
        fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
            panic!("DNS resolver should not be called for IP literal {host}");
        }
    }

    struct SequenceResolver {
        answers: RefCell<VecDeque<Result<Vec<IpAddr>, SsrfError>>>,
    }

    impl SequenceResolver {
        fn new(answers: impl IntoIterator<Item = Result<Vec<IpAddr>, SsrfError>>) -> Self {
            Self {
                answers: RefCell::new(answers.into_iter().collect()),
            }
        }
    }

    impl DnsResolver for SequenceResolver {
        fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, SsrfError> {
            self.answers
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(SsrfError::DnsResolutionFailed))
        }
    }

    #[test]
    fn ssrf_error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            SsrfError::InvalidUrl,
            SsrfError::DisallowedScheme,
            SsrfError::EmbeddedCredentials,
            SsrfError::MissingHost,
            SsrfError::DisallowedPort(8080),
            SsrfError::DnsResolutionFailed,
            SsrfError::EmptyDnsResult,
            SsrfError::BlockedIp(ip("127.0.0.1")),
            SsrfError::RedirectNotAllowed,
            SsrfError::TooManyRedirects { max_hops: 2 },
            SsrfError::InvalidRedirectLocation,
        ];
        let mut rendered = HashSet::new();
        for error in errors {
            let text = error.to_string();
            assert!(!text.is_empty());
            assert!(rendered.insert(text));
        }
    }

    #[test]
    fn ipv4_blocklist_covers_every_adr008_cidr_boundary_and_permits_adjacent_public_ips() {
        let blocked = [
            // 0.0.0.0/8
            "0.0.0.0",
            "0.255.255.255",
            // 10.0.0.0/8
            "10.0.0.0",
            "10.255.255.255",
            // 100.64.0.0/10
            "100.64.0.0",
            "100.127.255.255",
            // 127.0.0.0/8
            "127.0.0.0",
            "127.0.0.1",
            "127.255.255.255",
            // 169.254.0.0/16 (incl. cloud metadata)
            "169.254.0.0",
            "169.254.169.254",
            "169.254.255.255",
            // 172.16.0.0/12
            "172.16.0.0",
            "172.31.255.255",
            // 192.0.0.0/24 & 192.0.2.0/24
            "192.0.0.0",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            // 192.168.0.0/16
            "192.168.0.0",
            "192.168.255.255",
            // 198.18.0.0/15
            "198.18.0.0",
            "198.19.255.255",
            // 198.51.100.0/24
            "198.51.100.0",
            "198.51.100.255",
            // 203.0.113.0/24
            "203.0.113.0",
            "203.0.113.255",
            // 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255/32
            "224.0.0.0",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
        ];
        for addr in blocked {
            assert!(is_blocked_ip(ip(addr)), "expected {addr} to be blocked");
        }

        let public_adjacent = [
            "1.0.0.0",
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.1.255",
            "192.0.3.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
        ];
        for addr in public_adjacent {
            assert!(!is_blocked_ip(ip(addr)), "expected {addr} to be allowed");
        }
    }

    #[test]
    fn ipv6_blocklist_covers_every_adr008_cidr_and_ipv4_mapped_unconditionally() {
        let blocked = [
            // ::, ::1, ::/96
            "::",
            "::1",
            "::0.0.0.2",
            "::255.255.255.255",
            // ::ffff:0:0/96 (IPv4-mapped unconditionally blocked even for public IPv4)
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "::ffff:255.255.255.255",
            // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
            "64:ff9b::",
            "64:ff9b::8.8.8.8",
            "64:ff9b::ffff:ffff",
            "64:ff9b:1::",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            // Discard-only 100::/64
            "100::",
            "100::ffff:ffff:ffff:ffff",
            // Documentation 2001:db8::/32
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            // ULA fc00::/7
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Link-local fe80::/10
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Multicast ff00::/8
            "ff00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for addr in blocked {
            assert!(is_blocked_ip(ip(addr)), "expected {addr} to be blocked");
        }

        let public_adjacent = [
            "0:0:0:0:0:1::1",
            "0:0:0:0:0:fffe::1",
            "64:ff9b:0:0:0:1::1",
            "64:ff9b:2::1",
            "100:0:0:1::",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "2606:4700:4700::1111",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::1",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::1",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for addr in public_adjacent {
            assert!(!is_blocked_ip(ip(addr)), "expected {addr} to be allowed");
        }
    }

    #[test]
    fn policy_enforces_scheme_credentials_port_and_alternate_ip_encodings() {
        let policy = SsrfPolicy::default();
        assert_eq!(policy.allowed_ports(), &[443]);
        assert_eq!(policy.redirect_policy(), RedirectPolicy::Deny);

        let resolver = MapResolver::new([("api.example.com", Ok(vec![ip("93.184.216.34")]))]);

        assert_eq!(
            policy.validate_url("not a url", &resolver),
            Err(SsrfError::InvalidUrl)
        );
        for bad_scheme in [
            "http://api.example.com/v1",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://api.example.com/data",
            "data:text/plain,hello",
        ] {
            assert_eq!(
                policy.validate_url(bad_scheme, &resolver),
                Err(SsrfError::DisallowedScheme),
                "expected DisallowedScheme for {bad_scheme}"
            );
        }

        assert_eq!(
            policy.validate_url("https://user@api.example.com/v1", &resolver),
            Err(SsrfError::EmbeddedCredentials)
        );
        assert_eq!(
            policy.validate_url("https://:pass@api.example.com/v1", &resolver),
            Err(SsrfError::EmbeddedCredentials)
        );
        assert_eq!(
            policy.validate_url("https://api.example.com:8443/v1", &resolver),
            Err(SsrfError::DisallowedPort(8443))
        );

        // Alternate integer/hex IPv4 encodings are normalized by `url` and blocked without DNS.
        assert_eq!(
            policy.validate_url("https://2130706433/v1", &PanicResolver),
            Err(SsrfError::BlockedIp(ip("127.0.0.1")))
        );
        assert_eq!(
            policy.validate_url("https://0x7f000001/v1", &PanicResolver),
            Err(SsrfError::BlockedIp(ip("127.0.0.1")))
        );
        assert_eq!(
            policy.validate_url("https://[::ffff:169.254.169.254]/latest", &PanicResolver),
            Err(SsrfError::BlockedIp(ip("::ffff:169.254.169.254")))
        );

        let custom = SsrfPolicy::strict().with_allowed_ports([443, 8443]);
        let ipv6_target = custom
            .validate_url(
                "https://[2606:4700:4700::1111]:8443/v1/chat?stream=1",
                &PanicResolver,
            )
            .unwrap();
        assert_eq!(ipv6_target.host_header(), "[2606:4700:4700::1111]:8443");
        assert_eq!(ipv6_target.tls_sni(), "2606:4700:4700::1111");
        assert_eq!(ipv6_target.port(), 8443);
        assert_eq!(ipv6_target.path_and_query(), "/v1/chat?stream=1");
        assert_eq!(
            ipv6_target.pinned_addrs(),
            &[SocketAddr::new(ip("2606:4700:4700::1111"), 8443)]
        );
    }

    #[test]
    fn mixed_public_and_private_dns_answer_fails_closed() {
        let policy = SsrfPolicy::strict();
        let mixed = MapResolver::new([(
            "dual.example.com",
            Ok(vec![ip("93.184.216.34"), ip("169.254.169.254")]),
        )]);
        assert_eq!(
            policy.validate_url("https://dual.example.com/v1", &mixed),
            Err(SsrfError::BlockedIp(ip("169.254.169.254")))
        );

        let empty = MapResolver::new([("empty.example.com", Ok(vec![]))]);
        assert_eq!(
            policy.validate_url("https://empty.example.com/v1", &empty),
            Err(SsrfError::EmptyDnsResult)
        );

        let failing = MapResolver::new([]);
        assert_eq!(
            policy.validate_url("https://nxdomain.example.com/v1", &failing),
            Err(SsrfError::DnsResolutionFailed)
        );
    }

    #[test]
    fn dns_rebinding_cannot_override_validated_pinned_addrs() {
        let policy = SsrfPolicy::strict();
        let rebinding_dns =
            SequenceResolver::new([Ok(vec![ip("93.184.216.34")]), Ok(vec![ip("127.0.0.1")])]);

        let target = policy
            .validate_url("https://rebind.example.com/v1/responses", &rebinding_dns)
            .unwrap();
        assert_eq!(target.url(), "https://rebind.example.com/v1/responses");
        assert_eq!(target.host_header(), "rebind.example.com");
        assert_eq!(target.tls_sni(), "rebind.example.com");
        assert_eq!(target.port(), 443);
        assert_eq!(target.path_and_query(), "/v1/responses");
        assert_eq!(
            target.pinned_addrs(),
            &[SocketAddr::new(ip("93.184.216.34"), 443)]
        );

        // A subsequent lookup returns loopback and is blocked, while the earlier
        // ValidatedTarget remains pinned exclusively to 93.184.216.34:443.
        assert_eq!(
            policy.validate_url("https://rebind.example.com/v1/responses", &rebinding_dns),
            Err(SsrfError::BlockedIp(ip("127.0.0.1")))
        );
        assert_eq!(
            target.pinned_addrs(),
            &[SocketAddr::new(ip("93.184.216.34"), 443)]
        );
    }

    #[test]
    fn redirects_are_denied_by_default_and_revalidated_per_hop_when_enabled() {
        let resolver = MapResolver::new([
            ("api.example.com", Ok(vec![ip("93.184.216.34")])),
            ("cdn.example.com", Ok(vec![ip("1.1.1.1")])),
        ]);

        let strict = SsrfPolicy::strict();
        let initial = strict
            .validate_url("https://api.example.com/v1/chat", &resolver)
            .unwrap();
        assert_eq!(
            strict.validate_redirect(&initial, "/v2/chat", 0, &resolver),
            Err(SsrfError::RedirectNotAllowed)
        );

        let revalidating =
            SsrfPolicy::strict().with_redirect_policy(RedirectPolicy::Revalidate { max_hops: 2 });
        assert_eq!(
            revalidating.redirect_policy(),
            RedirectPolicy::Revalidate { max_hops: 2 }
        );

        let rel_hop = revalidating
            .validate_redirect(&initial, "/v2/chat?ok=1", 0, &resolver)
            .unwrap();
        assert_eq!(rel_hop.url(), "https://api.example.com/v2/chat?ok=1");
        assert_eq!(rel_hop.host_header(), "api.example.com");
        assert_eq!(rel_hop.path_and_query(), "/v2/chat?ok=1");

        let abs_hop = revalidating
            .validate_redirect(&rel_hop, "https://cdn.example.com/final", 1, &resolver)
            .unwrap();
        assert_eq!(abs_hop.tls_sni(), "cdn.example.com");
        assert_eq!(
            abs_hop.pinned_addrs(),
            &[SocketAddr::new(ip("1.1.1.1"), 443)]
        );

        // Hop limit enforced strictly (hop_index >= max_hops).
        assert_eq!(
            revalidating.validate_redirect(&abs_hop, "/too-far", 2, &resolver),
            Err(SsrfError::TooManyRedirects { max_hops: 2 })
        );

        // Empty Location header rejected.
        assert_eq!(
            revalidating.validate_redirect(&initial, "   ", 0, &resolver),
            Err(SsrfError::InvalidRedirectLocation)
        );

        // Redirects to cloud metadata, loopback, or HTTP downgrade are blocked.
        assert_eq!(
            revalidating.validate_redirect(
                &initial,
                "https://169.254.169.254/latest/meta-data/",
                0,
                &resolver
            ),
            Err(SsrfError::BlockedIp(ip("169.254.169.254")))
        );
        assert_eq!(
            revalidating.validate_redirect(&initial, "//127.0.0.1/secret", 0, &resolver),
            Err(SsrfError::BlockedIp(ip("127.0.0.1")))
        );
        assert_eq!(
            revalidating.validate_redirect(
                &initial,
                "http://cdn.example.com/downgrade",
                0,
                &resolver
            ),
            Err(SsrfError::DisallowedScheme)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::is_blocked_ip;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[kani::proof]
    fn prove_blocked_ipv4_all_ranges() {
        let o: [u8; 4] = kani::any();
        let ip = IpAddr::V4(Ipv4Addr::from(o));
        let blocked = is_blocked_ip(ip);

        // Exhaustive over all 2^32 IPv4 addresses via independent numeric range specs.
        let must_block = o[0] == 0
            || o[0] == 10
            || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
            || o[0] == 127
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
            || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            || o[0] >= 224;

        assert_eq!(blocked, must_block);
    }

    #[kani::proof]
    fn prove_blocked_ipv6_all_ranges() {
        let s: [u16; 8] = kani::any();
        let v6 = Ipv6Addr::from(s);
        let ip = IpAddr::V6(v6);
        let n = u128::from(v6);

        // Independent u128 CIDR prefix specification over all 2^128 IPv6 addresses.
        let must_block = (n >> 32) == 0
            || (n >> 32) == 0xffff
            || (n >> 32) == 0x0064_ff9b_0000_0000_0000_0000
            || (n >> 80) == 0x0064_ff9b_0001
            || (n >> 64) == 0x0100_0000_0000_0000
            || (n >> 96) == 0x2001_0db8
            || (n >> 121) == 0x7e
            || (n >> 118) == 0x3fa
            || (n >> 120) == 0xff;

        assert_eq!(is_blocked_ip(ip), must_block);
    }
}
