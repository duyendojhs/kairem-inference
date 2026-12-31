#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use kairem_security::ssrf::{DnsResolver, RedirectPolicy, SsrfError, SsrfPolicy, is_blocked_ip};
use libfuzzer_sys::fuzz_target;

struct OfflineFuzzResolver {
    addrs: Vec<IpAddr>,
}

impl DnsResolver for OfflineFuzzResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        Ok(self.addrs.clone())
    }
}

fuzz_target!(|data: &[u8]| {
    let mut resolved = Vec::new();

    if data.len() >= 4 {
        let v4 = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
        let ip = IpAddr::V4(v4);
        if v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_broadcast()
        {
            assert!(is_blocked_ip(ip), "unsafe IPv4 must be blocked: {v4}");
        }
        resolved.push(ip);
    }

    if data.len() >= 16 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&data[..16]);
        let v6 = Ipv6Addr::from(octets);
        let ip = IpAddr::V6(v6);
        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || v6.to_ipv4_mapped().is_some()
        {
            assert!(is_blocked_ip(ip), "unsafe IPv6 must be blocked: {v6}");
        }
        resolved.push(ip);
    }

    if resolved.is_empty() {
        resolved.push(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    }

    let resolver = OfflineFuzzResolver { addrs: resolved };
    let strict = SsrfPolicy::strict();
    let revalidating =
        SsrfPolicy::strict().with_redirect_policy(RedirectPolicy::Revalidate { max_hops: 1 });

    let raw = String::from_utf8_lossy(data);
    let prefixed = format!("https://{raw}/v1");

    for candidate in [raw.as_ref(), prefixed.as_str()] {
        if let Ok(target) = strict.validate_url(candidate, &resolver) {
            assert_eq!(target.port(), 443);
            assert!(target.url().starts_with("https://"));
            assert!(!target.pinned_addrs().is_empty());
            for addr in target.pinned_addrs() {
                assert!(
                    !is_blocked_ip(addr.ip()),
                    "validated target leaked blocked IP: {}",
                    addr.ip()
                );
            }

            if let Ok(next) = revalidating.validate_redirect(&target, raw.as_ref(), 0, &resolver) {
                assert_eq!(next.port(), 443);
                for addr in next.pinned_addrs() {
                    assert!(!is_blocked_ip(addr.ip()));
                }
            }
        }
    }
});
