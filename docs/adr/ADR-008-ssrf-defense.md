# ADR-008: SSRF & DNS Rebinding Defense-in-Depth

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-04`

## Context

Kairem allows tenants to configure custom OpenAI-compatible provider base URLs and webhook endpoints. Without connect-time network enforcement, malicious URLs or DNS rebinding attacks can pivot gateway egress into loopback services, private RFC1918 networks, or cloud instance metadata endpoints (`169.254.169.254`).

## Decision

1. **Strict Scheme & Port Allowlist:** Permit only `https://` on allowlisted ports (`443` default) for tenant-supplied external endpoints; reject `http://`, `file://`, `gopher://`, and non-allowlisted ports before DNS resolution.
2. **Post-DNS Private & Reserved IP Blocklist:** Resolve target hostnames and reject any address matching: `0.0.0.0/8`, `::`, `::ffff:0:0/96` (IPv4-mapped IPv6), loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and multicast/reserved (`224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `ff00::/8`).
3. **Connect-Time Validated IP Pinning:** Open the TCP/TLS socket directly to the validated IP address via a custom dialer while preserving the original hostname for **TLS SNI** and the HTTP **`Host`** header—eliminating DNS-rebinding TOCTOU races between validation and `connect()`.
4. **Redirect-Hop Re-Validation:** Disable automatic opaque redirects; either block redirects on inference proxy calls or re-execute full scheme, port, DNS, blocklist, and connect-time IP-pinning checks on every redirect hop.

## Alternatives Rejected

- **Hostname string/regex filtering:** Trivially bypassed via DNS rebinding, alternate IP encodings, or IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
- **Pre-flight DNS check without IP pinning:** Vulnerable to TOCTOU DNS rebinding on the second lookup performed by the HTTP client.
- **Relying solely on container/VPS firewalls:** Leaves cloud metadata and co-located internal bridge services exposed if firewall rules drift.

## Consequences

- **Positive:** Eliminates SSRF and DNS-rebinding TOCTOU classes at the application socket boundary regardless of upstream DNS TTLs.
- **Trade-off:** Custom `reqwest`/Hyper connector maintenance is required to preserve TLS SNI verification against pinned IPs.

## Verification Gate

- Offline SSRF test suite asserting rejection of every blocked CIDR and IPv4-mapped IPv6 range, simulated DNS-rebinding TOCTOU test proving connect-time IP pinning with valid TLS SNI, and redirect-to-metadata rejection tests (`I-04`).
