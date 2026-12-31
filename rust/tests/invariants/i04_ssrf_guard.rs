//! Invariant I-04: SSRF & Private-IP Blocking end-to-end across `kairem-security::ssrf`
//! and `kairem-gateway::transport` (ADR-008).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use kairem_gateway::transport::{
    GuardedTransport, OutboundDialer, OutboundRequest, OutboundResponse, TransportError,
};
use kairem_security::ssrf::{DnsResolver, RedirectPolicy, SsrfError, SsrfPolicy, ValidatedTarget};

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const X_GOOG_API_KEY: HeaderName = HeaderName::from_static("x-goog-api-key");
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("valid IP literal in test")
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

struct SequenceResolver {
    answers: Mutex<VecDeque<Result<Vec<IpAddr>, SsrfError>>>,
    calls: AtomicUsize,
}

impl SequenceResolver {
    fn new(answers: impl IntoIterator<Item = Result<Vec<IpAddr>, SsrfError>>) -> Self {
        Self {
            answers: Mutex::new(answers.into_iter().collect()),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsResolver for SequenceResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(SsrfError::DnsResolutionFailed))
    }
}

#[derive(Clone, Debug)]
struct DialRecord {
    pinned_addrs: Vec<SocketAddr>,
    tls_sni: String,
    host_header: String,
    path_and_query: String,
    headers: HeaderMap,
}

struct RecordingDialer {
    responses: Mutex<VecDeque<Result<OutboundResponse, TransportError>>>,
    records: Mutex<Vec<DialRecord>>,
}

impl RecordingDialer {
    fn with_responses(
        responses: impl IntoIterator<Item = Result<OutboundResponse, TransportError>>,
    ) -> Self {
        Self {
            responses: Mutex::new(responses.into_iter().collect()),
            records: Mutex::new(Vec::new()),
        }
    }

    fn empty() -> Self {
        Self::with_responses([])
    }

    fn calls(&self) -> usize {
        self.records.lock().unwrap().len()
    }

    fn records(&self) -> Vec<DialRecord> {
        self.records.lock().unwrap().clone()
    }
}

impl OutboundDialer for RecordingDialer {
    fn send(
        &self,
        target: &ValidatedTarget,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        self.records.lock().unwrap().push(DialRecord {
            pinned_addrs: target.pinned_addrs().to_vec(),
            tls_sni: target.tls_sni().to_owned(),
            host_header: target.host_header().to_owned(),
            path_and_query: target.path_and_query().to_owned(),
            headers: request.headers.clone(),
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(TransportError::UpstreamIo))
    }
}

impl OutboundDialer for &RecordingDialer {
    fn send(
        &self,
        target: &ValidatedTarget,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        (*self).send(target, request)
    }
}

impl DnsResolver for &SequenceResolver {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        (*self).resolve(host)
    }
}

fn sample_request() -> OutboundRequest {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer sk-secret"));
    headers.insert(X_API_KEY, HeaderValue::from_static("krm-secret"));
    headers.insert(X_GOOG_API_KEY, HeaderValue::from_static("goog-secret"));
    headers.insert(COOKIE, HeaderValue::from_static("sid=secret"));
    headers.insert(X_REQUEST_ID, HeaderValue::from_static("req-42"));
    OutboundRequest {
        method: Method::POST,
        headers,
        body: b"{}".to_vec(),
    }
}

fn ok_response(body: &[u8]) -> OutboundResponse {
    OutboundResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: body.to_vec(),
    }
}

fn redirect_response(status: StatusCode, location: &str) -> OutboundResponse {
    let mut headers = HeaderMap::new();
    headers.insert(LOCATION, HeaderValue::from_str(location).unwrap());
    OutboundResponse {
        status,
        headers,
        body: Vec::new(),
    }
}

#[test]
fn pre_dial_rejects_disallowed_schemes_ports_creds_private_ips_and_mixed_dns() {
    let resolver = MapResolver::new([
        ("api.example.com", Ok(vec![ip("93.184.216.34")])),
        (
            "mixed.example.com",
            Ok(vec![ip("93.184.216.34"), ip("10.0.0.5")]),
        ),
        ("rfc1918.example.com", Ok(vec![ip("172.16.0.1")])),
        ("cgnat.example.com", Ok(vec![ip("100.64.0.1")])),
        ("ula.example.com", Ok(vec![ip("fd00::1")])),
        ("multicast.example.com", Ok(vec![ip("224.0.0.1")])),
    ]);
    let dialer = RecordingDialer::empty();
    let transport = GuardedTransport::new(SsrfPolicy::strict(), resolver, &dialer);
    let req = sample_request();

    let cases: [(&str, SsrfError); 14] = [
        ("http://api.example.com/v1", SsrfError::DisallowedScheme),
        ("file:///etc/passwd", SsrfError::DisallowedScheme),
        ("gopher://127.0.0.1:6379/_INFO", SsrfError::DisallowedScheme),
        (
            "https://user:pass@api.example.com/v1",
            SsrfError::EmbeddedCredentials,
        ),
        (
            "https://api.example.com:8443/v1",
            SsrfError::DisallowedPort(8443),
        ),
        (
            "https://169.254.169.254/latest/meta-data/",
            SsrfError::BlockedIp(ip("169.254.169.254")),
        ),
        (
            "https://[::ffff:127.0.0.1]/v1",
            SsrfError::BlockedIp(ip("::ffff:127.0.0.1")),
        ),
        (
            "https://192.168.1.1/v1",
            SsrfError::BlockedIp(ip("192.168.1.1")),
        ),
        (
            "https://rfc1918.example.com/v1",
            SsrfError::BlockedIp(ip("172.16.0.1")),
        ),
        (
            "https://cgnat.example.com/v1",
            SsrfError::BlockedIp(ip("100.64.0.1")),
        ),
        (
            "https://ula.example.com/v1",
            SsrfError::BlockedIp(ip("fd00::1")),
        ),
        (
            "https://multicast.example.com/v1",
            SsrfError::BlockedIp(ip("224.0.0.1")),
        ),
        ("https://[ff02::1]/v1", SsrfError::BlockedIp(ip("ff02::1"))),
        (
            "https://mixed.example.com/v1",
            SsrfError::BlockedIp(ip("10.0.0.5")),
        ),
    ];

    for (url, expected) in cases {
        assert_eq!(
            transport.execute(url, &req),
            Err(TransportError::Ssrf(expected)),
            "unexpected outcome for {url}"
        );
    }
    assert_eq!(
        dialer.calls(),
        0,
        "blocked targets must fail before dialing"
    );
}

#[test]
fn dns_rebinding_toctou_uses_pinned_ip_once_and_blocks_rebound_subsequent_request() {
    let resolver = SequenceResolver::new([
        Ok(vec![ip("93.184.216.34")]),
        Ok(vec![ip("169.254.169.254")]),
    ]);
    let dialer = RecordingDialer::with_responses([Ok(ok_response(b"ok"))]);
    let transport = GuardedTransport::new(SsrfPolicy::strict(), &resolver, &dialer);
    let req = sample_request();

    let resp = transport
        .execute("https://rebind.example.com/v1/chat?stream=true", &req)
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resolver.calls(), 1);
    assert_eq!(dialer.calls(), 1);

    let records = dialer.records();
    assert_eq!(
        records[0].pinned_addrs,
        vec![SocketAddr::new(ip("93.184.216.34"), 443)]
    );
    assert_eq!(records[0].tls_sni, "rebind.example.com");
    assert_eq!(records[0].host_header, "rebind.example.com");
    assert_eq!(records[0].path_and_query, "/v1/chat?stream=true");

    // Second request resolves to metadata IP after DNS rebinding and fails closed pre-dial.
    assert_eq!(
        transport.execute("https://rebind.example.com/v1/chat?stream=true", &req),
        Err(TransportError::Ssrf(SsrfError::BlockedIp(ip(
            "169.254.169.254"
        ))))
    );
    assert_eq!(resolver.calls(), 2);
    assert_eq!(dialer.calls(), 1);
}

#[test]
fn default_redirect_policy_denies_all_redirect_status_codes_without_dialing_target() {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let resolver = MapResolver::new([
            ("api.example.com", Ok(vec![ip("93.184.216.34")])),
            ("cdn.example.com", Ok(vec![ip("1.1.1.1")])),
        ]);
        let dialer = RecordingDialer::with_responses([Ok(redirect_response(
            status,
            "https://cdn.example.com/next",
        ))]);
        let transport = GuardedTransport::new(SsrfPolicy::strict(), resolver, &dialer);

        assert_eq!(
            transport.execute("https://api.example.com/v1", &sample_request()),
            Err(TransportError::Ssrf(SsrfError::RedirectNotAllowed))
        );
        assert_eq!(dialer.calls(), 1);
    }
}

#[test]
fn revalidated_redirects_strip_cross_origin_credentials_and_block_unsafe_hops() {
    let policy =
        SsrfPolicy::strict().with_redirect_policy(RedirectPolicy::Revalidate { max_hops: 2 });

    // 1. Safe cross-origin redirect strips sensitive auth/cookie headers, preserves safe headers.
    let resolver = MapResolver::new([
        ("api.example.com", Ok(vec![ip("93.184.216.34")])),
        ("cdn.example.com", Ok(vec![ip("1.1.1.1")])),
    ]);
    let dialer = RecordingDialer::with_responses([
        Ok(redirect_response(
            StatusCode::TEMPORARY_REDIRECT,
            "https://cdn.example.com/v2/chat",
        )),
        Ok(ok_response(b"final")),
    ]);
    let transport = GuardedTransport::new(policy.clone(), resolver, &dialer);
    let resp = transport
        .execute("https://api.example.com/v1/chat", &sample_request())
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, b"final");

    let records = dialer.records();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].pinned_addrs,
        vec![SocketAddr::new(ip("93.184.216.34"), 443)]
    );
    assert!(records[0].headers.contains_key(AUTHORIZATION));
    assert!(records[0].headers.contains_key(&X_API_KEY));
    assert!(records[0].headers.contains_key(&X_GOOG_API_KEY));
    assert!(records[0].headers.contains_key(COOKIE));

    assert_eq!(
        records[1].pinned_addrs,
        vec![SocketAddr::new(ip("1.1.1.1"), 443)]
    );
    assert_eq!(records[1].tls_sni, "cdn.example.com");
    assert_eq!(records[1].host_header, "cdn.example.com");
    assert!(!records[1].headers.contains_key(AUTHORIZATION));
    assert!(!records[1].headers.contains_key(&X_API_KEY));
    assert!(!records[1].headers.contains_key(&X_GOOG_API_KEY));
    assert!(!records[1].headers.contains_key(COOKIE));
    assert_eq!(
        records[1].headers.get(&X_REQUEST_ID),
        Some(&HeaderValue::from_static("req-42"))
    );

    // 2. Redirect to metadata IP, HTTP downgrade, or private DNS fails closed before dialing hop.
    for (location, expected) in [
        (
            "https://169.254.169.254/latest/meta-data/",
            SsrfError::BlockedIp(ip("169.254.169.254")),
        ),
        (
            "http://cdn.example.com/downgrade",
            SsrfError::DisallowedScheme,
        ),
        (
            "https://internal.example.com/admin",
            SsrfError::BlockedIp(ip("10.1.2.3")),
        ),
    ] {
        let hop_resolver = MapResolver::new([
            ("api.example.com", Ok(vec![ip("93.184.216.34")])),
            ("cdn.example.com", Ok(vec![ip("1.1.1.1")])),
            ("internal.example.com", Ok(vec![ip("10.1.2.3")])),
        ]);
        let hop_dialer =
            RecordingDialer::with_responses([Ok(redirect_response(StatusCode::FOUND, location))]);
        let hop_transport = GuardedTransport::new(policy.clone(), hop_resolver, &hop_dialer);
        assert_eq!(
            hop_transport.execute("https://api.example.com/v1", &sample_request()),
            Err(TransportError::Ssrf(expected))
        );
        assert_eq!(
            hop_dialer.calls(),
            1,
            "unsafe redirect hop must not be dialed"
        );
    }

    // 3. Exceeding max_hops (3rd redirect with max_hops = 2) fails closed before dialing hop 3.
    let loop_resolver = MapResolver::new([("api.example.com", Ok(vec![ip("93.184.216.34")]))]);
    let loop_dialer = RecordingDialer::with_responses([
        Ok(redirect_response(StatusCode::FOUND, "/hop1")),
        Ok(redirect_response(StatusCode::FOUND, "/hop2")),
        Ok(redirect_response(StatusCode::FOUND, "/hop3")),
    ]);
    let loop_transport = GuardedTransport::new(policy, loop_resolver, &loop_dialer);
    assert_eq!(
        loop_transport.execute("https://api.example.com/start", &sample_request()),
        Err(TransportError::Ssrf(SsrfError::TooManyRedirects {
            max_hops: 2
        }))
    );
    assert_eq!(loop_dialer.calls(), 3);
}
