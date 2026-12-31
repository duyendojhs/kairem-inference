//! Offline SSRF-guarded transport tests (ADR-008, I-02, I-04, I-12).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use kairem_gateway::transport::{
    GuardedTransport, OutboundDialer, OutboundRequest, OutboundResponse, TransportError,
};
use kairem_security::privacy::LeakDetector;
use kairem_security::ssrf::{DnsResolver, RedirectPolicy, SsrfError, SsrfPolicy, ValidatedTarget};

fn ip(s: &str) -> IpAddr {
    s.parse().expect("valid IP literal")
}

struct MapDns {
    records: HashMap<String, Result<Vec<IpAddr>, SsrfError>>,
}

impl MapDns {
    fn new(
        entries: impl IntoIterator<Item = (&'static str, Result<Vec<IpAddr>, SsrfError>)>,
    ) -> Self {
        Self {
            records: entries
                .into_iter()
                .map(|(host, res)| (host.to_owned(), res))
                .collect(),
        }
    }
}

impl DnsResolver for MapDns {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        self.records
            .get(host)
            .cloned()
            .unwrap_or(Err(SsrfError::DnsResolutionFailed))
    }
}

struct StatefulRebindDns {
    calls: AtomicUsize,
    first: Vec<IpAddr>,
    subsequent: Vec<IpAddr>,
}

impl StatefulRebindDns {
    fn new(first: Vec<IpAddr>, subsequent: Vec<IpAddr>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            first,
            subsequent,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsResolver for StatefulRebindDns {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        if idx == 0 {
            Ok(self.first.clone())
        } else {
            Ok(self.subsequent.clone())
        }
    }
}

#[derive(Clone)]
struct RecordedCall {
    target: ValidatedTarget,
    request: OutboundRequest,
}

struct MockDialer {
    responses: Mutex<VecDeque<Result<OutboundResponse, TransportError>>>,
    recorded: Mutex<Vec<RecordedCall>>,
}

impl MockDialer {
    fn with_responses(
        responses: impl IntoIterator<Item = Result<OutboundResponse, TransportError>>,
    ) -> Self {
        Self {
            responses: Mutex::new(responses.into_iter().collect()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.recorded.lock().unwrap().len()
    }

    fn recorded(&self) -> Vec<RecordedCall> {
        self.recorded.lock().unwrap().clone()
    }
}

impl OutboundDialer for MockDialer {
    fn send(
        &self,
        target: &ValidatedTarget,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        self.recorded.lock().unwrap().push(RecordedCall {
            target: target.clone(),
            request: request.clone(),
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(TransportError::UpstreamIo))
    }
}

fn ok_response(body: &[u8]) -> OutboundResponse {
    OutboundResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: body.to_vec(),
    }
}

fn redirect_response(status: StatusCode, location: Option<HeaderValue>) -> OutboundResponse {
    let mut headers = HeaderMap::new();
    if let Some(value) = location {
        headers.insert(LOCATION, value);
    }
    OutboundResponse {
        status,
        headers,
        body: Vec::new(),
    }
}

fn sample_request() -> OutboundRequest {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer sk-upstream-secret-token"),
    );
    headers.insert(
        HeaderName::from_static("x-api-key"),
        HeaderValue::from_static("anthropic-secret-key"),
    );
    headers.insert(
        HeaderName::from_static("x-goog-api-key"),
        HeaderValue::from_static("gemini-secret-key"),
    );
    headers.insert(
        COOKIE,
        HeaderValue::from_static("session=top-secret-cookie"),
    );
    OutboundRequest {
        method: Method::POST,
        headers,
        body: br#"{"prompt":"sensitive-user-prompt-canary"}"#.to_vec(),
    }
}

#[test]
fn policy_rejections_fail_closed_before_dialing() {
    let dns = MapDns::new([
        ("api.upstream.example", Ok(vec![ip("93.184.216.34")])),
        ("private.internal.example", Ok(vec![ip("10.0.0.5")])),
        (
            "dual.upstream.example",
            Ok(vec![ip("93.184.216.34"), ip("192.168.1.10")]),
        ),
    ]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([Ok(ok_response(
        b"should-never-be-reached",
    ))]));
    let transport = GuardedTransport::new(SsrfPolicy::strict(), dns, SharedDialer(dialer.clone()));
    let req = sample_request();

    let cases: [(&str, TransportError); 8] = [
        (
            "http://api.upstream.example/v1/chat",
            TransportError::Ssrf(SsrfError::DisallowedScheme),
        ),
        (
            "file:///etc/passwd",
            TransportError::Ssrf(SsrfError::DisallowedScheme),
        ),
        (
            "gopher://127.0.0.1:6379/_INFO",
            TransportError::Ssrf(SsrfError::DisallowedScheme),
        ),
        (
            "https://169.254.169.254/latest/meta-data",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("169.254.169.254"))),
        ),
        (
            "https://[::ffff:127.0.0.1]/v1",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("::ffff:127.0.0.1"))),
        ),
        (
            "https://api.upstream.example:8443/v1",
            TransportError::Ssrf(SsrfError::DisallowedPort(8443)),
        ),
        (
            "https://private.internal.example/v1",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("10.0.0.5"))),
        ),
        (
            "https://dual.upstream.example/v1",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("192.168.1.10"))),
        ),
    ];

    for (url, expected_err) in cases {
        let actual = transport
            .execute(url, &req)
            .expect_err("unsafe target URL must be rejected");
        assert_eq!(actual, expected_err, "mismatch for URL {url}");
    }

    assert_eq!(
        dialer.calls(),
        0,
        "rejected URLs must fail closed before dialing"
    );
}

struct SharedDialer(std::sync::Arc<MockDialer>);

impl OutboundDialer for SharedDialer {
    fn send(
        &self,
        target: &ValidatedTarget,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        self.0.send(target, request)
    }
}

struct SharedDns<R>(std::sync::Arc<R>);

impl<R: DnsResolver> DnsResolver for SharedDns<R> {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        self.0.resolve(host)
    }
}

#[test]
fn connect_time_ip_pinning_eliminates_dns_rebinding_toctou() {
    let dns = std::sync::Arc::new(StatefulRebindDns::new(
        vec![ip("93.184.216.34")],
        vec![ip("169.254.169.254")],
    ));
    let dialer = std::sync::Arc::new(MockDialer::with_responses([Ok(ok_response(b"ok"))]));
    let transport = GuardedTransport::new(
        SsrfPolicy::strict(),
        SharedDns(dns.clone()),
        SharedDialer(dialer.clone()),
    );
    let req = sample_request();

    let resp = transport
        .execute("https://api.upstream.example/v1/responses", &req)
        .expect("first lookup returns public IP and must succeed");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, b"ok");

    assert_eq!(
        dns.call_count(),
        1,
        "DNS must be resolved strictly once per validated connect"
    );
    assert_eq!(dialer.calls(), 1);
    let calls = dialer.recorded();
    assert_eq!(
        calls[0].target.pinned_addrs(),
        &[SocketAddr::new(ip("93.184.216.34"), 443)]
    );
    assert_eq!(calls[0].target.tls_sni(), "api.upstream.example");
    assert_eq!(calls[0].target.host_header(), "api.upstream.example");
    assert_eq!(calls[0].target.path_and_query(), "/v1/responses");

    // A subsequent request sees the rebind to 169.254.169.254 and fails closed without dialing.
    let err = transport
        .execute("https://api.upstream.example/v1/responses", &req)
        .expect_err("rebound metadata IP must fail closed");
    assert_eq!(
        err,
        TransportError::Ssrf(SsrfError::BlockedIp(ip("169.254.169.254")))
    );
    assert_eq!(dns.call_count(), 2);
    assert_eq!(dialer.calls(), 1);
}

#[test]
fn default_redirect_policy_denies_302_without_dialing_target() {
    let dns = MapDns::new([
        ("api.upstream.example", Ok(vec![ip("93.184.216.34")])),
        ("cdn.upstream.example", Ok(vec![ip("1.1.1.1")])),
    ]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([
        Ok(redirect_response(
            StatusCode::FOUND,
            Some(HeaderValue::from_static("https://cdn.upstream.example/v2")),
        )),
        Ok(ok_response(b"should-never-be-dialed")),
    ]));
    let transport = GuardedTransport::new(SsrfPolicy::strict(), dns, SharedDialer(dialer.clone()));

    let err = transport
        .execute("https://api.upstream.example/v1", &sample_request())
        .expect_err("default RedirectPolicy::Deny must reject 302");
    assert_eq!(err, TransportError::Ssrf(SsrfError::RedirectNotAllowed));
    assert_eq!(
        dialer.calls(),
        1,
        "redirect target must never be dialed when policy is Deny"
    );
}

#[test]
fn revalidate_redirect_follows_safe_cross_origin_and_strips_credentials() {
    let dns = MapDns::new([
        ("api.upstream.example", Ok(vec![ip("93.184.216.34")])),
        ("cdn.upstream.example", Ok(vec![ip("1.1.1.1")])),
    ]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([
        Ok(redirect_response(
            StatusCode::TEMPORARY_REDIRECT,
            Some(HeaderValue::from_static(
                "https://cdn.upstream.example/v2/chat",
            )),
        )),
        Ok(ok_response(b"final-response")),
    ]));
    let policy =
        SsrfPolicy::strict().with_redirect_policy(RedirectPolicy::Revalidate { max_hops: 2 });
    let transport = GuardedTransport::new(policy, dns, SharedDialer(dialer.clone()));

    let resp = transport
        .execute("https://api.upstream.example/v1/chat", &sample_request())
        .expect("safe public https redirect must succeed");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, b"final-response");

    let calls = dialer.recorded();
    assert_eq!(calls.len(), 2);

    // Hop 1: initial origin retains credentials and pins 93.184.216.34:443.
    assert_eq!(
        calls[0].target.pinned_addrs(),
        &[SocketAddr::new(ip("93.184.216.34"), 443)]
    );
    assert_eq!(calls[0].target.tls_sni(), "api.upstream.example");
    assert!(calls[0].request.headers.contains_key(AUTHORIZATION));
    assert!(calls[0].request.headers.contains_key("x-api-key"));
    assert!(calls[0].request.headers.contains_key("x-goog-api-key"));
    assert!(calls[0].request.headers.contains_key(COOKIE));

    // Hop 2: cross-origin pins 1.1.1.1:443 and strips all credential headers.
    assert_eq!(
        calls[1].target.pinned_addrs(),
        &[SocketAddr::new(ip("1.1.1.1"), 443)]
    );
    assert_eq!(calls[1].target.tls_sni(), "cdn.upstream.example");
    assert_eq!(calls[1].target.host_header(), "cdn.upstream.example");
    assert!(!calls[1].request.headers.contains_key(AUTHORIZATION));
    assert!(!calls[1].request.headers.contains_key("x-api-key"));
    assert!(!calls[1].request.headers.contains_key("x-goog-api-key"));
    assert!(!calls[1].request.headers.contains_key(COOKIE));
    assert_eq!(
        calls[1].request.headers.get(CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/json"))
    );
}

#[test]
fn revalidate_redirect_blocks_metadata_downgrade_private_dns_max_hops_and_bad_location() {
    let policy =
        SsrfPolicy::strict().with_redirect_policy(RedirectPolicy::Revalidate { max_hops: 2 });

    // 1. Blocked redirect targets (metadata IP, HTTP downgrade, private DNS rebind) never dial hop 2.
    let blocked_hops: [(&str, TransportError); 3] = [
        (
            "https://169.254.169.254/latest/meta-data",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("169.254.169.254"))),
        ),
        (
            "http://public.example/downgrade",
            TransportError::Ssrf(SsrfError::DisallowedScheme),
        ),
        (
            "https://rebind.private.example/hop",
            TransportError::Ssrf(SsrfError::BlockedIp(ip("10.20.30.40"))),
        ),
    ];

    for (location, expected_err) in blocked_hops {
        let dns = MapDns::new([
            ("api.upstream.example", Ok(vec![ip("93.184.216.34")])),
            ("public.example", Ok(vec![ip("1.1.1.1")])),
            ("rebind.private.example", Ok(vec![ip("10.20.30.40")])),
        ]);
        let dialer = std::sync::Arc::new(MockDialer::with_responses([
            Ok(redirect_response(
                StatusCode::FOUND,
                Some(HeaderValue::from_str(location).unwrap()),
            )),
            Ok(ok_response(b"should-not-dial")),
        ]));
        let transport = GuardedTransport::new(policy.clone(), dns, SharedDialer(dialer.clone()));

        let err = transport
            .execute("https://api.upstream.example/v1", &sample_request())
            .expect_err("blocked redirect hop must fail closed");
        assert_eq!(err, expected_err, "unexpected error for hop {location}");
        assert_eq!(
            dialer.calls(),
            1,
            "blocked redirect hop {location} must never be dialed"
        );
    }

    // 2. Enforces max_hops = 2 (initial + 2 hops allowed; 3rd redirect rejected without 4th dial).
    let dns = MapDns::new([("api.upstream.example", Ok(vec![ip("93.184.216.34")]))]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([
        Ok(redirect_response(
            StatusCode::FOUND,
            Some(HeaderValue::from_static("/hop1")),
        )),
        Ok(redirect_response(
            StatusCode::FOUND,
            Some(HeaderValue::from_static("/hop2")),
        )),
        Ok(redirect_response(
            StatusCode::FOUND,
            Some(HeaderValue::from_static("/hop3")),
        )),
    ]));
    let transport = GuardedTransport::new(policy.clone(), dns, SharedDialer(dialer.clone()));
    let err = transport
        .execute("https://api.upstream.example/start", &sample_request())
        .expect_err("exceeding max_hops must fail");
    assert_eq!(
        err,
        TransportError::Ssrf(SsrfError::TooManyRedirects { max_hops: 2 })
    );
    assert_eq!(dialer.calls(), 3);

    // 3. Missing Location header returns MissingRedirectLocation.
    let dns = MapDns::new([("api.upstream.example", Ok(vec![ip("93.184.216.34")]))]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([Ok(redirect_response(
        StatusCode::FOUND,
        None,
    ))]));
    let transport = GuardedTransport::new(policy.clone(), dns, SharedDialer(dialer.clone()));
    assert_eq!(
        transport.execute("https://api.upstream.example/start", &sample_request()),
        Err(TransportError::MissingRedirectLocation)
    );
    assert_eq!(dialer.calls(), 1);

    // 4. Non-UTF-8 Location header returns InvalidRedirectLocation.
    let dns = MapDns::new([("api.upstream.example", Ok(vec![ip("93.184.216.34")]))]);
    let dialer = std::sync::Arc::new(MockDialer::with_responses([Ok(redirect_response(
        StatusCode::FOUND,
        Some(HeaderValue::from_bytes(b"https://cdn.example/\xff").unwrap()),
    ))]));
    let transport = GuardedTransport::new(policy.clone(), dns, SharedDialer(dialer.clone()));
    assert_eq!(
        transport.execute("https://api.upstream.example/start", &sample_request()),
        Err(TransportError::InvalidRedirectLocation)
    );
    assert_eq!(dialer.calls(), 1);

    // 5. Duplicate Location headers fail closed with InvalidRedirectLocation.
    let dns = MapDns::new([("api.upstream.example", Ok(vec![ip("93.184.216.34")]))]);
    let mut dup_headers = HeaderMap::new();
    dup_headers.append(LOCATION, HeaderValue::from_static("/hop1"));
    dup_headers.append(LOCATION, HeaderValue::from_static("/hop2"));
    let dialer = std::sync::Arc::new(MockDialer::with_responses([Ok(OutboundResponse {
        status: StatusCode::FOUND,
        headers: dup_headers,
        body: Vec::new(),
    })]));
    let transport = GuardedTransport::new(policy, dns, SharedDialer(dialer.clone()));
    assert_eq!(
        transport.execute("https://api.upstream.example/start", &sample_request()),
        Err(TransportError::InvalidRedirectLocation)
    );
    assert_eq!(dialer.calls(), 1);
}

#[test]
fn redacted_debug_and_transport_error_never_leak_headers_or_body() {
    let req = sample_request();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        HeaderName::from_static("set-cookie"),
        HeaderValue::from_static("secret-session-cookie"),
    );
    let resp = OutboundResponse {
        status: StatusCode::OK,
        headers: resp_headers,
        body: b"sensitive-completion-canary".to_vec(),
    };

    let detector = LeakDetector::new([
        "sk-upstream-secret-token",
        "anthropic-secret-key",
        "gemini-secret-key",
        "top-secret-cookie",
        "sensitive-user-prompt-canary",
        "secret-session-cookie",
        "sensitive-completion-canary",
    ])
    .unwrap();

    let req_debug = format!("{req:?}");
    let resp_debug = format!("{resp:?}");
    detector
        .scan_text("outbound_request_debug", &req_debug)
        .unwrap();
    detector
        .scan_text("outbound_response_debug", &resp_debug)
        .unwrap();
    assert!(req_debug.contains("POST"));
    assert!(req_debug.contains("headers: 5"));
    assert!(resp_debug.contains("200"));
    assert!(resp_debug.contains("headers: 1"));

    let errors = [
        TransportError::Ssrf(SsrfError::RedirectNotAllowed),
        TransportError::MissingRedirectLocation,
        TransportError::InvalidRedirectLocation,
        TransportError::UpstreamIo,
    ];
    let mut messages = HashSet::new();
    for error in errors {
        let rendered = error.to_string();
        assert!(!rendered.is_empty());
        assert!(messages.insert(rendered));
    }
}
