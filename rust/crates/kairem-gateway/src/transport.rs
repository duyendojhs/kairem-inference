//! SSRF-guarded outbound HTTP transport boundary (ADR-008, I-02, I-04).

use std::fmt;

use http::header::{AUTHORIZATION, COOKIE, HeaderName, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use kairem_security::ssrf::{DnsResolver, RedirectPolicy, SsrfError, SsrfPolicy, ValidatedTarget};

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const X_GOOG_API_KEY: HeaderName = HeaderName::from_static("x-goog-api-key");

/// Errors returned by [`GuardedTransport::execute`] without echoing secrets or URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Ssrf(SsrfError),
    MissingRedirectLocation,
    InvalidRedirectLocation,
    UpstreamIo,
}

impl From<SsrfError> for TransportError {
    fn from(error: SsrfError) -> Self {
        Self::Ssrf(error)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ssrf(err) => err.fmt(f),
            Self::MissingRedirectLocation => {
                f.write_str("redirect response is missing a Location header")
            }
            Self::InvalidRedirectLocation => {
                f.write_str("redirect response has an invalid Location header")
            }
            Self::UpstreamIo => f.write_str("upstream transport I/O error"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ssrf(err) => Some(err),
            Self::MissingRedirectLocation | Self::InvalidRedirectLocation | Self::UpstreamIo => {
                None
            }
        }
    }
}

/// Outbound HTTP request whose `Debug` output never reveals headers or body bytes (`I-02`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundRequest {
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("method", &self.method)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Outbound HTTP response whose `Debug` output never reveals headers or body bytes (`I-02`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl fmt::Debug for OutboundResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundResponse")
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Socket-level egress dialer receiving a connect-time pinned [`ValidatedTarget`].
///
/// Receiving `&ValidatedTarget` structurally enforces IP pinning (`pinned_addrs()`),
/// TLS SNI (`tls_sni()`), and HTTP `Host` header (`host_header()`) without re-resolving DNS.
pub trait OutboundDialer {
    fn send(
        &self,
        target: &ValidatedTarget,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError>;
}

/// Outbound HTTP transport enforcing ADR-008 SSRF validation, IP pinning, and redirect policy.
pub struct GuardedTransport<R: DnsResolver, D: OutboundDialer> {
    policy: SsrfPolicy,
    resolver: R,
    dialer: D,
}

impl<R: DnsResolver, D: OutboundDialer> fmt::Debug for GuardedTransport<R, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedTransport")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<R: DnsResolver, D: OutboundDialer> GuardedTransport<R, D> {
    pub fn new(policy: SsrfPolicy, resolver: R, dialer: D) -> Self {
        Self {
            policy,
            resolver,
            dialer,
        }
    }

    pub fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    pub fn execute(
        &self,
        url: &str,
        request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        let mut target = self.policy.validate_url(url, &self.resolver)?;
        let mut current_req = request.clone();
        let mut hop = 0usize;

        loop {
            let response = self.dialer.send(&target, &current_req)?;
            if !is_redirect_status(response.status) {
                return Ok(response);
            }

            if self.policy.redirect_policy() == RedirectPolicy::Deny {
                return Err(SsrfError::RedirectNotAllowed.into());
            }

            let location = extract_location(&response.headers)?;
            let next = self
                .policy
                .validate_redirect(&target, location, hop, &self.resolver)?;

            if origin_changed(&target, &next) {
                strip_sensitive_headers(&mut current_req.headers);
            }

            target = next;
            hop += 1;
        }
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn extract_location(headers: &HeaderMap) -> Result<&str, TransportError> {
    let mut values = headers.get_all(LOCATION).iter();
    let first = values
        .next()
        .ok_or(TransportError::MissingRedirectLocation)?;
    if values.next().is_some() {
        return Err(TransportError::InvalidRedirectLocation);
    }
    first
        .to_str()
        .map_err(|_| TransportError::InvalidRedirectLocation)
}

fn origin_changed(current: &ValidatedTarget, next: &ValidatedTarget) -> bool {
    !next.tls_sni().eq_ignore_ascii_case(current.tls_sni()) || next.port() != current.port()
}

fn strip_sensitive_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(&X_API_KEY);
    headers.remove(&X_GOOG_API_KEY);
    headers.remove(COOKIE);
}
