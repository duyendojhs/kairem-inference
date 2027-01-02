//! HTTP gateway ingress, fail-closed authentication, and redacted dispatch boundary (ADR-003, ADR-005, I-01, I-02, I-03).

#![forbid(unsafe_code)]

pub mod abort;
pub mod dispatch;
mod framing;
pub mod pipeline;
pub mod routing;
pub mod server;
pub mod transport;
pub mod tunnel;

use http::Request;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use kairem_security::auth::{Authenticator, TenantContext};

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const X_GOOG_API_KEY: HeaderName = HeaderName::from_static("x-goog-api-key");

#[derive(Clone, Copy)]
enum CredentialKind {
    Authorization,
    RawHeader,
}

/// Authenticate an incoming HTTP request and derive its verified [`TenantContext`].
///
/// Accepts exactly one credential header from:
/// - `Authorization: Bearer <token>` (case-insensitive `bearer` scheme, single ASCII space)
/// - `x-api-key: <token>`
/// - `x-goog-api-key: <token>`
///
/// Fails closed (`None`) if zero or more than one credential header is present
/// (including duplicate instances of the same header or any cross-header combination),
/// if the header syntax is invalid, or if [`Authenticator::verify`] rejects the token.
///
/// Never reads or trusts `x-tenant-id`, query parameters, or request body fields.
pub fn authenticate<T>(auth: &Authenticator, request: &Request<T>) -> Option<TenantContext> {
    let headers = request.headers();
    let mut found: Option<(CredentialKind, &HeaderValue)> = None;

    for (kind, name) in [
        (CredentialKind::Authorization, &AUTHORIZATION),
        (CredentialKind::RawHeader, &X_API_KEY),
        (CredentialKind::RawHeader, &X_GOOG_API_KEY),
    ] {
        for value in headers.get_all(name) {
            if found.is_some() {
                return None;
            }
            found = Some((kind, value));
        }
    }

    let (kind, value) = found?;
    let token = match kind {
        CredentialKind::Authorization => parse_bearer_token(value)?,
        CredentialKind::RawHeader => parse_raw_api_key(value)?,
    };

    auth.verify(token)
}

pub(crate) fn parse_bearer_token(value: &HeaderValue) -> Option<&[u8]> {
    let raw = value.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    validate_token(token)
}

fn parse_raw_api_key(value: &HeaderValue) -> Option<&[u8]> {
    let raw = value.to_str().ok()?;
    validate_token(raw)
}

fn validate_token(token: &str) -> Option<&[u8]> {
    let bytes = token.as_bytes();
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_token_accepts_visible_ascii_and_rejects_empty_whitespace_and_control() {
        assert_eq!(
            validate_token("krm_live_abc-123.XYZ"),
            Some(b"krm_live_abc-123.XYZ".as_slice())
        );
        assert_eq!(validate_token(""), None);
        assert_eq!(validate_token(" "), None);
        assert_eq!(validate_token(" leading"), None);
        assert_eq!(validate_token("trailing "), None);
        assert_eq!(validate_token("a b"), None);
        assert_eq!(validate_token("a\tb"), None);
        assert_eq!(validate_token("a\nb"), None);
        assert_eq!(validate_token("a\rb"), None);
        assert_eq!(validate_token("a\x00b"), None);
        assert_eq!(validate_token("a\x7fb"), None);
    }
}
