//! Zero-prompt-retention redacted request dispatch boundary (ADR-003, I-01, I-02).

use std::time::Instant;

use http::{Request, Response, StatusCode};
use kairem_security::auth::{Authenticator, TenantContext};
use kairem_security::privacy::Private;

/// Authenticate and dispatch a redacted HTTP request without retaining or logging
/// credentials, prompts, completions, or upstream error messages.
///
/// - Unauthenticated requests fail closed with `401 Unauthorized` and an empty body,
///   emitting only `{ status, latency_ms }` telemetry.
/// - Authenticated requests strip HTTP headers locally and pass only the verified
///   [`TenantContext`] and [`Private`] request body to `handler`.
/// - Successful handler results return `200 OK` wrapping the handler's [`Private`] body
///   and emit `{ status = 200, latency_ms }`.
/// - Handler errors are discarded without echoing or logging, returning `502 Bad Gateway`
///   with an empty body and emitting `{ status = 502, latency_ms }`.
pub fn dispatch(
    auth: &Authenticator,
    request: Private<Request<Vec<u8>>>,
    handler: impl FnOnce(TenantContext, Private<Vec<u8>>) -> Result<Private<Vec<u8>>, Private<String>>,
) -> Private<Response<Vec<u8>>> {
    let started = Instant::now();

    let Some(context) = crate::authenticate(auth, request.as_ref()) else {
        let elapsed_ms = elapsed_ms(started);
        tracing::info!(status = 401u64, latency_ms = elapsed_ms);
        return Private(empty_response(StatusCode::UNAUTHORIZED));
    };

    // Strip headers locally so credentials never cross the handler boundary.
    let body = Private(request.into_inner().into_body());

    match handler(context, body) {
        Ok(response_body) => {
            let elapsed_ms = elapsed_ms(started);
            tracing::info!(status = 200u64, latency_ms = elapsed_ms);
            Private(Response::new(response_body.into_inner()))
        }
        Err(_error) => {
            let elapsed_ms = elapsed_ms(started);
            tracing::error!(status = 502u64, latency_ms = elapsed_ms);
            Private(empty_response(StatusCode::BAD_GATEWAY))
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn empty_response(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
}
