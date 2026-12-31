//! Integration tests for the `kairem-gateway` authentication boundary (ADR-005, I-02, I-03).

use http::Request;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use kairem_gateway::authenticate;
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};

const KEY_T1: &str = "krm_live_tenant1_secret_token";
const KEY_T2: &str = "krm_live_tenant2_secret_token";

fn test_pepper() -> Zeroizing<[u8; 32]> {
    let mut bytes = [0u8; 32];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        *slot = 0x51_u8.wrapping_add(idx as u8);
    }
    Zeroizing::new(bytes)
}

fn uuid(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

fn fixture_authenticator() -> (Authenticator, ActiveKey, ActiveKey) {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    let key_1 = ActiveKey::new(seeder.digest(KEY_T1.as_bytes()), uuid(1), uuid(101)).unwrap();
    let key_2 = ActiveKey::new(seeder.digest(KEY_T2.as_bytes()), uuid(2), uuid(202)).unwrap();
    let auth = Authenticator::new(test_pepper(), [key_1, key_2]).unwrap();
    (auth, key_1, key_2)
}

#[test]
fn valid_authorization_bearer_schemes_authenticate() {
    let (auth, _, _) = fixture_authenticator();

    for scheme in ["Bearer", "bearer", "BeArEr", "BEARER"] {
        let req = Request::builder()
            .uri("/v1/chat/completions")
            .header(AUTHORIZATION, format!("{scheme} {KEY_T1}"))
            .body(())
            .unwrap();
        let ctx = authenticate(&auth, &req).expect("valid bearer token must authenticate");
        assert_eq!(ctx.tenant(), uuid(1));
        assert_eq!(ctx.principal(), uuid(101));
    }
}

#[test]
fn valid_x_api_key_and_x_goog_api_key_authenticate() {
    let (auth, _, _) = fixture_authenticator();

    for (header_name, key, expected_tenant, expected_principal) in [
        ("x-api-key", KEY_T1, uuid(1), uuid(101)),
        ("X-API-Key", KEY_T2, uuid(2), uuid(202)),
        ("x-goog-api-key", KEY_T1, uuid(1), uuid(101)),
        ("X-Goog-Api-Key", KEY_T2, uuid(2), uuid(202)),
    ] {
        let req = Request::builder()
            .uri("/v1/messages")
            .header(header_name, key)
            .body(())
            .unwrap();
        let ctx = authenticate(&auth, &req).expect("valid API key header must authenticate");
        assert_eq!(ctx.tenant(), expected_tenant);
        assert_eq!(ctx.principal(), expected_principal);
    }
}

#[test]
fn unauthenticated_and_spoofed_tenant_inputs_fail_closed() {
    let (auth, _, _) = fixture_authenticator();

    let unauth_spoofed = Request::builder()
        .uri("/v1/chat/completions?tenant_id=2")
        .header("x-tenant-id", uuid(2).to_string())
        .body(r#"{"tenant_id": 2}"#)
        .unwrap();
    assert_eq!(authenticate(&auth, &unauth_spoofed), None);

    let unknown_key = Request::builder()
        .uri("/v1/chat/completions?tenant_id=2")
        .header("x-tenant-id", uuid(2).to_string())
        .header(AUTHORIZATION, "Bearer krm_live_unknown_key")
        .body(r#"{"tenant_id": 2}"#)
        .unwrap();
    assert_eq!(authenticate(&auth, &unknown_key), None);
}

#[test]
fn spoofed_header_query_and_body_cannot_override_verified_tenant() {
    let (auth, _, _) = fixture_authenticator();

    let cases = [
        ("authorization", format!("Bearer {KEY_T1}")),
        ("x-api-key", KEY_T1.to_owned()),
        ("x-goog-api-key", KEY_T1.to_owned()),
    ];

    for (header_name, header_value) in cases {
        let req = Request::builder()
            .uri(format!("/v1/chat/completions?tenant_id={}", uuid(2)))
            .header("x-tenant-id", uuid(2).to_string())
            .header(header_name, header_value)
            .body(r#"{"tenant_id": 2}"#)
            .unwrap();

        let ctx = authenticate(&auth, &req).expect("authenticated request must resolve tenant 1");
        assert_eq!(ctx.tenant(), uuid(1));
        assert_eq!(ctx.principal(), uuid(101));
    }
}

#[test]
fn ambiguous_cross_header_and_duplicate_credentials_are_rejected() {
    let (auth, _, _) = fixture_authenticator();
    let x_api_key = HeaderName::from_static("x-api-key");
    let x_goog_api_key = HeaderName::from_static("x-goog-api-key");

    let bearer_t1 = HeaderValue::from_str(&format!("Bearer {KEY_T1}")).unwrap();
    let bearer_t2 = HeaderValue::from_str(&format!("Bearer {KEY_T2}")).unwrap();
    let raw_t1 = HeaderValue::from_static(KEY_T1);
    let raw_t2 = HeaderValue::from_static(KEY_T2);
    let invalid_basic = HeaderValue::from_static("Basic dXNlcjpwYXNz");
    let empty = HeaderValue::from_static("");

    let ambiguous_cases: Vec<Vec<(HeaderName, HeaderValue)>> = vec![
        // Cross-header combinations with the SAME valid key
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_api_key.clone(), raw_t1.clone()),
        ],
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_goog_api_key.clone(), raw_t1.clone()),
        ],
        vec![
            (x_api_key.clone(), raw_t1.clone()),
            (x_goog_api_key.clone(), raw_t1.clone()),
        ],
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_api_key.clone(), raw_t1.clone()),
            (x_goog_api_key.clone(), raw_t1.clone()),
        ],
        // Cross-header combinations with DIFFERENT valid keys
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_api_key.clone(), raw_t2.clone()),
        ],
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_goog_api_key.clone(), raw_t2.clone()),
        ],
        vec![
            (x_api_key.clone(), raw_t1.clone()),
            (x_goog_api_key.clone(), raw_t2.clone()),
        ],
        // Duplicate instances of the same header (same valid key)
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (AUTHORIZATION, bearer_t1.clone()),
        ],
        vec![
            (x_api_key.clone(), raw_t1.clone()),
            (x_api_key.clone(), raw_t1.clone()),
        ],
        vec![
            (x_goog_api_key.clone(), raw_t1.clone()),
            (x_goog_api_key.clone(), raw_t1.clone()),
        ],
        // Duplicate instances of the same header (different valid keys)
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (AUTHORIZATION, bearer_t2.clone()),
        ],
        vec![
            (x_api_key.clone(), raw_t1.clone()),
            (x_api_key.clone(), raw_t2.clone()),
        ],
        vec![
            (x_goog_api_key.clone(), raw_t1.clone()),
            (x_goog_api_key.clone(), raw_t2.clone()),
        ],
        // Valid credential combined with an invalid or empty credential header
        vec![
            (AUTHORIZATION, invalid_basic),
            (x_api_key.clone(), raw_t1.clone()),
        ],
        vec![
            (AUTHORIZATION, bearer_t1.clone()),
            (x_api_key.clone(), empty.clone()),
        ],
        vec![(x_api_key.clone(), empty), (x_api_key, raw_t1)],
    ];

    for headers in ambiguous_cases {
        let mut req = Request::new(());
        for (name, value) in headers {
            req.headers_mut().append(name, value);
        }
        assert_eq!(
            authenticate(&auth, &req),
            None,
            "ambiguous request headers must fail closed: {:?}",
            req.headers()
        );
    }
}

#[test]
fn invalid_schemes_whitespace_and_non_utf8_headers_are_rejected() {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    // Register tokens containing whitespace and valid key to prove the gateway
    // parser itself rejects malformed header values before calling `auth.verify`.
    let keys = [
        ActiveKey::new(seeder.digest(KEY_T1.as_bytes()), uuid(1), uuid(101)).unwrap(),
        ActiveKey::new(seeder.digest(b"a b"), uuid(3), uuid(303)).unwrap(),
        ActiveKey::new(seeder.digest(b" leading"), uuid(4), uuid(404)).unwrap(),
        ActiveKey::new(seeder.digest(b"trailing "), uuid(5), uuid(505)).unwrap(),
        ActiveKey::new(seeder.digest(b"tab\ttoken"), uuid(6), uuid(606)).unwrap(),
        ActiveKey::new(seeder.digest(b"\xff\xfe"), uuid(7), uuid(707)).unwrap(),
    ];
    let auth = Authenticator::new(test_pepper(), keys).unwrap();

    let invalid_auth_values: Vec<HeaderValue> = vec![
        HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        HeaderValue::from_str(&format!("Basic {KEY_T1}")).unwrap(),
        HeaderValue::from_static("Bearer"),
        HeaderValue::from_static("Bearer "),
        HeaderValue::from_static("Bearer a b"),
        HeaderValue::from_str(&format!("Bearer  {KEY_T1}")).unwrap(),
        HeaderValue::from_str(&format!(" Bearer {KEY_T1}")).unwrap(),
        HeaderValue::from_str(&format!("Bearer {KEY_T1} ")).unwrap(),
        HeaderValue::from_str(&format!("Bearer\t{KEY_T1}")).unwrap(),
        HeaderValue::from_static("Bearer tab\ttoken"),
        HeaderValue::from_static("Bearer  leading"),
        HeaderValue::from_static("Bearer trailing "),
        HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
        HeaderValue::from_bytes(b"\xff\xfe token").unwrap(),
    ];

    for value in invalid_auth_values {
        let mut req = Request::new(());
        req.headers_mut().insert(AUTHORIZATION, value.clone());
        assert_eq!(
            authenticate(&auth, &req),
            None,
            "invalid Authorization header must fail closed: {value:?}"
        );
    }

    let invalid_raw_values: Vec<HeaderValue> = vec![
        HeaderValue::from_static(""),
        HeaderValue::from_static(" "),
        HeaderValue::from_static("a b"),
        HeaderValue::from_static(" leading"),
        HeaderValue::from_static("trailing "),
        HeaderValue::from_str(&format!(" {KEY_T1}")).unwrap(),
        HeaderValue::from_str(&format!("{KEY_T1} ")).unwrap(),
        HeaderValue::from_static("tab\ttoken"),
        HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
    ];

    for header_name in [
        HeaderName::from_static("x-api-key"),
        HeaderName::from_static("x-goog-api-key"),
    ] {
        for value in &invalid_raw_values {
            let mut req = Request::new(());
            req.headers_mut().insert(header_name.clone(), value.clone());
            assert_eq!(
                authenticate(&auth, &req),
                None,
                "invalid {header_name} header must fail closed: {value:?}"
            );
        }
    }
}

#[test]
fn revoked_key_fails_closed_after_authenticator_snapshot_swap() {
    let (auth_v1, _, key_2) = fixture_authenticator();

    for (header_name, value) in [
        ("authorization", format!("Bearer {KEY_T1}")),
        ("x-api-key", KEY_T1.to_owned()),
        ("x-goog-api-key", KEY_T1.to_owned()),
    ] {
        let req = Request::builder()
            .header(header_name, value)
            .body(())
            .unwrap();
        let ctx = authenticate(&auth_v1, &req).expect("key 1 active before revocation");
        assert_eq!(ctx.tenant(), uuid(1));
    }

    // Swap authenticator snapshot with key 1 removed.
    let auth_v2 = Authenticator::new(test_pepper(), [key_2]).unwrap();

    for (header_name, value) in [
        ("authorization", format!("Bearer {KEY_T1}")),
        ("x-api-key", KEY_T1.to_owned()),
        ("x-goog-api-key", KEY_T1.to_owned()),
    ] {
        let req = Request::builder()
            .header(header_name, value)
            .body(())
            .unwrap();
        assert_eq!(
            authenticate(&auth_v2, &req),
            None,
            "revoked key 1 must fail closed via {header_name}"
        );
    }

    let req_t2 = Request::builder()
        .header("x-goog-api-key", KEY_T2)
        .body(())
        .unwrap();
    let ctx_t2 = authenticate(&auth_v2, &req_t2).expect("unrevoked key 2 must still verify");
    assert_eq!(ctx_t2.tenant(), uuid(2));
    assert_eq!(ctx_t2.principal(), uuid(202));
}
