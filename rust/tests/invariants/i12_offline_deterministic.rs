//! Invariant I-12: Offline deterministic PR tests with zero live network calls
//! and zero silent skips (I-13, Issue #77).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use http::{HeaderMap, Method, StatusCode};
use kairem_gateway::transport::{
    GuardedTransport, OutboundDialer, OutboundRequest, OutboundResponse, TransportError,
};
use kairem_ir::Route;
use kairem_security::audit::{
    AnchorSigningKey, AnchorVerifierRing, AuditEventInput, AuditHmacKey, AuditKeyring,
    GENESIS_PREV_MAC, verify_audit_snapshot,
};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::ssrf::{DnsResolver, SsrfError, SsrfPolicy, ValidatedTarget};
use kairem_security::vault::{ByokVault, KEK_LEN, KeyMetadata, MasterKek};
use kairem_security::{Uuid, Zeroizing};
use kairem_sse::FrameTap;
use kairem_storage::ledger::{
    InMemoryUsageLedger, LedgerWriteOutcome, UsageEntry, UsageLedgerStore,
};

struct StaticResolver(Vec<IpAddr>);

impl DnsResolver for StaticResolver {
    fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        Ok(self.0.clone())
    }
}

struct StaticDialer;

impl OutboundDialer for StaticDialer {
    fn send(
        &self,
        _target: &ValidatedTarget,
        _request: &OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        Ok(OutboundResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: b"offline-ok".to_vec(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DeterministicRunSnapshot {
    passthrough_bytes: Vec<u8>,
    sse_counts: Vec<usize>,
    auth_digest: [u8; 32],
    verified_tenant: Uuid,
    validated_target: ValidatedTarget,
    audit_entry_mac: [u8; 32],
    anchor_signature: [u8; 64],
    ledger_outcomes: (LedgerWriteOutcome, LedgerWriteOutcome),
}

fn execute_deterministic_pipeline() -> DeterministicRunSnapshot {
    let payload = br#"{"model":"gpt-5","temperature":1.00,"x_vendor":{"order":[3,1,2]}}"#;
    let route = Route {
        ingress: "openai",
        egress: "openai",
        profile_rewrite: false,
        content_middleware: false,
        stream_rewrite: false,
    };
    let passthrough_bytes = route.passthrough(payload).unwrap().to_vec();

    let sse_wire = b"event: delta\ndata: alpha\n\ndata: beta\r\n\r\ndata: gamma\r\r";
    let mut sse_counts = Vec::with_capacity(sse_wire.len());
    for split in 1..=sse_wire.len() {
        let mut tap = FrameTap::new();
        let total: usize = sse_wire.chunks(split).map(|c| tap.observe(c)).sum();
        sse_counts.push(total);
    }

    let pepper = Zeroizing::new([0x3Au8; 32]);
    let tenant = Uuid::from_u128(0x1010_2020);
    let principal = Uuid::from_u128(0x3030_4040);
    let credential = b"krm_deterministic_offline_token";
    let seeder = Authenticator::new(pepper.clone(), []).unwrap();
    let auth_digest = seeder.digest(credential);
    let active_key = ActiveKey::new(auth_digest, tenant, principal).unwrap();
    let auth = Authenticator::new(pepper, [active_key]).unwrap();
    let ctx = auth.verify(credential).unwrap();

    let resolver = StaticResolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let validated_target = SsrfPolicy::strict()
        .validate_url("https://deterministic.example.test/v1/responses", &resolver)
        .unwrap();

    let hmac_key = AuditHmacKey::new(1, Zeroizing::new([0x5Cu8; 32])).unwrap();
    let keyring = AuditKeyring::new(hmac_key.clone());
    let event = AuditEventInput::new(
        keyring.pseudonymize_ref(b"tenant", tenant),
        keyring.pseudonymize_ref(b"principal", principal),
        "byok.create",
        Uuid::from_u128(0x7070),
        1_700_000_000_000,
    )
    .unwrap();
    let entry = keyring.seal_entry(1, GENESIS_PREV_MAC, event).unwrap();
    let signer =
        AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new([0x7Du8; 32]), &hmac_key)
            .unwrap();
    let anchor = signer
        .sign_head(1, entry.entry_mac(), 1_700_000_000_100)
        .unwrap();
    let verifier = AnchorVerifierRing::new(signer.verifying_key());
    let head = verify_audit_snapshot(
        &keyring,
        &verifier,
        std::slice::from_ref(&entry),
        std::slice::from_ref(&anchor),
    )
    .unwrap();
    assert_eq!(head, Some((1, entry.entry_mac())));

    let ledger = InMemoryUsageLedger::new();
    let usage = UsageEntry::new(
        tenant,
        Uuid::from_u128(0x9090),
        principal,
        "gpt-5",
        "openai",
        200,
        100,
        50,
        2_500,
    )
    .unwrap();
    let first = ledger.record_idempotent(&ctx, usage.clone()).unwrap();
    let second = ledger.record_idempotent(&ctx, usage).unwrap();

    DeterministicRunSnapshot {
        passthrough_bytes,
        sse_counts,
        auth_digest,
        verified_tenant: ctx.tenant(),
        validated_target,
        audit_entry_mac: entry.entry_mac(),
        anchor_signature: anchor.signature(),
        ledger_outcomes: (first, second),
    }
}

#[test]
fn core_components_produce_identical_deterministic_outputs_across_repeated_runs() {
    let first = execute_deterministic_pipeline();
    let second = execute_deterministic_pipeline();

    assert_eq!(first, second);
    assert!(first.sse_counts.iter().all(|&count| count == 3));
    assert_eq!(
        first.ledger_outcomes,
        (
            LedgerWriteOutcome::Inserted,
            LedgerWriteOutcome::DuplicateIgnored,
        )
    );
}

#[test]
fn invariant_test_files_contain_no_live_network_or_skip_directives() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("invariants");

    // Split needle parts so this verifier never false-matches its own source text.
    let forbidden: Vec<String> = [
        ("#[", "ignore"),
        ("TcpStream::", "connect"),
        ("UdpSocket::", "bind"),
        ("reqwest", "::"),
        ("hyper::", "Client"),
        ("api.openai", ".com"),
        ("api.anthropic", ".com"),
        ("generativelanguage.", "googleapis.com"),
        ("https://", "github.com"),
    ]
    .into_iter()
    .map(|(a, b)| format!("{a}{b}"))
    .collect();

    let required_s1_files = [
        "i01_zpr.rs",
        "i02_secret_redaction.rs",
        "i03_tenant_isolation.rs",
        "i04_ssrf_guard.rs",
        "i10_audit_chain.rs",
        "i12_offline_deterministic.rs",
    ];

    let mut discovered = BTreeSet::new();
    for entry in fs::read_dir(&dir).expect("tests/invariants directory must exist") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
            .to_owned();
        let contents = fs::read_to_string(&path).unwrap();

        for needle in &forbidden {
            assert!(
                !contents.contains(needle),
                "forbidden offline/skip pattern '{needle}' found in {file_name}"
            );
        }

        if required_s1_files.contains(&file_name.as_str()) {
            assert!(
                contents.contains("#[test]"),
                "active S1 invariant file {file_name} must declare at least one #[test]"
            );
        }
        discovered.insert(file_name);
    }

    for required in required_s1_files {
        assert!(
            discovered.contains(required),
            "missing required active S1 invariant test file: {required}"
        );
    }
}

#[test]
fn offline_guard_works_without_dns_or_environment_secrets() {
    // Explicit in-memory mocks and keys operate cleanly regardless of ambient env vars.
    let resolver = StaticResolver(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let transport = GuardedTransport::new(SsrfPolicy::strict(), resolver, StaticDialer);
    let request = OutboundRequest {
        method: Method::POST,
        headers: HeaderMap::new(),
        body: b"{}".to_vec(),
    };
    let response = transport
        .execute("https://offline.example.test/v1/chat", &request)
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, b"offline-ok");

    let master = MasterKek::new(1, Zeroizing::new([0x44u8; KEK_LEN])).unwrap();
    let vault = ByokVault::new(master);
    let tenant = Uuid::from_u128(0xAA01);
    let key_id = Uuid::from_u128(0xBB02);
    let meta = KeyMetadata::new(tenant, "openai", key_id, 1).unwrap();
    let sealed = vault.seal(&meta, b"sk-offline-test-secret").unwrap();
    let opened = vault.open(&meta, &sealed).unwrap();
    assert_eq!(opened.as_slice(), b"sk-offline-test-secret");

    let pepper = Zeroizing::new([0x66u8; 32]);
    let bootstrap = Authenticator::new(pepper.clone(), []).unwrap();
    let active = ActiveKey::new(bootstrap.digest(b"tok-offline"), tenant, key_id).unwrap();
    let auth = Authenticator::new(pepper, [active]).unwrap();
    assert_eq!(auth.verify(b"tok-offline").unwrap().tenant(), tenant);

    let hmac_key = AuditHmacKey::new(1, Zeroizing::new([0x77u8; 32])).unwrap();
    let keyring = AuditKeyring::new(hmac_key);
    let ev = AuditEventInput::new(
        keyring.pseudonymize_ref(b"tenant", tenant),
        keyring.pseudonymize_ref(b"principal", key_id),
        "offline.check",
        key_id,
        1_700_000_000_500,
    )
    .unwrap();
    let entry = keyring.seal_entry(1, GENESIS_PREV_MAC, ev).unwrap();
    assert_eq!(
        keyring.verify_chain(std::slice::from_ref(&entry)),
        Ok(Some((1, entry.entry_mac())))
    );
}
