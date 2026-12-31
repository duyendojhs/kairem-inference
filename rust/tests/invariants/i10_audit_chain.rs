//! Invariant I-10: Idempotent usage ledger, append-only keyed HMAC-SHA256 audit chain,
//! separated Ed25519 signed head anchors, offline verification, and GDPR erasure continuity (ADR-009).

use std::collections::HashMap;
use std::sync::Barrier;

use kairem_security::audit::{
    AnchorSigningKey, AnchorVerifierRing, AuditError, AuditEventInput, AuditHmacKey, AuditKeyring,
    GENESIS_PREV_MAC, verify_audit_snapshot,
};
use kairem_security::auth::{ActiveKey, Authenticator, TenantContext};
use kairem_security::privacy::LeakDetector;
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::audit::{
    AnchorStore, AuditChainStore, InMemoryAnchorStore, InMemoryAuditChain, emit_and_store_anchor,
};
use kairem_storage::ledger::{
    InMemoryUsageLedger, LedgerError, LedgerWriteOutcome, UsageEntry, UsageLedgerStore,
};

fn verified_context(tenant: u128, principal: u128) -> TenantContext {
    let pepper = Zeroizing::new([0x51u8; 32]);
    let bootstrap = Authenticator::new(pepper.clone(), []).unwrap();
    let token = format!("krm_i10_{tenant}_{principal}");
    let key = ActiveKey::new(
        bootstrap.digest(token.as_bytes()),
        Uuid::from_u128(tenant),
        Uuid::from_u128(principal),
    )
    .unwrap();
    let auth = Authenticator::new(pepper, [key]).unwrap();
    auth.verify(token.as_bytes()).unwrap()
}

fn hmac_key(version: u32, byte: u8) -> AuditHmacKey {
    AuditHmacKey::new(version, Zeroizing::new([byte; 32])).unwrap()
}

#[test]
fn idempotent_usage_ledger_deduplicates_retries_and_rolls_back_atomically() {
    const WORKERS: usize = 12;
    let ledger = InMemoryUsageLedger::new();
    let ctx_a = verified_context(0xA001, 0xA002);
    let req_id = Uuid::from_u128(0x1001);

    let first = UsageEntry::new(
        ctx_a.tenant(),
        req_id,
        ctx_a.principal(),
        "gpt-5",
        "openai",
        200,
        120,
        60,
        4_500,
    )
    .unwrap();

    // Concurrent retries with the same request_id commit exactly once.
    let barrier = Barrier::new(WORKERS);
    let outcomes: Vec<LedgerWriteOutcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..WORKERS)
            .map(|idx| {
                let ledger = ledger.clone();
                let barrier = &barrier;
                let entry = if idx == 0 {
                    first.clone()
                } else {
                    UsageEntry::new(
                        ctx_a.tenant(),
                        req_id,
                        ctx_a.principal(),
                        "gpt-5",
                        "openai",
                        200,
                        120,
                        60,
                        4_500,
                    )
                    .unwrap()
                };
                scope.spawn(move || {
                    barrier.wait();
                    ledger.record_idempotent(&ctx_a, entry).unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(
        outcomes
            .iter()
            .filter(|&&o| o == LedgerWriteOutcome::Inserted)
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|&&o| o == LedgerWriteOutcome::DuplicateIgnored)
            .count(),
        WORKERS - 1
    );
    assert_eq!(ledger.total_len(), 1);

    // Retry with altered cost is ignored and preserves original billable record.
    let tampered_retry = UsageEntry::new(
        ctx_a.tenant(),
        req_id,
        ctx_a.principal(),
        "gpt-5",
        "openai",
        200,
        999,
        999,
        999_999,
    )
    .unwrap();
    assert_eq!(
        ledger.record_idempotent(&ctx_a, tampered_retry),
        Ok(LedgerWriteOutcome::DuplicateIgnored)
    );
    assert_eq!(ledger.get_by_request_id(&ctx_a, req_id), Some(first));

    // Simulated commit abort rolls back batch atomically without touching existing rows.
    ledger.fail_next_commit();
    let batch = vec![
        UsageEntry::new(
            ctx_a.tenant(),
            Uuid::from_u128(0x1002),
            ctx_a.principal(),
            "gpt-5",
            "openai",
            200,
            10,
            20,
            300,
        )
        .unwrap(),
        UsageEntry::new(
            ctx_a.tenant(),
            Uuid::from_u128(0x1003),
            ctx_a.principal(),
            "gpt-5",
            "openai",
            200,
            30,
            40,
            700,
        )
        .unwrap(),
    ];
    assert_eq!(
        ledger.record_batch_atomic(&ctx_a, batch.clone()),
        Err(LedgerError::TransactionAborted)
    );
    assert_eq!(ledger.total_len(), 1);

    assert_eq!(
        ledger.record_batch_atomic(&ctx_a, batch),
        Ok(vec![
            LedgerWriteOutcome::Inserted,
            LedgerWriteOutcome::Inserted,
        ])
    );
    assert_eq!(ledger.total_len(), 3);
}

#[test]
fn audit_chain_enforces_separated_anchor_signing_key_and_independent_anchor_store() {
    let ctx_a = verified_context(0xA101, 0xA102);
    let shared_secret = [0x33u8; 32];
    let audit_hmac = AuditHmacKey::new(1, Zeroizing::new(shared_secret)).unwrap();

    // ADR-009: reusing the audit HMAC key material as anchor signing key is forbidden.
    assert_eq!(
        AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new(shared_secret), &audit_hmac)
            .unwrap_err(),
        AuditError::AnchorKeyReuseForbidden
    );

    let anchor_signer =
        AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new([0x77u8; 32]), &audit_hmac)
            .unwrap();
    let hmac_ring = AuditKeyring::new(audit_hmac);
    let verifier_ring = AnchorVerifierRing::new(anchor_signer.verifying_key());

    let chain = InMemoryAuditChain::new(hmac_ring.clone());
    let anchor_store = InMemoryAnchorStore::new();

    let e1 = chain
        .append(&ctx_a, "byok.create", Uuid::from_u128(1), 1000)
        .unwrap();
    let e2 = chain
        .append(&ctx_a, "policy.update", Uuid::from_u128(2), 2000)
        .unwrap();
    let anchor = emit_and_store_anchor(&chain, &anchor_store, &anchor_signer, 2500)
        .unwrap()
        .expect("non-empty chain must emit anchor");

    assert_eq!(anchor.seq_no(), 2);
    assert_eq!(anchor.head_mac(), e2.entry_mac());
    assert_eq!(anchor_store.list_anchors().len(), 1);
    assert_eq!(e1.seq_no(), 1);
    assert_eq!(
        verify_audit_snapshot(
            &hmac_ring,
            &verifier_ring,
            &chain.read_only_snapshot(),
            &anchor_store.list_anchors(),
        ),
        Ok(Some((2, e2.entry_mac())))
    );
}

#[test]
fn offline_snapshot_verification_passes_historical_snapshots_and_detects_truncation_rewrite_and_tamper()
 {
    let ctx_a = verified_context(0xB101, 0xB102);
    let ctx_b = verified_context(0xB201, 0xB202);
    let hmac_k1 = hmac_key(1, 0x24);
    let hmac_ring = AuditKeyring::new(hmac_k1.clone());
    let signer =
        AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new([0x88u8; 32]), &hmac_k1)
            .unwrap();
    let verifier_ring = AnchorVerifierRing::new(signer.verifying_key());

    let chain = InMemoryAuditChain::new(hmac_ring.clone());
    let anchor_store = InMemoryAnchorStore::new();

    // Append entries 1..=2 and emit Anchor A1 at seq_no = 2.
    chain
        .append(&ctx_a, "byok.create", Uuid::from_u128(1), 1000)
        .unwrap();
    chain
        .append(&ctx_b, "byok.create", Uuid::from_u128(2), 2000)
        .unwrap();
    let a1 = emit_and_store_anchor(&chain, &anchor_store, &signer, 2100)
        .unwrap()
        .unwrap();

    // Append entries 3..=5 and emit Anchor A2 at seq_no = 5.
    chain
        .append(&ctx_a, "policy.update", Uuid::from_u128(3), 3000)
        .unwrap();
    chain
        .append(&ctx_b, "byok.revoke", Uuid::from_u128(2), 4000)
        .unwrap();
    chain
        .append(&ctx_a, "byok.revoke", Uuid::from_u128(1), 5000)
        .unwrap();
    let a2 = emit_and_store_anchor(&chain, &anchor_store, &signer, 5100)
        .unwrap()
        .unwrap();

    let entries = chain.read_only_snapshot();
    let anchors = anchor_store.list_anchors();
    assert_eq!(entries.len(), 5);
    assert_eq!(anchors, vec![a1.clone(), a2.clone()]);

    // Both full snapshot and historical snapshot (entries[..2], [A1]) verify cleanly.
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries, &anchors),
        Ok(Some((5, entries[4].entry_mac())))
    );
    assert_eq!(
        verify_audit_snapshot(
            &hmac_ring,
            &verifier_ring,
            &entries[..2],
            std::slice::from_ref(&a1),
        ),
        Ok(Some((2, entries[1].entry_mac())))
    );

    // 1. Truncation attack: attacker drops entry #5 (or wipes table) while A2 exists.
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries[..4], &anchors),
        Err(AuditError::AnchorOutOfBounds {
            anchor_seq: 5,
            chain_len: 4,
        })
    );
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &[], &anchors),
        Err(AuditError::AnchorOutOfBounds {
            anchor_seq: 2,
            chain_len: 0,
        })
    );

    // 2. Full-table rewrite/fork attack: attacker steals AuditHmacKey, alters entry #2,
    //    and recomputes mathematically valid HMACs for entries 2..=5. Independent anchors catch it!
    let mut forged = Vec::with_capacity(5);
    forged.push(entries[0].clone());
    let mut prev = forged[0].entry_mac();
    for (offset, orig) in entries[1..].iter().enumerate() {
        let kind = if offset == 0 {
            "byok.forged"
        } else {
            orig.event_kind()
        };
        let input = AuditEventInput::new(
            orig.tenant_ref(),
            orig.principal_ref(),
            kind,
            orig.target_id(),
            orig.occurred_at_ms(),
        )
        .unwrap();
        let resealed = hmac_ring.seal_entry(orig.seq_no(), prev, input).unwrap();
        prev = resealed.entry_mac();
        forged.push(resealed);
    }
    // Without anchors, the forged chain would pass HMAC verification alone:
    assert_eq!(
        hmac_ring.verify_chain(&forged),
        Ok(Some((5, forged[4].entry_mac())))
    );
    // With independent signed head anchors, the rewrite is caught immediately at seq_no = 2:
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &forged, &anchors),
        Err(AuditError::AnchorHeadMismatch { seq_no: 2 })
    );

    // 3. Single-bit tamper of anchor signature, head_mac, seq_no, timestamp_ms, or wrong pubkey.
    let mut bad_sig = a1.clone();
    bad_sig.signature[63] ^= 0x80;
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries, &[bad_sig]),
        Err(AuditError::AnchorSignatureInvalid)
    );

    let mut bad_mac = a1.clone();
    bad_mac.head_mac[0] ^= 0x01;
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries, &[bad_mac]),
        Err(AuditError::AnchorSignatureInvalid)
    );

    let mut bad_seq = a1.clone();
    bad_seq.seq_no = 3;
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries, &[bad_seq]),
        Err(AuditError::AnchorSignatureInvalid)
    );

    let mut bad_ts = a1.clone();
    bad_ts.timestamp_ms += 1;
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &entries, &[bad_ts]),
        Err(AuditError::AnchorSignatureInvalid)
    );

    let wrong_signer = AnchorSigningKey::from_seed(1, Zeroizing::new([0xC1u8; 32])).unwrap();
    let wrong_ring = AnchorVerifierRing::new(wrong_signer.verifying_key());
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &wrong_ring, &entries, std::slice::from_ref(&a1)),
        Err(AuditError::AnchorSignatureInvalid)
    );

    let other_version_signer =
        AnchorSigningKey::from_seed(2, Zeroizing::new([0xC2u8; 32])).unwrap();
    let unknown_ver_ring = AnchorVerifierRing::new(other_version_signer.verifying_key());
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &unknown_ver_ring, &entries, &[a1]),
        Err(AuditError::UnknownAnchorKeyVersion(1))
    );
}

#[test]
fn gdpr_tenant_erasure_preserves_chain_and_anchor_verification_with_zero_pii_leak() {
    let ctx_a = verified_context(0xCAFE_1111_2222_3333, 0xCAFE_4444_5555_6666);
    let ctx_b = verified_context(0xD00D_1111_2222_3333, 0xD00D_4444_5555_6666);

    let hmac_k1 = hmac_key(1, 0x4E);
    let hmac_ring = AuditKeyring::new(hmac_k1.clone());
    let signer =
        AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new([0x9Du8; 32]), &hmac_k1)
            .unwrap();
    let verifier_ring = AnchorVerifierRing::new(signer.verifying_key());

    // Separate tenant PII registry (erased upon GDPR deletion request).
    let mut tenant_pii: HashMap<Uuid, (&str, &str)> = HashMap::new();
    let tenant_a_email = "alice.gdpr.erasure@example-corp.test";
    let tenant_a_name = "Alice-GDPR-Canary-Org";
    tenant_pii.insert(ctx_a.tenant(), (tenant_a_name, tenant_a_email));
    tenant_pii.insert(ctx_b.tenant(), ("Bob-Org", "bob@example.test"));

    let chain = InMemoryAuditChain::new(hmac_ring.clone());
    let anchor_store = InMemoryAnchorStore::new();

    let e1 = chain
        .append(&ctx_a, "byok.create", Uuid::from_u128(0x7001), 1000)
        .unwrap();
    let e2 = chain
        .append(&ctx_b, "byok.create", Uuid::from_u128(0x7002), 2000)
        .unwrap();
    let e3 = chain
        .append(&ctx_a, "tenant.gdpr.erased", Uuid::from_u128(0x7003), 3000)
        .unwrap();
    assert_eq!(e1.prev_mac(), GENESIS_PREV_MAC);
    assert_eq!(e2.prev_mac(), e1.entry_mac());
    assert_eq!(e3.prev_mac(), e2.entry_mac());

    let anchor = emit_and_store_anchor(&chain, &anchor_store, &signer, 3100)
        .unwrap()
        .unwrap();

    // Erase tenant A's PII completely from the tenant registry while keeping pseudonymized audit rows.
    tenant_pii.remove(&ctx_a.tenant());
    assert!(!tenant_pii.contains_key(&ctx_a.tenant()));

    let snapshot = chain.read_only_snapshot();
    let anchors = anchor_store.list_anchors();
    assert_eq!(
        verify_audit_snapshot(&hmac_ring, &verifier_ring, &snapshot, &anchors),
        Ok(Some((3, e3.entry_mac())))
    );

    // Offline audit snapshot & anchors contain ZERO raw tenant A UUID, principal UUID, email, or name.
    let tenant_a_uuid_str = ctx_a.tenant().to_string();
    let principal_a_uuid_str = ctx_a.principal().to_string();
    let detector = LeakDetector::new([
        tenant_a_uuid_str.as_str(),
        principal_a_uuid_str.as_str(),
        tenant_a_email,
        tenant_a_name,
    ])
    .unwrap();

    let serialized_snapshot = format!("{snapshot:?}\n{anchors:?}\n{anchor:?}");
    assert_eq!(
        detector.scan_text("audit_snapshot", &serialized_snapshot),
        Ok(())
    );
    assert_eq!(
        detector.scan_bytes("audit_snapshot_bytes", serialized_snapshot.as_bytes()),
        Ok(())
    );
}
