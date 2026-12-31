//! Invariant I-03: Strict tenant isolation and verified credential derivation.

use kairem_security::auth::{ActiveKey, AuthError, Authenticator, TenantContext};
use kairem_security::{Uuid, Zeroizing};
use std::collections::HashMap;

fn test_pepper() -> Zeroizing<[u8; 32]> {
    let mut bytes = [0u8; 32];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        *slot = 0xA0_u8.wrapping_add(idx as u8);
    }
    Zeroizing::new(bytes)
}

fn make_uuid(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

/// Minimal tenant-scoped store enforcing that every read/write binds exclusively
/// to the verified [`TenantContext::tenant`] identity.
struct TenantScopedStore {
    records: HashMap<(Uuid, String), String>,
}

impl TenantScopedStore {
    fn new() -> Self {
        Self {
            records: HashMap::new(),
        }
    }

    fn write(&mut self, ctx: &TenantContext, key: &str, value: &str) {
        self.records
            .insert((ctx.tenant(), key.to_owned()), value.to_owned());
    }

    fn read(&self, ctx: &TenantContext, key: &str) -> Option<&str> {
        self.records
            .get(&(ctx.tenant(), key.to_owned()))
            .map(String::as_str)
    }

    fn update_existing(&mut self, ctx: &TenantContext, key: &str, value: &str) -> bool {
        if let Some(slot) = self.records.get_mut(&(ctx.tenant(), key.to_owned())) {
            *slot = value.to_owned();
            true
        } else {
            false
        }
    }
}

#[test]
fn active_credentials_establish_exact_tenant_and_principal() {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    let tenant_a = make_uuid(0x0101);
    let principal_a = make_uuid(0x0102);
    let tenant_b = make_uuid(0x0201);
    let principal_b = make_uuid(0x0202);

    let key_a = ActiveKey::new(seeder.digest(b"cred-tenant-a"), tenant_a, principal_a).unwrap();
    let key_b = ActiveKey::new(seeder.digest(b"cred-tenant-b"), tenant_b, principal_b).unwrap();
    let auth = Authenticator::new(test_pepper(), [key_a, key_b]).unwrap();

    let ctx_a = auth.verify(b"cred-tenant-a").expect("tenant A must verify");
    assert_eq!(ctx_a.tenant(), tenant_a);
    assert_eq!(ctx_a.principal(), principal_a);

    let ctx_b = auth.verify(b"cred-tenant-b").expect("tenant B must verify");
    assert_eq!(ctx_b.tenant(), tenant_b);
    assert_eq!(ctx_b.principal(), principal_b);
    assert_ne!(ctx_a, ctx_b);
}

#[test]
fn empty_unknown_tampered_and_revoked_credentials_are_rejected() {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    let tenant_a = make_uuid(1);
    let principal_a = make_uuid(2);
    let tenant_b = make_uuid(3);
    let principal_b = make_uuid(4);

    let cred_a = b"krm_live_tenant_a_secret_key";
    let cred_b = b"krm_live_tenant_b_secret_key";

    let key_a = ActiveKey::new(seeder.digest(cred_a), tenant_a, principal_a).unwrap();
    let key_b = ActiveKey::new(seeder.digest(cred_b), tenant_b, principal_b).unwrap();
    let auth = Authenticator::new(test_pepper(), [key_a, key_b]).unwrap();

    assert_eq!(auth.verify(b""), None);
    assert_eq!(auth.verify(b"krm_live_unknown_credential"), None);

    for bit in 0..8 {
        let mut tampered = cred_a.to_vec();
        tampered[bit] ^= 1 << bit;
        assert_eq!(auth.verify(&tampered), None);
    }

    // Revoking tenant A replaces the active snapshot without key_a.
    let rotated = Authenticator::new(test_pepper(), [key_b]).unwrap();
    assert_eq!(rotated.verify(cred_a), None);
    let ctx_b = rotated
        .verify(cred_b)
        .expect("unrevoked key must still verify");
    assert_eq!(ctx_b.tenant(), tenant_b);
    assert_eq!(ctx_b.principal(), principal_b);

    // An authenticator initialized with a different pepper must reject key_a's credential.
    let mut other_pepper = *test_pepper();
    other_pepper[0] ^= 0xFF;
    let wrong_pepper_auth = Authenticator::new(Zeroizing::new(other_pepper), [key_a]).unwrap();
    assert_eq!(wrong_pepper_auth.verify(cred_a), None);
}

#[test]
fn rejects_invalid_authenticator_and_active_key_inputs() {
    let valid_digest = [0x3Cu8; 32];
    let tenant = make_uuid(11);
    let principal = make_uuid(22);

    assert!(matches!(
        Authenticator::new(Zeroizing::new([0u8; 32]), []),
        Err(AuthError::InvalidPepper)
    ));
    assert_eq!(
        ActiveKey::new([0u8; 32], tenant, principal),
        Err(AuthError::InvalidKeyDigest)
    );
    assert_eq!(
        ActiveKey::new(valid_digest, Uuid::nil(), principal),
        Err(AuthError::NilTenant)
    );
    assert_eq!(
        ActiveKey::new(valid_digest, tenant, Uuid::nil()),
        Err(AuthError::NilPrincipal)
    );

    let first = ActiveKey::new(valid_digest, tenant, principal).unwrap();
    let duplicate = ActiveKey::new(valid_digest, make_uuid(33), make_uuid(44)).unwrap();
    assert!(matches!(
        Authenticator::new(test_pepper(), [first, duplicate]),
        Err(AuthError::DuplicateKeyDigest)
    ));
}

#[test]
fn debug_output_never_leaks_pepper_or_digest_bytes() {
    let raw_pepper = [0xC9u8; 32];
    let raw_digest = [0xF5u8; 32];
    let tenant = make_uuid(0x1234);
    let principal = make_uuid(0x5678);

    let key = ActiveKey::new(raw_digest, tenant, principal).unwrap();
    let key_debug = format!("{key:?}");
    assert!(key_debug.contains("[REDACTED]"));
    assert!(key_debug.contains(&tenant.to_string()));
    assert!(key_debug.contains(&principal.to_string()));
    for forbidden in ["245", "f5", "F5"] {
        assert!(!key_debug.contains(forbidden));
    }

    let auth = Authenticator::new(Zeroizing::new(raw_pepper), [key]).unwrap();
    let auth_debug = format!("{auth:?}");
    assert!(auth_debug.contains("active_keys: 1"));
    for forbidden in ["201", "c9", "C9", "245", "f5", "F5"] {
        assert!(!auth_debug.contains(forbidden));
    }
}

#[test]
fn verified_tenant_context_prevents_cross_tenant_read_and_write() {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    let tenant_a = make_uuid(0xAA01);
    let principal_a = make_uuid(0xAA02);
    let tenant_b = make_uuid(0xBB01);
    let principal_b = make_uuid(0xBB02);

    let key_a = ActiveKey::new(seeder.digest(b"token-a"), tenant_a, principal_a).unwrap();
    let key_b = ActiveKey::new(seeder.digest(b"token-b"), tenant_b, principal_b).unwrap();
    let auth = Authenticator::new(test_pepper(), [key_a, key_b]).unwrap();

    let ctx_a = auth.verify(b"token-a").unwrap();
    let ctx_b = auth.verify(b"token-b").unwrap();

    let mut store = TenantScopedStore::new();
    store.write(&ctx_a, "byok:openai", "tenant-a-ciphertext");
    store.write(&ctx_b, "byok:openai", "tenant-b-ciphertext");
    store.write(&ctx_b, "policy:private", "tenant-b-only");

    assert_eq!(
        store.read(&ctx_a, "byok:openai"),
        Some("tenant-a-ciphertext")
    );
    assert_eq!(
        store.read(&ctx_b, "byok:openai"),
        Some("tenant-b-ciphertext")
    );
    assert_eq!(store.read(&ctx_a, "policy:private"), None);

    // Tenant A cannot mutate tenant B's private record or overwrite tenant B's key.
    assert!(!store.update_existing(&ctx_a, "policy:private", "tampered"));
    assert!(store.update_existing(&ctx_a, "byok:openai", "tenant-a-updated"));
    assert_eq!(store.read(&ctx_a, "byok:openai"), Some("tenant-a-updated"));
    assert_eq!(
        store.read(&ctx_b, "byok:openai"),
        Some("tenant-b-ciphertext")
    );
    assert_eq!(store.read(&ctx_b, "policy:private"), Some("tenant-b-only"));
}
