//! Tenant-scoped BYOK credential storage and vault integration (ADR-005, I-02, I-03).

use kairem_security::auth::TenantContext;
use kairem_security::vault::{ByokVault, KeyMetadata, SealedByokRecord, VaultError};
use kairem_security::{Uuid, Zeroizing};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

/// Errors returned by BYOK key lifecycle and storage operations.
///
/// Intentionally omits plaintext key material and ciphertext bytes (`I-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByokServiceError {
    Vault(VaultError),
    UpstreamValidationFailed,
    DuplicateKey,
    NotFound,
    Revoked,
    TenantMismatch,
    StorageWriteFailed,
}

impl From<VaultError> for ByokServiceError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl fmt::Display for ByokServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(error) => write!(f, "BYOK vault error: {error}"),
            Self::UpstreamValidationFailed => {
                f.write_str("upstream provider rejected BYOK credential")
            }
            Self::DuplicateKey => f.write_str("BYOK key ID already exists for tenant"),
            Self::NotFound => f.write_str("BYOK key not found for tenant"),
            Self::Revoked => f.write_str("BYOK key has been revoked"),
            Self::TenantMismatch => f.write_str("stored BYOK row tenant mismatch"),
            Self::StorageWriteFailed => f.write_str("failed to persist BYOK ciphertext row"),
        }
    }
}

impl std::error::Error for ByokServiceError {}

/// Persisted ciphertext row matching `kairem.byok_keys` 1:1.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredByokRow {
    pub tenant_id: Uuid,
    pub key_id: Uuid,
    pub provider_id: String,
    pub sealed: SealedByokRecord,
    pub revoked: bool,
}

impl fmt::Debug for StoredByokRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredByokRow")
            .field("tenant_id", &self.tenant_id)
            .field("key_id", &self.key_id)
            .field("provider_id", &self.provider_id)
            .field("kek_version", &self.sealed.kek_version)
            .field("salt_len", &self.sealed.salt.len())
            .field("nonce_len", &self.sealed.nonce.len())
            .field("ciphertext_len", &self.sealed.ciphertext.len())
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Ciphertext-only persistence boundary for tenant-scoped BYOK rows.
pub trait ByokStore {
    fn insert_ciphertext(&self, row: StoredByokRow) -> Result<(), ByokServiceError>;
    fn get_row(
        &self,
        tenant_id: Uuid,
        key_id: Uuid,
    ) -> Result<Option<StoredByokRow>, ByokServiceError>;
    fn list_active_for_provider(
        &self,
        tenant_id: Uuid,
        provider_id: &str,
    ) -> Result<Vec<StoredByokRow>, ByokServiceError>;
    fn revoke(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, ByokServiceError>;
}

#[derive(Default)]
struct InMemoryState {
    rows: BTreeMap<(Uuid, Uuid), StoredByokRow>,
    fail_next_write: bool,
}

/// Thread-safe in-memory [`ByokStore`] for deterministic offline verification.
#[derive(Default)]
pub struct InMemoryByokStore {
    state: Mutex<InMemoryState>,
}

impl InMemoryByokStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Arms a one-shot write failure on the next `insert_ciphertext` call.
    pub fn fail_next_write(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.fail_next_write = true;
    }

    /// Returns all persisted row fields as raw bytes for canary leak scanning.
    pub fn dump_raw_bytes(&self) -> Vec<u8> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut dump = Vec::new();
        for row in guard.rows.values() {
            dump.extend_from_slice(row.tenant_id.as_bytes());
            dump.extend_from_slice(row.key_id.as_bytes());
            dump.extend_from_slice(row.provider_id.as_bytes());
            dump.extend_from_slice(&row.sealed.kek_version.to_be_bytes());
            dump.extend_from_slice(&row.sealed.salt);
            dump.extend_from_slice(&row.sealed.nonce);
            dump.extend_from_slice(&row.sealed.ciphertext);
            dump.push(u8::from(row.revoked));
        }
        dump
    }
}

impl fmt::Debug for InMemoryByokStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .rows
            .len();
        f.debug_struct("InMemoryByokStore")
            .field("rows", &count)
            .finish()
    }
}

impl ByokStore for InMemoryByokStore {
    fn insert_ciphertext(&self, row: StoredByokRow) -> Result<(), ByokServiceError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.fail_next_write {
            guard.fail_next_write = false;
            return Err(ByokServiceError::StorageWriteFailed);
        }
        let key = (row.tenant_id, row.key_id);
        if guard.rows.contains_key(&key) {
            return Err(ByokServiceError::DuplicateKey);
        }
        guard.rows.insert(key, row);
        Ok(())
    }

    fn get_row(
        &self,
        tenant_id: Uuid,
        key_id: Uuid,
    ) -> Result<Option<StoredByokRow>, ByokServiceError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(guard.rows.get(&(tenant_id, key_id)).cloned())
    }

    fn list_active_for_provider(
        &self,
        tenant_id: Uuid,
        provider_id: &str,
    ) -> Result<Vec<StoredByokRow>, ByokServiceError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rows = guard
            .rows
            .values()
            .filter(|row| {
                row.tenant_id == tenant_id && row.provider_id == provider_id && !row.revoked
            })
            .cloned()
            .collect();
        Ok(rows)
    }

    fn revoke(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, ByokServiceError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(row) = guard.rows.get_mut(&(tenant_id, key_id)) else {
            return Ok(false);
        };
        row.revoked = true;
        Ok(true)
    }
}

/// Upstream provider credential validator executed before sealing and persistence.
pub trait UpstreamKeyProbe {
    fn verify_key(&self, provider_id: &str, plaintext_key: &[u8]) -> Result<(), ByokServiceError>;
}

/// Tenant-scoped BYOK lifecycle service integrating [`ByokVault`], [`ByokStore`], and [`UpstreamKeyProbe`].
pub struct ByokKeyService<S: ByokStore, P: UpstreamKeyProbe> {
    vault: ByokVault,
    store: S,
    probe: P,
}

impl<S: ByokStore, P: UpstreamKeyProbe> ByokKeyService<S, P> {
    #[must_use]
    pub fn new(vault: ByokVault, store: S, probe: P) -> Self {
        Self {
            vault,
            store,
            probe,
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn probe(&self) -> &P {
        &self.probe
    }

    pub fn vault(&self) -> &ByokVault {
        &self.vault
    }

    /// Validates metadata & upstream credential, seals under tenant AAD, and persists ciphertext.
    pub fn register_key(
        &self,
        ctx: &TenantContext,
        key_id: Uuid,
        provider_id: &str,
        plaintext_key: Zeroizing<Vec<u8>>,
    ) -> Result<(), ByokServiceError> {
        let meta = KeyMetadata::new(
            ctx.tenant(),
            provider_id,
            key_id,
            self.vault.active_kek_version(),
        )?;
        if plaintext_key.is_empty() {
            return Err(VaultError::InvalidPlaintext.into());
        }

        self.probe
            .verify_key(provider_id, plaintext_key.as_slice())?;
        let sealed = self.vault.seal(&meta, plaintext_key.as_slice())?;
        let row = StoredByokRow {
            tenant_id: ctx.tenant(),
            key_id,
            provider_id: provider_id.to_owned(),
            sealed,
            revoked: false,
        };
        self.store.insert_ciphertext(row)
    }

    /// Resolves and decrypts an active tenant BYOK key into a [`Zeroizing`] buffer.
    pub fn resolve_active_key(
        &self,
        ctx: &TenantContext,
        key_id: Uuid,
    ) -> Result<Zeroizing<Vec<u8>>, ByokServiceError> {
        let row = self
            .store
            .get_row(ctx.tenant(), key_id)?
            .ok_or(ByokServiceError::NotFound)?;
        if row.tenant_id != ctx.tenant() {
            return Err(ByokServiceError::TenantMismatch);
        }
        if row.revoked {
            return Err(ByokServiceError::Revoked);
        }
        let meta = KeyMetadata::new(
            ctx.tenant(),
            &row.provider_id,
            key_id,
            row.sealed.kek_version,
        )?;
        Ok(self.vault.open(&meta, &row.sealed)?)
    }

    /// Lists active key IDs owned by the verified tenant for `provider_id`.
    pub fn list_active_key_ids(
        &self,
        ctx: &TenantContext,
        provider_id: &str,
    ) -> Result<Vec<Uuid>, ByokServiceError> {
        let rows = self
            .store
            .list_active_for_provider(ctx.tenant(), provider_id)?;
        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            if row.tenant_id != ctx.tenant() {
                return Err(ByokServiceError::TenantMismatch);
            }
            if !row.revoked {
                ids.push(row.key_id);
            }
        }
        Ok(ids)
    }

    /// Revokes a key strictly within the verified tenant's scope.
    pub fn revoke_key(&self, ctx: &TenantContext, key_id: Uuid) -> Result<(), ByokServiceError> {
        if self.store.revoke(ctx.tenant(), key_id)? {
            Ok(())
        } else {
            Err(ByokServiceError::NotFound)
        }
    }
}

impl<S: ByokStore, P: UpstreamKeyProbe> fmt::Debug for ByokKeyService<S, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByokKeyService")
            .field("vault", &self.vault)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use kairem_security::auth::{ActiveKey, Authenticator};
    use kairem_security::privacy::LeakDetector;
    use kairem_security::vault::{KEK_LEN, MasterKek};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn test_vault() -> ByokVault {
        let mut raw = [0u8; KEK_LEN];
        for (i, slot) in raw.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(19).wrapping_add(7);
        }
        let kek = MasterKek::new(1, Zeroizing::new(raw)).unwrap();
        ByokVault::new(kek)
    }

    fn verified_tenants() -> (TenantContext, TenantContext) {
        let pepper = Zeroizing::new([0x5Au8; 32]);
        let seeder = Authenticator::new(pepper.clone(), []).unwrap();
        let tenant_a = Uuid::from_u128(0xAA01);
        let principal_a = Uuid::from_u128(0xAA02);
        let tenant_b = Uuid::from_u128(0xBB01);
        let principal_b = Uuid::from_u128(0xBB02);

        let key_a = ActiveKey::new(seeder.digest(b"tok-a"), tenant_a, principal_a).unwrap();
        let key_b = ActiveKey::new(seeder.digest(b"tok-b"), tenant_b, principal_b).unwrap();
        let auth = Authenticator::new(pepper, [key_a, key_b]).unwrap();
        (
            auth.verify(b"tok-a").unwrap(),
            auth.verify(b"tok-b").unwrap(),
        )
    }

    struct MockProbe {
        should_accept: AtomicBool,
        calls: AtomicUsize,
    }

    impl MockProbe {
        fn accepting() -> Self {
            Self {
                should_accept: AtomicBool::new(true),
                calls: AtomicUsize::new(0),
            }
        }

        fn rejecting() -> Self {
            Self {
                should_accept: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl UpstreamKeyProbe for MockProbe {
        fn verify_key(
            &self,
            _provider_id: &str,
            _plaintext_key: &[u8],
        ) -> Result<(), ByokServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.should_accept.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(ByokServiceError::UpstreamValidationFailed)
            }
        }
    }

    struct MaliciousCrossTenantStore {
        leaked_row: StoredByokRow,
        rewrite_tenant: bool,
    }

    impl ByokStore for MaliciousCrossTenantStore {
        fn insert_ciphertext(&self, _row: StoredByokRow) -> Result<(), ByokServiceError> {
            Ok(())
        }

        fn get_row(
            &self,
            tenant_id: Uuid,
            _key_id: Uuid,
        ) -> Result<Option<StoredByokRow>, ByokServiceError> {
            let mut row = self.leaked_row.clone();
            if self.rewrite_tenant {
                row.tenant_id = tenant_id;
            }
            Ok(Some(row))
        }

        fn list_active_for_provider(
            &self,
            _tenant_id: Uuid,
            _provider_id: &str,
        ) -> Result<Vec<StoredByokRow>, ByokServiceError> {
            Ok(vec![self.leaked_row.clone()])
        }

        fn revoke(&self, _tenant_id: Uuid, _key_id: Uuid) -> Result<bool, ByokServiceError> {
            Ok(false)
        }
    }

    #[test]
    fn error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            ByokServiceError::Vault(VaultError::DecryptionFailed),
            ByokServiceError::UpstreamValidationFailed,
            ByokServiceError::DuplicateKey,
            ByokServiceError::NotFound,
            ByokServiceError::Revoked,
            ByokServiceError::TenantMismatch,
            ByokServiceError::StorageWriteFailed,
        ];
        let mut rendered = HashSet::new();
        for error in errors {
            let msg = error.to_string();
            assert!(!msg.is_empty());
            assert!(rendered.insert(msg));
        }
    }

    #[test]
    fn full_tenant_scoped_lifecycle_and_ciphertext_only_storage() {
        let (ctx_a, _) = verified_tenants();
        let service = ByokKeyService::new(
            test_vault(),
            InMemoryByokStore::new(),
            MockProbe::accepting(),
        );

        let key_id = Uuid::from_u128(101);
        let secret = "sk-live-CANARY-OPENAI-998877665544";
        service
            .register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(secret.as_bytes().to_vec()),
            )
            .unwrap();
        assert_eq!(service.probe().calls(), 1);
        assert_eq!(service.vault().active_kek_version(), 1);
        assert_eq!(
            service.list_active_key_ids(&ctx_a, "openai").unwrap(),
            vec![key_id]
        );
        assert_eq!(
            service.list_active_key_ids(&ctx_a, "anthropic").unwrap(),
            Vec::<Uuid>::new()
        );

        let resolved = service.resolve_active_key(&ctx_a, key_id).unwrap();
        assert_eq!(resolved.as_slice(), secret.as_bytes());

        // Ciphertext-only storage and redacted Debug verification via LeakDetector (I-02).
        let detector = LeakDetector::new([secret]).unwrap();
        let raw_dump = service.store().dump_raw_bytes();
        assert!(!raw_dump.is_empty());
        assert_eq!(detector.scan_bytes("byok_store_dump", &raw_dump), Ok(()));

        let stored_row = service
            .store()
            .get_row(ctx_a.tenant(), key_id)
            .unwrap()
            .unwrap();
        let row_dbg = format!("{stored_row:?}");
        assert!(row_dbg.contains("ciphertext_len"));
        assert!(!row_dbg.contains(&format!("{:?}", stored_row.sealed.ciphertext)));
        assert_eq!(detector.scan_text("row_debug", &row_dbg), Ok(()));

        let svc_dbg = format!("{service:?}");
        assert!(svc_dbg.contains("ByokKeyService"));
        assert_eq!(detector.scan_text("service_debug", &svc_dbg), Ok(()));
        let store_dbg = format!("{:?}", service.store());
        assert!(store_dbg.contains("InMemoryByokStore"));
        assert!(store_dbg.contains("rows: 1"));
        assert_eq!(detector.scan_text("store_debug", &store_dbg), Ok(()));

        // Revocation blocks subsequent decryption and hides key from active listing.
        service.revoke_key(&ctx_a, key_id).unwrap();
        assert_eq!(
            service.resolve_active_key(&ctx_a, key_id),
            Err(ByokServiceError::Revoked)
        );
        assert_eq!(
            service.list_active_key_ids(&ctx_a, "openai").unwrap(),
            Vec::<Uuid>::new()
        );
        assert_eq!(
            detector.scan_text("revoked_err", &format!("{:?}", ByokServiceError::Revoked)),
            Ok(())
        );
    }

    #[test]
    fn cross_tenant_isolation_holds_even_under_malicious_store() {
        let (ctx_a, ctx_b) = verified_tenants();
        let service = ByokKeyService::new(
            test_vault(),
            InMemoryByokStore::new(),
            MockProbe::accepting(),
        );

        let key_id = Uuid::from_u128(202);
        service
            .register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(b"sk-tenant-a-private".to_vec()),
            )
            .unwrap();

        // Standard store denies cross-tenant read, list, and revoke.
        assert_eq!(
            service.resolve_active_key(&ctx_b, key_id),
            Err(ByokServiceError::NotFound)
        );
        assert_eq!(
            service.list_active_key_ids(&ctx_b, "openai").unwrap(),
            Vec::<Uuid>::new()
        );
        assert_eq!(
            service.revoke_key(&ctx_b, key_id),
            Err(ByokServiceError::NotFound)
        );

        // Malicious store ignoring tenant filter and returning Tenant A's row to Tenant B.
        let stolen_row = service
            .store()
            .get_row(ctx_a.tenant(), key_id)
            .unwrap()
            .unwrap();
        let leaked_svc = ByokKeyService::new(
            test_vault(),
            MaliciousCrossTenantStore {
                leaked_row: stolen_row.clone(),
                rewrite_tenant: false,
            },
            MockProbe::accepting(),
        );
        assert_eq!(
            leaked_svc.resolve_active_key(&ctx_b, key_id),
            Err(ByokServiceError::TenantMismatch)
        );
        assert_eq!(
            leaked_svc.list_active_key_ids(&ctx_b, "openai"),
            Err(ByokServiceError::TenantMismatch)
        );

        // Even if the malicious store rewrites row.tenant_id to Tenant B, AES-GCM AAD fails.
        let forged_svc = ByokKeyService::new(
            test_vault(),
            MaliciousCrossTenantStore {
                leaked_row: stolen_row,
                rewrite_tenant: true,
            },
            MockProbe::accepting(),
        );
        assert_eq!(
            forged_svc.resolve_active_key(&ctx_b, key_id),
            Err(ByokServiceError::Vault(VaultError::DecryptionFailed))
        );
    }

    #[test]
    fn failure_atomicity_duplicate_rejection_and_pre_probe_validation() {
        let (ctx_a, _) = verified_tenants();
        let key_id = Uuid::from_u128(303);

        // 1. Invalid inputs rejected BEFORE upstream probe is invoked.
        let pre_probe_svc = ByokKeyService::new(
            test_vault(),
            InMemoryByokStore::new(),
            MockProbe::accepting(),
        );
        assert_eq!(
            pre_probe_svc.register_key(
                &ctx_a,
                Uuid::nil(),
                "openai",
                Zeroizing::new(b"k".to_vec())
            ),
            Err(ByokServiceError::Vault(VaultError::NilKeyId))
        );
        assert_eq!(
            pre_probe_svc.register_key(&ctx_a, key_id, "", Zeroizing::new(b"k".to_vec())),
            Err(ByokServiceError::Vault(VaultError::InvalidProviderId))
        );
        assert_eq!(
            pre_probe_svc.register_key(&ctx_a, key_id, "openai", Zeroizing::new(Vec::new())),
            Err(ByokServiceError::Vault(VaultError::InvalidPlaintext))
        );
        assert_eq!(pre_probe_svc.probe().calls(), 0);
        assert!(pre_probe_svc.store().dump_raw_bytes().is_empty());

        // 2. Rejected upstream probe leaves zero rows persisted.
        let rejecting_svc = ByokKeyService::new(
            test_vault(),
            InMemoryByokStore::new(),
            MockProbe::rejecting(),
        );
        assert_eq!(
            rejecting_svc.register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(b"sk-invalid".to_vec()),
            ),
            Err(ByokServiceError::UpstreamValidationFailed)
        );
        assert_eq!(rejecting_svc.probe().calls(), 1);
        assert!(rejecting_svc.store().dump_raw_bytes().is_empty());

        // 3. One-shot storage write failure leaves zero rows and permits clean retry.
        pre_probe_svc.store().fail_next_write();
        assert_eq!(
            pre_probe_svc.register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(b"sk-retry-secret".to_vec()),
            ),
            Err(ByokServiceError::StorageWriteFailed)
        );
        assert!(pre_probe_svc.store().dump_raw_bytes().is_empty());

        pre_probe_svc
            .register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(b"sk-retry-secret".to_vec()),
            )
            .unwrap();
        assert_eq!(
            pre_probe_svc
                .resolve_active_key(&ctx_a, key_id)
                .unwrap()
                .as_slice(),
            b"sk-retry-secret"
        );

        // 4. Duplicate (tenant_id, key_id) rejected cleanly.
        assert_eq!(
            pre_probe_svc.register_key(
                &ctx_a,
                key_id,
                "openai",
                Zeroizing::new(b"sk-duplicate".to_vec()),
            ),
            Err(ByokServiceError::DuplicateKey)
        );
    }
}
