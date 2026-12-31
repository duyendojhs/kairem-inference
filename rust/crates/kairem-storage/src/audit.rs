//! Append-only, linearized audit hash chain storage boundary (ADR-009, I-03, I-10).

use kairem_security::Uuid;
use kairem_security::audit::{
    AuditEntry, AuditError, AuditEventInput, AuditHmacKey, AuditKeyring, GENESIS_PREV_MAC,
};
use kairem_security::auth::TenantContext;
use std::fmt;
use std::sync::Mutex;

const TENANT_DOMAIN: &[u8] = b"tenant";
const PRINCIPAL_DOMAIN: &[u8] = b"principal";

/// Append-only audit chain persistence boundary with read-only verification snapshot.
///
/// Intentionally omits any update or delete operations (`ADR-009`, `I-10`).
pub trait AuditChainStore {
    fn append(
        &self,
        ctx: &TenantContext,
        event_kind: &str,
        target_id: Uuid,
        occurred_at_ms: u64,
    ) -> Result<AuditEntry, AuditError>;

    fn append_batch_atomic(
        &self,
        ctx: &TenantContext,
        events: Vec<(&str, Uuid, u64)>,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    fn read_only_snapshot(&self) -> Vec<AuditEntry>;

    fn verify_all(&self) -> Result<Option<(u64, [u8; 32])>, AuditError>;

    fn list_for_tenant(&self, ctx: &TenantContext) -> Vec<AuditEntry>;
}

struct ChainState {
    keyring: AuditKeyring,
    entries: Vec<AuditEntry>,
    fail_next_commit: bool,
}

/// Thread-safe, linearized in-memory [`AuditChainStore`] for offline verification.
pub struct InMemoryAuditChain {
    state: Mutex<ChainState>,
}

impl InMemoryAuditChain {
    #[must_use]
    pub fn new(keyring: AuditKeyring) -> Self {
        Self {
            state: Mutex::new(ChainState {
                keyring,
                entries: Vec::new(),
                fail_next_commit: false,
            }),
        }
    }

    /// Rotates the active audit HMAC key while preserving legacy keys for verification.
    pub fn rotate_key(&self, new_active: AuditHmacKey) -> Result<(), AuditError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.keyring.rotate_key(new_active)
    }

    /// Arms a one-shot simulated transaction abort on the next append commit.
    pub fn fail_next_commit(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.fail_next_commit = true;
    }
}

impl fmt::Debug for InMemoryAuditChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f.debug_struct("InMemoryAuditChain")
            .field("entries", &guard.entries.len())
            .field("keyring", &guard.keyring)
            .finish()
    }
}

impl AuditChainStore for InMemoryAuditChain {
    fn append(
        &self,
        ctx: &TenantContext,
        event_kind: &str,
        target_id: Uuid,
        occurred_at_ms: u64,
    ) -> Result<AuditEntry, AuditError> {
        let mut committed =
            self.append_batch_atomic(ctx, vec![(event_kind, target_id, occurred_at_ms)])?;
        Ok(committed.remove(0))
    }

    fn append_batch_atomic(
        &self,
        ctx: &TenantContext,
        events: Vec<(&str, Uuid, u64)>,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let (mut next_seq, mut prev_mac) = match guard.entries.last() {
            Some(head) => (
                head.seq_no()
                    .checked_add(1)
                    .ok_or(AuditError::InvalidSeqNo)?,
                head.entry_mac(),
            ),
            None => (1, GENESIS_PREV_MAC),
        };

        let tenant_ref = guard.keyring.pseudonymize_ref(TENANT_DOMAIN, ctx.tenant());
        let principal_ref = guard
            .keyring
            .pseudonymize_ref(PRINCIPAL_DOMAIN, ctx.principal());

        let mut staged = Vec::with_capacity(events.len());
        for (event_kind, target_id, occurred_at_ms) in events {
            let input = AuditEventInput::new(
                tenant_ref,
                principal_ref,
                event_kind,
                target_id,
                occurred_at_ms,
            )?;
            let entry = guard.keyring.seal_entry(next_seq, prev_mac, input)?;
            prev_mac = entry.entry_mac();
            next_seq = next_seq.checked_add(1).ok_or(AuditError::InvalidSeqNo)?;
            staged.push(entry);
        }

        if guard.fail_next_commit {
            guard.fail_next_commit = false;
            return Err(AuditError::TransactionAborted);
        }

        guard.entries.extend(staged.iter().cloned());
        Ok(staged)
    }

    fn read_only_snapshot(&self) -> Vec<AuditEntry> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entries.clone()
    }

    fn verify_all(&self) -> Result<Option<(u64, [u8; 32])>, AuditError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.keyring.verify_chain(&guard.entries)
    }

    fn list_for_tenant(&self, ctx: &TenantContext) -> Vec<AuditEntry> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entries
            .iter()
            .filter(|entry| {
                guard.keyring.matches_pseudonym(
                    entry.hmac_key_version(),
                    TENANT_DOMAIN,
                    ctx.tenant(),
                    &entry.tenant_ref(),
                )
            })
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use kairem_security::Zeroizing;
    use kairem_security::auth::{ActiveKey, Authenticator};
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn test_keyring() -> AuditKeyring {
        let mut raw = [0u8; 32];
        for (i, slot) in raw.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(23).wrapping_add(5);
        }
        AuditKeyring::new(AuditHmacKey::new(1, Zeroizing::new(raw)).unwrap())
    }

    fn verified_tenants() -> (TenantContext, TenantContext) {
        let pepper = Zeroizing::new([0x6Du8; 32]);
        let seeder = Authenticator::new(pepper.clone(), []).unwrap();
        let key_a = ActiveKey::new(
            seeder.digest(b"audit-tok-a"),
            Uuid::from_u128(0xAA10),
            Uuid::from_u128(0xAA11),
        )
        .unwrap();
        let key_b = ActiveKey::new(
            seeder.digest(b"audit-tok-b"),
            Uuid::from_u128(0xBB10),
            Uuid::from_u128(0xBB11),
        )
        .unwrap();
        let auth = Authenticator::new(pepper, [key_a, key_b]).unwrap();
        (
            auth.verify(b"audit-tok-a").unwrap(),
            auth.verify(b"audit-tok-b").unwrap(),
        )
    }

    #[test]
    fn concurrent_16_thread_appends_produce_strictly_linear_verified_chain() {
        let (ctx_a, ctx_b) = verified_tenants();
        let store = Arc::new(InMemoryAuditChain::new(test_keyring()));
        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for idx in 0..threads {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let ctx = if idx % 2 == 0 { ctx_a } else { ctx_b };
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .append(
                        &ctx,
                        "byok.key.mutate",
                        Uuid::from_u128((idx as u128) + 1),
                        10_000 + (idx as u64),
                    )
                    .unwrap()
            }));
        }

        let mut seqs: Vec<u64> = handles
            .into_iter()
            .map(|h| h.join().unwrap().seq_no())
            .collect();
        seqs.sort_unstable();
        assert_eq!(seqs, (1..=16).collect::<Vec<_>>());

        let snapshot = store.read_only_snapshot();
        assert_eq!(snapshot.len(), 16);
        assert_eq!(
            store.verify_all(),
            Ok(Some((16, snapshot.last().unwrap().entry_mac())))
        );
        assert_eq!(store.list_for_tenant(&ctx_a).len(), 8);
        assert_eq!(store.list_for_tenant(&ctx_b).len(), 8);
    }

    #[test]
    fn atomic_batch_rollback_preserves_chain_head_and_linear_continuity() {
        let (ctx_a, _) = verified_tenants();
        let store = InMemoryAuditChain::new(test_keyring());

        let first = store
            .append(&ctx_a, "byok.create", Uuid::from_u128(1), 1000)
            .unwrap();
        assert_eq!(first.seq_no(), 1);

        // Batch containing an invalid second event rolls back completely.
        assert_eq!(
            store.append_batch_atomic(
                &ctx_a,
                vec![
                    ("policy.update", Uuid::from_u128(2), 1100),
                    ("bad event kind", Uuid::from_u128(3), 1200),
                ],
            ),
            Err(AuditError::InvalidEventKind)
        );
        assert_eq!(store.read_only_snapshot().len(), 1);
        assert_eq!(store.verify_all(), Ok(Some((1, first.entry_mac()))));

        // Simulated transaction abort rolls back completely.
        store.fail_next_commit();
        assert_eq!(
            store.append_batch_atomic(
                &ctx_a,
                vec![
                    ("policy.update", Uuid::from_u128(2), 1100),
                    ("byok.revoke", Uuid::from_u128(3), 1200),
                ],
            ),
            Err(AuditError::TransactionAborted)
        );
        assert_eq!(store.read_only_snapshot().len(), 1);

        // Retry continues linearly at seq_no 2 and 3.
        let retried = store
            .append_batch_atomic(
                &ctx_a,
                vec![
                    ("policy.update", Uuid::from_u128(2), 1100),
                    ("byok.revoke", Uuid::from_u128(3), 1200),
                ],
            )
            .unwrap();
        assert_eq!(retried.len(), 2);
        assert_eq!(retried[0].seq_no(), 2);
        assert_eq!(retried[0].prev_mac(), first.entry_mac());
        assert_eq!(retried[1].seq_no(), 3);
        assert_eq!(retried[1].prev_mac(), retried[0].entry_mac());
        assert_eq!(store.verify_all(), Ok(Some((3, retried[1].entry_mac()))));
    }

    #[test]
    fn tenant_scoped_listing_and_global_read_only_verification_across_key_rotation() {
        let (ctx_a, ctx_b) = verified_tenants();
        let store = InMemoryAuditChain::new(test_keyring());

        let e1 = store
            .append(&ctx_a, "byok.create", Uuid::from_u128(10), 100)
            .unwrap();
        store
            .rotate_key(AuditHmacKey::new(2, Zeroizing::new([0x7Fu8; 32])).unwrap())
            .unwrap();
        let e2 = store
            .append(&ctx_b, "byok.create", Uuid::from_u128(20), 200)
            .unwrap();
        let e3 = store
            .append(&ctx_a, "byok.revoke", Uuid::from_u128(10), 300)
            .unwrap();

        assert_eq!(
            store.read_only_snapshot(),
            vec![e1.clone(), e2.clone(), e3.clone()]
        );
        assert_eq!(store.list_for_tenant(&ctx_a), vec![e1, e3.clone()]);
        assert_eq!(store.list_for_tenant(&ctx_b), vec![e2]);
        assert_eq!(store.verify_all(), Ok(Some((3, e3.entry_mac()))));

        let dbg = format!("{store:?}");
        assert!(dbg.contains("InMemoryAuditChain"));
        assert!(dbg.contains("entries: 3"));
    }
}
