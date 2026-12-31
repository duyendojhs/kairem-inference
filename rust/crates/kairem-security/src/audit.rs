//! Append-only keyed HMAC-SHA256 audit hash chain and pseudonymized references (ADR-009, I-10).

use ring::hmac;
use std::collections::BTreeMap;
use std::fmt;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Genesis `prev_mac` value bound to `seq_no = 1` per ADR-009.
pub const GENESIS_PREV_MAC: [u8; 32] = [0u8; 32];

/// Maximum length in bytes for `event_kind` identifiers.
pub const MAX_EVENT_KIND_LEN: usize = 64;

/// Maximum unsigned value representable in PostgreSQL `bigint` (`i64::MAX`).
pub const MAX_PG_BIGINT: u64 = i64::MAX as u64;

const RECORD_DOMAIN: &[u8] = b"kairem.audit.record.v1";
const PSEUDONYM_DOMAIN: &[u8] = b"kairem.audit.pseudonym.v1";

/// Errors returned during audit key management, sealing, verification, or storage append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    InvalidHmacKey,
    InvalidKeyVersion,
    DuplicateKeyVersion,
    UnknownKeyVersion(u32),
    InvalidSeqNo,
    InvalidEventKind,
    NilTargetId,
    TimestampOutOfRange,
    InvalidGenesisPrevMac,
    BrokenChainLink { seq_no: u64 },
    MacMismatch { seq_no: u64 },
    TransactionAborted,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHmacKey => f.write_str("audit HMAC key must not be all zeros"),
            Self::InvalidKeyVersion => {
                f.write_str("audit HMAC key version is zero or out of order")
            }
            Self::DuplicateKeyVersion => f.write_str("duplicate audit HMAC key version"),
            Self::UnknownKeyVersion(v) => write!(f, "unknown audit HMAC key version {v}"),
            Self::InvalidSeqNo => f.write_str("audit sequence number must be in 1..=i64::MAX"),
            Self::InvalidEventKind => {
                f.write_str("audit event_kind must be 1..=64 ASCII [A-Za-z0-9._:-] bytes")
            }
            Self::NilTargetId => f.write_str("audit target_id must not be nil"),
            Self::TimestampOutOfRange => f.write_str("audit timestamp exceeds i64::MAX"),
            Self::InvalidGenesisPrevMac => {
                f.write_str("genesis audit entry must bind prev_mac to 32 zero bytes")
            }
            Self::BrokenChainLink { seq_no } => {
                write!(f, "audit chain link broken at seq_no {seq_no}")
            }
            Self::MacMismatch { seq_no } => {
                write!(f, "audit entry MAC verification failed at seq_no {seq_no}")
            }
            Self::TransactionAborted => f.write_str("audit append transaction aborted"),
        }
    }
}

impl std::error::Error for AuditError {}

/// Versioned 256-bit HMAC-SHA256 secret key scrubbed on drop (`I-02`, ADR-009).
#[derive(Clone)]
pub struct AuditHmacKey {
    version: u32,
    key: Zeroizing<[u8; 32]>,
}

impl AuditHmacKey {
    pub fn new(version: u32, key: Zeroizing<[u8; 32]>) -> Result<Self, AuditError> {
        if version == 0 {
            return Err(AuditError::InvalidKeyVersion);
        }
        if bool::from(key.ct_eq(&[0u8; 32])) {
            return Err(AuditError::InvalidHmacKey);
        }
        Ok(Self { version, key })
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    fn sign(&self, message: &[u8]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_ref());
        let tag = hmac::sign(&key, message);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }
}

impl fmt::Debug for AuditHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditHmacKey")
            .field("version", &self.version)
            .finish()
    }
}

/// Derives a deterministic, domain-separated HMAC-SHA256 pseudonym for a raw UUID.
pub fn pseudonymize_ref(key: &AuditHmacKey, domain: &[u8], raw_id: Uuid) -> [u8; 32] {
    let domain_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
    let mut payload = Vec::with_capacity(PSEUDONYM_DOMAIN.len() + 4 + domain.len() + 16);
    payload.extend_from_slice(PSEUDONYM_DOMAIN);
    payload.extend_from_slice(&domain_len.to_be_bytes());
    payload.extend_from_slice(domain);
    payload.extend_from_slice(raw_id.as_bytes());
    key.sign(&payload)
}

/// Validated input payload for a single append-only audit entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEventInput {
    tenant_ref: [u8; 32],
    principal_ref: [u8; 32],
    event_kind: String,
    target_id: Uuid,
    occurred_at_ms: u64,
}

impl AuditEventInput {
    pub fn new(
        tenant_ref: [u8; 32],
        principal_ref: [u8; 32],
        event_kind: impl Into<String>,
        target_id: Uuid,
        occurred_at_ms: u64,
    ) -> Result<Self, AuditError> {
        let event_kind = event_kind.into();
        if !is_valid_event_kind(&event_kind) {
            return Err(AuditError::InvalidEventKind);
        }
        if target_id.is_nil() {
            return Err(AuditError::NilTargetId);
        }
        if occurred_at_ms > MAX_PG_BIGINT {
            return Err(AuditError::TimestampOutOfRange);
        }
        Ok(Self {
            tenant_ref,
            principal_ref,
            event_kind,
            target_id,
            occurred_at_ms,
        })
    }

    pub fn tenant_ref(&self) -> [u8; 32] {
        self.tenant_ref
    }

    pub fn principal_ref(&self) -> [u8; 32] {
        self.principal_ref
    }

    pub fn event_kind(&self) -> &str {
        &self.event_kind
    }

    pub fn target_id(&self) -> Uuid {
        self.target_id
    }

    pub fn occurred_at_ms(&self) -> u64 {
        self.occurred_at_ms
    }
}

fn is_valid_event_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= MAX_EVENT_KIND_LEN
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Sealed audit chain record containing its chain link and keyed HMAC-SHA256 tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq_no: u64,
    pub hmac_key_version: u32,
    pub tenant_ref: [u8; 32],
    pub principal_ref: [u8; 32],
    pub event_kind: String,
    pub target_id: Uuid,
    pub occurred_at_ms: u64,
    pub prev_mac: [u8; 32],
    pub entry_mac: [u8; 32],
}

impl AuditEntry {
    pub fn seq_no(&self) -> u64 {
        self.seq_no
    }

    pub fn hmac_key_version(&self) -> u32 {
        self.hmac_key_version
    }

    pub fn tenant_ref(&self) -> [u8; 32] {
        self.tenant_ref
    }

    pub fn principal_ref(&self) -> [u8; 32] {
        self.principal_ref
    }

    pub fn event_kind(&self) -> &str {
        &self.event_kind
    }

    pub fn target_id(&self) -> Uuid {
        self.target_id
    }

    pub fn occurred_at_ms(&self) -> u64 {
        self.occurred_at_ms
    }

    pub fn prev_mac(&self) -> [u8; 32] {
        self.prev_mac
    }

    pub fn entry_mac(&self) -> [u8; 32] {
        self.entry_mac
    }
}

/// Canonical domain-separated binary encoding bound into `entry_mac` (ADR-009).
pub fn canonical_record_bytes(
    seq_no: u64,
    hmac_key_version: u32,
    tenant_ref: &[u8; 32],
    principal_ref: &[u8; 32],
    event_kind: &str,
    target_id: Uuid,
    occurred_at_ms: u64,
) -> Vec<u8> {
    let kind_bytes = event_kind.as_bytes();
    let kind_len = u32::try_from(kind_bytes.len()).unwrap_or(u32::MAX);
    let mut buf =
        Vec::with_capacity(RECORD_DOMAIN.len() + 8 + 4 + 32 + 32 + 16 + 8 + 4 + kind_bytes.len());
    buf.extend_from_slice(RECORD_DOMAIN);
    buf.extend_from_slice(&seq_no.to_be_bytes());
    buf.extend_from_slice(&hmac_key_version.to_be_bytes());
    buf.extend_from_slice(tenant_ref);
    buf.extend_from_slice(principal_ref);
    buf.extend_from_slice(target_id.as_bytes());
    buf.extend_from_slice(&occurred_at_ms.to_be_bytes());
    buf.extend_from_slice(&kind_len.to_be_bytes());
    buf.extend_from_slice(kind_bytes);
    buf
}

fn compute_entry_mac(key: &AuditHmacKey, prev_mac: &[u8; 32], canonical: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(prev_mac.len() + canonical.len());
    input.extend_from_slice(prev_mac);
    input.extend_from_slice(canonical);
    key.sign(&input)
}

/// Multi-version HMAC keyring supporting key rotation and full-chain offline verification.
#[derive(Clone)]
pub struct AuditKeyring {
    active_version: u32,
    keys: BTreeMap<u32, AuditHmacKey>,
}

impl AuditKeyring {
    #[must_use]
    pub fn new(active_key: AuditHmacKey) -> Self {
        let active_version = active_key.version();
        let mut keys = BTreeMap::new();
        keys.insert(active_version, active_key);
        Self {
            active_version,
            keys,
        }
    }

    pub fn active_version(&self) -> u32 {
        self.active_version
    }

    /// Registers a historical verification key with version strictly below `active_version`.
    pub fn add_legacy_key(&mut self, key: AuditHmacKey) -> Result<(), AuditError> {
        let version = key.version();
        if self.keys.contains_key(&version) {
            return Err(AuditError::DuplicateKeyVersion);
        }
        if version >= self.active_version {
            return Err(AuditError::InvalidKeyVersion);
        }
        self.keys.insert(version, key);
        Ok(())
    }

    /// Rotates the active sealing key to a strictly greater version while retaining prior keys.
    pub fn rotate_key(&mut self, new_active: AuditHmacKey) -> Result<(), AuditError> {
        let next_version = new_active.version();
        if self.keys.contains_key(&next_version) {
            return Err(AuditError::DuplicateKeyVersion);
        }
        if next_version <= self.active_version {
            return Err(AuditError::InvalidKeyVersion);
        }
        self.keys.insert(next_version, new_active);
        self.active_version = next_version;
        Ok(())
    }

    /// Derives a deterministic pseudonym using the active HMAC key.
    pub fn pseudonymize_ref(&self, domain: &[u8], raw_id: Uuid) -> [u8; 32] {
        let active = &self.keys[&self.active_version];
        pseudonymize_ref(active, domain, raw_id)
    }

    /// Checks whether `candidate` matches the pseudonym of `raw_id` under `key_version`.
    pub fn matches_pseudonym(
        &self,
        key_version: u32,
        domain: &[u8],
        raw_id: Uuid,
        candidate: &[u8; 32],
    ) -> bool {
        let Some(key) = self.keys.get(&key_version) else {
            return false;
        };
        let expected = pseudonymize_ref(key, domain, raw_id);
        bool::from(expected.ct_eq(candidate))
    }

    /// Seals the next audit record in the chain under the currently active HMAC key.
    pub fn seal_entry(
        &self,
        seq_no: u64,
        prev_mac: [u8; 32],
        event: AuditEventInput,
    ) -> Result<AuditEntry, AuditError> {
        if seq_no == 0 || seq_no > MAX_PG_BIGINT {
            return Err(AuditError::InvalidSeqNo);
        }
        let prev_is_genesis = bool::from(prev_mac.ct_eq(&GENESIS_PREV_MAC));
        if seq_no == 1 && !prev_is_genesis {
            return Err(AuditError::InvalidGenesisPrevMac);
        }
        if seq_no > 1 && prev_is_genesis {
            return Err(AuditError::BrokenChainLink { seq_no });
        }

        let active_key = &self.keys[&self.active_version];
        let canonical = canonical_record_bytes(
            seq_no,
            self.active_version,
            &event.tenant_ref,
            &event.principal_ref,
            &event.event_kind,
            event.target_id,
            event.occurred_at_ms,
        );
        let entry_mac = compute_entry_mac(active_key, &prev_mac, &canonical);

        Ok(AuditEntry {
            seq_no,
            hmac_key_version: self.active_version,
            tenant_ref: event.tenant_ref,
            principal_ref: event.principal_ref,
            event_kind: event.event_kind,
            target_id: event.target_id,
            occurred_at_ms: event.occurred_at_ms,
            prev_mac,
            entry_mac,
        })
    }

    /// Verifies a full linear audit chain starting from `seq_no = 1` across key rotations.
    pub fn verify_chain(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Option<(u64, [u8; 32])>, AuditError> {
        if entries.is_empty() {
            return Ok(None);
        }

        let mut expected_seq = 1u64;
        let mut expected_prev_mac = GENESIS_PREV_MAC;

        for entry in entries {
            if entry.seq_no == 0 || entry.seq_no > MAX_PG_BIGINT {
                return Err(AuditError::InvalidSeqNo);
            }
            if entry.seq_no != expected_seq {
                return Err(AuditError::BrokenChainLink {
                    seq_no: entry.seq_no,
                });
            }
            if !bool::from(entry.prev_mac.ct_eq(&expected_prev_mac)) {
                if expected_seq == 1 {
                    return Err(AuditError::InvalidGenesisPrevMac);
                }
                return Err(AuditError::BrokenChainLink {
                    seq_no: entry.seq_no,
                });
            }

            let key = self
                .keys
                .get(&entry.hmac_key_version)
                .ok_or(AuditError::UnknownKeyVersion(entry.hmac_key_version))?;
            let canonical = canonical_record_bytes(
                entry.seq_no,
                entry.hmac_key_version,
                &entry.tenant_ref,
                &entry.principal_ref,
                &entry.event_kind,
                entry.target_id,
                entry.occurred_at_ms,
            );
            let expected_mac = compute_entry_mac(key, &entry.prev_mac, &canonical);
            if !bool::from(expected_mac.ct_eq(&entry.entry_mac)) {
                return Err(AuditError::MacMismatch {
                    seq_no: entry.seq_no,
                });
            }

            expected_prev_mac = entry.entry_mac;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(AuditError::InvalidSeqNo)?;
        }

        Ok(Some((expected_seq - 1, expected_prev_mac)))
    }
}

impl fmt::Debug for AuditKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<u32> = self.keys.keys().copied().collect();
        f.debug_struct("AuditKeyring")
            .field("active_version", &self.active_version)
            .field("key_versions", &versions)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn make_key(version: u32, seed: u8) -> AuditHmacKey {
        let mut raw = [0u8; 32];
        for (i, slot) in raw.iter_mut().enumerate() {
            *slot = seed.wrapping_add(i as u8).wrapping_mul(31).max(1);
        }
        AuditHmacKey::new(version, Zeroizing::new(raw)).unwrap()
    }

    fn sample_event(keyring: &AuditKeyring, kind: &str, target: u128, ts: u64) -> AuditEventInput {
        let tenant = Uuid::from_u128(0xAA01);
        let principal = Uuid::from_u128(0xBB01);
        AuditEventInput::new(
            keyring.pseudonymize_ref(b"tenant", tenant),
            keyring.pseudonymize_ref(b"principal", principal),
            kind,
            Uuid::from_u128(target),
            ts,
        )
        .unwrap()
    }

    #[test]
    fn error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            AuditError::InvalidHmacKey,
            AuditError::InvalidKeyVersion,
            AuditError::DuplicateKeyVersion,
            AuditError::UnknownKeyVersion(9),
            AuditError::InvalidSeqNo,
            AuditError::InvalidEventKind,
            AuditError::NilTargetId,
            AuditError::TimestampOutOfRange,
            AuditError::InvalidGenesisPrevMac,
            AuditError::BrokenChainLink { seq_no: 2 },
            AuditError::MacMismatch { seq_no: 3 },
            AuditError::TransactionAborted,
        ];
        let rendered: HashSet<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(rendered.len(), errors.len());
        assert!(rendered.iter().all(|m| !m.is_empty()));
    }

    #[test]
    fn key_and_input_validation_and_redacted_debug() {
        assert_eq!(
            AuditHmacKey::new(0, Zeroizing::new([1u8; 32])).unwrap_err(),
            AuditError::InvalidKeyVersion
        );
        assert_eq!(
            AuditHmacKey::new(1, Zeroizing::new([0u8; 32])).unwrap_err(),
            AuditError::InvalidHmacKey
        );

        let mut raw = [0u8; 32];
        raw.copy_from_slice(b"SUPER_SECRET_AUDIT_HMAC_KEY_0123");
        let key = AuditHmacKey::new(2, Zeroizing::new(raw)).unwrap();
        assert_eq!(key.version(), 2);
        let key_dbg = format!("{key:?}");
        assert_eq!(key_dbg, "AuditHmacKey { version: 2 }");
        assert!(!key_dbg.contains("SUPER_SECRET"));

        let mut keyring = AuditKeyring::new(key);
        assert_eq!(keyring.active_version(), 2);
        assert_eq!(
            keyring.add_legacy_key(make_key(2, 1)),
            Err(AuditError::DuplicateKeyVersion)
        );
        assert_eq!(
            keyring.add_legacy_key(make_key(3, 1)),
            Err(AuditError::InvalidKeyVersion)
        );
        keyring.add_legacy_key(make_key(1, 5)).unwrap();

        assert_eq!(
            keyring.rotate_key(make_key(2, 9)),
            Err(AuditError::DuplicateKeyVersion)
        );
        assert_eq!(
            keyring.rotate_key(make_key(1, 9)),
            Err(AuditError::DuplicateKeyVersion)
        );
        keyring.rotate_key(make_key(4, 9)).unwrap();
        assert_eq!(
            keyring.rotate_key(make_key(3, 9)),
            Err(AuditError::InvalidKeyVersion)
        );

        let ring_dbg = format!("{keyring:?}");
        assert!(ring_dbg.contains("active_version: 4"));
        assert!(ring_dbg.contains("[1, 2, 4]"));
        assert!(!ring_dbg.contains("SUPER_SECRET"));

        // Event input validation.
        let t_ref = keyring.pseudonymize_ref(b"tenant", Uuid::from_u128(1));
        let p_ref = keyring.pseudonymize_ref(b"principal", Uuid::from_u128(1));
        assert_ne!(t_ref, p_ref);
        assert!(keyring.matches_pseudonym(4, b"tenant", Uuid::from_u128(1), &t_ref));
        assert!(!keyring.matches_pseudonym(4, b"tenant", Uuid::from_u128(2), &t_ref));
        assert!(!keyring.matches_pseudonym(99, b"tenant", Uuid::from_u128(1), &t_ref));

        for bad_kind in [
            "",
            "byok create",
            "byok/create",
            "byok\n",
            &"a".repeat(MAX_EVENT_KIND_LEN + 1),
        ] {
            assert_eq!(
                AuditEventInput::new(t_ref, p_ref, bad_kind, Uuid::from_u128(1), 10),
                Err(AuditError::InvalidEventKind)
            );
        }
        assert_eq!(
            AuditEventInput::new(t_ref, p_ref, "byok.create", Uuid::nil(), 10),
            Err(AuditError::NilTargetId)
        );
        assert_eq!(
            AuditEventInput::new(
                t_ref,
                p_ref,
                "byok.create",
                Uuid::from_u128(1),
                MAX_PG_BIGINT + 1
            ),
            Err(AuditError::TimestampOutOfRange)
        );
        let ok_ev = AuditEventInput::new(
            t_ref,
            p_ref,
            "byok.key_v1:create-ok",
            Uuid::from_u128(7),
            MAX_PG_BIGINT,
        )
        .unwrap();
        assert_eq!(ok_ev.tenant_ref(), t_ref);
        assert_eq!(ok_ev.principal_ref(), p_ref);
        assert_eq!(ok_ev.event_kind(), "byok.key_v1:create-ok");
        assert_eq!(ok_ev.target_id(), Uuid::from_u128(7));
        assert_eq!(ok_ev.occurred_at_ms(), MAX_PG_BIGINT);
    }

    #[test]
    fn seal_and_verify_chain_across_key_rotation_and_detect_all_tampering() {
        let mut keyring = AuditKeyring::new(make_key(1, 0x11));
        assert_eq!(keyring.verify_chain(&[]), Ok(None));

        // Sequence and genesis prev_mac checks on seal.
        assert_eq!(
            keyring.seal_entry(
                0,
                GENESIS_PREV_MAC,
                sample_event(&keyring, "byok.add", 1, 100)
            ),
            Err(AuditError::InvalidSeqNo)
        );
        assert_eq!(
            keyring.seal_entry(
                MAX_PG_BIGINT + 1,
                [1u8; 32],
                sample_event(&keyring, "byok.add", 1, 100)
            ),
            Err(AuditError::InvalidSeqNo)
        );
        assert_eq!(
            keyring.seal_entry(1, [0xAA; 32], sample_event(&keyring, "byok.add", 1, 100)),
            Err(AuditError::InvalidGenesisPrevMac)
        );
        assert_eq!(
            keyring.seal_entry(
                2,
                GENESIS_PREV_MAC,
                sample_event(&keyring, "byok.add", 1, 100)
            ),
            Err(AuditError::BrokenChainLink { seq_no: 2 })
        );

        let e1 = keyring
            .seal_entry(
                1,
                GENESIS_PREV_MAC,
                sample_event(&keyring, "byok.add", 1, 1000),
            )
            .unwrap();
        assert_eq!(e1.seq_no(), 1);
        assert_eq!(e1.hmac_key_version(), 1);
        assert_eq!(e1.event_kind(), "byok.add");
        assert_eq!(e1.target_id(), Uuid::from_u128(1));
        assert_eq!(e1.occurred_at_ms(), 1000);
        assert_eq!(e1.prev_mac(), GENESIS_PREV_MAC);
        assert_ne!(e1.entry_mac(), GENESIS_PREV_MAC);

        keyring.rotate_key(make_key(2, 0x22)).unwrap();
        let e2 = keyring
            .seal_entry(
                2,
                e1.entry_mac(),
                sample_event(&keyring, "policy.update", 2, 2000),
            )
            .unwrap();
        assert_eq!(e2.hmac_key_version(), 2);

        let e3 = keyring
            .seal_entry(
                3,
                e2.entry_mac(),
                sample_event(&keyring, "byok.revoke", 3, 3000),
            )
            .unwrap();

        let chain = vec![e1.clone(), e2.clone(), e3.clone()];
        assert_eq!(keyring.verify_chain(&chain), Ok(Some((3, e3.entry_mac()))));

        // Unknown key version fails verification.
        let v2_only = AuditKeyring::new(make_key(2, 0x22));
        assert_eq!(
            v2_only.verify_chain(&chain),
            Err(AuditError::UnknownKeyVersion(1))
        );

        // Single-bit tamper of every field on e2 fails with MacMismatch or BrokenChainLink.
        let mut bad_tenant = chain.clone();
        bad_tenant[1].tenant_ref[0] ^= 0x01;
        assert_eq!(
            keyring.verify_chain(&bad_tenant),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_principal = chain.clone();
        bad_principal[1].principal_ref[31] ^= 0x80;
        assert_eq!(
            keyring.verify_chain(&bad_principal),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_kind = chain.clone();
        bad_kind[1].event_kind = String::from("policy.updatE");
        assert_eq!(
            keyring.verify_chain(&bad_kind),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_target = chain.clone();
        bad_target[1].target_id = Uuid::from_u128(999);
        assert_eq!(
            keyring.verify_chain(&bad_target),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_ts = chain.clone();
        bad_ts[1].occurred_at_ms += 1;
        assert_eq!(
            keyring.verify_chain(&bad_ts),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_ver = chain.clone();
        bad_ver[1].hmac_key_version = 1;
        assert_eq!(
            keyring.verify_chain(&bad_ver),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_mac = chain.clone();
        bad_mac[1].entry_mac[15] ^= 0x04;
        assert_eq!(
            keyring.verify_chain(&bad_mac),
            Err(AuditError::MacMismatch { seq_no: 2 })
        );

        let mut bad_genesis = chain.clone();
        bad_genesis[0].prev_mac[0] = 1;
        assert_eq!(
            keyring.verify_chain(&bad_genesis),
            Err(AuditError::InvalidGenesisPrevMac)
        );

        let mut bad_prev = chain.clone();
        bad_prev[1].prev_mac[0] ^= 0x01;
        assert_eq!(
            keyring.verify_chain(&bad_prev),
            Err(AuditError::BrokenChainLink { seq_no: 2 })
        );

        // Row deletion, reordering, duplicate seq_no, and seq_no=0 all fail.
        assert_eq!(
            keyring.verify_chain(&[e1.clone(), e3.clone()]),
            Err(AuditError::BrokenChainLink { seq_no: 3 })
        );
        assert_eq!(
            keyring.verify_chain(&[e2.clone(), e1.clone(), e3]),
            Err(AuditError::BrokenChainLink { seq_no: 2 })
        );
        assert_eq!(
            keyring.verify_chain(&[e1.clone(), e1.clone()]),
            Err(AuditError::BrokenChainLink { seq_no: 1 })
        );
        let mut zero_seq = chain;
        zero_seq[0].seq_no = 0;
        assert_eq!(
            keyring.verify_chain(&zero_seq),
            Err(AuditError::InvalidSeqNo)
        );
    }
}
