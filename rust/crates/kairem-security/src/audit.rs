//! Append-only keyed HMAC-SHA256 audit hash chain and pseudonymized references (ADR-009, I-10).

use ring::hmac;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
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
const ANCHOR_DOMAIN: &[u8] = b"kairem.audit.anchor.v1";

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
    InvalidAnchorKey,
    AnchorKeyReuseForbidden,
    AnchorSignatureInvalid,
    AnchorOutOfBounds { anchor_seq: u64, chain_len: u64 },
    AnchorHeadMismatch { seq_no: u64 },
    AnchorRegression { prev_seq: u64, next_seq: u64 },
    UnknownAnchorKeyVersion(u32),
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
            Self::InvalidAnchorKey => {
                f.write_str("audit anchor signing or verifying key is invalid")
            }
            Self::AnchorKeyReuseForbidden => {
                f.write_str("audit anchor signing key must be distinct from audit HMAC key")
            }
            Self::AnchorSignatureInvalid => {
                f.write_str("audit head anchor Ed25519 signature invalid")
            }
            Self::AnchorOutOfBounds {
                anchor_seq,
                chain_len,
            } => write!(
                f,
                "audit head anchor seq_no {anchor_seq} exceeds chain length {chain_len}"
            ),
            Self::AnchorHeadMismatch { seq_no } => {
                write!(f, "audit head anchor MAC mismatch at seq_no {seq_no}")
            }
            Self::AnchorRegression { prev_seq, next_seq } => write!(
                f,
                "audit head anchor seq_no regressed from {prev_seq} to {next_seq}"
            ),
            Self::UnknownAnchorKeyVersion(v) => {
                write!(f, "unknown audit anchor key version {v}")
            }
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

/// Ed25519 signed head anchor stored independently of the audit table (ADR-009, I-10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeadAnchor {
    pub seq_no: u64,
    pub head_mac: [u8; 32],
    pub timestamp_ms: u64,
    pub signer_key_version: u32,
    pub signature: [u8; 64],
}

impl SignedHeadAnchor {
    pub fn seq_no(&self) -> u64 {
        self.seq_no
    }

    pub fn head_mac(&self) -> [u8; 32] {
        self.head_mac
    }

    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }

    pub fn signer_key_version(&self) -> u32 {
        self.signer_key_version
    }

    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }
}

/// Canonical domain-separated bytes signed by [`AnchorSigningKey`] per ADR-009.
pub fn canonical_anchor_bytes(
    seq_no: u64,
    head_mac: &[u8; 32],
    timestamp_ms: u64,
    signer_key_version: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ANCHOR_DOMAIN.len() + 8 + 32 + 8 + 4);
    buf.extend_from_slice(ANCHOR_DOMAIN);
    buf.extend_from_slice(&seq_no.to_be_bytes());
    buf.extend_from_slice(head_mac);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(&signer_key_version.to_be_bytes());
    buf
}

/// Public Ed25519 key used by offline auditors to verify [`SignedHeadAnchor`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorVerifyingKey {
    version: u32,
    public_key: [u8; 32],
}

impl AnchorVerifyingKey {
    pub fn new(version: u32, public_key: [u8; 32]) -> Result<Self, AuditError> {
        if version == 0 {
            return Err(AuditError::InvalidKeyVersion);
        }
        if bool::from(public_key.ct_eq(&[0u8; 32])) {
            return Err(AuditError::InvalidAnchorKey);
        }
        Ok(Self {
            version,
            public_key,
        })
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn verify_anchor(&self, anchor: &SignedHeadAnchor) -> Result<(), AuditError> {
        if anchor.signer_key_version != self.version {
            return Err(AuditError::UnknownAnchorKeyVersion(
                anchor.signer_key_version,
            ));
        }
        if anchor.seq_no == 0 || anchor.seq_no > MAX_PG_BIGINT {
            return Err(AuditError::InvalidSeqNo);
        }
        if anchor.timestamp_ms > MAX_PG_BIGINT {
            return Err(AuditError::TimestampOutOfRange);
        }
        let canonical = canonical_anchor_bytes(
            anchor.seq_no,
            &anchor.head_mac,
            anchor.timestamp_ms,
            anchor.signer_key_version,
        );
        UnparsedPublicKey::new(&ED25519, &self.public_key)
            .verify(&canonical, &anchor.signature)
            .map_err(|_| AuditError::AnchorSignatureInvalid)
    }
}

/// Dedicated Ed25519 head-anchor signing key strictly separated from `AuditHmacKey` (ADR-009).
pub struct AnchorSigningKey {
    version: u32,
    key_pair: Ed25519KeyPair,
    public_key: [u8; 32],
}

impl AnchorSigningKey {
    pub fn from_seed(version: u32, seed: Zeroizing<[u8; 32]>) -> Result<Self, AuditError> {
        if version == 0 {
            return Err(AuditError::InvalidKeyVersion);
        }
        if bool::from(seed.ct_eq(&[0u8; 32])) {
            return Err(AuditError::InvalidAnchorKey);
        }
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed.as_ref())
            .map_err(|_| AuditError::InvalidAnchorKey)?;
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(key_pair.public_key().as_ref());
        Ok(Self {
            version,
            key_pair,
            public_key,
        })
    }

    /// Constructs a signing key while enforcing ADR-009 cryptographic key separation from `audit_hmac_key`.
    pub fn from_seed_distinct_from(
        version: u32,
        seed: Zeroizing<[u8; 32]>,
        audit_hmac_key: &AuditHmacKey,
    ) -> Result<Self, AuditError> {
        if bool::from(seed.ct_eq(audit_hmac_key.key.as_ref())) {
            return Err(AuditError::AnchorKeyReuseForbidden);
        }
        Self::from_seed(version, seed)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn verifying_key(&self) -> AnchorVerifyingKey {
        AnchorVerifyingKey {
            version: self.version,
            public_key: self.public_key,
        }
    }

    pub fn sign_head(
        &self,
        seq_no: u64,
        head_mac: [u8; 32],
        timestamp_ms: u64,
    ) -> Result<SignedHeadAnchor, AuditError> {
        if seq_no == 0 || seq_no > MAX_PG_BIGINT {
            return Err(AuditError::InvalidSeqNo);
        }
        if timestamp_ms > MAX_PG_BIGINT {
            return Err(AuditError::TimestampOutOfRange);
        }
        if bool::from(head_mac.ct_eq(&GENESIS_PREV_MAC)) {
            return Err(AuditError::AnchorHeadMismatch { seq_no });
        }
        let canonical = canonical_anchor_bytes(seq_no, &head_mac, timestamp_ms, self.version);
        let sig = self.key_pair.sign(&canonical);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig.as_ref());
        Ok(SignedHeadAnchor {
            seq_no,
            head_mac,
            timestamp_ms,
            signer_key_version: self.version,
            signature,
        })
    }
}

impl fmt::Debug for AnchorSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorSigningKey")
            .field("version", &self.version)
            .finish()
    }
}

/// Multi-version Ed25519 verifying keyring supporting anchor key rotation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorVerifierRing {
    keys: BTreeMap<u32, AnchorVerifyingKey>,
}

impl AnchorVerifierRing {
    #[must_use]
    pub fn new(initial: AnchorVerifyingKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(initial.version(), initial);
        Self { keys }
    }

    pub fn add_key(&mut self, key: AnchorVerifyingKey) -> Result<(), AuditError> {
        let version = key.version();
        if self.keys.contains_key(&version) {
            return Err(AuditError::DuplicateKeyVersion);
        }
        self.keys.insert(version, key);
        Ok(())
    }

    pub fn verify_anchor(&self, anchor: &SignedHeadAnchor) -> Result<(), AuditError> {
        let key = self.keys.get(&anchor.signer_key_version).ok_or(
            AuditError::UnknownAnchorKeyVersion(anchor.signer_key_version),
        )?;
        key.verify_anchor(anchor)
    }
}

/// Offline full-snapshot verifier binding HMAC chain entries against independent Ed25519 head anchors.
pub fn verify_audit_snapshot(
    hmac_keyring: &AuditKeyring,
    anchor_ring: &AnchorVerifierRing,
    entries: &[AuditEntry],
    anchors: &[SignedHeadAnchor],
) -> Result<Option<(u64, [u8; 32])>, AuditError> {
    let head = hmac_keyring.verify_chain(entries)?;
    let chain_len = entries.len() as u64;
    let mut prev_anchor_seq: Option<u64> = None;

    for anchor in anchors {
        anchor_ring.verify_anchor(anchor)?;
        if let Some(prev_seq) = prev_anchor_seq
            && anchor.seq_no < prev_seq
        {
            return Err(AuditError::AnchorRegression {
                prev_seq,
                next_seq: anchor.seq_no,
            });
        }
        prev_anchor_seq = Some(anchor.seq_no);

        if anchor.seq_no > chain_len {
            return Err(AuditError::AnchorOutOfBounds {
                anchor_seq: anchor.seq_no,
                chain_len,
            });
        }
        let idx = usize::try_from(anchor.seq_no - 1).map_err(|_| AuditError::InvalidSeqNo)?;
        if !bool::from(entries[idx].entry_mac().ct_eq(&anchor.head_mac)) {
            return Err(AuditError::AnchorHeadMismatch {
                seq_no: anchor.seq_no,
            });
        }
    }

    Ok(head)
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
            AuditError::InvalidAnchorKey,
            AuditError::AnchorKeyReuseForbidden,
            AuditError::AnchorSignatureInvalid,
            AuditError::AnchorOutOfBounds {
                anchor_seq: 5,
                chain_len: 3,
            },
            AuditError::AnchorHeadMismatch { seq_no: 2 },
            AuditError::AnchorRegression {
                prev_seq: 4,
                next_seq: 2,
            },
            AuditError::UnknownAnchorKeyVersion(7),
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
        let max_kind = "k".repeat(MAX_EVENT_KIND_LEN);
        assert!(AuditEventInput::new(t_ref, p_ref, max_kind, Uuid::from_u128(7), 0).is_ok());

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
        assert_eq!(
            e1.tenant_ref(),
            keyring.pseudonymize_ref(b"tenant", Uuid::from_u128(0xAA01))
        );
        assert_eq!(
            e1.principal_ref(),
            keyring.pseudonymize_ref(b"principal", Uuid::from_u128(0xBB01))
        );
        assert_eq!(e1.event_kind(), "byok.add");
        assert_eq!(e1.target_id(), Uuid::from_u128(1));
        assert_eq!(e1.occurred_at_ms(), 1000);
        assert_eq!(e1.prev_mac(), GENESIS_PREV_MAC);
        assert_ne!(e1.entry_mac(), GENESIS_PREV_MAC);

        // Exact MAX_PG_BIGINT boundary sequence number is accepted on seal.
        assert!(
            keyring
                .seal_entry(
                    MAX_PG_BIGINT,
                    e1.entry_mac(),
                    sample_event(&keyring, "byok.boundary", 9, 1001),
                )
                .is_ok()
        );

        keyring.rotate_key(make_key(2, 0x22)).unwrap();
        let e2 = keyring
            .seal_entry(
                2,
                e1.entry_mac(),
                sample_event(&keyring, "policy.update", 2, 2000),
            )
            .unwrap();
        assert_eq!(e2.seq_no(), 2);
        assert_eq!(e2.prev_mac(), e1.entry_mac());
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
        let mut zero_seq = chain.clone();
        zero_seq[0].seq_no = 0;
        assert_eq!(
            keyring.verify_chain(&zero_seq),
            Err(AuditError::InvalidSeqNo)
        );

        let mut max_seq = chain.clone();
        max_seq[0].seq_no = MAX_PG_BIGINT;
        assert_eq!(
            keyring.verify_chain(&max_seq),
            Err(AuditError::BrokenChainLink {
                seq_no: MAX_PG_BIGINT
            })
        );

        for overflow in [MAX_PG_BIGINT + 1, MAX_PG_BIGINT + 2] {
            let mut overflow_seq = chain.clone();
            overflow_seq[0].seq_no = overflow;
            assert_eq!(
                keyring.verify_chain(&overflow_seq),
                Err(AuditError::InvalidSeqNo)
            );
        }
    }

    #[test]
    fn signed_head_anchors_enforce_key_separation_rotation_and_offline_snapshot_checks() {
        let hmac_raw = [0x41u8; 32];
        let hmac_key = AuditHmacKey::new(1, Zeroizing::new(hmac_raw)).unwrap();
        let hmac_ring = AuditKeyring::new(hmac_key.clone());

        assert_eq!(
            AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new(hmac_raw), &hmac_key)
                .unwrap_err(),
            AuditError::AnchorKeyReuseForbidden
        );
        assert_eq!(
            AnchorSigningKey::from_seed(0, Zeroizing::new([0x55u8; 32])).unwrap_err(),
            AuditError::InvalidKeyVersion
        );
        assert_eq!(
            AnchorSigningKey::from_seed(1, Zeroizing::new([0u8; 32])).unwrap_err(),
            AuditError::InvalidAnchorKey
        );
        assert_eq!(
            AnchorVerifyingKey::new(0, [1u8; 32]).unwrap_err(),
            AuditError::InvalidKeyVersion
        );
        assert_eq!(
            AnchorVerifyingKey::new(1, [0u8; 32]).unwrap_err(),
            AuditError::InvalidAnchorKey
        );

        let mut seed_v1 = [0u8; 32];
        seed_v1.copy_from_slice(b"SEPARATE_ANCHOR_SIGNING_SEED_V01");
        let signer_v1 =
            AnchorSigningKey::from_seed_distinct_from(1, Zeroizing::new(seed_v1), &hmac_key)
                .unwrap();
        assert_eq!(signer_v1.version(), 1);
        let signer_dbg = format!("{signer_v1:?}");
        assert_eq!(signer_dbg, "AnchorSigningKey { version: 1 }");
        assert!(!signer_dbg.contains("SEPARATE_ANCHOR"));

        let vk_v1 = signer_v1.verifying_key();
        assert_eq!(vk_v1.version(), 1);
        assert_eq!(vk_v1.public_key_bytes(), signer_v1.public_key_bytes());

        let signer_v2 = AnchorSigningKey::from_seed(2, Zeroizing::new([0x66u8; 32])).unwrap();
        assert_eq!(signer_v2.version(), 2);
        let mut verifier_ring = AnchorVerifierRing::new(vk_v1);
        assert_eq!(
            verifier_ring.add_key(vk_v1),
            Err(AuditError::DuplicateKeyVersion)
        );
        verifier_ring.add_key(signer_v2.verifying_key()).unwrap();

        let e1 = hmac_ring
            .seal_entry(
                1,
                GENESIS_PREV_MAC,
                sample_event(&hmac_ring, "byok.add", 1, 100),
            )
            .unwrap();
        let e2 = hmac_ring
            .seal_entry(
                2,
                e1.entry_mac(),
                sample_event(&hmac_ring, "byok.use", 2, 200),
            )
            .unwrap();
        let e3 = hmac_ring
            .seal_entry(
                3,
                e2.entry_mac(),
                sample_event(&hmac_ring, "byok.del", 3, 300),
            )
            .unwrap();
        let entries = vec![e1.clone(), e2.clone(), e3.clone()];

        assert_eq!(
            signer_v1.sign_head(0, e1.entry_mac(), 100),
            Err(AuditError::InvalidSeqNo)
        );
        assert_eq!(
            signer_v1.sign_head(MAX_PG_BIGINT + 1, e1.entry_mac(), 100),
            Err(AuditError::InvalidSeqNo)
        );
        assert_eq!(
            signer_v1.sign_head(MAX_PG_BIGINT + 2, e1.entry_mac(), 100),
            Err(AuditError::InvalidSeqNo)
        );
        assert_eq!(
            signer_v1.sign_head(1, e1.entry_mac(), MAX_PG_BIGINT + 1),
            Err(AuditError::TimestampOutOfRange)
        );
        assert_eq!(
            signer_v1.sign_head(1, e1.entry_mac(), MAX_PG_BIGINT + 2),
            Err(AuditError::TimestampOutOfRange)
        );
        assert_eq!(
            signer_v1.sign_head(1, GENESIS_PREV_MAC, 100),
            Err(AuditError::AnchorHeadMismatch { seq_no: 1 })
        );

        // Exact MAX_PG_BIGINT boundary values succeed on both sign_head and verify_anchor.
        let max_anchor = signer_v1
            .sign_head(MAX_PG_BIGINT, e1.entry_mac(), MAX_PG_BIGINT)
            .unwrap();
        assert_eq!(vk_v1.verify_anchor(&max_anchor), Ok(()));

        let a1 = signer_v1.sign_head(1, e1.entry_mac(), 150).unwrap();
        assert_eq!(a1.seq_no(), 1);
        assert_eq!(a1.head_mac(), e1.entry_mac());
        assert_eq!(a1.timestamp_ms(), 150);
        assert_eq!(a1.signer_key_version(), 1);
        assert_ne!(a1.signature(), [0u8; 64]);
        assert_ne!(a1.signature(), [1u8; 64]);
        assert!(
            UnparsedPublicKey::new(&ED25519, &signer_v1.public_key_bytes())
                .verify(
                    &canonical_anchor_bytes(
                        a1.seq_no(),
                        &a1.head_mac(),
                        a1.timestamp_ms(),
                        a1.signer_key_version(),
                    ),
                    &a1.signature(),
                )
                .is_ok()
        );

        let a3 = signer_v2.sign_head(3, e3.entry_mac(), 350).unwrap();
        assert_eq!(a3.seq_no(), 3);
        assert_eq!(a3.signer_key_version(), 2);

        // Non-decreasing anchors (including repeated same seq_no) verify cleanly.
        assert_eq!(
            verify_audit_snapshot(
                &hmac_ring,
                &verifier_ring,
                &entries,
                &[a1.clone(), a1.clone(), a3.clone()],
            ),
            Ok(Some((3, e3.entry_mac())))
        );

        assert_eq!(
            verify_audit_snapshot(
                &hmac_ring,
                &verifier_ring,
                &entries,
                &[a3.clone(), a1.clone()],
            ),
            Err(AuditError::AnchorRegression {
                prev_seq: 3,
                next_seq: 1,
            })
        );

        assert_eq!(
            verify_audit_snapshot(
                &hmac_ring,
                &verifier_ring,
                &entries[..2],
                &[a1.clone(), a3.clone()],
            ),
            Err(AuditError::AnchorOutOfBounds {
                anchor_seq: 3,
                chain_len: 2,
            })
        );

        let mut bad_sig = a1.clone();
        bad_sig.signature[0] ^= 0x01;
        assert_eq!(
            verifier_ring.verify_anchor(&bad_sig),
            Err(AuditError::AnchorSignatureInvalid)
        );
        let mut bad_ts = a1.clone();
        bad_ts.timestamp_ms += 1;
        assert_eq!(
            verifier_ring.verify_anchor(&bad_ts),
            Err(AuditError::AnchorSignatureInvalid)
        );
        let mut bad_ver = a1.clone();
        bad_ver.signer_key_version = 99;
        assert_eq!(
            verifier_ring.verify_anchor(&bad_ver),
            Err(AuditError::UnknownAnchorKeyVersion(99))
        );

        // Direct verify_anchor boundary checks on seq_no and timestamp_ms.
        for invalid_seq in [0, MAX_PG_BIGINT + 1, MAX_PG_BIGINT + 2] {
            let mut bad_seq = a1.clone();
            bad_seq.seq_no = invalid_seq;
            assert_eq!(vk_v1.verify_anchor(&bad_seq), Err(AuditError::InvalidSeqNo));
        }
        for invalid_ts in [MAX_PG_BIGINT + 1, MAX_PG_BIGINT + 2] {
            let mut bad_ts_range = a1.clone();
            bad_ts_range.timestamp_ms = invalid_ts;
            assert_eq!(
                vk_v1.verify_anchor(&bad_ts_range),
                Err(AuditError::TimestampOutOfRange)
            );
        }
    }
}
