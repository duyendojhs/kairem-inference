//! mTLS client certificate pinning and short-lived node token authentication (ADR-007, I-02, I-03).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};

use ring::{digest, hmac};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum permitted lifetime of a node authentication token in milliseconds (24 hours).
pub const MAX_NODE_TOKEN_TTL_MS: u64 = 86_400_000;

/// Maximum number of allowed model IDs that may be explicitly listed in a [`NodeScope`].
pub const MAX_ALLOWED_MODELS: usize = 64;

const MAX_MODEL_ID_LEN: usize = 128;

/// Errors returned when constructing or verifying node tunnel credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAuthError {
    InvalidPepper,
    InvalidTokenDigest,
    InvalidCertFingerprint,
    NilTenant,
    NilNodeId,
    InvalidTtl,
    InvalidScope,
    DuplicateTokenDigest,
    DuplicateNodeId,
    EmptyToken,
    UnknownToken,
    CertMismatch,
    Expired,
    Revoked,
}

impl fmt::Display for NodeAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidPepper => "node authentication pepper must not be all zeros",
            Self::InvalidTokenDigest => "node token digest must not be all zeros",
            Self::InvalidCertFingerprint => {
                "client certificate fingerprint must be non-empty and non-zero"
            }
            Self::NilTenant => "node tenant ID must not be nil",
            Self::NilNodeId => "node ID must not be nil",
            Self::InvalidTtl => "node token TTL must be positive and within 24 hours",
            Self::InvalidScope => "invalid node inference scope",
            Self::DuplicateTokenDigest => "duplicate node token digest",
            Self::DuplicateNodeId => "duplicate node ID",
            Self::EmptyToken => "node token must not be empty",
            Self::UnknownToken => "unknown node token",
            Self::CertMismatch => "client certificate fingerprint mismatch",
            Self::Expired => "node token is expired or not yet valid",
            Self::Revoked => "node credential has been revoked",
        };
        f.write_str(message)
    }
}

impl std::error::Error for NodeAuthError {}

/// SHA-256 fingerprint of a node's mTLS client certificate.
#[derive(Clone, Copy)]
pub struct ClientCertFingerprint([u8; 32]);

impl ClientCertFingerprint {
    /// Computes a SHA-256 fingerprint from a DER-encoded X.509 client certificate.
    pub fn from_der(cert_der: &[u8]) -> Result<Self, NodeAuthError> {
        if cert_der.is_empty() {
            return Err(NodeAuthError::InvalidCertFingerprint);
        }
        let hashed = digest::digest(&digest::SHA256, cert_der);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(hashed.as_ref());
        Self::from_sha256(bytes)
    }

    /// Constructs a fingerprint from a precomputed SHA-256 digest.
    pub fn from_sha256(bytes: [u8; 32]) -> Result<Self, NodeAuthError> {
        if bytes == [0u8; 32] {
            return Err(NodeAuthError::InvalidCertFingerprint);
        }
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for ClientCertFingerprint {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for ClientCertFingerprint {}

impl fmt::Debug for ClientCertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientCertFingerprint([REDACTED])")
    }
}

/// Capabilities permitted for an authenticated `kairem-node` tunnel session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeCapability {
    InferenceOnly,
}

/// Authorization scope attached to a node credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeScope {
    capability: NodeCapability,
    allowed_models: Vec<String>,
}

impl NodeScope {
    /// Creates an inference-only node scope with an optional model allowlist.
    ///
    /// An empty `allowed_models` list permits any syntactically valid model identifier.
    pub fn inference_only(allowed_models: Vec<String>) -> Result<Self, NodeAuthError> {
        if allowed_models.len() > MAX_ALLOWED_MODELS {
            return Err(NodeAuthError::InvalidScope);
        }
        let mut seen = HashSet::with_capacity(allowed_models.len());
        for model_id in &allowed_models {
            if !is_valid_model_id(model_id) || !seen.insert(model_id.as_str()) {
                return Err(NodeAuthError::InvalidScope);
            }
        }
        Ok(Self {
            capability: NodeCapability::InferenceOnly,
            allowed_models,
        })
    }

    /// Returns the capability tier granted to this node.
    #[must_use]
    pub fn capability(&self) -> NodeCapability {
        self.capability
    }

    /// Returns the explicitly allowlisted model identifiers (empty means any valid model).
    #[must_use]
    pub fn allowed_models(&self) -> &[String] {
        &self.allowed_models
    }

    /// Returns whether `model_id` is syntactically valid and permitted by this scope.
    #[must_use]
    pub fn allows_model(&self, model_id: &str) -> bool {
        if !is_valid_model_id(model_id) {
            return false;
        }
        if self.allowed_models.is_empty() {
            return true;
        }
        self.allowed_models
            .iter()
            .any(|allowed| allowed == model_id)
    }
}

fn is_valid_model_id(model_id: &str) -> bool {
    !model_id.is_empty()
        && model_id.len() <= MAX_MODEL_ID_LEN
        && model_id.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Registered credential binding a node token digest to an mTLS client certificate and scope.
#[derive(Clone)]
pub struct NodeCredentialRecord {
    token_digest: [u8; 32],
    node_id: Uuid,
    tenant_id: Uuid,
    cert_fingerprint: ClientCertFingerprint,
    issued_at_ms: u64,
    expires_at_ms: u64,
    scope: NodeScope,
    revoked: bool,
}

impl NodeCredentialRecord {
    /// Validates and constructs a new unrevoked node credential record.
    pub fn new(
        token_digest: [u8; 32],
        node_id: Uuid,
        tenant_id: Uuid,
        cert_fingerprint: ClientCertFingerprint,
        issued_at_ms: u64,
        expires_at_ms: u64,
        scope: NodeScope,
    ) -> Result<Self, NodeAuthError> {
        if token_digest == [0u8; 32] {
            return Err(NodeAuthError::InvalidTokenDigest);
        }
        if node_id.is_nil() {
            return Err(NodeAuthError::NilNodeId);
        }
        if tenant_id.is_nil() {
            return Err(NodeAuthError::NilTenant);
        }
        if expires_at_ms <= issued_at_ms || expires_at_ms - issued_at_ms > MAX_NODE_TOKEN_TTL_MS {
            return Err(NodeAuthError::InvalidTtl);
        }
        Ok(Self {
            token_digest,
            node_id,
            tenant_id,
            cert_fingerprint,
            issued_at_ms,
            expires_at_ms,
            scope,
            revoked: false,
        })
    }

    #[must_use]
    pub fn node_id(&self) -> Uuid {
        self.node_id
    }

    #[must_use]
    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    #[must_use]
    pub fn cert_fingerprint(&self) -> ClientCertFingerprint {
        self.cert_fingerprint
    }

    #[must_use]
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    #[must_use]
    pub fn scope(&self) -> &NodeScope {
        &self.scope
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
}

impl PartialEq for NodeCredentialRecord {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.token_digest.ct_eq(&other.token_digest))
            && self.node_id == other.node_id
            && self.tenant_id == other.tenant_id
            && self.cert_fingerprint == other.cert_fingerprint
            && self.issued_at_ms == other.issued_at_ms
            && self.expires_at_ms == other.expires_at_ms
            && self.scope == other.scope
            && self.revoked == other.revoked
    }
}

impl Eq for NodeCredentialRecord {}

impl fmt::Debug for NodeCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCredentialRecord")
            .field("token_digest", &"[REDACTED]")
            .field("node_id", &self.node_id)
            .field("tenant_id", &self.tenant_id)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("scope", &self.scope)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Verified node identity returned by [`NodeAuthenticator::verify_handshake`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNodeIdentity {
    tenant_id: Uuid,
    node_id: Uuid,
    scope: NodeScope,
    expires_at_ms: u64,
}

impl VerifiedNodeIdentity {
    #[must_use]
    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    #[must_use]
    pub fn node_id(&self) -> Uuid {
        self.node_id
    }

    #[must_use]
    pub fn scope(&self) -> &NodeScope {
        &self.scope
    }

    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

/// Pure fail-closed access policy evaluated during a node tunnel handshake.
///
/// Enforces deterministic precedence:
/// 1. Certificate fingerprint match (`CertMismatch`)
/// 2. Revocation state (`Revoked`)
/// 3. Half-open validity window `[issued_at_ms, expires_at_ms)` (`Expired`)
pub fn check_node_access_policy(
    cert_matches: bool,
    revoked: bool,
    now_ms: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<(), NodeAuthError> {
    if !cert_matches {
        return Err(NodeAuthError::CertMismatch);
    }
    if revoked {
        return Err(NodeAuthError::Revoked);
    }
    if now_ms < issued_at_ms || now_ms >= expires_at_ms {
        return Err(NodeAuthError::Expired);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct DigestKey([u8; 32]);

impl Hash for DigestKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for DigestKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for DigestKey {}

/// Constant-time HMAC-SHA256 + mTLS certificate fingerprint authenticator for remote nodes.
pub struct NodeAuthenticator {
    pepper: hmac::Key,
    records_by_digest: HashMap<DigestKey, NodeCredentialRecord>,
    digest_by_node_id: HashMap<Uuid, DigestKey>,
}

impl NodeAuthenticator {
    /// Constructs an authenticator from a non-zero 32-byte server pepper and initial records.
    ///
    /// Callers must provide a 32-byte CSPRNG-generated pepper; all-zero peppers are
    /// rejected with [`NodeAuthError::InvalidPepper`]. While the caller's [`Zeroizing`]
    /// input buffer is scrubbed on drop, note that `ring::hmac::Key` does not guarantee
    /// internal memory zeroization on drop.
    pub fn new(
        pepper: Zeroizing<[u8; 32]>,
        records: impl IntoIterator<Item = NodeCredentialRecord>,
    ) -> Result<Self, NodeAuthError> {
        if *pepper == [0u8; 32] {
            return Err(NodeAuthError::InvalidPepper);
        }
        let mut auth = Self {
            pepper: hmac::Key::new(hmac::HMAC_SHA256, pepper.as_ref()),
            records_by_digest: HashMap::new(),
            digest_by_node_id: HashMap::new(),
        };
        for record in records {
            auth.register(record)?;
        }
        Ok(auth)
    }

    /// Computes the keyed HMAC-SHA256 digest of a raw node bearer token.
    #[must_use]
    pub fn digest(&self, token: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(&self.pepper, token);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Registers a validated node credential record, rejecting duplicate digests or node IDs.
    pub fn register(&mut self, record: NodeCredentialRecord) -> Result<(), NodeAuthError> {
        let digest_key = DigestKey(record.token_digest);
        if self.records_by_digest.contains_key(&digest_key) {
            return Err(NodeAuthError::DuplicateTokenDigest);
        }
        if self.digest_by_node_id.contains_key(&record.node_id) {
            return Err(NodeAuthError::DuplicateNodeId);
        }
        self.digest_by_node_id.insert(record.node_id, digest_key);
        self.records_by_digest.insert(digest_key, record);
        Ok(())
    }

    /// Verifies a node handshake by validating the bearer token, mTLS certificate pin,
    /// revocation status, and token validity window at `now_ms`.
    pub fn verify_handshake(
        &self,
        token: &[u8],
        presented_cert: &ClientCertFingerprint,
        now_ms: u64,
    ) -> Result<VerifiedNodeIdentity, NodeAuthError> {
        if token.is_empty() {
            return Err(NodeAuthError::EmptyToken);
        }
        let candidate = DigestKey(self.digest(token));
        let record = self
            .records_by_digest
            .get(&candidate)
            .ok_or(NodeAuthError::UnknownToken)?;
        let cert_matches = record.cert_fingerprint == *presented_cert;
        check_node_access_policy(
            cert_matches,
            record.revoked,
            now_ms,
            record.issued_at_ms,
            record.expires_at_ms,
        )?;
        Ok(VerifiedNodeIdentity {
            tenant_id: record.tenant_id,
            node_id: record.node_id,
            scope: record.scope.clone(),
            expires_at_ms: record.expires_at_ms,
        })
    }

    /// Marks `node_id` as revoked. Returns `true` if the node exists, `false` otherwise.
    pub fn revoke_node(&mut self, node_id: Uuid) -> bool {
        let Some(digest_key) = self.digest_by_node_id.get(&node_id).copied() else {
            return false;
        };
        let Some(record) = self.records_by_digest.get_mut(&digest_key) else {
            return false;
        };
        record.revoked = true;
        true
    }

    /// Returns `true` if `node_id` is registered and currently revoked.
    #[must_use]
    pub fn is_revoked(&self, node_id: Uuid) -> bool {
        self.digest_by_node_id
            .get(&node_id)
            .and_then(|digest_key| self.records_by_digest.get(digest_key))
            .is_some_and(|record| record.revoked)
    }
}

impl fmt::Debug for NodeAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeAuthenticator")
            .field("registered_nodes", &self.records_by_digest.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pepper(seed: u8) -> Zeroizing<[u8; 32]> {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = seed.wrapping_add(1);
        Zeroizing::new(bytes)
    }

    fn uuid(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    fn cert(seed: &[u8]) -> ClientCertFingerprint {
        ClientCertFingerprint::from_der(seed).expect("valid cert DER")
    }

    #[test]
    fn constants_and_error_display_messages_are_distinct_and_secret_free() {
        assert_eq!(MAX_NODE_TOKEN_TTL_MS, 86_400_000);
        assert_eq!(MAX_ALLOWED_MODELS, 64);

        let errors = [
            NodeAuthError::InvalidPepper,
            NodeAuthError::InvalidTokenDigest,
            NodeAuthError::InvalidCertFingerprint,
            NodeAuthError::NilTenant,
            NodeAuthError::NilNodeId,
            NodeAuthError::InvalidTtl,
            NodeAuthError::InvalidScope,
            NodeAuthError::DuplicateTokenDigest,
            NodeAuthError::DuplicateNodeId,
            NodeAuthError::EmptyToken,
            NodeAuthError::UnknownToken,
            NodeAuthError::CertMismatch,
            NodeAuthError::Expired,
            NodeAuthError::Revoked,
        ];
        let mut messages = HashSet::new();
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty());
            assert!(messages.insert(rendered));
        }
    }

    #[test]
    fn client_cert_fingerprint_hashes_der_validates_zero_and_redacts_debug() {
        assert_eq!(
            ClientCertFingerprint::from_der(&[]),
            Err(NodeAuthError::InvalidCertFingerprint)
        );
        assert_eq!(
            ClientCertFingerprint::from_sha256([0u8; 32]),
            Err(NodeAuthError::InvalidCertFingerprint)
        );

        let der = b"fake-der-certificate-bytes-v1";
        let fp = ClientCertFingerprint::from_der(der).expect("valid der");
        let expected = digest::digest(&digest::SHA256, der);
        assert_eq!(fp.as_bytes().as_slice(), expected.as_ref());

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(expected.as_ref());
        let fp_same = ClientCertFingerprint::from_sha256(bytes).unwrap();
        assert_eq!(fp, fp_same);

        bytes[31] ^= 0x01;
        let fp_diff = ClientCertFingerprint::from_sha256(bytes).unwrap();
        assert_ne!(fp, fp_diff);

        let debug = format!("{fp:?}");
        assert_eq!(debug, "ClientCertFingerprint([REDACTED])");
        for byte in fp.as_bytes() {
            assert!(!debug.contains(&format!("{byte:02x}")));
            assert!(!debug.contains(&format!("{byte:02X}")));
        }
    }

    #[test]
    fn node_scope_validates_models_and_enforces_allowlist() {
        let wildcard = NodeScope::inference_only(Vec::new()).unwrap();
        assert_eq!(wildcard.capability(), NodeCapability::InferenceOnly);
        assert!(wildcard.allowed_models().is_empty());
        assert!(wildcard.allows_model("llama3.2:8b"));
        assert!(wildcard.allows_model("!~"));
        assert!(wildcard.allows_model(&"a".repeat(MAX_MODEL_ID_LEN)));
        assert!(!wildcard.allows_model(""));
        assert!(!wildcard.allows_model("has space"));
        assert!(!wildcard.allows_model("bad\nmodel"));
        assert!(!wildcard.allows_model("bad\tmodel"));
        assert!(!wildcard.allows_model("bad\x7fmodel"));
        assert!(!wildcard.allows_model("môdel"));
        assert!(!wildcard.allows_model(&"a".repeat(MAX_MODEL_ID_LEN + 1)));

        let restricted =
            NodeScope::inference_only(vec!["llama3.2:8b".to_owned(), "qwen2.5:14b".to_owned()])
                .unwrap();
        assert_eq!(restricted.allowed_models().len(), 2);
        assert!(restricted.allows_model("llama3.2:8b"));
        assert!(restricted.allows_model("qwen2.5:14b"));
        assert!(!restricted.allows_model("llama3.2:8b-instruct"));
        assert!(!restricted.allows_model("LLAMA3.2:8B"));
        assert!(!restricted.allows_model(""));
        assert!(!restricted.allows_model("llama3.2:8b "));

        // Exact limit succeeds, limit + 1 fails.
        let at_max: Vec<String> = (0..MAX_ALLOWED_MODELS).map(|i| format!("m-{i}")).collect();
        assert!(NodeScope::inference_only(at_max).is_ok());
        let over_max: Vec<String> = (0..=MAX_ALLOWED_MODELS).map(|i| format!("m-{i}")).collect();
        assert_eq!(
            NodeScope::inference_only(over_max),
            Err(NodeAuthError::InvalidScope)
        );

        // Duplicates and malformed identifiers fail.
        assert_eq!(
            NodeScope::inference_only(vec!["dup".to_owned(), "dup".to_owned()]),
            Err(NodeAuthError::InvalidScope)
        );
        for bad in [
            "",
            "bad id",
            "bad\nid",
            "bad\x7fid",
            "môdel",
            &"x".repeat(MAX_MODEL_ID_LEN + 1),
        ] {
            assert_eq!(
                NodeScope::inference_only(vec![bad.to_owned()]),
                Err(NodeAuthError::InvalidScope)
            );
        }
    }

    #[test]
    fn credential_record_validates_fields_ttl_and_redacts_debug() {
        let digest_bytes = [0xE7u8; 32];
        let node_id = uuid(0x1111);
        let tenant_id = uuid(0x2222);
        let fp = cert(b"node-cert-der");
        let scope = NodeScope::inference_only(vec!["llama3.2:8b".to_owned()]).unwrap();

        assert_eq!(
            NodeCredentialRecord::new(
                [0u8; 32],
                node_id,
                tenant_id,
                fp,
                1_000,
                2_000,
                scope.clone()
            ),
            Err(NodeAuthError::InvalidTokenDigest)
        );
        assert_eq!(
            NodeCredentialRecord::new(
                digest_bytes,
                Uuid::nil(),
                tenant_id,
                fp,
                1_000,
                2_000,
                scope.clone()
            ),
            Err(NodeAuthError::NilNodeId)
        );
        assert_eq!(
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                Uuid::nil(),
                fp,
                1_000,
                2_000,
                scope.clone()
            ),
            Err(NodeAuthError::NilTenant)
        );
        assert_eq!(
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000,
                scope.clone()
            ),
            Err(NodeAuthError::InvalidTtl)
        );
        assert_eq!(
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                2_000,
                1_000,
                scope.clone()
            ),
            Err(NodeAuthError::InvalidTtl)
        );
        assert_eq!(
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS + 1,
                scope.clone()
            ),
            Err(NodeAuthError::InvalidTtl)
        );

        let record = NodeCredentialRecord::new(
            digest_bytes,
            node_id,
            tenant_id,
            fp,
            1_000,
            1_000 + MAX_NODE_TOKEN_TTL_MS,
            scope.clone(),
        )
        .expect("exact 24h TTL must succeed");
        assert_eq!(record.node_id(), node_id);
        assert_eq!(record.tenant_id(), tenant_id);
        assert_eq!(record.cert_fingerprint(), fp);
        assert_eq!(record.issued_at_ms(), 1_000);
        assert_eq!(record.expires_at_ms(), 1_000 + MAX_NODE_TOKEN_TTL_MS);
        assert_eq!(record.scope(), &scope);
        assert!(!record.is_revoked());
        assert_eq!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                [0xE8u8; 32],
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                uuid(0x3333),
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                uuid(0x4444),
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                cert(b"other-cert-der"),
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_001,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                scope.clone()
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS - 1,
                scope
            )
            .unwrap()
        );
        assert_ne!(
            record,
            NodeCredentialRecord::new(
                digest_bytes,
                node_id,
                tenant_id,
                fp,
                1_000,
                1_000 + MAX_NODE_TOKEN_TTL_MS,
                NodeScope::inference_only(Vec::new()).unwrap()
            )
            .unwrap()
        );

        let mut revoked_record = record.clone();
        revoked_record.revoked = true;
        assert_ne!(record, revoked_record);
        assert!(revoked_record.is_revoked());

        assert!(DigestKey(digest_bytes) == DigestKey(digest_bytes));
        assert!(DigestKey(digest_bytes) != DigestKey([0xE8u8; 32]));
        let mut hasher_a = std::collections::hash_map::DefaultHasher::new();
        DigestKey(digest_bytes).hash(&mut hasher_a);
        let mut hasher_b = std::collections::hash_map::DefaultHasher::new();
        DigestKey([0xE8u8; 32]).hash(&mut hasher_b);
        assert_ne!(hasher_a.finish(), hasher_b.finish());

        let debug = format!("{record:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains(&node_id.to_string()));
        assert!(debug.contains(&tenant_id.to_string()));
        assert!(!debug.contains("231"));
        assert!(!debug.contains("e7"));
        assert!(!debug.contains("E7"));
    }

    #[test]
    fn check_node_access_policy_enforces_deterministic_fail_closed_precedence() {
        let issued = 1_000;
        let expires = 2_000;

        for cert_matches in [false, true] {
            for revoked in [false, true] {
                for now in [999, 1_000, 1_500, 1_999, 2_000, 2_500] {
                    let expected = if !cert_matches {
                        Err(NodeAuthError::CertMismatch)
                    } else if revoked {
                        Err(NodeAuthError::Revoked)
                    } else if now < issued || now >= expires {
                        Err(NodeAuthError::Expired)
                    } else {
                        Ok(())
                    };
                    assert_eq!(
                        check_node_access_policy(cert_matches, revoked, now, issued, expires),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn authenticator_validates_pepper_duplicates_handshake_revocation_and_debug() {
        assert!(matches!(
            NodeAuthenticator::new(Zeroizing::new([0u8; 32]), []),
            Err(NodeAuthError::InvalidPepper)
        ));

        let raw_pepper = [0xD3u8; 32];
        let mut auth = NodeAuthenticator::new(Zeroizing::new(raw_pepper), []).unwrap();
        let token_a = b"krm_node_secret_token_alpha";
        let token_b = b"krm_node_secret_token_beta";

        let expected_hmac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &raw_pepper), token_a);
        assert_eq!(auth.digest(token_a).as_slice(), expected_hmac.as_ref());
        assert_ne!(auth.digest(token_a), auth.digest(token_b));

        let other_auth = NodeAuthenticator::new(pepper(7), []).unwrap();
        assert_ne!(auth.digest(token_a), other_auth.digest(token_a));

        let node_a = uuid(101);
        let tenant_a = uuid(201);
        let fp_a = cert(b"cert-alpha");
        let scope_a = NodeScope::inference_only(vec!["llama3.2:8b".to_owned()]).unwrap();
        let rec_a = NodeCredentialRecord::new(
            auth.digest(token_a),
            node_a,
            tenant_a,
            fp_a,
            10_000,
            20_000,
            scope_a.clone(),
        )
        .unwrap();

        let node_b = uuid(102);
        let tenant_b = uuid(202);
        let fp_b = cert(b"cert-beta");
        let rec_b = NodeCredentialRecord::new(
            auth.digest(token_b),
            node_b,
            tenant_b,
            fp_b,
            10_000,
            20_000,
            NodeScope::inference_only(Vec::new()).unwrap(),
        )
        .unwrap();

        // Register an empty-token digest to prove empty tokens are still rejected.
        let rec_empty_digest = NodeCredentialRecord::new(
            auth.digest(b""),
            uuid(103),
            uuid(203),
            cert(b"cert-empty"),
            10_000,
            20_000,
            NodeScope::inference_only(Vec::new()).unwrap(),
        )
        .unwrap();

        let rec_a_expires_at_ms = rec_a.expires_at_ms();
        auth.register(rec_a.clone()).unwrap();
        auth.register(rec_b).unwrap();
        auth.register(rec_empty_digest).unwrap();

        // Duplicate token digest rejected without mutating state.
        let dup_digest = NodeCredentialRecord::new(
            auth.digest(token_a),
            uuid(999),
            tenant_a,
            fp_a,
            10_000,
            20_000,
            scope_a.clone(),
        )
        .unwrap();
        assert_eq!(
            auth.register(dup_digest),
            Err(NodeAuthError::DuplicateTokenDigest)
        );
        assert!(!auth.is_revoked(uuid(999)));

        // Duplicate node_id rejected without mutating state.
        let dup_node = NodeCredentialRecord::new(
            auth.digest(b"brand_new_token"),
            node_a,
            tenant_a,
            fp_a,
            10_000,
            20_000,
            scope_a.clone(),
        )
        .unwrap();
        assert_eq!(auth.register(dup_node), Err(NodeAuthError::DuplicateNodeId));
        assert_eq!(
            auth.verify_handshake(b"brand_new_token", &fp_a, 15_000),
            Err(NodeAuthError::UnknownToken)
        );

        // Constructor accepts valid initial records and propagates duplicates.
        let seeded = NodeAuthenticator::new(Zeroizing::new(raw_pepper), [rec_a.clone()]).unwrap();
        assert_eq!(
            seeded
                .verify_handshake(token_a, &fp_a, 15_000)
                .unwrap()
                .node_id(),
            node_a
        );
        assert!(matches!(
            NodeAuthenticator::new(pepper(5), [rec_a.clone(), rec_a]),
            Err(NodeAuthError::DuplicateTokenDigest)
        ));

        // Handshake checks: empty, unknown, tampered, cert mismatch, expiry boundaries, valid.
        assert_eq!(
            auth.verify_handshake(b"", &fp_a, 15_000),
            Err(NodeAuthError::EmptyToken)
        );
        assert_eq!(
            auth.verify_handshake(b"unknown-token", &fp_a, 15_000),
            Err(NodeAuthError::UnknownToken)
        );
        let mut tampered = token_a.to_vec();
        tampered[0] ^= 0x01;
        assert_eq!(
            auth.verify_handshake(&tampered, &fp_a, 15_000),
            Err(NodeAuthError::UnknownToken)
        );
        assert_eq!(
            auth.verify_handshake(token_a, &fp_b, 15_000),
            Err(NodeAuthError::CertMismatch)
        );
        assert_eq!(
            auth.verify_handshake(token_a, &fp_a, 9_999),
            Err(NodeAuthError::Expired)
        );
        assert_eq!(
            auth.verify_handshake(token_a, &fp_a, 20_000),
            Err(NodeAuthError::Expired)
        );

        let id_start = auth
            .verify_handshake(token_a, &fp_a, 10_000)
            .expect("exact issued_at_ms must succeed");
        assert_eq!(id_start.tenant_id(), tenant_a);
        assert_eq!(id_start.node_id(), node_a);
        assert_eq!(id_start.scope(), &scope_a);
        assert_eq!(id_start.expires_at_ms(), rec_a_expires_at_ms);

        let id_end = auth
            .verify_handshake(token_a, &fp_a, 19_999)
            .expect("expires_at_ms - 1 must succeed");
        assert_eq!(id_end, id_start);
        assert_eq!(id_end.expires_at_ms(), rec_a_expires_at_ms);

        // Revocation lifecycle and isolation.
        assert!(!auth.is_revoked(uuid(404)));
        assert!(!auth.revoke_node(uuid(404)));
        assert!(!auth.is_revoked(node_a));
        assert!(auth.revoke_node(node_a));
        assert!(auth.is_revoked(node_a));
        assert!(!auth.is_revoked(node_b));
        assert_eq!(
            auth.verify_handshake(token_a, &fp_a, 15_000),
            Err(NodeAuthError::Revoked)
        );
        // CertMismatch still takes precedence over Revoked.
        assert_eq!(
            auth.verify_handshake(token_a, &fp_b, 15_000),
            Err(NodeAuthError::CertMismatch)
        );
        // Node B remains unaffected.
        assert_eq!(
            auth.verify_handshake(token_b, &fp_b, 15_000)
                .unwrap()
                .node_id(),
            node_b
        );

        // Debug redacts pepper, digests, and certificates.
        let auth_debug = format!("{auth:?}");
        assert_eq!(auth_debug, "NodeAuthenticator { registered_nodes: 3 }");
        assert!(!auth_debug.contains("211"));
        assert!(!auth_debug.contains("d3"));
        assert!(!auth_debug.contains("D3"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{NodeAuthError, check_node_access_policy};

    #[kani::proof]
    fn prove_node_access_policy_fail_closed() {
        let cert_matches: bool = kani::any();
        let revoked: bool = kani::any();
        let now_ms: u64 = kani::any();
        let issued_at_ms: u64 = kani::any();
        let expires_at_ms: u64 = kani::any();

        let result =
            check_node_access_policy(cert_matches, revoked, now_ms, issued_at_ms, expires_at_ms);
        let expected_ok =
            cert_matches && !revoked && now_ms >= issued_at_ms && now_ms < expires_at_ms;
        assert_eq!(result.is_ok(), expected_ok);

        if !cert_matches {
            assert_eq!(result, Err(NodeAuthError::CertMismatch));
        } else if revoked {
            assert_eq!(result, Err(NodeAuthError::Revoked));
        } else if now_ms < issued_at_ms || now_ms >= expires_at_ms {
            assert_eq!(result, Err(NodeAuthError::Expired));
        } else {
            assert_eq!(result, Ok(()));
        }
    }
}
