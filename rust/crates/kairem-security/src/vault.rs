//! Tenant-bound BYOK envelope encryption (ADR-005, I-02, I-03).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::fmt;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 32;
pub const MIN_SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEK_LEN: usize = 32;
pub const DEK_LEN: usize = 32;
pub const MAX_PROVIDER_ID_LEN: usize = 64;

const TAG_LEN: usize = 16;
const DEK_INFO: &[u8] = b"kairem.byok.dek.v1";
const AAD_DOMAIN: &[u8] = b"kairem.byok.aad.v1";

/// Errors returned by BYOK vault metadata validation and envelope operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    InvalidKek,
    InvalidPlaintext,
    NilTenant,
    NilKeyId,
    InvalidProviderId,
    InvalidKekVersion,
    InvalidSaltLength,
    InvalidNonceLength,
    InvalidCiphertext,
    RandomnessFailed,
    EncryptionFailed,
    DecryptionFailed,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidKek => "master KEK must not be all zeros",
            Self::InvalidPlaintext => "BYOK plaintext secret must not be empty",
            Self::NilTenant => "tenant ID must not be nil",
            Self::NilKeyId => "key ID must not be nil",
            Self::InvalidProviderId => "provider ID must be 1..=64 ASCII [A-Za-z0-9._:-] bytes",
            Self::InvalidKekVersion => {
                "KEK version is zero, unknown, or invalid for this operation"
            }
            Self::InvalidSaltLength => "per-secret salt must be at least 16 bytes",
            Self::InvalidNonceLength => "AES-GCM nonce must be 12 bytes",
            Self::InvalidCiphertext => "ciphertext must contain at least 1 byte plus 16-byte tag",
            Self::RandomnessFailed => "system CSPRNG failed to generate random bytes",
            Self::EncryptionFailed => "failed to seal BYOK secret",
            Self::DecryptionFailed => "failed to authenticate and open BYOK secret",
        };
        f.write_str(message)
    }
}

impl std::error::Error for VaultError {}

/// Validated binding metadata authenticated as AES-256-GCM AAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyMetadata {
    tenant_id: Uuid,
    provider_id: String,
    key_id: Uuid,
    kek_version: u32,
}

impl KeyMetadata {
    pub fn new(
        tenant_id: Uuid,
        provider_id: impl Into<String>,
        key_id: Uuid,
        kek_version: u32,
    ) -> Result<Self, VaultError> {
        if tenant_id.is_nil() {
            return Err(VaultError::NilTenant);
        }
        if key_id.is_nil() {
            return Err(VaultError::NilKeyId);
        }
        if kek_version == 0 {
            return Err(VaultError::InvalidKekVersion);
        }
        let provider_id = provider_id.into();
        if provider_id.is_empty()
            || provider_id.len() > MAX_PROVIDER_ID_LEN
            || !provider_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(VaultError::InvalidProviderId);
        }
        Ok(Self {
            tenant_id,
            provider_id,
            key_id,
            kek_version,
        })
    }

    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn key_id(&self) -> Uuid {
        self.key_id
    }

    pub fn kek_version(&self) -> u32 {
        self.kek_version
    }
}

/// Encrypted BYOK envelope persisted in storage (ciphertext includes 16B GCM tag).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedByokRecord {
    pub kek_version: u32,
    pub salt: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedByokRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedByokRecord")
            .field("kek_version", &self.kek_version)
            .field("salt_len", &self.salt.len())
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Versioned 256-bit Master Key Encryption Key scrubbed on drop (`I-02`).
#[derive(Clone)]
pub struct MasterKek {
    version: u32,
    key: Zeroizing<[u8; KEK_LEN]>,
}

impl MasterKek {
    pub fn new(version: u32, key: Zeroizing<[u8; KEK_LEN]>) -> Result<Self, VaultError> {
        if version == 0 {
            return Err(VaultError::InvalidKekVersion);
        }
        if bool::from(key.ct_eq(&[0u8; KEK_LEN])) {
            return Err(VaultError::InvalidKek);
        }
        Ok(Self { version, key })
    }

    pub fn version(&self) -> u32 {
        self.version
    }
}

impl fmt::Debug for MasterKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKek")
            .field("version", &self.version)
            .finish()
    }
}

struct DekKeyType;

impl hkdf::KeyType for DekKeyType {
    fn len(&self) -> usize {
        DEK_LEN
    }
}

/// Multi-version tenant-bound BYOK envelope encryption vault.
pub struct ByokVault {
    active_version: u32,
    keks: BTreeMap<u32, MasterKek>,
    rng: SystemRandom,
}

impl ByokVault {
    /// Creates a vault with `active_kek` as the active sealing key.
    #[must_use]
    pub fn new(active_kek: MasterKek) -> Self {
        let active_version = active_kek.version();
        let mut keks = BTreeMap::new();
        keks.insert(active_version, active_kek);
        Self {
            active_version,
            keks,
            rng: SystemRandom::new(),
        }
    }

    /// Returns the currently active KEK version used for sealing new records.
    pub fn active_kek_version(&self) -> u32 {
        self.active_version
    }

    /// Registers a legacy KEK strictly older than `active_version` for opening previously sealed records.
    pub fn add_legacy_kek(&mut self, kek: MasterKek) -> Result<(), VaultError> {
        if kek.version() >= self.active_version || self.keks.contains_key(&kek.version()) {
            return Err(VaultError::InvalidKekVersion);
        }
        self.keks.insert(kek.version(), kek);
        Ok(())
    }

    /// Rotates the active sealing key to a strictly newer version, keeping older KEKs for reads.
    pub fn rotate_kek(&mut self, new_active: MasterKek) -> Result<(), VaultError> {
        let next_version = new_active.version();
        if next_version <= self.active_version {
            return Err(VaultError::InvalidKekVersion);
        }
        self.keks.insert(next_version, new_active);
        self.active_version = next_version;
        Ok(())
    }

    /// Encrypts a tenant BYOK secret under a per-secret HKDF-SHA256 DEK and canonical AAD.
    pub fn seal(
        &self,
        meta: &KeyMetadata,
        plaintext: &[u8],
    ) -> Result<SealedByokRecord, VaultError> {
        if plaintext.is_empty() {
            return Err(VaultError::InvalidPlaintext);
        }
        if meta.kek_version() != self.active_version {
            return Err(VaultError::InvalidKekVersion);
        }
        let kek = self
            .keks
            .get(&meta.kek_version())
            .ok_or(VaultError::InvalidKekVersion)?;

        let mut salt = vec![0u8; SALT_LEN];
        self.rng
            .fill(&mut salt)
            .map_err(|_| VaultError::RandomnessFailed)?;
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| VaultError::RandomnessFailed)?;

        let dek =
            derive_dek(kek, meta.tenant_id(), &salt).map_err(|()| VaultError::EncryptionFailed)?;
        let cipher =
            Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| VaultError::EncryptionFailed)?;
        let aad = canonical_aad(meta);
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;

        Ok(SealedByokRecord {
            kek_version: meta.kek_version(),
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Authenticates AAD + ciphertext and returns decrypted secret bytes inside `Zeroizing`.
    pub fn open(
        &self,
        meta: &KeyMetadata,
        record: &SealedByokRecord,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if record.salt.len() < MIN_SALT_LEN {
            return Err(VaultError::InvalidSaltLength);
        }
        if record.ciphertext.len() <= TAG_LEN {
            return Err(VaultError::InvalidCiphertext);
        }
        if record.kek_version != meta.kek_version() {
            return Err(VaultError::DecryptionFailed);
        }
        let kek = self
            .keks
            .get(&meta.kek_version())
            .ok_or(VaultError::InvalidKekVersion)?;

        let dek = derive_dek(kek, meta.tenant_id(), &record.salt)
            .map_err(|()| VaultError::DecryptionFailed)?;
        let cipher =
            Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| VaultError::DecryptionFailed)?;
        let aad = canonical_aad(meta);
        let plaintext = cipher
            .decrypt(
                &Nonce::from(record.nonce),
                Payload {
                    msg: record.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?;

        Ok(Zeroizing::new(plaintext))
    }
}

impl fmt::Debug for ByokVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<u32> = self.keks.keys().copied().collect();
        f.debug_struct("ByokVault")
            .field("active_version", &self.active_version)
            .field("kek_versions", &versions)
            .finish()
    }
}

fn derive_dek(
    kek: &MasterKek,
    tenant_id: Uuid,
    salt: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, ()> {
    let mut hkdf_salt_bytes = Vec::with_capacity(16 + salt.len());
    hkdf_salt_bytes.extend_from_slice(tenant_id.as_bytes());
    hkdf_salt_bytes.extend_from_slice(salt);

    let hkdf_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &hkdf_salt_bytes);
    let prk = hkdf_salt.extract(kek.key.as_ref());
    let okm = prk.expand(&[DEK_INFO], DekKeyType).map_err(|_| ())?;

    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    okm.fill(dek.as_mut()).map_err(|_| ())?;
    Ok(dek)
}

fn canonical_aad(meta: &KeyMetadata) -> Vec<u8> {
    let provider = meta.provider_id().as_bytes();
    let provider_len = u32::try_from(provider.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 16 + 16 + 4 + 4 + provider.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(meta.tenant_id().as_bytes());
    aad.extend_from_slice(meta.key_id().as_bytes());
    aad.extend_from_slice(&meta.kek_version().to_be_bytes());
    aad.extend_from_slice(&provider_len.to_be_bytes());
    aad.extend_from_slice(provider);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn kek(version: u32, seed: u8) -> MasterKek {
        let mut bytes = [0u8; KEK_LEN];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = seed.wrapping_add(i as u8).wrapping_mul(37).max(1);
        }
        MasterKek::new(version, Zeroizing::new(bytes)).unwrap()
    }

    fn meta(tenant: u128, provider: &str, key_id: u128, kek_version: u32) -> KeyMetadata {
        KeyMetadata::new(
            Uuid::from_u128(tenant),
            provider,
            Uuid::from_u128(key_id),
            kek_version,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_is_probabilistic_and_hides_plaintext() {
        let vault = ByokVault::new(kek(1, 0x11));
        let m = meta(1, "openai", 10, 1);
        let secret = b"sk-live-secret-byok-token-9876543210";

        let r1 = vault.seal(&m, secret).unwrap();
        let r2 = vault.seal(&m, secret).unwrap();

        assert_eq!(r1.kek_version, 1);
        assert_eq!(r1.salt.len(), SALT_LEN);
        assert_ne!(r1.salt, r2.salt);
        assert_ne!(r1.nonce, r2.nonce);
        assert_ne!(r1.ciphertext, r2.ciphertext);
        assert!(!r1.ciphertext.windows(secret.len()).any(|w| w == secret));

        assert_eq!(vault.open(&m, &r1).unwrap().as_slice(), secret);
        assert_eq!(vault.open(&m, &r2).unwrap().as_slice(), secret);
    }

    #[test]
    fn rejects_cross_tenant_provider_row_version_and_wrong_kek_transplants() {
        let vault = ByokVault::new(kek(1, 0x22));
        let m = meta(1, "openai", 10, 1);
        let record = vault.seal(&m, b"sk-tenant-a-secret").unwrap();

        // Cross-tenant, cross-provider, cross-row/same-tenant, and wrong kek_version.
        assert_eq!(
            vault.open(&meta(2, "openai", 10, 1), &record),
            Err(VaultError::DecryptionFailed)
        );
        assert_eq!(
            vault.open(&meta(1, "anthropic", 10, 1), &record),
            Err(VaultError::DecryptionFailed)
        );
        assert_eq!(
            vault.open(&meta(1, "openai", 11, 1), &record),
            Err(VaultError::DecryptionFailed)
        );
        assert_eq!(
            vault.open(&meta(1, "openai", 10, 2), &record),
            Err(VaultError::DecryptionFailed)
        );

        // Different KEK with same version number must fail authentication.
        let other_vault = ByokVault::new(kek(1, 0x99));
        assert_eq!(
            other_vault.open(&m, &record),
            Err(VaultError::DecryptionFailed)
        );

        // Tampered record.kek_version against original metadata must fail.
        let mut tampered_ver = record.clone();
        tampered_ver.kek_version = 2;
        assert_eq!(
            vault.open(&m, &tampered_ver),
            Err(VaultError::DecryptionFailed)
        );

        // Unknown KEK version when both metadata and record claim it.
        let mut unknown = record;
        unknown.kek_version = 9;
        assert_eq!(
            vault.open(&meta(1, "openai", 10, 9), &unknown),
            Err(VaultError::InvalidKekVersion)
        );
    }

    #[test]
    fn single_bit_flip_in_ciphertext_tag_nonce_or_salt_fails_open() {
        let vault = ByokVault::new(kek(1, 0x33));
        let m = meta(1, "gemini", 20, 1);
        let record = vault.seal(&m, b"AIza-secret-payload").unwrap();

        let mut bad_ct = record.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert_eq!(vault.open(&m, &bad_ct), Err(VaultError::DecryptionFailed));

        let mut bad_tag = record.clone();
        let last = bad_tag.ciphertext.len() - 1;
        bad_tag.ciphertext[last] ^= 0x80;
        assert_eq!(vault.open(&m, &bad_tag), Err(VaultError::DecryptionFailed));

        let mut bad_nonce = record.clone();
        bad_nonce.nonce[5] ^= 0x04;
        assert_eq!(
            vault.open(&m, &bad_nonce),
            Err(VaultError::DecryptionFailed)
        );

        let mut bad_salt = record;
        bad_salt.salt[0] ^= 0x02;
        assert_eq!(vault.open(&m, &bad_salt), Err(VaultError::DecryptionFailed));
    }

    #[test]
    fn validates_all_invalid_inputs_and_error_variants() {
        let t = Uuid::from_u128(1);
        let k = Uuid::from_u128(2);

        assert_eq!(
            MasterKek::new(0, Zeroizing::new([1u8; KEK_LEN])).unwrap_err(),
            VaultError::InvalidKekVersion
        );
        assert_eq!(
            MasterKek::new(1, Zeroizing::new([0u8; KEK_LEN])).unwrap_err(),
            VaultError::InvalidKek
        );
        assert_eq!(
            KeyMetadata::new(Uuid::nil(), "openai", k, 1),
            Err(VaultError::NilTenant)
        );
        assert_eq!(
            KeyMetadata::new(t, "openai", Uuid::nil(), 1),
            Err(VaultError::NilKeyId)
        );
        assert_eq!(
            KeyMetadata::new(t, "openai", k, 0),
            Err(VaultError::InvalidKekVersion)
        );
        for bad_provider in [
            "",
            "open ai",
            "openai/v1",
            "openai\n",
            &"a".repeat(MAX_PROVIDER_ID_LEN + 1),
        ] {
            assert_eq!(
                KeyMetadata::new(t, bad_provider, k, 1),
                Err(VaultError::InvalidProviderId)
            );
        }

        let vault = ByokVault::new(kek(1, 0x44));
        let m = meta(1, "openai.v1_us-east:1", 2, 1);
        assert_eq!(m.tenant_id(), t);
        assert_eq!(m.key_id(), k);
        assert_eq!(m.provider_id(), "openai.v1_us-east:1");
        assert_eq!(vault.seal(&m, b""), Err(VaultError::InvalidPlaintext));
        assert_eq!(
            vault.seal(&meta(1, "openai", 2, 2), b"secret"),
            Err(VaultError::InvalidKekVersion)
        );

        let short_salt = SealedByokRecord {
            kek_version: 1,
            salt: vec![1u8; MIN_SALT_LEN - 1],
            nonce: [0u8; NONCE_LEN],
            ciphertext: vec![0u8; TAG_LEN + 1],
        };
        assert_eq!(
            vault.open(&m, &short_salt),
            Err(VaultError::InvalidSaltLength)
        );

        // Exact MIN_SALT_LEN (16-byte) salt record opens cleanly.
        let min_salt = vec![0xA5u8; MIN_SALT_LEN];
        let min_nonce = [0x5Au8; NONCE_LEN];
        let dek = derive_dek(&kek(1, 0x44), m.tenant_id(), &min_salt).unwrap();
        let cipher = Aes256Gcm::new_from_slice(dek.as_ref()).unwrap();
        let aad = canonical_aad(&m);
        let ct = cipher
            .encrypt(
                &Nonce::from(min_nonce),
                Payload {
                    msg: b"min-salt-secret",
                    aad: &aad,
                },
            )
            .unwrap();
        let exact_min_salt_record = SealedByokRecord {
            kek_version: 1,
            salt: min_salt,
            nonce: min_nonce,
            ciphertext: ct,
        };
        assert_eq!(
            vault.open(&m, &exact_min_salt_record).unwrap().as_slice(),
            b"min-salt-secret"
        );

        for ct_len in [0, TAG_LEN] {
            let short_ct = SealedByokRecord {
                kek_version: 1,
                salt: vec![1u8; SALT_LEN],
                nonce: [0u8; NONCE_LEN],
                ciphertext: vec![0u8; ct_len],
            };
            assert_eq!(
                vault.open(&m, &short_ct),
                Err(VaultError::InvalidCiphertext)
            );
        }

        // All 12 VaultError Display messages are distinct and non-empty.
        let all_errors = [
            VaultError::InvalidKek,
            VaultError::InvalidPlaintext,
            VaultError::NilTenant,
            VaultError::NilKeyId,
            VaultError::InvalidProviderId,
            VaultError::InvalidKekVersion,
            VaultError::InvalidSaltLength,
            VaultError::InvalidNonceLength,
            VaultError::InvalidCiphertext,
            VaultError::RandomnessFailed,
            VaultError::EncryptionFailed,
            VaultError::DecryptionFailed,
        ];
        let rendered: HashSet<String> = all_errors.iter().map(ToString::to_string).collect();
        assert_eq!(rendered.len(), all_errors.len());
        assert!(rendered.iter().all(|s| !s.is_empty()));
    }

    #[test]
    fn multi_version_kek_rotation_and_legacy_lookup() {
        let mut vault = ByokVault::new(kek(1, 0x55));
        let m_v1 = meta(1, "anthropic", 30, 1);
        let rec_v1 = vault.seal(&m_v1, b"sk-ant-v1-secret").unwrap();

        vault.rotate_kek(kek(2, 0x66)).unwrap();
        assert_eq!(vault.active_kek_version(), 2);
        assert_eq!(
            vault.rotate_kek(kek(2, 0x77)),
            Err(VaultError::InvalidKekVersion)
        );
        assert_eq!(
            vault.add_legacy_kek(kek(1, 0x88)),
            Err(VaultError::InvalidKekVersion)
        );

        // Legacy v1 record still opens under v1 metadata, fails under v2 metadata.
        assert_eq!(
            vault.open(&m_v1, &rec_v1).unwrap().as_slice(),
            b"sk-ant-v1-secret"
        );
        let m_v2 = meta(1, "anthropic", 30, 2);
        assert_eq!(
            vault.open(&m_v2, &rec_v1),
            Err(VaultError::DecryptionFailed)
        );

        // New seals require active v2 and succeed.
        assert_eq!(
            vault.seal(&m_v1, b"new"),
            Err(VaultError::InvalidKekVersion)
        );
        let rec_v2 = vault.seal(&m_v2, b"sk-ant-v2-secret").unwrap();
        assert_eq!(rec_v2.kek_version, 2);
        assert_eq!(
            vault.open(&m_v2, &rec_v2).unwrap().as_slice(),
            b"sk-ant-v2-secret"
        );

        // Fresh v2 vault rejects rotating to lower/equal version and rejects non-legacy >= active_version.
        let mut fresh = ByokVault::new(kek(2, 0x66));
        assert_eq!(
            fresh.rotate_kek(kek(1, 0x55)),
            Err(VaultError::InvalidKekVersion)
        );
        assert_eq!(
            fresh.rotate_kek(kek(2, 0x77)),
            Err(VaultError::InvalidKekVersion)
        );
        assert_eq!(
            fresh.add_legacy_kek(kek(2, 0x77)),
            Err(VaultError::InvalidKekVersion)
        );
        assert_eq!(
            fresh.add_legacy_kek(kek(3, 0x77)),
            Err(VaultError::InvalidKekVersion)
        );
        fresh.add_legacy_kek(kek(1, 0x55)).unwrap();
        assert_eq!(
            fresh.add_legacy_kek(kek(1, 0x88)),
            Err(VaultError::InvalidKekVersion)
        );
        assert_eq!(
            fresh.open(&m_v1, &rec_v1).unwrap().as_slice(),
            b"sk-ant-v1-secret"
        );
    }

    #[test]
    fn debug_output_redacts_kek_and_record_bytes() {
        let mut raw_kek = [0u8; KEK_LEN];
        raw_kek.copy_from_slice(b"SUPER_SECRET_KEK_MATERIAL_012345");
        let master = MasterKek::new(3, Zeroizing::new(raw_kek)).unwrap();
        let master_dbg = format!("{master:?}");
        assert!(master_dbg.contains("version: 3"));
        assert!(!master_dbg.contains("SUPER_SECRET"));
        assert!(!master_dbg.contains(&format!("{}", b'S')));

        let vault = ByokVault::new(master);
        let vault_dbg = format!("{vault:?}");
        assert!(vault_dbg.contains("active_version: 3"));
        assert!(!vault_dbg.contains("SUPER_SECRET"));

        let record = vault
            .seal(&meta(1, "openai", 40, 3), b"sk-top-secret")
            .unwrap();
        let rec_dbg = format!("{record:?}");
        assert!(rec_dbg.contains("kek_version: 3"));
        assert!(rec_dbg.contains("salt_len: 32"));
        assert!(rec_dbg.contains("nonce_len: 12"));
        assert!(rec_dbg.contains("ciphertext_len:"));
        assert!(!rec_dbg.contains(&format!("{:?}", record.salt)));
        assert!(!rec_dbg.contains(&format!("{:?}", record.nonce)));
        assert!(!rec_dbg.contains(&format!("{:?}", record.ciphertext)));
    }
}
