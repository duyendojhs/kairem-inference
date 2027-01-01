//! Tenant-isolated prefix-affinity fingerprinting and consistent hashing (`I-01`, `I-03`).
//!
//! Raw prompt prefixes are never retained: only 32-byte keyed HMAC-SHA256 digests bound to
//! the verified `tenant_id` are derived and scored.

use std::fmt;

use ring::hmac;

/// 32-byte secret key used to derive tenant-isolated prefix fingerprints.
///
/// Debug and Display formatting are redacted (`I-02`), and key bytes are zeroed on drop.
#[derive(Clone)]
pub struct PrefixAffinityKey([u8; 32]);

impl PrefixAffinityKey {
    /// Wraps a 32-byte secret key for prefix-affinity HMAC derivation.
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PrefixAffinityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrefixAffinityKey([redacted])")
    }
}

impl fmt::Display for PrefixAffinityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Drop for PrefixAffinityKey {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = std::hint::black_box(self.0.as_slice());
    }
}

/// Derives a tenant-isolated 32-byte prefix fingerprint via HMAC-SHA256 over
/// `tenant_id || 0x00 || normalized_prefix` (`I-01`, `I-03`).
#[must_use]
pub fn prefix_fingerprint(
    key: &PrefixAffinityKey,
    tenant_id: [u8; 16],
    normalized_prefix: &[u8],
) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let mut ctx = hmac::Context::with_key(&signing_key);
    ctx.update(&tenant_id);
    ctx.update(&[0x00]);
    ctx.update(normalized_prefix);
    let tag = ctx.sign();

    let mut digest = [0u8; 32];
    digest.copy_from_slice(tag.as_ref());
    digest
}

/// Computes a deterministic, overflow-free weighted consistent-hash (rendezvous) score
/// for `(fingerprint, provider_id, key_id, weight)`.
///
/// Higher scores take precedence when routing with prefix affinity enabled.
#[must_use]
pub fn affinity_score(fingerprint: &[u8; 32], provider_id: &str, key_id: &str, weight: u32) -> u64 {
    if weight == 0 {
        return 0;
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, fingerprint);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(&(provider_id.len() as u64).to_be_bytes());
    ctx.update(provider_id.as_bytes());
    ctx.update(&[0x00]);
    ctx.update(&(key_id.len() as u64).to_be_bytes());
    ctx.update(key_id.as_bytes());
    let tag = ctx.sign();

    let mut raw_bytes = [0u8; 8];
    raw_bytes.copy_from_slice(&tag.as_ref()[..8]);
    let base = u64::from_be_bytes(raw_bytes);

    // `(u64::MAX as u128 * u32::MAX as u128) >> 32 < u64::MAX`, so the shift never overflows `u64`.
    let scaled = (u128::from(base) * u128::from(weight)) >> 32;
    scaled as u64
}
