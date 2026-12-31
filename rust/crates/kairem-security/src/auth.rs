//! Gateway API key authentication and verified tenant context derivation.

use ring::hmac;
use std::collections::HashMap;
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Errors returned when constructing authentication state or active keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidPepper,
    InvalidKeyDigest,
    NilTenant,
    NilPrincipal,
    DuplicateKeyDigest,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidPepper => "authentication pepper must not be all zeros",
            Self::InvalidKeyDigest => "active key digest must not be all zeros",
            Self::NilTenant => "tenant ID must not be nil",
            Self::NilPrincipal => "principal ID must not be nil",
            Self::DuplicateKeyDigest => "duplicate active key digest",
        };
        f.write_str(message)
    }
}

impl std::error::Error for AuthError {}

/// Verified tenant and principal identity established by [`Authenticator::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantContext {
    tenant: Uuid,
    principal: Uuid,
}

impl TenantContext {
    pub fn tenant(&self) -> Uuid {
        self.tenant
    }

    pub fn principal(&self) -> Uuid {
        self.principal
    }
}

/// Active gateway credential digest bound to a tenant and principal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ActiveKey {
    digest: [u8; 32],
    tenant: Uuid,
    principal: Uuid,
}

impl ActiveKey {
    pub fn new(digest: [u8; 32], tenant: Uuid, principal: Uuid) -> Result<Self, AuthError> {
        if digest == [0u8; 32] {
            return Err(AuthError::InvalidKeyDigest);
        }
        if tenant.is_nil() {
            return Err(AuthError::NilTenant);
        }
        if principal.is_nil() {
            return Err(AuthError::NilPrincipal);
        }
        Ok(Self {
            digest,
            tenant,
            principal,
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn tenant(&self) -> Uuid {
        self.tenant
    }

    pub fn principal(&self) -> Uuid {
        self.principal
    }
}

impl fmt::Debug for ActiveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveKey")
            .field("digest", &"[REDACTED]")
            .field("tenant", &self.tenant)
            .field("principal", &self.principal)
            .finish()
    }
}

/// Constant-time HMAC-SHA256 gateway credential authenticator.
pub struct Authenticator {
    pepper: hmac::Key,
    keys: HashMap<[u8; 32], ActiveKey>,
}

impl Authenticator {
    pub fn new(
        pepper: Zeroizing<[u8; 32]>,
        active: impl IntoIterator<Item = ActiveKey>,
    ) -> Result<Self, AuthError> {
        if *pepper == [0u8; 32] {
            return Err(AuthError::InvalidPepper);
        }
        let pepper_key = hmac::Key::new(hmac::HMAC_SHA256, pepper.as_ref());
        let mut keys = HashMap::new();
        for key in active {
            if keys.insert(key.digest, key).is_some() {
                return Err(AuthError::DuplicateKeyDigest);
            }
        }
        Ok(Self {
            pepper: pepper_key,
            keys,
        })
    }

    pub fn digest(&self, credential: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(&self.pepper, credential);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub fn verify(&self, credential: &[u8]) -> Option<TenantContext> {
        if credential.is_empty() {
            return None;
        }
        let candidate = self.digest(credential);
        let key = self.keys.get(&candidate)?;
        // ring 0.17.14 deprecated `ring::constant_time` ahead of 0.18; it remains
        // backed by constant-time slice verification without a second HMAC pass.
        #[allow(deprecated)]
        ring::constant_time::verify_slices_are_equal(&candidate, &key.digest).ok()?;
        Some(TenantContext {
            tenant: key.tenant,
            principal: key.principal,
        })
    }
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("active_keys", &self.keys.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;

    fn pepper(seed: u8) -> Zeroizing<[u8; 32]> {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = seed.wrapping_add(1);
        Zeroizing::new(bytes)
    }

    fn uuid(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    #[test]
    fn auth_error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            AuthError::InvalidPepper,
            AuthError::InvalidKeyDigest,
            AuthError::NilTenant,
            AuthError::NilPrincipal,
            AuthError::DuplicateKeyDigest,
        ];
        let mut messages = HashSet::new();
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty());
            assert!(messages.insert(rendered));
        }
    }

    #[test]
    fn active_key_validates_inputs_and_exposes_accessors() {
        let mut digest = [0u8; 32];
        digest[31] = 0x5A;
        let tenant = uuid(1);
        let principal = uuid(2);

        assert_eq!(
            ActiveKey::new([0u8; 32], tenant, principal),
            Err(AuthError::InvalidKeyDigest)
        );
        assert_eq!(
            ActiveKey::new(digest, Uuid::nil(), principal),
            Err(AuthError::NilTenant)
        );
        assert_eq!(
            ActiveKey::new(digest, tenant, Uuid::nil()),
            Err(AuthError::NilPrincipal)
        );

        let key = ActiveKey::new(digest, tenant, principal).unwrap();
        assert_eq!(key.digest(), digest);
        assert_eq!(key.tenant(), tenant);
        assert_eq!(key.principal(), principal);
    }

    #[test]
    fn authenticator_rejects_zero_pepper_and_duplicate_digests() {
        let tenant_a = uuid(10);
        let principal_a = uuid(11);
        let tenant_b = uuid(20);
        let principal_b = uuid(21);

        assert!(matches!(
            Authenticator::new(Zeroizing::new([0u8; 32]), []),
            Err(AuthError::InvalidPepper)
        ));

        let mut single_byte_pepper = [0u8; 32];
        single_byte_pepper[31] = 1;
        let empty = Authenticator::new(Zeroizing::new(single_byte_pepper), []).unwrap();
        assert_eq!(empty.verify(b"any-key"), None);

        let dup_digest = [0xAB; 32];
        let first = ActiveKey::new(dup_digest, tenant_a, principal_a).unwrap();
        let second = ActiveKey::new(dup_digest, tenant_b, principal_b).unwrap();
        assert!(matches!(
            Authenticator::new(pepper(7), [first, second]),
            Err(AuthError::DuplicateKeyDigest)
        ));
    }

    #[test]
    fn digest_matches_hmac_sha256_and_depends_on_pepper_and_credential() {
        let raw_pepper = [0x42u8; 32];
        let auth_a = Authenticator::new(Zeroizing::new(raw_pepper), []).unwrap();
        let auth_b = Authenticator::new(Zeroizing::new([0x43u8; 32]), []).unwrap();

        let cred = b"krm_live_test_credential";
        let expected_tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &raw_pepper), cred);
        assert_eq!(auth_a.digest(cred).as_slice(), expected_tag.as_ref());
        assert_ne!(auth_a.digest(cred), auth_b.digest(cred));
        assert_ne!(auth_a.digest(cred), auth_a.digest(b"krm_live_other"));
    }

    #[test]
    fn verify_resolves_active_credential_and_rejects_empty_tampered_or_unknown() {
        let seed_auth = Authenticator::new(pepper(9), []).unwrap();
        let tenant = uuid(100);
        let principal = uuid(200);
        let credential = b"krm_live_secret_token";

        let active_key = ActiveKey::new(seed_auth.digest(credential), tenant, principal).unwrap();
        let empty_digest_key = ActiveKey::new(seed_auth.digest(b""), uuid(300), uuid(400)).unwrap();
        let auth = Authenticator::new(pepper(9), [active_key, empty_digest_key]).unwrap();

        let context = auth.verify(credential).expect("active key must verify");
        assert_eq!(context.tenant(), tenant);
        assert_eq!(context.principal(), principal);

        // Even if the empty-slice digest was registered, empty credentials must be rejected.
        assert_eq!(auth.verify(b""), None);
        assert_eq!(auth.verify(b"unknown-credential"), None);

        let mut tampered = credential.to_vec();
        tampered[0] ^= 0x01;
        assert_eq!(auth.verify(&tampered), None);
    }

    #[test]
    fn debug_formatting_redacts_pepper_and_digests() {
        let raw_pepper = [0xD3u8; 32];
        let digest = [0xE7u8; 32];
        let tenant = uuid(0x1111_2222);
        let principal = uuid(0x3333_4444);

        let key = ActiveKey::new(digest, tenant, principal).unwrap();
        let key_debug = format!("{key:?}");
        assert!(key_debug.contains("[REDACTED]"));
        assert!(key_debug.contains(&tenant.to_string()));
        assert!(key_debug.contains(&principal.to_string()));
        assert!(!key_debug.contains("231"));
        assert!(!key_debug.contains("e7"));
        assert!(!key_debug.contains("E7"));

        let auth = Authenticator::new(Zeroizing::new(raw_pepper), [key]).unwrap();
        let auth_debug = format!("{auth:?}");
        assert_eq!(auth_debug, "Authenticator { active_keys: 1 }");
        assert!(!auth_debug.contains("211"));
        assert!(!auth_debug.contains("231"));
        assert!(!auth_debug.contains("d3"));
        assert!(!auth_debug.contains("D3"));
    }
}
