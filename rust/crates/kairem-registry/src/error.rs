//! Error types for model endpoint registration and validation.

use std::fmt;

/// Errors returned when validating or registering model endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Required string identifier or model name is empty or whitespace-only.
    EmptyField(&'static str),
    /// A BYOK endpoint specifies the nil tenant identifier (`[0u8; 16]`).
    NilTenantOwner,
    /// Endpoint routing weight must be strictly greater than zero.
    ZeroWeight,
    /// Endpoint quota limit field must be strictly greater than zero.
    ZeroQuotaLimit(&'static str),
    /// An endpoint with the same `(provider_id, key_id, canonical_model)` is already registered.
    DuplicateEndpoint {
        provider_id: String,
        key_id: String,
        canonical_model: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(f, "endpoint field '{field}' must not be empty"),
            Self::NilTenantOwner => write!(f, "tenant_owner must not be the nil tenant id"),
            Self::ZeroWeight => write!(f, "endpoint weight must be > 0"),
            Self::ZeroQuotaLimit(field) => write!(f, "endpoint quota '{field}' must be > 0"),
            Self::DuplicateEndpoint {
                provider_id,
                key_id,
                canonical_model,
            } => write!(
                f,
                "duplicate endpoint for provider='{provider_id}', key='{key_id}', model='{canonical_model}'"
            ),
        }
    }
}

impl std::error::Error for RegistryError {}
