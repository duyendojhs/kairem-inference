//! Deterministic, tenant-isolated in-memory model endpoint registry.

use crate::error::RegistryError;
use crate::types::{ModelEndpoint, RequiredCapabilities};

const NIL_TENANT_ID: [u8; 16] = [0u8; 16];

/// Registry of validated upstream [`ModelEndpoint`]s enforcing strict BYOK tenant isolation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModelRegistry {
    endpoints: Vec<ModelEndpoint>,
}

impl ModelRegistry {
    /// Creates an empty `ModelRegistry`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoints: Vec::new(),
        }
    }

    /// Returns the number of registered endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Returns `true` if no endpoints have been registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Returns all registered endpoints in deterministic
    /// `(provider_id, key_id, canonical_model, tenant_owner)` order.
    #[must_use]
    pub fn endpoints(&self) -> &[ModelEndpoint] {
        &self.endpoints
    }

    /// Validates and registers `endpoint`, rejecting empty identifiers, nil BYOK tenant IDs,
    /// zero weights, zero quota limits, or duplicate
    /// `(tenant_owner, provider_id, key_id, canonical_model)` keys.
    pub fn register(&mut self, endpoint: ModelEndpoint) -> Result<(), RegistryError> {
        validate_endpoint(&endpoint)?;

        let duplicate = self.endpoints.iter().any(|existing| {
            existing.tenant_owner == endpoint.tenant_owner
                && existing.provider_id == endpoint.provider_id
                && existing.key_id == endpoint.key_id
                && existing.canonical_model == endpoint.canonical_model
        });
        if duplicate {
            return Err(RegistryError::DuplicateEndpoint {
                provider_id: endpoint.provider_id,
                key_id: endpoint.key_id,
                canonical_model: endpoint.canonical_model,
            });
        }

        self.endpoints.push(endpoint);
        self.endpoints.sort_by(|a, b| {
            a.provider_id
                .cmp(&b.provider_id)
                .then_with(|| a.key_id.cmp(&b.key_id))
                .then_with(|| a.canonical_model.cmp(&b.canonical_model))
                .then_with(|| a.tenant_owner.cmp(&b.tenant_owner))
        });
        Ok(())
    }

    /// Returns all eligible endpoints for `(canonical_model, tenant_id, required)` sorted
    /// deterministically by `(provider_id, key_id, canonical_model, tenant_owner)`.
    ///
    /// Fails closed (returns empty) if `tenant_id` is nil (`[0u8; 16]`) or `canonical_model`
    /// is empty. Strictly enforces BYOK tenant isolation: only shared endpoints
    /// (`tenant_owner.is_none()`) and endpoints owned by `tenant_id` are returned.
    #[must_use]
    pub fn candidates(
        &self,
        canonical_model: &str,
        tenant_id: [u8; 16],
        required: &RequiredCapabilities,
    ) -> Vec<&ModelEndpoint> {
        if tenant_id == NIL_TENANT_ID || canonical_model.is_empty() {
            return Vec::new();
        }

        let mut matches: Vec<&ModelEndpoint> = self
            .endpoints
            .iter()
            .filter(|ep| {
                ep.canonical_model == canonical_model
                    && (ep.tenant_owner.is_none() || ep.tenant_owner == Some(tenant_id))
                    && ep.capabilities.satisfies(required)
            })
            .collect();

        matches.sort_by(|a, b| {
            a.provider_id
                .cmp(&b.provider_id)
                .then_with(|| a.key_id.cmp(&b.key_id))
                .then_with(|| a.canonical_model.cmp(&b.canonical_model))
                .then_with(|| a.tenant_owner.cmp(&b.tenant_owner))
        });
        matches
    }
}

fn validate_endpoint(endpoint: &ModelEndpoint) -> Result<(), RegistryError> {
    if endpoint.provider_id.trim().is_empty() {
        return Err(RegistryError::EmptyField("provider_id"));
    }
    if endpoint.key_id.trim().is_empty() {
        return Err(RegistryError::EmptyField("key_id"));
    }
    if endpoint.canonical_model.trim().is_empty() {
        return Err(RegistryError::EmptyField("canonical_model"));
    }
    if endpoint.upstream_model.trim().is_empty() {
        return Err(RegistryError::EmptyField("upstream_model"));
    }
    if endpoint.tenant_owner == Some(NIL_TENANT_ID) {
        return Err(RegistryError::NilTenantOwner);
    }
    if endpoint.weight == 0 {
        return Err(RegistryError::ZeroWeight);
    }
    endpoint.quota.validate()?;
    Ok(())
}
