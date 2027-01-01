//! Wait-free, lock-free routing snapshots backed by [`arc_swap::ArcSwap`].

use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use kairem_profiles::CompiledPolicy;
use kairem_registry::ModelRegistry;

/// Immutable routing snapshot containing compiled policies and the model endpoint registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingSnapshot {
    pub policy: CompiledPolicy,
    pub registry: ModelRegistry,
}

impl RoutingSnapshot {
    /// Creates a new immutable [`RoutingSnapshot`].
    #[must_use]
    pub fn new(policy: CompiledPolicy, registry: ModelRegistry) -> Self {
        Self { policy, registry }
    }
}

/// Wait-free concurrent handle to the active [`RoutingSnapshot`].
///
/// Readers call [`RouterHandle::load`] without blocking or taking locks; control-plane
/// reloads atomically swap in a validated snapshot via [`RouterHandle::swap`].
#[derive(Clone)]
pub struct RouterHandle {
    inner: Arc<ArcSwap<RoutingSnapshot>>,
}

impl RouterHandle {
    /// Creates a new [`RouterHandle`] initialized with `snapshot`.
    #[must_use]
    pub fn new(snapshot: RoutingSnapshot) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(snapshot)),
        }
    }

    /// Wait-free load of the current immutable [`RoutingSnapshot`].
    #[must_use]
    pub fn load(&self) -> Arc<RoutingSnapshot> {
        self.inner.load_full()
    }

    /// Atomically replaces the active [`RoutingSnapshot`], returning the previous snapshot.
    pub fn swap(&self, snapshot: RoutingSnapshot) -> Arc<RoutingSnapshot> {
        self.inner.swap(Arc::new(snapshot))
    }
}

impl fmt::Debug for RouterHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let current = self.load();
        f.debug_struct("RouterHandle")
            .field("rules", &current.policy.rules().len())
            .field("endpoints", &current.registry.len())
            .finish()
    }
}
