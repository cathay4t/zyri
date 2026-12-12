// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};

use zyri::{Error, ErrorCode, ResourceLeaseKey, Retryability};

#[derive(Debug)]
struct LeaseState {
    owners: BTreeMap<ResourceLeaseKey, u64>,
}

/// In-memory, per-resource leases.
///
/// The table is reconstructed on daemon startup, so a daemon restart cannot
/// leave a stale lock held.
#[derive(Debug, Clone)]
pub struct ResourceLeaseManager {
    state: Arc<Mutex<LeaseState>>,
}

impl Default for ResourceLeaseManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceLeaseManager {
    /// Creates an empty lease table.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(LeaseState {
                owners: BTreeMap::new(),
            })),
        }
    }

    /// Attempts to acquire one resource lease without waiting.
    pub(crate) fn try_acquire(
        &self,
        key: ResourceLeaseKey,
        owner: u64,
    ) -> Result<ResourceLease, Error> {
        let mut state = self.lock();
        if let Some(current) = state.owners.get(&key) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{key} is leased by transaction {current}"),
                Retryability::AfterDelay,
            ));
        }
        state.owners.insert(key, owner);
        Ok(ResourceLease {
            manager: Arc::clone(&self.state),
            key: Some(key),
        })
    }

    /// Returns whether a resource currently has an active lease.
    #[cfg(test)]
    pub(crate) fn is_leased(&self, key: ResourceLeaseKey) -> bool {
        self.lock().owners.contains_key(&key)
    }

    fn lock(&self) -> MutexGuard<'_, LeaseState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// RAII guard that releases its resource lease when the operation finishes.
#[derive(Debug)]
pub(crate) struct ResourceLease {
    manager: Arc<Mutex<LeaseState>>,
    key: Option<ResourceLeaseKey>,
}

impl ResourceLease {
    /// Returns the leased resource.
    #[cfg(test)]
    pub(crate) fn key(&self) -> Option<ResourceLeaseKey> {
        self.key
    }
}

impl Drop for ResourceLease {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut state = self
            .manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.owners.remove(&key);
    }
}

#[cfg(test)]
#[path = "unit_tests/leases.rs"]
mod tests;
