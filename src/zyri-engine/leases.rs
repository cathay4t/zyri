// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};

use zyri_model::{Error, ErrorCode, LinkId, NetworkNamespaceId, Retryability};

/// Resource identity guarded by an in-memory operation lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceLeaseKey {
    /// One live link and every link-scoped resource below it.
    Link(LinkId),
    /// Namespace-wide policy-routing rules.
    NamespaceRules(NetworkNamespaceId),
}

impl std::fmt::Display for ResourceLeaseKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Link(link) => write!(formatter, "link {link}"),
            Self::NamespaceRules(namespace) => {
                write!(formatter, "rules in network namespace {namespace}")
            }
        }
    }
}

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
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(LeaseState {
                owners: BTreeMap::new(),
            })),
        }
    }

    /// Attempts to acquire one resource lease without waiting.
    pub fn try_acquire(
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
    #[must_use]
    pub fn is_leased(&self, key: ResourceLeaseKey) -> bool {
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
pub struct ResourceLease {
    manager: Arc<Mutex<LeaseState>>,
    key: Option<ResourceLeaseKey>,
}

impl ResourceLease {
    /// Returns the leased resource.
    #[must_use]
    pub fn key(&self) -> Option<ResourceLeaseKey> {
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
mod tests {
    use std::sync::{Arc, Barrier};

    use zyri_model::{ErrorCode, LinkId, LinkIncarnation, NetworkNamespaceId};

    use super::{ResourceLeaseKey, ResourceLeaseManager};

    fn link(index: u32) -> ResourceLeaseKey {
        ResourceLeaseKey::Link(LinkId::new(
            NetworkNamespaceId::new(1, 2),
            index,
            LinkIncarnation::new(u64::from(index)),
        ))
    }

    #[test]
    fn unrelated_links_can_run_concurrently() {
        let manager = ResourceLeaseManager::new();
        let first = manager.try_acquire(link(1), 10).expect("first link lease");
        let second = manager
            .try_acquire(link(2), 11)
            .expect("unrelated link lease");
        assert_eq!(first.key(), Some(link(1)));
        assert_eq!(second.key(), Some(link(2)));
    }

    #[test]
    fn same_link_rejects_a_concurrent_owner() {
        let manager = ResourceLeaseManager::new();
        let _lease = manager.try_acquire(link(1), 10).expect("first lease");
        let error = manager
            .try_acquire(link(1), 11)
            .expect_err("second lease must conflict");
        assert_eq!(error.code(), ErrorCode::Conflict);
    }

    #[test]
    fn dropping_a_manager_releases_all_in_memory_locks() {
        let manager = Arc::new(ResourceLeaseManager::new());
        let barrier = Arc::new(Barrier::new(2));
        let worker_manager = Arc::clone(&manager);
        let worker_barrier = Arc::clone(&barrier);
        let worker = std::thread::spawn(move || {
            let _lease =
                worker_manager.try_acquire(link(1), 10).expect("lease");
            worker_barrier.wait();
            worker_barrier.wait();
        });
        barrier.wait();
        assert!(manager.is_leased(link(1)));
        barrier.wait();
        worker.join().expect("lease worker");
        assert!(!manager.is_leased(link(1)));

        drop(manager);
        let restarted = ResourceLeaseManager::new();
        restarted
            .try_acquire(link(1), 12)
            .expect("new manager starts unlocked");
    }
}
