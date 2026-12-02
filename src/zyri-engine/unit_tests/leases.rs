// SPDX-License-Identifier: Apache-2.0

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
        let _lease = worker_manager.try_acquire(link(1), 10).expect("lease");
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
