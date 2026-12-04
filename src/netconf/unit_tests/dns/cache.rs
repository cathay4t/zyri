// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use super::{CacheKey, CacheStore};

fn key(name: &str) -> CacheKey {
    CacheKey {
        name: name.to_owned(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
    }
}

fn store(max: usize) -> (CacheStore, Instant) {
    (CacheStore::new(max, 1024 * 1024), Instant::now())
}

fn store_with_bytes(max: usize, max_bytes: usize) -> (CacheStore, Instant) {
    (CacheStore::new(max, max_bytes), Instant::now())
}

fn insert(
    cache: &mut CacheStore,
    name: &str,
    group: &str,
    generation: u64,
    ttl: u32,
    now: Instant,
) {
    cache.insert(super::CacheInsert {
        key: key(name),
        group,
        generation,
        stored: vec![0_u8; 16],
        ttl_offsets: vec![4],
        ttl,
        now,
    });
}

#[test]
fn hits_advance_elapsed_time_and_expire() {
    let (mut cache, start) = store(8);
    insert(&mut cache, "a.test", "default", 1, 300, start);
    let hit = cache
        .get(&key("a.test"), "default", 1, start + Duration::from_secs(5))
        .expect("cache hit");
    assert_eq!(hit.elapsed_seconds, 5);
    assert_eq!(hit.stored.len(), 16);
    assert_eq!(hit.ttl_offsets, [4]);

    assert!(
        cache
            .get(
                &key("a.test"),
                "default",
                1,
                start + Duration::from_secs(300)
            )
            .is_none()
    );
}

#[test]
fn group_and_generation_mismatch_miss_and_remove() {
    let (mut cache, start) = store(8);
    insert(&mut cache, "a.test", "one", 1, 300, start);
    assert!(cache.get(&key("a.test"), "two", 1, start).is_none());
    insert(&mut cache, "b.test", "one", 1, 300, start);
    assert!(cache.get(&key("b.test"), "one", 2, start).is_none());
    assert_eq!(cache.len(), 0);
}

#[test]
fn ttl_zero_and_disabled_cache_never_store() {
    let (mut cache, start) = store(8);
    insert(&mut cache, "zero.test", "default", 1, 0, start);
    assert!(cache.get(&key("zero.test"), "default", 1, start).is_none());

    let (mut disabled, start) = store(0);
    insert(&mut disabled, "a.test", "default", 1, 300, start);
    assert!(disabled.get(&key("a.test"), "default", 1, start).is_none());
    assert_eq!(disabled.len(), 0);
}

#[test]
fn lru_eviction_is_deterministic() {
    let (mut cache, start) = store(2);
    insert(&mut cache, "a.test", "default", 1, 300, start);
    insert(
        &mut cache,
        "b.test",
        "default",
        1,
        300,
        start + Duration::from_secs(1),
    );
    cache
        .get(&key("a.test"), "default", 1, start + Duration::from_secs(2))
        .expect("touch a");
    insert(
        &mut cache,
        "c.test",
        "default",
        1,
        300,
        start + Duration::from_secs(3),
    );
    assert!(cache.get(&key("b.test"), "default", 1, start).is_none());
    assert!(
        cache
            .get(&key("a.test"), "default", 1, start + Duration::from_secs(3))
            .is_some()
    );
    assert!(
        cache
            .get(&key("c.test"), "default", 1, start + Duration::from_secs(3))
            .is_some()
    );
    insert(
        &mut cache,
        "d.test",
        "default",
        1,
        300,
        start + Duration::from_secs(4),
    );
    assert!(cache.get(&key("a.test"), "default", 1, start).is_none());
    assert_eq!(cache.evictions(), 2);
}

#[test]
fn byte_budget_evicts_and_rejects_oversized_entries() {
    let (mut cache, start) = store_with_bytes(64, 40);
    insert(&mut cache, "a.test", "default", 1, 300, start);
    insert(
        &mut cache,
        "b.test",
        "default",
        1,
        300,
        start + Duration::from_secs(1),
    );
    assert_eq!(cache.bytes(), 32);
    insert(
        &mut cache,
        "c.test",
        "default",
        1,
        300,
        start + Duration::from_secs(2),
    );
    assert_eq!(cache.bytes(), 32);
    assert_eq!(cache.len(), 2);
    assert!(cache.evictions() >= 1);

    let (mut cache, start) = store_with_bytes(64, 8);
    insert(&mut cache, "large.test", "default", 1, 300, start);
    assert_eq!(cache.len(), 0);
}

#[test]
fn group_flush_and_gc_only_remove_matching_entries() {
    let (mut cache, start) = store(8);
    insert(&mut cache, "a.test", "one", 1, 300, start);
    insert(&mut cache, "b.test", "two", 1, 1, start);
    assert_eq!(cache.flush_group("one"), 1);
    assert_eq!(cache.group_counts().get("one").copied().unwrap_or(0), 0);
    assert_eq!(cache.gc(start + Duration::from_secs(2)), 1);
    assert_eq!(cache.len(), 0);
}
