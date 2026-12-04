// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use crate::dns::codec::Query;

/// Cache key including DNSSEC and checking-disabled semantics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

impl CacheKey {
    pub(crate) fn from_query(query: &Query) -> Self {
        Self {
            name: query.name.as_key(),
            qtype: query.qtype,
            qclass: query.qclass,
            dnssec_ok: query.dnssec_ok(),
            checking_disabled: query.checking_disabled(),
        }
    }
}

/// One cache hit ready for client-specific rewriting.
#[derive(Debug)]
pub(crate) struct CacheHit {
    pub stored: Vec<u8>,
    pub ttl_offsets: Vec<usize>,
    pub elapsed_seconds: u32,
}

/// One validated response ready for cache insertion.
pub(crate) struct CacheInsert<'a> {
    pub key: CacheKey,
    pub group: &'a str,
    pub generation: u64,
    pub stored: Vec<u8>,
    pub ttl_offsets: Vec<usize>,
    pub ttl: u32,
    pub now: Instant,
}

struct Entry {
    group: String,
    generation: u64,
    stored: Vec<u8>,
    ttl_offsets: Vec<usize>,
    inserted_at: Instant,
    expires_at: Instant,
    last_access: Instant,
    sequence: u64,
    size: usize,
}

/// Bounded deterministic DNS response cache.
pub(crate) struct CacheStore {
    entries: BTreeMap<CacheKey, Entry>,
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    next_sequence: u64,
    evictions: u64,
    insertions: u64,
}

impl CacheStore {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries,
            max_bytes,
            total_bytes: 0,
            next_sequence: 1,
            evictions: 0,
            insertions: 0,
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.max_entries > 0
    }

    pub(crate) fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub(crate) fn evictions(&self) -> u64 {
        self.evictions
    }

    pub(crate) fn insertions(&self) -> u64 {
        self.insertions
    }

    pub(crate) fn group_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for entry in self.entries.values() {
            *counts.entry(entry.group.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Looks up a live entry for the current group generation.
    pub(crate) fn get(
        &mut self,
        key: &CacheKey,
        group: &str,
        generation: u64,
        now: Instant,
    ) -> Option<CacheHit> {
        if !self.is_enabled() {
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        if entry.group != group
            || entry.generation != generation
            || entry.expires_at <= now
        {
            if let Some(entry) = self.entries.remove(key) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            }
            return None;
        }
        entry.last_access = now;
        Some(CacheHit {
            stored: entry.stored.clone(),
            ttl_offsets: entry.ttl_offsets.clone(),
            elapsed_seconds: duration_seconds(
                now.saturating_duration_since(entry.inserted_at),
            ),
        })
    }

    /// Stores one validated response until `ttl` elapses.
    pub(crate) fn insert(&mut self, insert: CacheInsert<'_>) {
        if !self.is_enabled() || insert.ttl == 0 {
            return;
        }
        let size = insert.stored.len();
        if self.max_bytes == 0 || size > self.max_bytes {
            return;
        }
        if let Some(previous) = self.entries.remove(&insert.key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.size);
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(size) > self.max_bytes
        {
            if !self.evict_one() {
                break;
            }
        }
        if self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(size) > self.max_bytes
        {
            return;
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        self.insertions = self.insertions.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(size);
        self.entries.insert(
            insert.key,
            Entry {
                group: insert.group.to_owned(),
                generation: insert.generation,
                stored: insert.stored,
                ttl_offsets: insert.ttl_offsets,
                inserted_at: insert.now,
                expires_at: insert.now
                    + Duration::from_secs(u64::from(insert.ttl)),
                last_access: insert.now,
                sequence,
                size,
            },
        );
    }

    /// Removes every entry tagged with one group.
    pub(crate) fn flush_group(&mut self, group: &str) -> usize {
        let before = self.entries.len();
        let mut removed_bytes = 0;
        self.entries.retain(|_, entry| {
            if entry.group == group {
                removed_bytes += entry.size;
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        before - self.entries.len()
    }

    /// Removes expired entries.
    pub(crate) fn gc(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        let mut removed_bytes = 0;
        self.entries.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                removed_bytes += entry.size;
                false
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        before - self.entries.len()
    }

    fn evict_one(&mut self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        // Deterministic order: least recently used, then oldest insertion,
        // then lexical key order. BTreeMap iteration alone is not stable
        // across all insertion orders for equal timestamps.
        let victim = self
            .entries
            .iter()
            .min_by(|(left_key, left), (right_key, right)| {
                (left.last_access, left.sequence, *left_key).cmp(&(
                    right.last_access,
                    right.sequence,
                    *right_key,
                ))
            })
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            if let Some(entry) = self.entries.remove(&victim) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            }
            self.evictions = self.evictions.saturating_add(1);
            true
        } else {
            false
        }
    }
}

fn duration_seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
#[path = "../unit_tests/dns/cache.rs"]
mod tests;
