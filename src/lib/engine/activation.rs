// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use crate::{LinkId, NetworkState, engine::planner::resolve_profile};

/// One auto-connect profile resolved to the link that should activate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationCandidate {
    pub link: LinkId,
    pub profile: String,
    pub config_revision: u64,
}

/// In-memory activation history keyed by link incarnation.
///
/// The history intentionally contains no durable state. A daemon restart
/// makes saved profiles eligible again, matching startup reconciliation.
#[derive(Debug, Default)]
pub struct ActivationTracker {
    attempted: BTreeMap<LinkId, u64>,
}

impl ActivationTracker {
    /// Creates empty activation history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns eligible carrier-up profiles that have not already been
    /// attempted for the current link incarnation and configuration revision.
    #[must_use]
    pub fn pending(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
        config_revision: u64,
    ) -> Vec<ActivationCandidate> {
        let mut pending = BTreeMap::new();
        for profile in desired.profiles() {
            if !profile.up() || !profile.auto_connect() {
                continue;
            }
            let Ok(link) = resolve_profile(profile, observed) else {
                continue;
            };
            if !link.carrier
                || link.interface.base().udev_ready == Some(false)
                || self.attempted.get(&link.id).copied()
                    == Some(config_revision)
            {
                continue;
            }
            pending
                .entry(link.id)
                .or_insert_with(|| ActivationCandidate {
                    link: link.id,
                    profile: profile.profile_id().to_owned(),
                    config_revision,
                });
        }
        pending.into_values().collect()
    }

    /// Records that activation was attempted. Attempts are recorded before
    /// enqueueing so duplicate observations cannot start duplicate work.
    pub fn mark_attempted(&mut self, link: LinkId, config_revision: u64) {
        self.attempted.insert(link, config_revision);
    }

    /// Releases an activation attempt when a fresh observation shows that the
    /// carrier transition was transient and no activation work should run.
    pub fn clear_attempted(&mut self, link: LinkId, config_revision: u64) {
        if self.attempted.get(&link).copied() == Some(config_revision) {
            self.attempted.remove(&link);
        }
    }

    /// Returns the number of link incarnations with activation history.
    #[must_use]
    pub fn len(&self) -> usize {
        self.attempted.len()
    }

    /// Returns whether no activation has been attempted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attempted.is_empty()
    }
}

#[cfg(test)]
#[path = "../unit_tests/engine/activation.rs"]
mod tests;
