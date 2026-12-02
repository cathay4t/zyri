// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

/// Identity used as the key of one generation-checked session tracker.
pub trait SessionIdentity: Clone + PartialEq {
    /// Returns the stable profile owning this session.
    fn profile(&self) -> &str;

    /// Returns whether state from `previous` may be released over the new
    /// session's live link.
    fn can_release(&self, previous: &Self) -> bool {
        let _ = previous;
        true
    }
}

/// Generation comparison for one selected session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSelection<I> {
    /// Session replaced by this selection, if the address network changed.
    pub previous: Option<I>,
    /// Generation assigned to the selected identity.
    pub generation: u64,
    /// Whether the currently selected identity is new or changed.
    pub changed: bool,
    /// Whether the previous lease may be released over the new link.
    ///
    /// This is false for a changed link incarnation or address-network key, so
    /// state from the old network is never released through the new one.
    pub release_previous: bool,
}

impl<I> SessionSelection<I> {
    /// Maps the previous identity while retaining all generation facts.
    #[must_use]
    pub fn map_previous<J>(
        self,
        map: impl FnOnce(I) -> J,
    ) -> SessionSelection<J> {
        SessionSelection {
            previous: self.previous.map(map),
            generation: self.generation,
            changed: self.changed,
            release_previous: self.release_previous,
        }
    }
}

/// Monotonic generation assignment for session results.
#[derive(Debug)]
pub struct SessionGenerationTracker<I> {
    next_generation: u64,
    selected: BTreeMap<String, (I, u64)>,
}

impl<I> Default for SessionGenerationTracker<I> {
    fn default() -> Self {
        Self {
            next_generation: 0,
            selected: BTreeMap::new(),
        }
    }
}

impl<I: SessionIdentity> SessionGenerationTracker<I> {
    /// Creates an empty generation tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects the current identity and assigns a new generation when the
    /// link incarnation, network key, or profile generation changes.
    pub fn select(&mut self, identity: I) -> SessionSelection<I> {
        if let Some((current, generation)) =
            self.selected.get(identity.profile())
            && current == &identity
        {
            return SessionSelection {
                previous: None,
                generation: *generation,
                changed: false,
                release_previous: false,
            };
        }

        let previous = self
            .selected
            .get(identity.profile())
            .map(|(identity, _)| identity.clone());
        let release_previous = previous
            .as_ref()
            .is_some_and(|previous| identity.can_release(previous));
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let generation = self.next_generation;
        self.selected
            .insert(identity.profile().to_owned(), (identity, generation));
        SessionSelection {
            previous,
            generation,
            changed: true,
            release_previous,
        }
    }

    /// Returns whether a worker result still belongs to the selected session.
    #[must_use]
    pub fn accepts(&self, identity: &I, generation: u64) -> bool {
        self.selected.get(identity.profile()).is_some_and(
            |(selected, selected_generation)| {
                selected == identity && *selected_generation == generation
            },
        )
    }

    /// Removes a profile after its session has been retired.
    pub fn remove(&mut self, profile: &str) {
        self.selected.remove(profile);
    }

    /// Invalidates all worker results for a profile while retaining its
    /// identity for cleanup.
    pub fn invalidate(&mut self, profile: &str) -> Option<u64> {
        let (_, generation) = self.selected.get_mut(profile)?;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        *generation = self.next_generation;
        Some(*generation)
    }

    /// Returns the selected identity for one profile.
    #[must_use]
    pub fn selected(&self, profile: &str) -> Option<&I> {
        self.selected.get(profile).map(|(identity, _)| identity)
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionGenerationTracker, SessionIdentity};

    #[derive(Clone, PartialEq, Debug)]
    struct Identity {
        profile: String,
        key: String,
    }

    impl SessionIdentity for Identity {
        fn profile(&self) -> &str {
            &self.profile
        }
    }

    #[test]
    fn changed_key_replaces_generation_and_rejects_late_results() {
        let mut tracker = SessionGenerationTracker::new();
        let first = tracker.select(Identity {
            profile: "lan".to_owned(),
            key: "a".to_owned(),
        });
        let second = tracker.select(Identity {
            profile: "lan".to_owned(),
            key: "b".to_owned(),
        });
        assert!(second.changed);
        assert!(
            !tracker
                .accepts(&second.previous.expect("previous"), first.generation)
        );
        assert!(tracker.accepts(
            &Identity {
                profile: "lan".to_owned(),
                key: "b".to_owned(),
            },
            second.generation
        ));
    }
}
