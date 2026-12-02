// SPDX-License-Identifier: Apache-2.0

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
        !tracker.accepts(&second.previous.expect("previous"), first.generation)
    );
    assert!(tracker.accepts(
        &Identity {
            profile: "lan".to_owned(),
            key: "b".to_owned(),
        },
        second.generation
    ));
}
