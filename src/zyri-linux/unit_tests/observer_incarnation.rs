// SPDX-License-Identifier: Apache-2.0

use super::IncarnationTracker;

#[test]
fn identity_is_stable_until_link_is_retired() {
    let mut tracker = IncarnationTracker::new();
    let first = tracker.resolve(7, "pci/eth0");
    let same = tracker.resolve(7, "pci/eth0");
    assert_eq!(first.incarnation, same.incarnation);
    tracker.retire(7);
    let recreated = tracker.resolve(7, "pci/eth0");
    assert_ne!(first.incarnation, recreated.incarnation);
}

#[test]
fn changed_identity_gets_a_new_incarnation() {
    let mut tracker = IncarnationTracker::new();
    let first = tracker.resolve(9, "pci/a");
    let second = tracker.resolve(9, "pci/b");
    assert_ne!(first.incarnation, second.incarnation);
}

#[test]
fn absent_links_are_forgotten_after_a_complete_load() {
    let mut tracker = IncarnationTracker::new();
    let first = tracker.resolve(4, "virtual/a");
    tracker.finish_load(&[]);
    let second = tracker.resolve(4, "virtual/a");
    assert_ne!(first.incarnation, second.incarnation);
}
