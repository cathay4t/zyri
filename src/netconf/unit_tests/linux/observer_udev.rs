// SPDX-License-Identifier: Apache-2.0

use zyri::{LinkUdevState, UdevState};

use super::{event_requires_refresh, probe, readiness_state};

#[test]
fn unavailable_udev_never_marks_a_link_ready() {
    let probe = probe("eth0", false);
    assert_eq!(probe.state.state, UdevState::Unavailable);
    assert!(!probe.state.is_ready());
}

#[test]
fn link_remains_pending_until_current_udev_processing_finishes() {
    assert!(
        !LinkUdevState {
            state: UdevState::KernelSeen,
            identity: None,
            initialized_usec: None,
        }
        .is_ready()
    );
    assert_eq!(readiness_state(false, true), UdevState::Pending);
    assert_eq!(readiness_state(true, false), UdevState::Pending);
    assert_eq!(readiness_state(true, true), UdevState::Ready);
}

#[test]
fn refreshes_links_for_network_events_and_reported_loss() {
    assert!(event_requires_refresh(false, Some("net")));
    assert!(event_requires_refresh(true, None));
    assert!(!event_requires_refresh(false, Some("block")));
    assert!(!event_requires_refresh(false, None));
}
