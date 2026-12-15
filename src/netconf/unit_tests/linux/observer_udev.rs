// SPDX-License-Identifier: Apache-2.0

use super::{event_requires_refresh, probe};

#[test]
fn missing_udev_database_does_not_block_observation() {
    let probe = probe(None, "eth0", false);
    assert!(probe.ready);
    assert!(probe.warning.is_none());
}

#[test]
fn only_network_events_trigger_link_refresh() {
    assert!(event_requires_refresh(true, None));
    assert!(event_requires_refresh(false, Some("net")));
    assert!(!event_requires_refresh(false, Some("pci")));
}
