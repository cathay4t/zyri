// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use zyri::{
    BaseInterface, Interface, InterfaceAutoConnect, InterfaceState,
    NetworkState,
};

use super::{ActivationMonitorKey, ActivationMonitorRegistry};

fn ethernet(
    ifindex: u32,
    name: &str,
    carrier: bool,
    udev_ready: Option<bool>,
    auto_connect: bool,
) -> Interface {
    Interface::Ethernet(zyri::EthernetInterface {
        base: BaseInterface {
            name: name.to_owned(),
            kernel_iface_name: name.to_owned(),
            state: InterfaceState::Up,
            auto_connect: Some(InterfaceAutoConnect::Bool(auto_connect)),
            ifindex,
            carrier,
            udev_ready,
            ..BaseInterface::default()
        },
    })
}

fn desired() -> NetworkState {
    NetworkState::from_interfaces(vec![ethernet(0, "eth0", false, None, true)])
}

fn snapshot(carrier: bool, udev_ready: Option<bool>) -> NetworkState {
    NetworkState::from_interfaces(vec![ethernet(
        7, "eth0", carrier, udev_ready, true,
    )])
}

#[test]
fn udev_pending_link_uses_the_documented_query_schedule() {
    let mut registry = ActivationMonitorRegistry::default();
    let now = Instant::now();
    registry.synchronize(&desired(), &snapshot(true, Some(false)), 4, now);
    assert_eq!(registry.len(), 1);
    let key = ActivationMonitorKey {
        profile: "eth0".to_owned(),
        revision: 4,
        link: super::LinkId::new(7),
    };
    // Observed snapshots normally include an incarnation. A synthetic zero
    // incarnation is sufficient for schedule testing.
    let observed_key = ActivationMonitorKey {
        profile: "eth0".to_owned(),
        revision: 4,
        link: snapshot(true, Some(false))
            .interface_by_name("eth0")
            .expect("eth0")
            .link_id(),
    };
    assert_eq!(observed_key, key);
    let mut tick = now;
    for expected in [1, 2, 4, 8, 16, 32, 64, 64] {
        let deadline = registry.monitor(&key).expect("monitor");
        assert_eq!(
            deadline.saturating_duration_since(tick),
            Duration::from_secs(expected)
        );
        assert_eq!(registry.take_due(deadline), vec![key.clone()]);
        tick = deadline;
    }
}

#[test]
fn carrier_down_link_is_monitored_and_carrier_up_stops_it() {
    let mut registry = ActivationMonitorRegistry::default();
    let now = Instant::now();
    registry.synchronize(&desired(), &snapshot(false, Some(true)), 3, now);
    assert_eq!(registry.len(), 1);
    registry.synchronize(&desired(), &snapshot(true, Some(true)), 3, now);
    assert_eq!(registry.len(), 0);
}

#[test]
fn down_profiles_do_not_create_activation_monitors() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .state = InterfaceState::Down;
    let mut registry = ActivationMonitorRegistry::default();
    registry.synchronize(
        &desired,
        &snapshot(false, Some(true)),
        3,
        Instant::now(),
    );
    assert_eq!(registry.len(), 0);
}

#[test]
fn revision_change_replaces_the_monitor_generation() {
    let mut registry = ActivationMonitorRegistry::default();
    let now = Instant::now();
    registry.synchronize(&desired(), &snapshot(false, Some(true)), 3, now);
    registry.synchronize(&desired(), &snapshot(false, Some(true)), 4, now);
    let status = registry.status(now);
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].generation, 4);
}
