// SPDX-License-Identifier: Apache-2.0

use zyri::{
    Interface, InterfaceAutoConnect, InterfaceKind, InterfaceState, IpPrefix,
    LinkSelector, NetworkState, WifiConfig, WifiDesired, WifiProfile,
    WifiSecurity, WifiState,
};

use super::ActivationTracker;
use crate::test_support::{
    configured_state, interface, live_interface, running_state,
};

fn link(_incarnation: u64, carrier: bool) -> Interface {
    live_interface(7, "eth0", InterfaceKind::Ethernet, carrier)
}

fn state_for(
    kind: InterfaceKind,
    auto_connect: bool,
    wifi: Vec<WifiDesired>,
) -> NetworkState {
    configured_state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            kind,
            true,
            auto_connect,
            None,
            None,
            vec![
                IpPrefix::new("192.0.2.1".parse().expect("address"), 24)
                    .expect("prefix"),
            ],
            None,
            None,
        )],
        Vec::new(),
        Vec::new(),
        wifi,
    )
}

fn desired() -> NetworkState {
    state_for(InterfaceKind::Ethernet, true, Vec::new())
}

fn snapshot(link: Interface) -> NetworkState {
    running_state(vec![link])
}

#[test]
fn wifi_profiles_without_auto_connect_wait_for_an_explicit_apply() {
    let mut link = live_interface(7, "eth0", InterfaceKind::Wifi, true);
    if let Interface::WifiPhy(interface) = &mut link {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let wifi = vec![WifiDesired {
        profile: "lan".to_owned(),
        enabled: true,
        networks: vec![WifiProfile {
            ssid: "Home".to_owned(),
            security: WifiSecurity::Wpa2Psk,
            password: Some("correct horse".to_owned()),
            priority: 0,
            bssid: None,
            hidden: false,
            roaming: true,
            roaming_threshold_dbm: -70,
        }],
    }];
    let mut desired = state_for(InterfaceKind::Wifi, false, wifi);
    let tracker = ActivationTracker::new();
    let observed = snapshot(link);
    assert!(tracker.pending(&desired, &observed, 4).is_empty());

    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .auto_connect = Some(InterfaceAutoConnect::Bool(true));
    let pending = tracker.pending(&desired, &observed, 4);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile, "lan");
}

#[test]
fn omitted_auto_connect_defaults_to_automatic_activation() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .auto_connect = None;
    let pending =
        ActivationTracker::new().pending(&desired, &snapshot(link(1, true)), 4);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile, "lan");
}

#[test]
fn duplicate_carrier_events_activate_only_once() {
    let observed = snapshot(link(1, true));
    let desired = desired();
    let mut tracker = ActivationTracker::new();
    let first = tracker.pending(&desired, &observed, 4);
    assert_eq!(first.len(), 1);
    tracker.mark_attempted(first[0].link, 4);
    assert!(tracker.pending(&desired, &observed, 4).is_empty());
}

#[test]
fn carrier_down_does_not_activate() {
    let observed = snapshot(link(1, false));
    let tracker = ActivationTracker::new();
    assert!(tracker.pending(&desired(), &observed, 1).is_empty());
}

#[test]
fn a_new_config_revision_can_activate_an_existing_link() {
    let desired = desired();
    let observed = snapshot(link(1, true));
    let mut tracker = ActivationTracker::new();
    let first = tracker.pending(&desired, &observed, 1);
    tracker.mark_attempted(first[0].link, 1);
    assert_eq!(tracker.pending(&desired, &observed, 2).len(), 1);
}

#[test]
fn a_transient_attempt_can_be_released_for_a_later_carrier_event() {
    let desired = desired();
    let observed = snapshot(link(1, true));
    let mut tracker = ActivationTracker::new();
    let first = tracker.pending(&desired, &observed, 1);
    tracker.mark_attempted(first[0].link, 1);
    assert!(tracker.pending(&desired, &observed, 1).is_empty());
    tracker.clear_attempted(first[0].link, 1);
    assert_eq!(tracker.pending(&desired, &observed, 1).len(), 1);
}

#[test]
fn explicit_only_profiles_are_never_carrier_activated() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .auto_connect = Some(InterfaceAutoConnect::Bool(false));
    let tracker = ActivationTracker::new();
    assert!(
        tracker
            .pending(&desired, &snapshot(link(1, true)), 1)
            .is_empty()
    );
}

#[test]
fn down_profiles_are_never_carrier_activated() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .state = InterfaceState::Down;
    let tracker = ActivationTracker::new();
    assert!(
        tracker
            .pending(&desired, &snapshot(link(1, true)), 1)
            .is_empty()
    );
}

#[test]
fn carrier_activation_waits_for_udev_readiness() {
    let mut observed_link = link(1, true);
    observed_link.base_mut().udev_ready = Some(false);
    let observed = snapshot(observed_link);
    let tracker = ActivationTracker::new();
    assert!(tracker.pending(&desired(), &observed, 1).is_empty());
}
