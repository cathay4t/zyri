// SPDX-License-Identifier: Apache-2.0

use zyri::{
    BaseInterface, Interface, InterfaceLinkState, InterfaceState,
    InterfaceType, NetworkState, WifiLinkState, WifiPhyInterface, WifiState,
};

use super::configs_from_network_state;

fn desired() -> NetworkState {
    crate::test_support::wifi_state(
        "wlan",
        "wlan0",
        "Home",
        Some("correct horse"),
        "WPA2-PSK",
        true,
    )
}

fn snapshot() -> NetworkState {
    snapshot_with_name("wlan0")
}

fn snapshot_with_name(name: &str) -> NetworkState {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Down),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        sysfs_path: Some("/sys/devices/wlan0".to_owned()),
        ifindex: 7,
        ..BaseInterface::default()
    };
    NetworkState::from_interfaces(vec![Interface::WifiPhy(WifiPhyInterface {
        base,
        wifi: None,
    })])
}

#[test]
fn missing_phy_is_reported_without_secret_material() {
    let mut desired = desired();
    let wifi = desired.interfaces.get_mut("wlan").expect("wifi profile");
    wifi.base_mut().name = "wlan-missing".to_owned();
    wifi.base_mut().kernel_iface_name = "wlan-missing".to_owned();
    let snapshot = NetworkState::empty();
    let status = super::WifiManager::default().status(
        &desired,
        &snapshot,
        true,
        |_, _| (true, None),
    );
    assert_eq!(status.links.len(), 1);
    assert_eq!(status.links[0].profile, "wlan");
    assert_eq!(status.links[0].state, WifiLinkState::Degraded);
    assert_eq!(
        status.links[0].error.as_ref().map(|error| error.code()),
        Some(zyri::ErrorCode::NotFound)
    );
    assert!(!format!("{status:?}").contains("correct horse"));
}

#[test]
fn manual_wifi_cfg_requires_explicit_activation_in_the_worker_policy() {
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Manual",
                "type": "wifi-cfg",
                "state": "up",
                "auto-connect": false,
                "wifi": {
                    "ssid": "Manual",
                    "password": "correct horse",
                    "base-iface": "wlan0"
                }
            },
            {
                "name": "Automatic",
                "type": "wifi-cfg",
                "state": "up",
                "auto-connect": true,
                "wifi": {
                    "ssid": "Automatic",
                    "password": "correct horse",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));
    let configs = configs_from_network_state(
        &desired,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let ssids = configs[0]
        .networks
        .iter()
        .map(|network| network.ssid.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        ssids,
        vec!["Automatic"],
        "auto-connect: false must stay out of the automatic worker policy"
    );
}

#[test]
fn explicitly_activated_manual_wifi_cfg_joins_the_worker_policy() {
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Manual",
                "type": "wifi-cfg",
                "state": "up",
                "auto-connect": false,
                "wifi": {
                    "ssid": "Manual",
                    "password": "correct horse",
                    "base-iface": "wlan0"
                }
            },
            {
                "name": "Automatic",
                "type": "wifi-cfg",
                "state": "up",
                "auto-connect": true,
                "wifi": {
                    "ssid": "Automatic",
                    "password": "correct horse",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));
    let activated = std::collections::BTreeSet::from(["Manual".to_owned()]);
    let configs = configs_from_network_state(
        &desired,
        &NetworkState::empty(),
        &activated,
    );
    let ssids = configs[0]
        .networks
        .iter()
        .map(|network| network.ssid.as_str())
        .collect::<Vec<_>>();
    assert_eq!(ssids, vec!["Manual", "Automatic"]);
}

#[test]
fn desired_wifi_maps_to_one_worker_config_per_interface() {
    let configs = configs_from_network_state(
        &desired(),
        &snapshot(),
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].profile, "wlan");
    assert_eq!(configs[0].interface, "wlan0");
    assert!(configs[0].enabled);
    assert_eq!(configs[0].networks[0].ssid, "Home");
}

#[test]
fn explicit_connect_restricts_runtime_policy_to_requested_ssid() {
    let desired = multi_network_state(&[
        ("Old-SSID", "Old-SSID"),
        ("Requested", "Requested"),
    ]);
    let snapshot = NetworkState::empty();
    let target = super::explicit_connect_config(
        &desired,
        &snapshot,
        "wlan0",
        "Requested",
    )
    .expect("explicit connect policy");
    assert!(target.enabled);
    assert_eq!(
        target
            .networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        vec!["Requested"]
    );

    let mut configs = configs_from_network_state(
        &desired,
        &snapshot,
        &std::collections::BTreeSet::new(),
    );
    let mut unrelated = configs[0].clone();
    unrelated.profile = "wlan1".to_owned();
    unrelated.interface = "wlan1".to_owned();
    unrelated.networks.truncate(1);
    unrelated.networks[0].ssid = "Other".to_owned();
    configs.push(unrelated);
    assert!(super::replace_explicit_connect_config(
        &mut configs,
        target.clone()
    ));
    assert_eq!(configs.len(), 2);
    let target = configs
        .iter()
        .find(|config| config.profile == "wlan0")
        .expect("target config");
    assert_eq!(
        target
            .networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        vec!["Requested"]
    );
    let unrelated = configs
        .iter()
        .find(|config| config.profile == "wlan1")
        .expect("unrelated config");
    assert_eq!(unrelated.networks[0].ssid, "Other");
    let mut runtime_without_target = configs_from_network_state(
        &desired,
        &snapshot,
        &std::collections::BTreeSet::new(),
    );
    runtime_without_target[0]
        .networks
        .retain(|network| network.ssid != "Requested");
    assert!(!super::replace_explicit_connect_config(
        &mut runtime_without_target,
        super::explicit_connect_config(
            &desired,
            &snapshot,
            "wlan0",
            "Requested",
        )
        .expect("requested target"),
    ));
    assert_eq!(
        super::explicit_connect_config(
            &desired,
            &snapshot,
            "wlan0",
            "Missing",
        )
        .expect_err("missing SSID")
        .code(),
        zyri::ErrorCode::NotFound
    );
}

#[test]
fn explicit_connect_rejects_overlapping_request() {
    let desired = multi_network_state(&[
        ("Old-SSID", "Old-SSID"),
        ("Requested", "Requested"),
    ]);
    let snapshot = NetworkState::empty();
    let mut manager = super::WifiManager::default();
    manager
        .begin_explicit_connect(&desired, &snapshot, "wlan0", "Requested")
        .expect("first explicit connect focus");
    let error = manager
        .begin_explicit_connect(&desired, &snapshot, "wlan0", "Requested")
        .expect_err("overlapping connect");
    assert_eq!(error.code(), zyri::ErrorCode::Conflict);
}

#[test]
fn down_profile_or_disabled_wifi_stays_attached_but_disabled() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("wlan")
        .expect("wifi profile")
        .base_mut()
        .state = InterfaceState::Down;
    let configs = configs_from_network_state(
        &desired,
        &snapshot(),
        &std::collections::BTreeSet::new(),
    );
    assert!(!configs[0].enabled);

    desired
        .interfaces
        .get_mut("wlan")
        .expect("wifi profile")
        .base_mut()
        .state = InterfaceState::Up;
    for interface in desired.interfaces.iter_mut() {
        if interface.iface_type() == InterfaceType::WifiCfg
            && let Some(wifi) = match interface {
                zyri::Interface::WifiCfg(wifi) => wifi.wifi.as_mut(),
                _ => None,
            }
        {
            wifi.state = Some(WifiState::Disconnected);
        }
    }
    let configs = configs_from_network_state(
        &desired,
        &snapshot(),
        &std::collections::BTreeSet::new(),
    );
    assert!(!configs[0].enabled);
}

fn mac_identified_desired() -> NetworkState {
    crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "mac-address": "02:00:00:00:00:01",
                "kernel-iface-name": "wlan0",
                "state": "up",
                "auto-connect": true,
                "ipv4": {"enabled": false},
                "ipv6": {"enabled": false}
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "auto-connect": true,
                "wifi": {
                    "ssid": "Home",
                    "auth-type": "WPA2-PSK",
                    "password": "correct horse",
                    "hidden": false,
                    "base-iface": "wlan0"
                }
            }
        ]
    }))
}

#[test]
fn pending_mac_rename_defers_wifi_configuration() {
    let desired = mac_identified_desired();
    assert!(
        configs_from_network_state(
            &desired,
            &snapshot_with_name("wlp0"),
            &std::collections::BTreeSet::new()
        )
        .is_empty()
    );

    let configs = configs_from_network_state(
        &desired,
        &snapshot_with_name("wlan0"),
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].profile, "wlan0");
    assert_eq!(configs[0].interface, "wlan0");
    assert_eq!(configs[0].networks[0].ssid, "Home");
}

#[test]
fn unrelated_profiles_do_not_change_wifi_configs() {
    let configs = configs_from_network_state(
        &desired(),
        &snapshot(),
        &std::collections::BTreeSet::new(),
    );
    let mut unrelated = desired();
    unrelated.interfaces.push(
        crate::test_support::ethernet_state("lan", "eth0")
            .interfaces
            .into_vec()
            .remove(0),
    );
    assert_eq!(
        configs,
        configs_from_network_state(
            &unrelated,
            &snapshot(),
            &std::collections::BTreeSet::new()
        )
    );
}

fn facts(
    state: WifiLinkState,
    rfkill: zyri::WifiRfkillState,
    error: Option<zyri::Error>,
) -> zyri_netconf::WifiLinkFacts {
    zyri_netconf::WifiLinkFacts {
        interface: "wlan0".to_owned(),
        enabled: true,
        state,
        observed: None,
        network_key: None,
        rfkill,
        error,
        scan_in_flight: false,
        state_revision: 1,
    }
}

#[test]
fn recovery_retries_unblocked_disconnected_links() {
    let facts = facts(
        WifiLinkState::Reconnecting,
        zyri::WifiRfkillState::Unblocked,
        None,
    );
    assert!(super::should_retry(&facts));
}

#[test]
fn recovery_never_retries_rfkill_blocked_links() {
    let facts = facts(
        WifiLinkState::Blocked,
        zyri::WifiRfkillState::SoftBlocked,
        None,
    );
    assert!(!super::should_retry(&facts));
}

#[test]
fn recovery_does_not_disturb_connected_or_transitioning_links() {
    for state in [
        WifiLinkState::AddressConfiguration,
        WifiLinkState::Online,
        WifiLinkState::Scanning,
        WifiLinkState::Associating,
        WifiLinkState::Authenticating,
    ] {
        let facts = facts(state, zyri::WifiRfkillState::Unblocked, None);
        assert!(!super::should_retry(&facts), "{state:?}");
    }
}

#[test]
fn recovery_retries_missing_interfaces_but_not_auth_failures() {
    let missing = facts(
        WifiLinkState::Degraded,
        zyri::WifiRfkillState::Unknown,
        Some(zyri::Error::new(
            zyri::ErrorCode::NotFound,
            "missing",
            zyri::Retryability::AfterDelay,
        )),
    );
    assert!(super::should_retry(&missing));

    let auth = facts(
        WifiLinkState::Degraded,
        zyri::WifiRfkillState::Unblocked,
        Some(zyri::Error::new(
            zyri::ErrorCode::AuthenticationFailed,
            "wrong password",
            zyri::Retryability::AfterExternalChange,
        )),
    );
    assert!(!super::should_retry(&auth));
}

fn multi_network_state(networks: &[(&str, &str)]) -> NetworkState {
    let mut interfaces = vec![serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up"
    })];
    for (name, ssid) in networks {
        interfaces.push(serde_json::json!({
            "name": name,
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": ssid,
                "base-iface": "wlan0"
            }
        }));
    }
    crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": interfaces,
    }))
}

#[test]
fn initial_wifi_policy_uses_profile_order_without_synthetic_boost() {
    use std::collections::BTreeSet;

    use super::{configs_from_network_state, update_preferred_networks};

    let state = multi_network_state(&[
        ("Fallback", "Fallback"),
        ("Preferred", "Preferred"),
    ]);
    let mut configs = configs_from_network_state(
        &state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut preferred =
        BTreeSet::from([("wlan0".to_owned(), "stale".to_owned())]);

    update_preferred_networks(&[], &mut configs, &mut preferred);

    assert!(preferred.is_empty());
    assert_eq!(
        configs[0]
            .networks
            .iter()
            .map(|network| (network.ssid.as_str(), network.priority))
            .collect::<Vec<_>>(),
        vec![("Fallback", 0), ("Preferred", 1)]
    );
}

#[test]
fn newly_applied_preference_survives_a_reconcile_without_reorder() {
    use std::collections::BTreeSet;

    use super::{configs_from_network_state, update_preferred_networks};

    let old_state = multi_network_state(&[("Old-SSID", "Old-SSID")]);
    let new_state = multi_network_state(&[
        ("New-SSID", "New-SSID"),
        ("Old-SSID", "Old-SSID"),
    ]);
    let mut preferred = BTreeSet::new();
    let mut applied = configs_from_network_state(
        &new_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    update_preferred_networks(
        &configs_from_network_state(
            &old_state,
            &NetworkState::empty(),
            &std::collections::BTreeSet::new(),
        ),
        &mut applied,
        &mut preferred,
    );
    let expected =
        BTreeSet::from([("wlan0".to_owned(), "New-SSID".to_owned())]);
    assert_eq!(preferred, expected);

    let mut replayed = configs_from_network_state(
        &new_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    update_preferred_networks(&applied, &mut replayed, &mut preferred);

    assert_eq!(preferred, expected);
    assert_eq!(replayed, applied);
}

#[test]
fn reordering_existing_networks_clears_stale_preference_boost() {
    use std::collections::BTreeSet;

    use super::{configs_from_network_state, update_preferred_networks};

    let previous_state =
        multi_network_state(&[("First", "First"), ("Second", "Second")]);
    let previous = configs_from_network_state(
        &previous_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut preferred =
        BTreeSet::from([("wlan0".to_owned(), "Second".to_owned())]);
    let reordered_state =
        multi_network_state(&[("Second", "Second"), ("First", "First")]);
    let mut configs = configs_from_network_state(
        &reordered_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );

    update_preferred_networks(&previous, &mut configs, &mut preferred);

    assert!(preferred.is_empty());
    assert_eq!(
        configs[0]
            .networks
            .iter()
            .map(|network| (network.ssid.as_str(), network.priority))
            .collect::<Vec<_>>(),
        vec![("Second", 0), ("First", 1)]
    );
}

#[test]
fn restoring_saved_network_keeps_explicit_connect_preference() {
    use std::collections::BTreeSet;

    use super::{configs_from_network_state, update_preferred_networks};

    let saved = multi_network_state(&[("Old-SSID", "Old-SSID")]);
    let connect = multi_network_state(&[("Requested", "Requested")]);
    let committed = multi_network_state(&[
        ("Old-SSID", "Old-SSID"),
        ("Requested", "Requested"),
    ]);
    let saved_configs = configs_from_network_state(
        &saved,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut connect_configs = configs_from_network_state(
        &connect,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut preferred = BTreeSet::new();

    update_preferred_networks(
        &saved_configs,
        &mut connect_configs,
        &mut preferred,
    );
    assert_eq!(
        preferred,
        BTreeSet::from([("wlan0".to_owned(), "Requested".to_owned())])
    );

    let mut committed_configs = configs_from_network_state(
        &committed,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    update_preferred_networks(
        &connect_configs,
        &mut committed_configs,
        &mut preferred,
    );

    assert_eq!(
        preferred,
        BTreeSet::from([("wlan0".to_owned(), "Requested".to_owned())])
    );
    let requested = committed_configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "Requested")
        .expect("requested network");
    let restored = committed_configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "Old-SSID")
        .expect("restored network");
    assert!(requested.priority > restored.priority);
}

#[test]
fn appended_network_still_overrides_existing_preference() {
    use std::collections::BTreeSet;

    use super::{configs_from_network_state, update_preferred_networks};

    let previous_state = multi_network_state(&[
        ("Old-SSID", "Old-SSID"),
        ("Current", "Current"),
    ]);
    let next_state = multi_network_state(&[
        ("Old-SSID", "Old-SSID"),
        ("Current", "Current"),
        ("New-SSID", "New-SSID"),
    ]);
    let previous = configs_from_network_state(
        &previous_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut configs = configs_from_network_state(
        &next_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut preferred =
        BTreeSet::from([("wlan0".to_owned(), "Current".to_owned())]);

    update_preferred_networks(&previous, &mut configs, &mut preferred);

    assert_eq!(
        preferred,
        BTreeSet::from([("wlan0".to_owned(), "New-SSID".to_owned())])
    );
    let new = configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "New-SSID")
        .expect("new network");
    let current = configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "Current")
        .expect("existing network");
    assert!(new.priority > current.priority);
}

#[test]
fn newly_applied_wifi_cfg_network_is_preferred_over_saved_networks() {
    use super::{configs_from_network_state, update_preferred_networks};

    fn state(interfaces: serde_json::Value) -> NetworkState {
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "interfaces": interfaces,
        }))
        .expect("Wi-Fi state")
    }

    let previous_state = state(serde_json::json!([
        {
            "name": "wlan0",
            "type": "wifi-phy",
            "state": "up"
        },
        {
            "name": "Old-SSID",
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": "Old-SSID",
                "base-iface": "wlan0"
            }
        }
    ]));
    let next_state = state(serde_json::json!([
        {
            "name": "New-SSID",
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": "New-SSID",
                "base-iface": "wlan0"
            }
        },
        {
            "name": "wlan0",
            "type": "wifi-phy",
            "state": "up"
        },
        {
            "name": "Old-SSID",
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": "Old-SSID",
                "base-iface": "wlan0"
            }
        }
    ]));
    let previous = configs_from_network_state(
        &previous_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut configs = configs_from_network_state(
        &next_state,
        &NetworkState::empty(),
        &std::collections::BTreeSet::new(),
    );
    let mut preferred = std::collections::BTreeSet::new();

    update_preferred_networks(&previous, &mut configs, &mut preferred);

    assert_eq!(
        preferred,
        std::collections::BTreeSet::from([(
            "wlan0".to_owned(),
            "New-SSID".to_owned()
        )])
    );
    let new = configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "New-SSID")
        .expect("new network");
    let old = configs[0]
        .networks
        .iter()
        .find(|network| network.ssid == "Old-SSID")
        .expect("old network");
    assert!(new.priority > old.priority);
}

#[test]
fn explicit_activation_reconnects_unless_already_linked() {
    use super::wifi_ssid_needs_reconnect;

    assert!(wifi_ssid_needs_reconnect(None, "Home"));
    assert!(wifi_ssid_needs_reconnect(Some("Office"), "Home"));
    assert!(!wifi_ssid_needs_reconnect(Some("Home"), "Home"));
}
