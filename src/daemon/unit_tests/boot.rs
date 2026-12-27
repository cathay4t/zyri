// SPDX-License-Identifier: Apache-2.0

use zyri::{InterfaceKind, NetworkState};

use crate::{
    boot::{
        boot_desired_state, physical_admin_up_profiles,
        select_boot_non_nic_state,
    },
    test_support::{live_interface, running_state},
};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

#[test]
fn boot_state_removes_manual_profiles_dependents_routes_and_rules() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "eth0",
                "type": "ethernet",
                "state": "up",
                "auto-connect": false
            },
            {
                "name": "eth0.100",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "eth0", "id": 100}
            },
            {
                "name": "eth1",
                "type": "ethernet",
                "state": "up"
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "192.0.2.0/24",
                    "next-hop-interface": "eth0",
                    "next-hop-address": "192.0.2.1"
                },
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "eth1",
                    "next-hop-address": "198.51.100.1"
                }
            ]
        },
        "route-rules": {
            "config": [
                {"ip-from": "203.0.113.0/24", "route-table": 500, "iif": "eth0"},
                {"ip-from": "198.51.100.0/24", "route-table": 500, "iif": "eth1"},
                {"ip-from": "192.0.2.0/24", "route-table": 500}
            ]
        }
    }));
    let boot = boot_desired_state(&desired);
    assert!(boot.profile("eth0").is_none());
    assert!(boot.profile("eth0.100").is_none());
    assert!(boot.profile("eth1").is_some());
    let routes = boot.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile.as_deref(), Some("eth1"));
    let rules = boot
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_ref())
        .expect("rules");
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| rule.iif.as_deref() != Some("eth0")));
}

#[test]
fn non_nic_selection_creates_ready_virtuals_and_defers_missing_parents() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "eth0", "type": "ethernet", "state": "up"},
            {"name": "eth9", "type": "ethernet", "state": "up"},
            {
                "name": "vlan100",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "eth0", "id": 100}
            },
            {
                "name": "vlan200",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "eth9", "id": 200}
            },
            {
                "name": "vlan300",
                "type": "vlan",
                "state": "down",
                "vlan": {"base-iface": "eth0", "id": 300}
            },
            {
                "name": "cn",
                "type": "wireguard",
                "state": "up",
                "auto-connect": true,
                "wireguard": {"private-key": PRIVATE_KEY}
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "10.1.0.0/24",
                    "next-hop-interface": "vlan100",
                    "next-hop-address": "10.1.0.1"
                },
                {
                    "destination": "10.2.0.0/24",
                    "next-hop-interface": "vlan200",
                    "next-hop-address": "10.2.0.1"
                },
                {
                    "destination": "10.3.0.0/24",
                    "next-hop-interface": "cn",
                    "next-hop-address": "10.3.0.1"
                },
                {
                    "destination": "192.0.2.0/24",
                    "next-hop-interface": "eth0",
                    "next-hop-address": "192.0.2.1"
                }
            ]
        },
        "route-rules": {
            "config": [
                {"ip-from": "10.1.0.0/24", "route-table": 500, "iif": "vlan100"},
                {"ip-from": "10.2.0.0/24", "route-table": 500, "iif": "vlan200"},
                {"ip-from": "10.3.0.0/24", "route-table": 500, "iif": "cn"},
                {"ip-from": "192.0.2.0/24", "route-table": 500}
            ]
        }
    }));
    let observed = running_state(vec![live_interface(
        7,
        "eth0",
        InterfaceKind::Ethernet,
        true,
    )]);
    let boot = boot_desired_state(&desired);
    let selection =
        select_boot_non_nic_state(&boot, &observed).expect("boot selection");
    assert_eq!(
        selection.virtual_profiles,
        vec!["vlan100".to_owned(), "cn".to_owned()]
    );
    assert!(selection.state.profile("cn").is_some());
    assert!(selection.state.profile("vlan100").is_some());
    assert!(selection.state.profile("vlan200").is_none());
    assert!(selection.state.profile("vlan300").is_none());
    assert!(selection.state.profile("eth0").is_some());
    assert!(!selection.pending_virtuals.contains_key("vlan300"));
    let routes = selection
        .state
        .configured_routes()
        .expect("selected routes");
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().all(|route| {
        route.profile.as_deref() == Some("cn")
            || route.profile.as_deref() == Some("vlan100")
    }));
    let rules = selection
        .state
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_ref())
        .expect("selected rules");
    assert_eq!(rules.len(), 3);
    assert!(rules.iter().all(|rule| {
        rule.iif
            .as_deref()
            .is_none_or(|iif| iif == "cn" || iif == "vlan100")
    }));
    assert_eq!(
        selection
            .pending_virtuals
            .get("vlan200")
            .expect("pending vlan"),
        &["eth9".to_owned()].into_iter().collect()
    );
}

#[test]
fn non_nic_selection_excludes_userspace_wifi_profiles() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "wlan0", "type": "wifi-phy", "state": "up"},
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Home"}
            }
        ]
    }));
    let boot = boot_desired_state(&desired);
    let selection = select_boot_non_nic_state(&boot, &NetworkState::empty())
        .expect("boot selection");
    assert!(selection.virtual_profiles.is_empty());
    assert!(selection.state.profiles().next().is_none());
}

#[test]
fn boot_state_excludes_bare_wifi_phys_but_keeps_configured_phys() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
                "name": "wlan1",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true,
                "wifi": {"ssid": "Home"}
            }
        ],
        "routes": {
            "config": [{
                "destination": "0.0.0.0/0",
                "next-hop-interface": "wlan0",
                "next-hop-address": "192.0.2.1"
            }]
        }
    }));
    let boot = boot_desired_state(&desired);
    assert!(boot.profile("wlan0").is_none());
    assert!(boot.profile("wlan1").is_some());
    assert!(
        boot.configured_routes()
            .expect("configured routes")
            .is_empty()
    );
}

#[test]
fn auto_connect_controller_pulls_in_manual_port_but_not_its_l3() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "auto-connect": true,
                "bridge": {"ports": [{"name": "port0"}]}
            },
            {
                "name": "port0",
                "type": "dummy",
                "state": "up",
                "auto-connect": false
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "192.0.2.0/24",
                    "next-hop-interface": "port0",
                    "next-hop-address": "192.0.2.1"
                },
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "br0",
                    "next-hop-address": "198.51.100.1"
                }
            ]
        }
    }));
    let boot = boot_desired_state(&desired);
    assert!(boot.profile("br0").is_some());
    assert!(
        boot.profile("port0").is_some(),
        "the auto-connect controller must retain its manual port"
    );
    let routes = boot.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile.as_deref(), Some("br0"));
}

#[test]
fn manual_controller_does_not_remove_its_auto_connect_port() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "auto-connect": false,
                "bridge": {"ports": [{"name": "port0"}]}
            },
            {
                "name": "port0",
                "type": "dummy",
                "state": "up",
                "auto-connect": true
            }
        ]
    }));
    let boot = boot_desired_state(&desired);
    assert!(boot.profile("br0").is_none());
    assert!(boot.profile("port0").is_some());
}

#[test]
fn physical_admin_up_eligibility_is_state_up_and_auto_connect_true() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "eth0", "type": "ethernet", "state": "up"},
            {"name": "eth1", "type": "ethernet", "state": "up", "auto-connect": true},
            {"name": "eth2", "type": "ethernet", "state": "up", "auto-connect": false},
            {"name": "eth3", "type": "ethernet", "state": "down"},
            {"name": "br0", "type": "linux-bridge", "state": "up"},
            {"name": "wlan0", "type": "wifi-phy", "state": "up", "auto-connect": true}
        ]
    }));
    let names = physical_admin_up_profiles(&desired)
        .into_iter()
        .map(|profile| profile.name().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["eth0", "eth1", "wlan0"]);
}

#[test]
fn boot_desired_state_assigns_up_priority_with_vpn_last() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "eth0", "type": "ethernet", "state": "up"},
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {"ports": [{"name": "port0"}]}
            },
            {"name": "port0", "type": "dummy", "state": "up"},
            {
                "name": "vlan100",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "eth0", "id": 100}
            },
            {
                "name": "cn",
                "type": "wireguard",
                "state": "up",
                "auto-connect": true,
                "wireguard": {"private-key": PRIVATE_KEY}
            },
            {
                "name": "vpnvlan",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "cn", "id": 10}
            },
            {
                "name": "down0",
                "type": "dummy",
                "state": "down"
            }
        ]
    }));
    let boot = boot_desired_state(&desired);
    let priority = |name: &str| {
        boot.profile(name)
            .expect("boot profile")
            .base()
            .up_priority
            .expect("up priority")
    };
    assert!(priority("eth0") < priority("vlan100"));
    assert!(priority("br0") < priority("port0"));
    assert!(priority("cn") > priority("eth0"));
    assert!(priority("cn") > priority("vlan100"));
    assert!(priority("cn") > priority("port0"));
    assert!(priority("vpnvlan") > priority("cn"));
    assert_eq!(
        boot.profile("down0").expect("down0").base().up_priority,
        None
    );
}
