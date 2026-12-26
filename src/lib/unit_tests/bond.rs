// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::NetworkState;

fn bond_state(
    mode: &str,
    options: serde_json::Value,
    ports: serde_json::Value,
) -> NetworkState {
    let ports_array = ports.as_array().cloned().unwrap_or_default();
    let mut interfaces = vec![json!({
        "name": "bond0",
        "type": "bond",
        "state": "up",
        "bond": {
            "mode": mode,
            "options": options,
            "ports": ports,
        }
    })];
    for port in &ports_array {
        let name = port["name"].as_str().expect("port name");
        interfaces.push(json!({
            "name": name,
            "type": "dummy",
            "state": "up",
        }));
    }
    serde_json::from_value(json!({"version": 1, "interfaces": interfaces}))
        .expect("valid bond state")
}

fn assert_bond_valid(
    mode: &str,
    options: serde_json::Value,
    ports: serde_json::Value,
) {
    let label = format!("{mode} {options}");
    bond_state(mode, options, ports)
        .validate()
        .unwrap_or_else(|error| panic!("{label}: {error}"));
}

fn assert_bond_invalid(
    name: &str,
    mode: &str,
    options: serde_json::Value,
    ports: serde_json::Value,
) {
    let error = bond_state(mode, options, ports)
        .validate()
        .expect_err(&format!("{name} must fail validation"));
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
}

#[test]
fn bond_options_validate_documented_ranges_and_mode_rules() {
    assert_bond_valid(
        "active-backup",
        json!({
            "miimon": 100,
            "updelay": 200,
            "downdelay": 300,
            "peer_notif_delay": 100,
            "use_carrier": true,
            "arp_interval": 0,
            "arp_ip_target": "",
            "arp_all_targets": "all",
            "arp_validate": "filter_active",
            "arp_missed_max": 255,
            "fail_over_mac": "active",
            "primary": "eth1",
            "primary_reselect": "failure",
            "all_slaves_active": "delivered",
            "min_links": 2,
            "lp_interval": 2,
            "resend_igmp": 255,
            "num_grat_arp": 255,
            "num_unsol_na": 255
        }),
        json!([
            {"name": "eth1", "priority": -1, "queue-id": 0},
            {"name": "eth2", "priority": 10, "queue-id": 0}
        ]),
    );
    assert_bond_valid(
        "active-backup",
        json!({
            "arp_interval": 100,
            "arp_ip_target": "192.0.2.1, 192.0.2.2",
            "arp_validate": "active",
            "ns_ip6_target": ["fd00::1", "fd00::2"],
            "primary": "eth1"
        }),
        json!([{"name": "eth1"}, {"name": "eth2"}]),
    );
    assert_bond_valid(
        "802.3ad",
        json!({
            "miimon": 100,
            "updelay": 0,
            "downdelay": 100,
            "peer_notif_delay": 100,
            "lacp_rate": "fast",
            "lacp_active": true,
            "xmit_hash_policy": "layer3+4",
            "ad_select": "actor_port_prio",
            "ad_actor_sys_prio": 1,
            "ad_actor_system": "02:00:00:00:00:01",
            "ad_user_port_key": 1023,
            "fail_over_mac": "none",
            "all_slaves_active": "dropped",
            "min_links": 1,
            "lp_interval": 1,
            "resend_igmp": 0,
            "num_grat_arp": 0,
            "num_unsol_na": 0
        }),
        json!([
            {"name": "eth1", "queue-id": 1},
            {"name": "eth2", "queue-id": 2}
        ]),
    );
    assert_bond_valid(
        "balance-rr",
        json!({"packets_per_slave": 65535, "min_links": 0}),
        json!([]),
    );
    assert_bond_valid(
        "balance-tlb",
        json!({
            "tlb_dynamic_lb": false,
            "xmit_hash_policy": "layer2+3",
            "primary": "eth1"
        }),
        json!([{"name": "eth1", "priority": 1}]),
    );
    assert_bond_valid(
        "balance-alb",
        json!({"tlb_dynamic_lb": true, "lp_interval": 1}),
        json!([{"name": "eth1", "priority": 0}]),
    );

    for (name, mode, options, ports) in [
        (
            "miimon and arp_interval",
            "active-backup",
            json!({"miimon": 100, "arp_interval": 100}),
            json!([]),
        ),
        (
            "updelay without miimon",
            "active-backup",
            json!({"updelay": 100}),
            json!([]),
        ),
        (
            "updelay with zero miimon",
            "active-backup",
            json!({"miimon": 0, "updelay": 0}),
            json!([]),
        ),
        (
            "updelay not multiple",
            "active-backup",
            json!({"miimon": 100, "updelay": 150}),
            json!([]),
        ),
        (
            "downdelay not multiple",
            "active-backup",
            json!({"miimon": 100, "downdelay": 50}),
            json!([]),
        ),
        (
            "peer_notif_delay without miimon",
            "active-backup",
            json!({"peer_notif_delay": 100}),
            json!([]),
        ),
        (
            "peer_notif_delay not multiple",
            "active-backup",
            json!({"miimon": 100, "peer_notif_delay": 150}),
            json!([]),
        ),
        (
            "arp interval in lacp",
            "802.3ad",
            json!({"arp_interval": 100}),
            json!([]),
        ),
        (
            "arp validate in balance-tlb",
            "balance-tlb",
            json!({"arp_validate": "active"}),
            json!([]),
        ),
        (
            "arp missed max in balance-alb",
            "balance-alb",
            json!({"arp_missed_max": 2}),
            json!([]),
        ),
        (
            "arp missed max zero",
            "active-backup",
            json!({"arp_missed_max": 0, "arp_interval": 100}),
            json!([]),
        ),
        (
            "arp target without arp interval",
            "active-backup",
            json!({"arp_ip_target": "192.0.2.1"}),
            json!([]),
        ),
        (
            "invalid arp target",
            "active-backup",
            json!({"arp_interval": 100, "arp_ip_target": "not-an-ip"}),
            json!([]),
        ),
        (
            "ns target without arp interval",
            "active-backup",
            json!({"ns_ip6_target": ["fd00::1"]}),
            json!([]),
        ),
        (
            "multicast actor system mac",
            "802.3ad",
            json!({"ad_actor_system": "01:00:5e:00:00:01"}),
            json!([]),
        ),
        (
            "invalid actor system mac",
            "802.3ad",
            json!({"ad_actor_system": "02:00:00"}),
            json!([]),
        ),
        (
            "actor sys prio zero",
            "802.3ad",
            json!({"ad_actor_sys_prio": 0}),
            json!([]),
        ),
        (
            "actor user port key overflow",
            "802.3ad",
            json!({"ad_user_port_key": 1024}),
            json!([]),
        ),
        (
            "actor sys prio outside lacp",
            "active-backup",
            json!({"ad_actor_sys_prio": 100}),
            json!([]),
        ),
        (
            "actor system outside lacp",
            "active-backup",
            json!({"ad_actor_system": "02:00:00:00:00:01"}),
            json!([]),
        ),
        (
            "ad select outside lacp",
            "active-backup",
            json!({"ad_select": "stable"}),
            json!([]),
        ),
        (
            "lacp rate outside lacp",
            "active-backup",
            json!({"lacp_rate": "slow"}),
            json!([]),
        ),
        (
            "lacp active outside lacp",
            "active-backup",
            json!({"lacp_active": true}),
            json!([]),
        ),
        (
            "xmit hash policy outside supported modes",
            "active-backup",
            json!({"xmit_hash_policy": "layer2"}),
            json!([]),
        ),
        (
            "packets per slave outside balance-rr",
            "active-backup",
            json!({"packets_per_slave": 2}),
            json!([]),
        ),
        (
            "packets per slave overflow",
            "balance-rr",
            json!({"packets_per_slave": 65536}),
            json!([]),
        ),
        (
            "tlb dynamic lb outside tlb or alb",
            "active-backup",
            json!({"tlb_dynamic_lb": true}),
            json!([]),
        ),
        (
            "fail over mac outside active-backup",
            "balance-rr",
            json!({"fail_over_mac": "active"}),
            json!([]),
        ),
        (
            "primary outside primary modes",
            "balance-rr",
            json!({"primary": "eth1"}),
            json!([{"name": "eth1"}]),
        ),
        (
            "primary not in ports",
            "active-backup",
            json!({"primary": "eth2"}),
            json!([{"name": "eth1"}]),
        ),
        (
            "grat arp and unsol na mismatch",
            "active-backup",
            json!({"num_grat_arp": 1, "num_unsol_na": 2}),
            json!([]),
        ),
        (
            "lp interval zero",
            "balance-alb",
            json!({"lp_interval": 0}),
            json!([]),
        ),
        (
            "resend igmp overflow",
            "active-backup",
            json!({"resend_igmp": 256}),
            json!([]),
        ),
        (
            "peer notif delay overflow",
            "active-backup",
            json!({"miimon": 100, "peer_notif_delay": 300_100}),
            json!([]),
        ),
        (
            "priority outside supported modes",
            "802.3ad",
            json!({}),
            json!([{"name": "eth1", "priority": 1}]),
        ),
    ] {
        assert_bond_invalid(name, mode, options, ports);
    }

    assert_bond_invalid(
        "duplicate queue id",
        "802.3ad",
        json!({}),
        json!([
            {"name": "eth1", "queue-id": 3},
            {"name": "eth2", "queue-id": 3}
        ]),
    );
}

#[test]
fn bond_mode_change_drops_incompatible_saved_options_and_port_params() {
    let base: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "active-backup",
                "options": {"miimon": 100},
                "ports": [
                    {"name": "eth1", "priority": 5, "queue-id": 1}
                ]
            }
        }]
    }))
    .expect("base bond");
    let fragment: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "802.3ad",
                "options": {"lacp_rate": "fast"}
            }
        }]
    }))
    .expect("bond mode fragment");
    let merged =
        crate::merge_network_states(base, fragment).expect("merge mode change");
    let crate::Interface::Bond(bond) =
        merged.interfaces.get("bond0").expect("merged bond")
    else {
        panic!("bond0 is not a bond");
    };
    let config = bond.bond.as_ref().expect("bond config");
    assert_eq!(config.mode, Some(crate::BondMode::Lacp));
    let options = config.options.as_ref().expect("options");
    assert_eq!(options.lacp_rate, Some(crate::BondLacpRate::Fast));
    assert_eq!(options.miimon, None);
    let ports = config.ports.as_ref().expect("ports");
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].name, "eth1");
    assert_eq!(ports[0].priority, None);
    assert_eq!(ports[0].queue_id, None);

    let desired: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "active-backup",
                "options": {"fail_over_mac": "active"}
            }
        }]
    }))
    .expect("fail_over_mac bond");
    let fragment: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "802.3ad"
            }
        }]
    }))
    .expect("mode-only fragment");
    let merged =
        crate::merge_network_states(desired, fragment).expect("merge mode");
    let crate::Interface::Bond(bond) =
        merged.interfaces.get("bond0").expect("merged bond")
    else {
        panic!("bond0 is not a bond");
    };
    assert_eq!(
        bond.bond.as_ref().expect("bond").mode,
        Some(crate::BondMode::Lacp)
    );
    assert!(bond.bond.as_ref().expect("bond").options.as_ref().is_none());
}

#[test]
fn bond_fail_over_mac_active_ignores_desired_mac_address() {
    let desired: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "mac-address": "02:00:00:00:00:AA",
            "bond": {
                "mode": "active-backup",
                "options": {"fail_over_mac": "active"}
            }
        }]
    }))
    .expect("bond with ignored MAC");
    desired.validate().expect("valid bond");

    let merged = crate::MergedNetworkState::new(
        desired.clone(),
        NetworkState::empty(),
        None,
    )
    .expect("merged bond");
    let saved = merged.gen_state_for_save();
    let crate::Interface::Bond(saved) =
        saved.interfaces.get("bond0").expect("saved bond")
    else {
        panic!("bond0 is not a bond");
    };
    assert_eq!(saved.base.mac_address, None);

    let retained: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "mac-address": "02:00:00:00:00:AA",
            "bond": {"mode": "active-backup"}
        }]
    }))
    .expect("bond retaining MAC");
    let merged =
        crate::MergedNetworkState::new(retained, NetworkState::empty(), None)
            .expect("merged bond");
    let saved = merged.gen_state_for_save();
    let crate::Interface::Bond(saved) =
        saved.interfaces.get("bond0").expect("saved bond")
    else {
        panic!("bond0 is not a bond");
    };
    assert_eq!(saved.base.mac_address.as_deref(), Some("02:00:00:00:00:AA"));
}

#[test]
fn partial_bond_port_update_merges_saved_mode_and_profile_context() {
    let saved: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "bond0",
                "type": "bond",
                "state": "up",
                "bond": {
                    "mode": "active-backup",
                    "options": {"miimon": 100},
                    "ports": [{"name": "port0", "priority": 5, "queue-id": 1}]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }))
    .expect("saved bond state");
    let fragment: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "ports": [{"name": "port0", "priority": 20, "queue-id": 3}]
            }
        }]
    }))
    .expect("partial bond fragment");
    let merged = crate::MergedNetworkState::new(
        fragment,
        NetworkState::empty(),
        Some(saved),
    )
    .expect("merge partial bond update");
    let durable = merged.gen_state_for_save();
    let crate::Interface::Bond(bond) =
        durable.profile("bond0").expect("merged bond")
    else {
        panic!("bond0 is not a bond");
    };
    let config = bond.bond.as_ref().expect("bond config");
    assert_eq!(config.mode, Some(crate::BondMode::ActiveBackup));
    assert_eq!(
        config.options.as_ref().expect("bond options").miimon,
        Some(100)
    );
    let ports = config.ports.as_ref().expect("bond ports");
    assert_eq!(ports[0].priority, Some(20));
    assert_eq!(ports[0].queue_id, Some(3));
}

#[test]
fn bond_normalization_sorts_ports_and_uppercases_actor_mac() {
    let desired: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "802.3ad",
                "options": {
                    "ad_actor_system": "02:aa:bb:cc:dd:ee"
                },
                "ports": [
                    {"name": "port1", "queue-id": 2},
                    {"name": "port0", "queue-id": 1}
                ]
            }
        }, {
            "name": "port0",
            "type": "dummy",
            "state": "up"
        }, {
            "name": "port1",
            "type": "dummy",
            "state": "up"
        }]
    }))
    .expect("bond state");
    let merged =
        crate::MergedNetworkState::new(desired, NetworkState::empty(), None)
            .expect("merged bond");
    let saved = merged.gen_state_for_save();
    let crate::Interface::Bond(bond) =
        saved.interfaces.get("bond0").expect("saved bond")
    else {
        panic!("bond0 is not a bond");
    };
    let config = bond.bond.as_ref().expect("bond config");
    assert_eq!(
        config
            .options
            .as_ref()
            .expect("options")
            .ad_actor_system
            .as_deref(),
        Some("02:AA:BB:CC:DD:EE")
    );
    let ports = config.ports.as_ref().expect("ports");
    assert_eq!(ports[0].name, "port0");
    assert_eq!(ports[1].name, "port1");
}
