// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{
    HsrInterface, HsrProtocol, Interface, MergedNetworkState, NetworkState,
    NipartInterface,
};

const HSR_DOC: &str = include_str!("../../../docs/features/hsr.md");

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

fn hsr_state(hsr: serde_json::Value) -> NetworkState {
    state(json!({
        "version": 1,
        "interfaces": [
            {"name": "port1", "type": "dummy", "state": "up"},
            {"name": "port2", "type": "dummy", "state": "up"},
            {"name": "interlink0", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "hsr": hsr
            }
        ]
    }))
}

fn hsr_interface(state: &NetworkState, name: &str) -> HsrInterface {
    let Interface::Hsr(iface) = state.interfaces.get(name).expect("hsr") else {
        panic!("{name} is not an HSR interface");
    };
    iface.clone()
}

#[test]
fn documented_hsr_examples_parse() {
    let mut examples = Vec::new();
    let mut remainder = HSR_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    assert_eq!(examples.len(), 2, "unexpected HSR documentation");
    for (index, example) in examples.iter().enumerate() {
        let state = NetworkState::from_yaml(example.as_bytes()).unwrap_or_else(
            |error| panic!("HSR example {index} does not parse: {error}"),
        );
        state.validate().unwrap_or_else(|error| {
            panic!("HSR example {index} is invalid: {error}")
        });
    }
}

#[test]
fn hsr_schema_supports_documented_properties_and_aliases() {
    let yaml = r#"
version: 1
interfaces:
- name: port1
  type: dummy
  state: up
- name: port2
  type: dummy
  state: up
- name: interlink0
  type: dummy
  state: up
- name: hsr0
  type: hsr
  state: up
  hsr:
    port1: port1
    port2: port2
    interlink: interlink0
    supervision-address: 01:15:4E:00:01:0A
    multicast-spec: "10"
    protocol: hsr-2012
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse HSR schema");
    let hsr = hsr_interface(&state, "hsr0");
    let config = hsr.hsr.as_ref().expect("hsr config");
    assert_eq!(config.port1.as_deref(), Some("port1"));
    assert_eq!(config.port2.as_deref(), Some("port2"));
    assert_eq!(config.interlink.as_deref(), Some("interlink0"));
    assert_eq!(
        config.supervision_address.as_deref(),
        Some("01:15:4E:00:01:0A")
    );
    assert_eq!(config.multicast_spec, Some(10));
    assert_eq!(config.protocol, Some(HsrProtocol::Hsr2012));

    let encoded = state.to_yaml().expect("serialize HSR schema");
    for expected in [
        "type: hsr",
        "port1: port1",
        "port2: port2",
        "interlink: interlink0",
        "supervision-address: 01:15:4E:00:01:0A",
        "multicast-spec: 10",
        "protocol: hsr-2012",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse HSR");
    assert_eq!(reparsed, state);

    let alias = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "hsr-2010"
    }));
    assert_eq!(
        hsr_interface(&alias, "hsr0")
            .hsr
            .as_ref()
            .and_then(|config| config.protocol),
        Some(HsrProtocol::Hsr)
    );
    let prp = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "prp"
    }));
    assert_eq!(
        hsr_interface(&prp, "hsr0")
            .hsr
            .as_ref()
            .and_then(|config| config.protocol),
        Some(HsrProtocol::Prp)
    );
}

#[test]
fn hsr_validation_accepts_documented_values_and_rejects_invalid_configuration()
{
    let valid = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "interlink": "interlink0",
        "multicast-spec": 255,
        "protocol": "hsr-2012"
    }));
    valid.validate().expect("valid HSR interface");

    let prp = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "prp"
    }));
    prp.validate().expect("valid PRP interface");

    for (name, config) in [
        (
            "missing port1",
            json!({"port2": "port2", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "missing port2",
            json!({"port1": "port1", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "missing multicast-spec",
            json!({"port1": "port1", "port2": "port2", "protocol": "prp"}),
        ),
        (
            "missing protocol",
            json!({"port1": "port1", "port2": "port2", "multicast-spec": 40}),
        ),
        (
            "same ports",
            json!({"port1": "port1", "port2": "port1", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "empty port",
            json!({"port1": "", "port2": "port2", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "control port",
            json!({"port1": "port1\n", "port2": "port2", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "PRP with interlink",
            json!({"port1": "port1", "port2": "port2", "interlink": "interlink0", "multicast-spec": 40, "protocol": "prp"}),
        ),
        (
            "interlink equals port1",
            json!({"port1": "port1", "port2": "port2", "interlink": "port1", "multicast-spec": 40, "protocol": "hsr"}),
        ),
        (
            "invalid supervision address",
            json!({"port1": "port1", "port2": "port2", "supervision-address": "bad", "multicast-spec": 40, "protocol": "hsr"}),
        ),
    ] {
        let error = hsr_state(config)
            .validate()
            .expect_err(&format!("{name} must fail validation"));
        assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
    }

    let missing_section = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up"
        }]
    }));
    assert!(missing_section.validate().is_err());

    let missing_ports = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up",
            "hsr": {
                "port1": "port1",
                "port2": "port2",
                "multicast-spec": 40,
                "protocol": "prp"
            }
        }]
    }));
    assert!(missing_ports.validate().is_err());

    let unknown = r#"
version: 1
interfaces:
- name: port1
  type: dummy
  state: up
- name: port2
  type: dummy
  state: up
- name: hsr0
  type: hsr
  state: up
  hsr:
    port1: port1
    port2: port2
    multicast-spec: 40
    protocol: prp
    unknown: true
"#;
    assert!(NetworkState::from_yaml(unknown.as_bytes()).is_err());
}

#[test]
fn hsr_rejects_conflicting_port_macs_and_explicit_port_ip() {
    let mut conflicting_ports = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "prp"
    }));
    conflicting_ports.ifaces_set_mac("port1", "02:00:00:00:00:01");
    conflicting_ports.ifaces_set_mac("port2", "02:00:00:00:00:02");
    let error = conflicting_ports
        .validate()
        .expect_err("port MACs must match");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);

    let mut conflicting_hsr_mac = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "prp"
    }));
    conflicting_hsr_mac.ifaces_set_mac("port1", "02:00:00:00:00:01");
    conflicting_hsr_mac.ifaces_set_mac("port2", "02:00:00:00:00:02");
    conflicting_hsr_mac
        .interfaces
        .get_mut("hsr0")
        .expect("hsr0")
        .base_mut()
        .mac_address = Some("02:00:00:00:00:01".to_owned());
    assert!(conflicting_hsr_mac.validate().is_err());

    let mut matching = hsr_state(json!({
        "port1": "port1",
        "port2": "port2",
        "multicast-spec": 40,
        "protocol": "prp"
    }));
    for name in ["port1", "port2"] {
        matching.ifaces_set_mac(name, "02:00:00:00:00:01");
    }
    matching
        .interfaces
        .get_mut("hsr0")
        .expect("hsr0")
        .base_mut()
        .mac_address = Some("02:00:00:00:00:01".to_owned());
    matching.validate().expect("matching HSR MACs");

    let desired = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "port1",
                "type": "dummy",
                "state": "up",
                "ipv4": {"enabled": true, "dhcp": true}
            },
            {"name": "port2", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "hsr": {
                    "port1": "port1",
                    "port2": "port2",
                    "multicast-spec": 40,
                    "protocol": "prp"
                }
            }
        ]
    }));
    let error = MergedNetworkState::new(desired, NetworkState::empty(), None)
        .expect_err("HSR port cannot explicitly request IP");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
    assert!(error.to_string().contains("HSR"));

    let saved = state(json!({
        "version": 1,
        "interfaces": [
            {"name": "port1", "type": "dummy", "state": "up"},
            {"name": "port2", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "hsr": {
                    "port1": "port1",
                    "port2": "port2",
                    "multicast-spec": 40,
                    "protocol": "prp"
                }
            }
        ]
    }));
    let port_with_ip = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "port1",
            "type": "dummy",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }));
    let error = MergedNetworkState::new(
        port_with_ip,
        NetworkState::empty(),
        Some(saved),
    )
    .expect_err("enabling IP on a saved HSR port must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
    assert!(error.to_string().contains("port1"));
}

#[test]
fn hsr_partial_update_preserves_saved_configuration_and_disables_port_ip() {
    let saved = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "port1",
                "type": "dummy",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{"ip": "192.0.2.10", "prefix-length": 24}]
                }
            },
            {"name": "port2", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "hsr": {
                    "port1": "port1",
                    "port2": "port2",
                    "multicast-spec": 40,
                    "protocol": "prp"
                }
            }
        ]
    }));
    let fragment = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up",
            "hsr": {
                "multicast-spec": 10
            }
        }]
    }));
    let merged =
        MergedNetworkState::new(fragment, NetworkState::empty(), Some(saved))
            .expect("merge partial HSR update");
    let durable = merged.gen_state_for_save();
    let config = hsr_interface(&durable, "hsr0")
        .hsr
        .expect("merged hsr config");
    assert_eq!(config.port1.as_deref(), Some("port1"));
    assert_eq!(config.port2.as_deref(), Some("port2"));
    assert_eq!(config.multicast_spec, Some(10));
    assert_eq!(config.protocol, Some(HsrProtocol::Prp));
    let port1 = durable.profile("port1").expect("port1");
    assert_eq!(
        port1.base().ipv4.as_ref().and_then(|ipv4| ipv4.enabled),
        Some(false)
    );
    assert_eq!(
        port1.base().ipv6.as_ref().and_then(|ipv6| ipv6.enabled),
        Some(false)
    );
}

#[test]
fn hsr_auto_disables_existing_port_ip_without_desired_port_profiles() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up",
            "hsr": {
                "port1": "eth1",
                "port2": "eth2",
                "multicast-spec": 40,
                "protocol": "prp"
            }
        }]
    }));
    let current = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "eth1",
                "type": "ethernet",
                "state": "up",
                "ipv4": {"enabled": true, "dhcp": true},
                "ipv6": {"enabled": true, "dhcp": true, "autoconf": true}
            },
            {
                "name": "eth2",
                "type": "ethernet",
                "state": "up",
                "ipv4": {"enabled": true, "dhcp": true},
                "ipv6": {"enabled": true, "dhcp": true, "autoconf": true}
            }
        ]
    }));
    let merged = MergedNetworkState::new(desired, current, None)
        .expect("merge HSR with existing ports");
    for name in ["eth1", "eth2"] {
        let entry = merged.ifaces.get(name).expect("port entry");
        let for_apply = entry.for_apply.as_ref().expect("port for_apply");
        assert_eq!(
            for_apply.base().ipv4.as_ref().and_then(|ipv4| ipv4.enabled),
            Some(false),
            "{name} IPv4 must be disabled"
        );
        assert_eq!(
            for_apply.base().ipv6.as_ref().and_then(|ipv6| ipv6.enabled),
            Some(false),
            "{name} IPv6 must be disabled"
        );
    }
}

#[test]
fn hsr_recreation_compares_only_desired_properties() {
    let observed = state(json!({
        "version": 1,
        "interfaces": [
            {"name": "port1", "type": "dummy", "state": "up"},
            {"name": "port2", "type": "dummy", "state": "up"},
            {"name": "interlink0", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "mac-address": "02:00:00:00:00:01",
                "hsr": {
                    "port1": "port1",
                    "port2": "port2",
                    "interlink": "interlink0",
                    "supervision-address": "01:15:4E:00:01:0A",
                    "multicast-spec": 10,
                    "protocol": "hsr-2012"
                }
            }
        ]
    }));
    let observed_hsr = observed.interfaces.get("hsr0").expect("hsr0");
    let identical = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up",
            "mac-address": "02:00:00:00:00:01",
            "hsr": {
                "port1": "port1",
                "port2": "port2",
                "interlink": "interlink0",
                "multicast-spec": 10,
                "protocol": "hsr-2012"
            }
        }]
    }));
    let identical_hsr = identical.interfaces.get("hsr0").expect("hsr0");
    assert!(
        !identical_hsr.need_delete_before_change(observed_hsr),
        "unchanged HSR configuration must not recreate the link"
    );

    let only_supervision_changed = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "hsr0",
            "type": "hsr",
            "state": "up",
            "mac-address": "02:00:00:00:00:01",
            "hsr": {
                "port1": "port1",
                "port2": "port2",
                "interlink": "interlink0",
                "supervision-address": "01:15:4E:00:01:FF",
                "multicast-spec": 10,
                "protocol": "hsr-2012"
            }
        }]
    }));
    assert!(
        !only_supervision_changed
            .interfaces
            .get("hsr0")
            .expect("hsr0")
            .need_delete_before_change(observed_hsr),
        "supervision-address is read-only"
    );

    for (name, patch) in [
        ("port1", json!({"port1": "other"})),
        ("port2", json!({"port2": "other"})),
        ("interlink", json!({"interlink": "other"})),
        ("multicast-spec", json!({"multicast-spec": 20})),
        ("protocol", json!({"protocol": "prp", "interlink": null})),
    ] {
        let mut hsr = serde_json::to_value(
            hsr_interface(&observed, "hsr0")
                .hsr
                .as_ref()
                .expect("observed hsr"),
        )
        .expect("serialize observed HSR");
        let object = hsr.as_object_mut().expect("object");
        for (key, value) in patch.as_object().expect("patch") {
            if value.is_null() {
                object.remove(key);
            } else {
                object.insert(key.clone(), value.clone());
            }
        }
        let mut desired = observed.clone();
        let Interface::Hsr(iface) =
            desired.interfaces.get_mut("hsr0").expect("hsr0")
        else {
            panic!("hsr0");
        };
        iface.hsr = Some(serde_json::from_value(hsr).expect("patched HSR"));
        let desired_hsr = desired.interfaces.get("hsr0").expect("hsr0");
        assert!(
            desired_hsr.need_delete_before_change(observed_hsr),
            "changing {name} must recreate the HSR link"
        );
    }

    let mut mac_changed = identical;
    mac_changed
        .interfaces
        .get_mut("hsr0")
        .expect("hsr0")
        .base_mut()
        .mac_address = Some("02:00:00:00:00:02".to_owned());
    assert!(
        mac_changed
            .interfaces
            .get("hsr0")
            .expect("hsr0")
            .need_delete_before_change(observed_hsr),
        "changing HSR MAC must recreate the link"
    );
}

trait TestMacExt {
    fn ifaces_set_mac(&mut self, profile: &str, mac: &str);
}

impl TestMacExt for NetworkState {
    fn ifaces_set_mac(&mut self, profile: &str, mac: &str) {
        self.interfaces
            .get_mut(profile)
            .unwrap_or_else(|| panic!("missing profile {profile}"))
            .base_mut()
            .mac_address = Some(mac.to_owned());
    }
}
