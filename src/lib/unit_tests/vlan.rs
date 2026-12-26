// SPDX-License-Identifier: Apache-2.0

use crate::{
    Interface, MergedNetworkState, NetworkState, NipartInterface,
    VlanInterface, VlanProtocol, VlanQosMapping, VlanRegistrationProtocol,
};

const VLAN_DOC: &str = include_str!("../../../docs/features/vlan.md");

fn vlan_state(vlan: serde_json::Value) -> NetworkState {
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "base0",
                "type": "dummy",
                "state": "up"
            },
            {
                "name": "vlan0",
                "type": "vlan",
                "state": "up",
                "vlan": vlan
            }
        ]
    }))
    .expect("valid VLAN state")
}

fn assert_vlan_invalid(name: &str, vlan: serde_json::Value) {
    let error = vlan_state(vlan)
        .validate()
        .expect_err(&format!("{name} must fail validation"));
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
}

fn vlan_interface(state: &NetworkState, name: &str) -> VlanInterface {
    let Interface::Vlan(iface) = state.interfaces.get(name).expect("vlan")
    else {
        panic!("{name} is not a VLAN");
    };
    iface.clone()
}

#[test]
fn documented_vlan_examples_parse() {
    let mut examples = Vec::new();
    let mut remainder = VLAN_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    assert_eq!(examples.len(), 2, "unexpected VLAN documentation");
    for (index, example) in examples.iter().enumerate() {
        NetworkState::from_yaml(example.as_bytes()).unwrap_or_else(|error| {
            panic!("VLAN example {index} does not parse: {error}")
        });
    }
}

#[test]
fn vlan_schema_supports_documented_properties() {
    let yaml = r#"
version: 1
interfaces:
- name: base0
  type: dummy
  state: up
- name: base0.100
  type: vlan
  state: up
  vlan:
    base-iface: base0
    id: "100"
    protocol: 802.1ad
    registration-protocol: mvrp
    reorder-headers: "false"
    loose-binding: "true"
    bridge-binding: true
    ingress-qos-map:
    - from: "3"
      to: "5"
    - from: 2
      to: 4
    egress-qos-map:
    - from: "1"
      to: "2"
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse VLAN schema");
    let vlan = vlan_interface(&state, "base0.100");
    let config = vlan.vlan.as_ref().expect("vlan config");
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.id, Some(100));
    assert_eq!(config.protocol, Some(VlanProtocol::Ieee8021Ad));
    assert_eq!(
        config.registration_protocol,
        Some(VlanRegistrationProtocol::Mvrp)
    );
    assert_eq!(config.reorder_headers, Some(false));
    assert_eq!(config.loose_binding, Some(true));
    assert_eq!(config.bridge_binding, Some(true));
    assert_eq!(
        config.ingress_qos_map.as_deref(),
        Some(
            [
                VlanQosMapping { from: 3, to: 5 },
                VlanQosMapping { from: 2, to: 4 },
            ]
            .as_slice()
        )
    );
    assert_eq!(
        config.egress_qos_map.as_deref(),
        Some([VlanQosMapping { from: 1, to: 2 }].as_slice())
    );

    let encoded = state.to_yaml().expect("serialize VLAN schema");
    for expected in [
        "base-iface: base0",
        "id: 100",
        "protocol: 802.1ad",
        "registration-protocol: mvrp",
        "reorder-headers: false",
        "loose-binding: true",
        "bridge-binding: true",
        "ingress-qos-map:",
        "egress-qos-map:",
        "from: 3",
        "to: 5",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse VLAN");
    assert_eq!(reparsed, state);
}

#[test]
fn vlan_validation_accepts_documented_values() {
    vlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 0
    }))
    .validate()
    .expect("VLAN ID 0 is documented as valid");

    vlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 4094,
        "protocol": "802.1q",
        "registration-protocol": "gvrp",
        "reorder-headers": true,
        "loose-binding": false,
        "bridge-binding": false,
        "ingress-qos-map": [{"from": 7, "to": 254}],
        "egress-qos-map": [{"from": 129, "to": 7}]
    }))
    .validate()
    .expect("documented VLAN values");

    vlan_state(serde_json::json!({"base-iface": "base0"}))
        .validate()
        .expect_err("missing VLAN ID must fail");
    vlan_state(serde_json::json!({"id": 100}))
        .validate()
        .expect_err("missing base-iface must fail");
}

#[test]
fn vlan_validation_rejects_invalid_ranges_and_fields() {
    for (name, vlan) in [
        (
            "id above range",
            serde_json::json!({"base-iface": "base0", "id": 4095}),
        ),
        (
            "ingress from above PCP max",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "ingress-qos-map": [{"from": 8, "to": 3}]
            }),
        ),
        (
            "egress to above PCP max",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "egress-qos-map": [{"from": 4, "to": 8}]
            }),
        ),
        (
            "empty base-iface",
            serde_json::json!({"base-iface": "", "id": 100}),
        ),
    ] {
        assert_vlan_invalid(name, vlan);
    }

    let unknown = r#"
version: 1
interfaces:
- name: base0
  type: dummy
  state: up
- name: base0.100
  type: vlan
  state: up
  vlan:
    base-iface: base0
    id: 100
    unknown: true
"#;
    assert!(NetworkState::from_yaml(unknown.as_bytes()).is_err());
}

#[test]
fn vlan_partial_update_preserves_saved_configuration() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "base0",
                "type": "dummy",
                "state": "up"
            },
            {
                "name": "vlan0",
                "type": "vlan",
                "state": "up",
                "vlan": {
                    "base-iface": "base0",
                    "id": 100,
                    "protocol": "802.1ad",
                    "registration-protocol": "gvrp",
                    "reorder-headers": false,
                    "loose-binding": true,
                    "ingress-qos-map": [{"from": 3, "to": 5}]
                }
            }
        ]
    }))
    .expect("saved VLAN state");
    let fragment: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "vlan0",
            "type": "vlan",
            "state": "up",
            "vlan": {
                "registration-protocol": "mvrp",
                "ingress-qos-map": [
                    {"from": 3, "to": 5},
                    {"from": 2, "to": 4},
                    {"from": 2, "to": 4}
                ]
            }
        }]
    }))
    .expect("partial VLAN fragment");
    let merged =
        MergedNetworkState::new(fragment, NetworkState::empty(), Some(saved))
            .expect("merge partial VLAN update");
    let durable = merged.gen_state_for_save();
    let vlan = vlan_interface(&durable, "vlan0");
    let config = vlan.vlan.as_ref().expect("merged VLAN config");
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.id, Some(100));
    assert_eq!(config.protocol, Some(VlanProtocol::Ieee8021Ad));
    assert_eq!(
        config.registration_protocol,
        Some(VlanRegistrationProtocol::Mvrp)
    );
    assert_eq!(config.reorder_headers, Some(false));
    assert_eq!(config.loose_binding, Some(true));
    assert_eq!(
        config.ingress_qos_map.as_deref(),
        Some(
            [
                VlanQosMapping { from: 2, to: 4 },
                VlanQosMapping { from: 3, to: 5 },
            ]
            .as_slice()
        )
    );

    let missing_id: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "vlan0",
                "type": "vlan",
                "state": "up",
                "vlan": {"base-iface": "base0"}
            }
        ]
    }))
    .expect("VLAN missing id parses");
    assert!(
        MergedNetworkState::new(missing_id, NetworkState::empty(), None,)
            .is_err(),
        "new VLAN without id must fail validation"
    );
}

#[test]
fn vlan_recreation_compares_only_desired_properties() {
    let explicit_defaults: Interface =
        serde_json::from_value(serde_json::json!({
            "name": "vlan0",
            "type": "vlan",
            "state": "up",
            "vlan": {
                "base-iface": "base0",
                "id": 100,
                "protocol": "802.1q",
                "registration-protocol": "none",
                "reorder-headers": true,
                "loose-binding": false,
                "bridge-binding": false,
                "ingress-qos-map": []
            }
        }))
        .expect("explicit default VLAN");
    let current: Interface = serde_json::from_value(serde_json::json!({
        "name": "vlan0",
        "type": "vlan",
        "state": "up",
        "vlan": {
            "base-iface": "base0",
            "id": 100,
            "protocol": "802.1q",
            "registration-protocol": "none",
            "reorder-headers": true,
            "loose-binding": false,
            "bridge-binding": false
        }
    }))
    .expect("observed VLAN");
    assert!(
        !explicit_defaults.need_delete_before_change(&current),
        "explicit defaults must match observed defaults"
    );

    let minimal: Interface = serde_json::from_value(serde_json::json!({
        "name": "vlan0",
        "type": "vlan",
        "state": "up",
        "vlan": {
            "base-iface": "base0",
            "id": 100
        }
    }))
    .expect("minimal VLAN");
    assert!(
        !minimal.need_delete_before_change(&current),
        "omitted VLAN properties preserve observed configuration"
    );

    for (name, patch) in [
        ("id", serde_json::json!({"id": 101})),
        ("protocol", serde_json::json!({"protocol": "802.1ad"})),
        (
            "registration protocol",
            serde_json::json!({"registration-protocol": "mvrp"}),
        ),
        (
            "reorder headers",
            serde_json::json!({"reorder-headers": false}),
        ),
        ("loose binding", serde_json::json!({"loose-binding": true})),
        (
            "bridge binding",
            serde_json::json!({"bridge-binding": true}),
        ),
        (
            "ingress qos map",
            serde_json::json!({"ingress-qos-map": [{"from": 2, "to": 4}]}),
        ),
        (
            "egress qos map",
            serde_json::json!({"egress-qos-map": [{"from": 1, "to": 2}]}),
        ),
    ] {
        let mut desired_value =
            serde_json::to_value(&current).expect("serialize current VLAN");
        let desired_vlan = &mut desired_value["vlan"];
        for (key, value) in patch.as_object().expect("update object") {
            desired_vlan
                .as_object_mut()
                .expect("VLAN object")
                .insert(key.clone(), value.clone());
        }
        let desired: Interface =
            serde_json::from_value(desired_value).expect("desired VLAN");
        assert!(
            desired.need_delete_before_change(&current),
            "changing VLAN {name} must recreate the link"
        );
    }
}
