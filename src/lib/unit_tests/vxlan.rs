// SPDX-License-Identifier: Apache-2.0

use crate::{Interface, MergedNetworkState, NetworkState, NipartInterface};

const VXLAN_DOC: &str = include_str!("../../../docs/features/vxlan.md");

fn vxlan_state(vxlan: serde_json::Value) -> NetworkState {
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "base0",
                "type": "dummy",
                "state": "up"
            },
            {
                "name": "vxlan0",
                "type": "vxlan",
                "state": "up",
                "vxlan": vxlan
            }
        ]
    }))
    .expect("valid VXLAN state")
}

fn assert_vxlan_invalid(name: &str, vxlan: serde_json::Value) {
    let error = vxlan_state(vxlan)
        .validate()
        .expect_err(&format!("{name} must fail validation"));
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
}

fn vxlan_interface(state: &NetworkState, name: &str) -> crate::VxlanInterface {
    let Interface::Vxlan(iface) = state.interfaces.get(name).expect("vxlan")
    else {
        panic!("{name} is not a VXLAN");
    };
    iface.clone()
}

#[test]
fn documented_vxlan_examples_parse() {
    let mut examples = Vec::new();
    let mut remainder = VXLAN_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    assert_eq!(examples.len(), 2, "unexpected VXLAN documentation");
    for (index, example) in examples.iter().enumerate() {
        NetworkState::from_yaml(example.as_bytes()).unwrap_or_else(|error| {
            panic!("VXLAN example {index} does not parse: {error}")
        });
    }
}

#[test]
fn vxlan_schema_supports_documented_properties() {
    let yaml = r#"
version: 1
interfaces:
- name: base0
  type: dummy
  state: up
- name: vxlan0
  type: vxlan
  state: up
  vxlan:
    base-iface: base0
    id: "100"
    remote: 2001:db8::1
    local: 2001:db8::2
    destination-port: "4789"
    learning: "true"
    ttl: "16"
    tos: "24"
    ageing: "300"
    max-address: "512"
    src-port-min: "1000"
    src-port-max: "2000"
    proxy: "true"
    rsc: false
    l2miss: "yes"
    l3miss: no
    udp-check-sum: true
    udp6-zero-check-sum-tx: true
    udp6-zero-check-sum-rx: false
    remote-check-sum-tx: true
    remote-check-sum-rx: false
    gbp: true
    remote-check-sum-no-partial: true
    collect-metadata: false
    label: "12345"
    gpe: false
    ttl-inherit: true
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse VXLAN schema");
    let vxlan = vxlan_interface(&state, "vxlan0");
    let config = vxlan.vxlan.as_ref().expect("vxlan config");
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.id, Some(100));
    assert_eq!(
        config.remote,
        Some("2001:db8::1".parse().expect("remote address"))
    );
    assert_eq!(
        config.local,
        Some("2001:db8::2".parse().expect("local address"))
    );
    assert_eq!(config.destination_port, Some(4789));
    assert_eq!(config.learning, Some(true));
    assert_eq!(config.ttl, Some(16));
    assert_eq!(config.tos, Some(24));
    assert_eq!(config.ageing, Some(300));
    assert_eq!(config.max_address, Some(512));
    assert_eq!(config.src_port_min, Some(1000));
    assert_eq!(config.src_port_max, Some(2000));
    assert_eq!(config.proxy, Some(true));
    assert_eq!(config.rsc, Some(false));
    assert_eq!(config.l2miss, Some(true));
    assert_eq!(config.l3miss, Some(false));
    assert_eq!(config.udp_check_sum, Some(true));
    assert_eq!(config.udp6_zero_check_sum_tx, Some(true));
    assert_eq!(config.udp6_zero_check_sum_rx, Some(false));
    assert_eq!(config.remote_check_sum_tx, Some(true));
    assert_eq!(config.remote_check_sum_rx, Some(false));
    assert_eq!(config.gbp, Some(true));
    assert_eq!(config.remote_check_sum_no_partial, Some(true));
    assert_eq!(config.collect_metadata, Some(false));
    assert_eq!(config.label, Some(12345));
    assert_eq!(config.gpe, Some(false));
    assert_eq!(config.ttl_inherit, Some(true));

    let encoded = state.to_yaml().expect("serialize VXLAN schema");
    for expected in [
        "base-iface: base0",
        "id: 100",
        "remote: 2001:db8::1",
        "local: 2001:db8::2",
        "destination-port: 4789",
        "learning: true",
        "ttl: 16",
        "tos: 24",
        "ageing: 300",
        "max-address: 512",
        "src-port-min: 1000",
        "src-port-max: 2000",
        "udp-check-sum: true",
        "udp6-zero-check-sum-tx: true",
        "udp6-zero-check-sum-rx: false",
        "remote-check-sum-tx: true",
        "remote-check-sum-rx: false",
        "remote-check-sum-no-partial: true",
        "collect-metadata: false",
        "label: 12345",
        "ttl-inherit: true",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse VXLAN");
    assert_eq!(reparsed, state);
}

#[test]
fn vxlan_validation_accepts_documented_values() {
    vxlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 0
    }))
    .validate()
    .expect("VNI 0 is documented as valid");

    vxlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 16777215,
        "remote": "198.51.100.10",
        "local": "192.0.2.10",
        "destination-port": 4789,
        "learning": false,
        "ttl": 64,
        "tos": 32,
        "ageing": 600,
        "max-address": 1024,
        "src-port-min": 1000,
        "src-port-max": 2000,
        "proxy": true,
        "rsc": true,
        "l2miss": true,
        "l3miss": true,
        "udp-check-sum": true,
        "udp6-zero-check-sum-tx": true,
        "udp6-zero-check-sum-rx": true,
        "remote-check-sum-tx": true,
        "remote-check-sum-rx": true,
        "gbp": true,
        "remote-check-sum-no-partial": true,
        "collect-metadata": false,
        "gpe": false,
        "ttl-inherit": true
    }))
    .validate()
    .expect("documented VXLAN values");

    vxlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 100,
        "remote": "2001:db8::1",
        "local": "2001:db8::2",
        "label": 1048575
    }))
    .validate()
    .expect("IPv6 VXLAN flow label");

    vxlan_state(serde_json::json!({
        "base-iface": "base0",
        "id": 100,
        "local": "192.0.2.10",
        "label": 0
    }))
    .validate()
    .expect("observed zero flow label is valid for IPv4 VXLAN");
}

#[test]
fn vxlan_validation_rejects_invalid_ranges_and_fields() {
    for (name, vxlan) in [
        ("missing id", serde_json::json!({"base-iface": "base0"})),
        ("missing base-iface", serde_json::json!({"id": 100})),
        (
            "id above range",
            serde_json::json!({"base-iface": "base0", "id": 16777216}),
        ),
        (
            "destination port zero",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "destination-port": 0
            }),
        ),
        (
            "source port min only",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "src-port-min": 1000
            }),
        ),
        (
            "source port max only",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "src-port-max": 2000
            }),
        ),
        (
            "reversed source port range",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "src-port-min": 2000,
                "src-port-max": 1000
            }),
        ),
        (
            "address family mismatch",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "local": "192.0.2.10",
                "remote": "2001:db8::1"
            }),
        ),
        (
            "flow label on IPv4",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "local": "192.0.2.10",
                "label": 10
            }),
        ),
        (
            "flow label overflow",
            serde_json::json!({
                "base-iface": "base0",
                "id": 100,
                "local": "2001:db8::2",
                "label": 1048576
            }),
        ),
    ] {
        assert_vxlan_invalid(name, vxlan);
    }

    let unknown = r#"
version: 1
interfaces:
- name: base0
  type: dummy
  state: up
- name: vxlan0
  type: vxlan
  state: up
  vxlan:
    base-iface: base0
    id: 100
    dstport: 4789
"#;
    assert!(NetworkState::from_yaml(unknown.as_bytes()).is_err());
}

#[test]
fn vxlan_partial_update_preserves_saved_configuration() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "base0",
                "type": "dummy",
                "state": "up"
            },
            {
                "name": "vxlan0",
                "type": "vxlan",
                "state": "up",
                "vxlan": {
                    "base-iface": "base0",
                    "id": 100,
                    "local": "192.0.2.10",
                    "remote": "198.51.100.10",
                    "destination-port": 4789,
                    "learning": true,
                    "ttl": 16,
                    "tos": 24,
                    "ageing": 300,
                    "max-address": 512,
                    "src-port-min": 1000,
                    "src-port-max": 2000,
                    "proxy": true
                }
            }
        ]
    }))
    .expect("saved VXLAN state");
    let fragment: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "vxlan0",
            "type": "vxlan",
            "state": "up",
            "vxlan": {
                "learning": false,
                "ttl": 32
            }
        }]
    }))
    .expect("partial VXLAN fragment");
    let merged =
        MergedNetworkState::new(fragment, NetworkState::empty(), Some(saved))
            .expect("merge partial VXLAN update");
    let durable = merged.gen_state_for_save();
    let vxlan = vxlan_interface(&durable, "vxlan0");
    let config = vxlan.vxlan.as_ref().expect("merged VXLAN config");
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.id, Some(100));
    assert_eq!(
        config.local,
        Some("192.0.2.10".parse().expect("local address"))
    );
    assert_eq!(
        config.remote,
        Some("198.51.100.10".parse().expect("remote address"))
    );
    assert_eq!(config.destination_port, Some(4789));
    assert_eq!(config.learning, Some(false));
    assert_eq!(config.ttl, Some(32));
    assert_eq!(config.tos, Some(24));
    assert_eq!(config.ageing, Some(300));
    assert_eq!(config.max_address, Some(512));
    assert_eq!(config.src_port_min, Some(1000));
    assert_eq!(config.src_port_max, Some(2000));
    assert_eq!(config.proxy, Some(true));

    let missing_id: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "vxlan0",
                "type": "vxlan",
                "state": "up",
                "vxlan": {"base-iface": "base0"}
            }
        ]
    }))
    .expect("VXLAN missing id parses");
    assert!(
        MergedNetworkState::new(missing_id, NetworkState::empty(), None)
            .is_err(),
        "new VXLAN without id must fail validation"
    );
}

#[test]
fn vxlan_recreation_compares_only_desired_properties() {
    let observed: Interface = serde_json::from_value(serde_json::json!({
        "name": "vxlan0",
        "type": "vxlan",
        "state": "up",
        "vxlan": {
            "base-iface": "base0",
            "id": 100,
            "remote": "198.51.100.10",
            "local": "192.0.2.10",
            "destination-port": 4789,
            "learning": true,
            "ttl": 0,
            "tos": 0,
            "ageing": 300,
            "max-address": 0,
            "src-port-min": 0,
            "src-port-max": 0,
            "proxy": false,
            "rsc": false,
            "l2miss": false,
            "l3miss": false,
            "udp-check-sum": true,
            "udp6-zero-check-sum-tx": false,
            "udp6-zero-check-sum-rx": false,
            "remote-check-sum-tx": false,
            "remote-check-sum-rx": false,
            "gbp": false,
            "remote-check-sum-no-partial": false,
            "collect-metadata": false,
            "label": 0,
            "gpe": false,
            "ttl-inherit": false
        }
    }))
    .expect("observed VXLAN");

    let minimal: Interface = serde_json::from_value(serde_json::json!({
        "name": "vxlan0",
        "type": "vxlan",
        "state": "up",
        "vxlan": {
            "base-iface": "base0",
            "id": 100
        }
    }))
    .expect("minimal VXLAN");
    assert!(
        !minimal.need_delete_before_change(&observed),
        "omitted VXLAN properties preserve observed configuration"
    );

    let explicit_defaults: Interface =
        serde_json::from_value(serde_json::json!({
            "name": "vxlan0",
            "type": "vxlan",
            "state": "up",
            "vxlan": {
                "base-iface": "base0",
                "id": 100,
                "destination-port": 4789,
                "learning": true,
                "ttl": 0,
                "tos": 0,
                "ageing": 300,
                "max-address": 0,
                "src-port-min": 0,
                "src-port-max": 0,
                "proxy": false,
                "rsc": false,
                "l2miss": false,
                "l3miss": false,
                "udp-check-sum": true,
                "udp6-zero-check-sum-tx": false,
                "udp6-zero-check-sum-rx": false,
                "remote-check-sum-tx": false,
                "remote-check-sum-rx": false,
                "gbp": false,
                "remote-check-sum-no-partial": false,
                "collect-metadata": false,
                "label": 0,
                "gpe": false,
                "ttl-inherit": false
            }
        }))
        .expect("VXLAN with explicit defaults");
    assert!(
        !explicit_defaults.need_delete_before_change(&observed),
        "explicit VXLAN defaults must match observed defaults"
    );

    for (name, patch) in [
        ("id", serde_json::json!({"id": 101})),
        (
            "destination port",
            serde_json::json!({"destination-port": 1235}),
        ),
        ("learning", serde_json::json!({"learning": false})),
        ("ttl", serde_json::json!({"ttl": 32})),
        ("tos", serde_json::json!({"tos": 24})),
        ("ageing", serde_json::json!({"ageing": 600})),
        ("max-address", serde_json::json!({"max-address": 512})),
        ("src-port-min", serde_json::json!({"src-port-min": 1000})),
        ("proxy", serde_json::json!({"proxy": true})),
        ("rsc", serde_json::json!({"rsc": true})),
        ("l2miss", serde_json::json!({"l2miss": true})),
        ("l3miss", serde_json::json!({"l3miss": true})),
        ("udp checksum", serde_json::json!({"udp-check-sum": false})),
        (
            "udp6 tx checksum",
            serde_json::json!({"udp6-zero-check-sum-tx": true}),
        ),
        (
            "udp6 rx checksum",
            serde_json::json!({"udp6-zero-check-sum-rx": true}),
        ),
        (
            "remote checksum tx",
            serde_json::json!({"remote-check-sum-tx": true}),
        ),
        (
            "remote checksum rx",
            serde_json::json!({"remote-check-sum-rx": true}),
        ),
        ("gbp", serde_json::json!({"gbp": true})),
        (
            "remote checksum no partial",
            serde_json::json!({"remote-check-sum-no-partial": true}),
        ),
        (
            "collect metadata",
            serde_json::json!({"collect-metadata": true}),
        ),
        ("gpe", serde_json::json!({"gpe": true})),
        ("ttl inherit", serde_json::json!({"ttl-inherit": true})),
    ] {
        let mut desired_value =
            serde_json::to_value(&observed).expect("serialize observed VXLAN");
        let desired_vxlan = &mut desired_value["vxlan"];
        for (key, value) in patch.as_object().expect("update object") {
            desired_vxlan
                .as_object_mut()
                .expect("VXLAN object")
                .insert(key.clone(), value.clone());
        }
        let desired: Interface =
            serde_json::from_value(desired_value).expect("desired VXLAN");
        assert!(
            desired.need_delete_before_change(&observed),
            "changing VXLAN {name} must recreate the link"
        );
    }
}
