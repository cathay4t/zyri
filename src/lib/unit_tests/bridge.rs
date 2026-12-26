// SPDX-License-Identifier: Apache-2.0

use crate::{
    Interface, LinuxBridgeMulticastRouterType, LinuxBridgeVlanMode,
    LinuxBridgeVlanRange, LinuxBridgeVlanTrunkTag, NetworkState,
    NipartInterface, VlanProtocol,
};

#[test]
fn bridge_schema_supports_documented_options_ports_and_vlans() {
    let yaml = r#"
version: 1
interfaces:
- name: br0
  type: linux-bridge
  state: up
  bridge:
    options:
      group-addr: 01:80:C2:00:00:05
      group-fwd-mask: "248"
      hash-max: "256"
      mac-ageing-time: "1000"
      multicast-last-member-count: "10"
      multicast-last-member-interval: "200"
      multicast-membership-interval: "30000"
      multicast-querier: true
      multicast-querier-interval: "26500"
      multicast-query-interval: "12800"
      multicast-query-response-interval: "2000"
      multicast-query-use-ifaddr: true
      multicast-router: enabled
      multicast-snooping: true
      multicast-startup-query-count: "4"
      multicast-startup-query-interval: "4000"
      stp:
        enabled: true
        forward-delay: "30"
        hello-time: "4"
        max-age: "40"
        priority: "10000"
      vlan-filtering: true
      vlan-default-pvid: "1"
      vlan-protocol: 802.1ad
    ports:
    - name: eth2
      stp-hairpin-mode: true
      stp-path-cost: "200"
      stp-priority: "20"
      vlan:
        mode: trunk
        enable-native: true
        tag: "300"
        trunk-tags:
        - id: 100
        - id-range:
            min: 200
            max: 300
    - name: eth1
      vlan:
        mode: access
        tag: "305"
    vlan:
      mode: access
      tag: "400"
- name: br1
  type: linux-bridge
  state: up
  bridge:
    options:
      group-forward-mask: "8"
      multicast-router: 0
    vlan: {}
- name: br2
  type: linux-bridge
  state: up
  bridge:
    options:
      multicast-router: 2
      vlan-protocol: 802.1q
    vlan:
      mode: trunk
      enable-native: true
      tag: "1"
      trunk-tags:
      - id: 200
      - id-range:
          min: 301
          max: 302
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse bridge schema");
    let Interface::LinuxBridge(br0) = state.interfaces.get("br0").expect("br0")
    else {
        panic!("br0 is not a bridge");
    };
    let bridge = br0.bridge.as_ref().expect("bridge config");
    let options = bridge.options.as_ref().expect("bridge options");
    assert_eq!(options.group_addr.as_deref(), Some("01:80:C2:00:00:05"));
    assert_eq!(options.group_fwd_mask, Some(248));
    assert_eq!(options.hash_max, Some(256));
    assert_eq!(options.mac_ageing_time, Some(1000));
    assert_eq!(options.multicast_last_member_count, Some(10));
    assert_eq!(options.multicast_last_member_interval, Some(200));
    assert_eq!(options.multicast_membership_interval, Some(30000));
    assert_eq!(options.multicast_querier, Some(true));
    assert_eq!(options.multicast_querier_interval, Some(26500));
    assert_eq!(options.multicast_query_interval, Some(12800));
    assert_eq!(options.multicast_query_response_interval, Some(2000));
    assert_eq!(options.multicast_query_use_ifaddr, Some(true));
    assert_eq!(
        options.multicast_router,
        Some(LinuxBridgeMulticastRouterType::Enabled)
    );
    assert_eq!(options.multicast_snooping, Some(true));
    assert_eq!(options.multicast_startup_query_count, Some(4));
    assert_eq!(options.multicast_startup_query_interval, Some(4000));
    assert_eq!(options.vlan_filtering, Some(true));
    assert_eq!(options.vlan_default_pvid, Some(1));
    assert_eq!(options.vlan_protocol, Some(VlanProtocol::Ieee8021Ad));
    let stp = options.stp.as_ref().expect("stp");
    assert_eq!(stp.enabled, Some(true));
    assert_eq!(stp.forward_delay, Some(30));
    assert_eq!(stp.hello_time, Some(4));
    assert_eq!(stp.max_age, Some(40));
    assert_eq!(stp.priority, Some(10000));

    let ports = bridge.ports.as_ref().expect("ports");
    assert_eq!(ports.len(), 2);
    assert_eq!(ports[0].name, "eth2");
    assert_eq!(ports[0].stp_hairpin_mode, Some(true));
    assert_eq!(ports[0].stp_path_cost, Some(200));
    assert_eq!(ports[0].stp_priority, Some(20));
    let port_vlan = ports[0].vlan.as_ref().expect("port vlan");
    assert_eq!(port_vlan.mode, Some(LinuxBridgeVlanMode::Trunk));
    assert_eq!(port_vlan.enable_native, Some(true));
    assert_eq!(port_vlan.tag, Some(300));
    assert_eq!(
        port_vlan.trunk_tags.as_deref(),
        Some(
            [
                LinuxBridgeVlanTrunkTag::Id(100),
                LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
                    min: 200,
                    max: 300,
                }),
            ]
            .as_slice()
        )
    );
    let access_vlan = ports[1].vlan.as_ref().expect("access vlan");
    assert_eq!(access_vlan.mode, Some(LinuxBridgeVlanMode::Access));
    assert_eq!(access_vlan.tag, Some(305));
    let bridge_vlan = bridge.vlan.as_ref().expect("bridge vlan");
    assert_eq!(bridge_vlan.mode, Some(LinuxBridgeVlanMode::Access));
    assert_eq!(bridge_vlan.tag, Some(400));

    let Interface::LinuxBridge(br1) = state.interfaces.get("br1").expect("br1")
    else {
        panic!("br1 is not a bridge");
    };
    let br1 = br1.bridge.as_ref().expect("br1 config");
    let br1_options = br1.options.as_ref().expect("br1 options");
    assert_eq!(br1_options.group_fwd_mask, Some(8));
    assert_eq!(
        br1_options.multicast_router,
        Some(LinuxBridgeMulticastRouterType::Disabled)
    );
    assert_eq!(br1.vlan, Some(crate::LinuxBridgePortVlan::default()));

    let Interface::LinuxBridge(br2) = state.interfaces.get("br2").expect("br2")
    else {
        panic!("br2 is not a bridge");
    };
    let br2 = br2.bridge.as_ref().expect("br2 config");
    let br2_options = br2.options.as_ref().expect("br2 options");
    assert_eq!(
        br2_options.multicast_router,
        Some(LinuxBridgeMulticastRouterType::Enabled)
    );
    assert_eq!(br2_options.vlan_protocol, Some(VlanProtocol::Ieee8021Q));

    let encoded = state.to_yaml().expect("serialize bridge schema");
    for expected in [
        "group-addr: 01:80:C2:00:00:05",
        "group-fwd-mask: 248",
        "hash-max: 256",
        "mac-ageing-time: 1000",
        "multicast-router: enabled",
        "vlan-protocol: 802.1ad",
        "stp-hairpin-mode: true",
        "stp-path-cost: 200",
        "stp-priority: 20",
        "- id: 100",
        "id-range:",
        "min: 200",
        "max: 300",
        "vlan: {}",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse bridge");
    assert_eq!(reparsed, state);
}

#[test]
fn bridge_schema_rejects_unknown_port_vlan_fields() {
    let yaml = r#"
version: 1
interfaces:
- name: br0
  type: linux-bridge
  state: up
  bridge:
    ports:
    - name: eth1
      vlan:
        trunks: [100]
"#;
    assert!(NetworkState::from_yaml(yaml.as_bytes()).is_err());
}

fn bridge_state(
    bridge: serde_json::Value,
    port_names: &[&str],
) -> NetworkState {
    let mut interfaces = vec![serde_json::json!({
        "name": "br0",
        "type": "linux-bridge",
        "state": "up",
        "bridge": bridge,
    })];
    for name in port_names {
        interfaces.push(serde_json::json!({
            "name": name,
            "type": "dummy",
            "state": "up",
        }));
    }
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": interfaces,
    }))
    .expect("valid bridge state")
}

fn assert_bridge_invalid(
    name: &str,
    bridge: serde_json::Value,
    ports: &[&str],
) {
    let error = bridge_state(bridge, ports)
        .validate()
        .expect_err(&format!("{name} must fail validation"));
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
}

#[test]
fn bridge_validation_rejects_invalid_options_and_ports() {
    for (name, options) in [
        (
            "group addr wrong prefix",
            serde_json::json!({"group-addr": "02:80:C2:00:00:00"}),
        ),
        (
            "group addr pause",
            serde_json::json!({"group-addr": "01:80:C2:00:00:01"}),
        ),
        (
            "group addr lacp",
            serde_json::json!({"group-addr": "01:80:C2:00:00:02"}),
        ),
        (
            "group addr 802.1x",
            serde_json::json!({"group-addr": "01:80:C2:00:00:03"}),
        ),
        (
            "group addr malformed",
            serde_json::json!({"group-addr": "01:80:C2:00:00"}),
        ),
        ("hash max zero", serde_json::json!({"hash-max": 0})),
        (
            "hash max not power of two",
            serde_json::json!({"hash-max": 4095}),
        ),
        (
            "stp forward delay low",
            serde_json::json!({"stp": {"enabled": true, "forward-delay": 1}}),
        ),
        (
            "stp forward delay high",
            serde_json::json!({"stp": {"enabled": true, "forward-delay": 31}}),
        ),
        (
            "stp hello low",
            serde_json::json!({"stp": {"enabled": true, "hello-time": 0}}),
        ),
        (
            "stp hello high",
            serde_json::json!({"stp": {"enabled": true, "hello-time": 11}}),
        ),
        (
            "stp max age low",
            serde_json::json!({"stp": {"enabled": true, "max-age": 5}}),
        ),
        (
            "stp max age high",
            serde_json::json!({"stp": {"enabled": true, "max-age": 41}}),
        ),
        (
            "pvid without filtering",
            serde_json::json!({"vlan-default-pvid": 5}),
        ),
        (
            "pvid zero without filtering",
            serde_json::json!({"vlan-default-pvid": 0}),
        ),
        (
            "pvid range",
            serde_json::json!({"vlan-default-pvid": 4095, "vlan-filtering": true}),
        ),
    ] {
        assert_bridge_invalid(
            name,
            serde_json::json!({"options": options}),
            &[],
        );
    }

    for (name, vlan) in [
        (
            "trunk tag without native",
            serde_json::json!({"mode": "trunk", "tag": 100, "trunk-tags": [{"id": 200}]}),
        ),
        (
            "access enable native",
            serde_json::json!({"mode": "access", "enable-native": true, "tag": 100}),
        ),
        (
            "access trunk tags",
            serde_json::json!({"mode": "access", "trunk-tags": [{"id": 100}]}),
        ),
        (
            "trunk missing trunk tags",
            serde_json::json!({"mode": "trunk", "enable-native": true, "tag": 100}),
        ),
        ("tag zero", serde_json::json!({"mode": "access", "tag": 0})),
        (
            "trunk tag out of range",
            serde_json::json!({"mode": "trunk", "trunk-tags": [{"id": 4095}]}),
        ),
        (
            "trunk range reversed",
            serde_json::json!({"mode": "trunk", "trunk-tags": [{"id-range": {"min": 300, "max": 200}}]}),
        ),
        (
            "trunk overlap id range",
            serde_json::json!({"mode": "trunk", "trunk-tags": [{"id-range": {"min": 100, "max": 200}}, {"id": 150}]}),
        ),
        (
            "trunk overlap range range",
            serde_json::json!({"mode": "trunk", "trunk-tags": [{"id-range": {"min": 100, "max": 200}}, {"id-range": {"min": 200, "max": 300}}]}),
        ),
        (
            "trunk overlap id id",
            serde_json::json!({"mode": "trunk", "trunk-tags": [{"id": 100}, {"id": 100}]}),
        ),
        (
            "port enable native without mode",
            serde_json::json!({"enable-native": true, "tag": 100}),
        ),
    ] {
        assert_bridge_invalid(
            name,
            serde_json::json!({"ports": [{"name": "eth1", "vlan": vlan}]}),
            &["eth1"],
        );
    }

    for priority in [64, 100] {
        assert_bridge_invalid(
            "port stp priority",
            serde_json::json!({"ports": [{"name": "eth1", "stp-priority": priority}]}),
            &["eth1"],
        );
    }
    for cost in [0, 65536] {
        assert_bridge_invalid(
            "port stp path cost",
            serde_json::json!({"ports": [{"name": "eth1", "stp-path-cost": cost}]}),
            &["eth1"],
        );
    }
}

#[test]
fn bridge_validation_accepts_documented_values() {
    let state = bridge_state(
        serde_json::json!({
            "options": {
                "group-addr": "01:80:C2:00:00:0f",
                "group-forward-mask": 8,
                "hash-max": 1,
                "mac-ageing-time": 0,
                "multicast-router": "auto",
                "multicast-snooping": true,
                "stp": {
                    "enabled": true,
                    "forward-delay": 2,
                    "hello-time": 1,
                    "max-age": 6,
                    "priority": 65535
                },
                "vlan-filtering": true,
                "vlan-default-pvid": 0,
                "vlan-protocol": "802.1q"
            },
            "ports": [
                {
                    "name": "eth1",
                    "stp-hairpin-mode": true,
                    "stp-path-cost": 65535,
                    "stp-priority": 63,
                    "vlan": {
                        "mode": "trunk",
                        "enable-native": true,
                        "tag": 1,
                        "trunk-tags": [
                            {"id": 100},
                            {"id-range": {"min": 200, "max": 300}}
                        ]
                    }
                },
                {
                    "name": "eth2",
                    "vlan": {"tag": 305}
                }
            ],
            "vlan": {"mode": "access", "tag": 400}
        }),
        &["eth1", "eth2"],
    );
    state.validate().expect("documented bridge values");
}

#[test]
fn bridge_merge_merges_options_preserves_port_vlan_and_clears_disabled_stp() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {
                "options": {
                    "hash-max": 256,
                    "stp": {
                        "enabled": true,
                        "forward-delay": 20,
                        "hello-time": 2
                    }
                },
                "ports": [
                    {"name": "eth1", "vlan": {"mode": "access", "tag": 305}},
                    {"name": "eth2", "vlan": {"mode": "trunk", "trunk-tags": [{"id": 500}]}}
                ],
                "vlan": {"mode": "access", "tag": 400}
            }
        }, {
            "name": "eth1",
            "type": "dummy",
            "state": "up"
        }, {
            "name": "eth2",
            "type": "dummy",
            "state": "up"
        }]
    }))
    .expect("saved bridge");
    let fragment: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {
                "options": {
                    "hash-max": 512,
                    "stp": {"enabled": false}
                },
                "ports": [
                    {"name": "eth2", "stp-priority": 10},
                    {"name": "eth1"}
                ],
                "vlan": {}
            }
        }]
    }))
    .expect("bridge fragment");
    let merged = crate::MergedNetworkState::new(
        fragment,
        NetworkState::empty(),
        Some(saved),
    )
    .expect("merge bridge fragment");
    let saved_state = merged.gen_state_for_save();
    let Interface::LinuxBridge(bridge) =
        saved_state.interfaces.get("br0").expect("merged bridge")
    else {
        panic!("br0 is not a bridge");
    };
    let config = bridge.bridge.as_ref().expect("bridge config");
    let options = config.options.as_ref().expect("options");
    assert_eq!(options.hash_max, Some(512));
    let stp = options.stp.as_ref().expect("stp");
    assert_eq!(stp.enabled, Some(false));
    assert_eq!(stp.forward_delay, None);
    assert_eq!(stp.hello_time, None);
    assert_eq!(stp.max_age, None);
    assert_eq!(stp.priority, None);
    assert_eq!(config.vlan, Some(crate::LinuxBridgePortVlan::default()));
    let ports = config.ports.as_ref().expect("ports");
    assert_eq!(ports.len(), 2);
    assert_eq!(ports[0].name, "eth1");
    assert_eq!(ports[0].vlan.as_ref().and_then(|vlan| vlan.tag), Some(305));
    assert_eq!(ports[1].name, "eth2");
    assert_eq!(ports[1].stp_priority, Some(10));
    assert_eq!(
        ports[1]
            .vlan
            .as_ref()
            .and_then(|vlan| vlan.trunk_tags.as_ref())
            .and_then(|tags| tags.first()),
        Some(&LinuxBridgeVlanTrunkTag::Id(500))
    );
}

#[test]
fn bridge_normalization_sorts_ports_and_compresses_vlan_ranges() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {
                "options": {
                    "group-addr": "01:80:c2:00:00:0a",
                    "vlan-filtering": true
                },
                "ports": [
                    {
                        "name": "eth2",
                        "vlan": {
                            "mode": "trunk",
                            "trunk-tags": [
                                {"id": 202},
                                {"id": 200},
                                {"id": 201},
                                {"id": 300},
                                {"id": 301}
                            ]
                        }
                    },
                    {"name": "eth1"}
                ]
            }
        }, {
            "name": "eth1",
            "type": "dummy",
            "state": "up"
        }, {
            "name": "eth2",
            "type": "dummy",
            "state": "up"
        }]
    }))
    .expect("bridge state");
    let merged =
        crate::MergedNetworkState::new(desired, NetworkState::empty(), None)
            .expect("merged bridge");
    let saved = merged.gen_state_for_save();
    let Interface::LinuxBridge(bridge) =
        saved.interfaces.get("br0").expect("saved bridge")
    else {
        panic!("br0 is not a bridge");
    };
    let config = bridge.bridge.as_ref().expect("bridge config");
    assert_eq!(
        config
            .options
            .as_ref()
            .expect("options")
            .group_addr
            .as_deref(),
        Some("01:80:C2:00:00:0A")
    );
    let ports = config.ports.as_ref().expect("ports");
    assert_eq!(ports[0].name, "eth1");
    assert_eq!(ports[1].name, "eth2");
    let tags = ports[1]
        .vlan
        .as_ref()
        .and_then(|vlan| vlan.trunk_tags.as_ref())
        .expect("trunk tags");
    assert_eq!(
        tags,
        &[
            LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
                min: 200,
                max: 202
            }),
            LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
                min: 300,
                max: 301
            }),
        ]
    );
}

#[test]
fn bridge_vlan_clear_and_mode_change_trigger_apply_diff() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {
                "options": {"vlan-filtering": true},
                "ports": [{
                    "name": "port0",
                    "vlan": {"mode": "access", "tag": 310}
                }],
                "vlan": {"mode": "access", "tag": 400}
            }
        }, {
            "name": "port0",
            "type": "dummy",
            "state": "up"
        }]
    }))
    .expect("saved bridge");
    let mut current = saved.clone();
    let bridge = current.interfaces.get_mut("br0").expect("br0");
    let Interface::LinuxBridge(bridge) = bridge else {
        panic!("br0 is not a bridge");
    };
    let config = bridge.bridge.as_mut().expect("bridge config");
    config.ports = Some(vec![crate::LinuxBridgePortConfig {
        name: "port0".to_owned(),
        stp_hairpin_mode: Some(false),
        stp_path_cost: Some(100),
        stp_priority: Some(32),
        vlan: Some(crate::LinuxBridgePortVlan {
            mode: Some(LinuxBridgeVlanMode::Access),
            tag: Some(310),
            ..crate::LinuxBridgePortVlan::default()
        }),
    }]);
    config.options = Some(crate::LinuxBridgeOptions {
        vlan_filtering: Some(true),
        ..crate::LinuxBridgeOptions::default()
    });

    let clear: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {"vlan": {}}
        }]
    }))
    .expect("bridge vlan clear fragment");
    let merged = crate::MergedNetworkState::new(
        clear,
        current.clone(),
        Some(saved.clone()),
    )
    .expect("merged bridge VLAN clear");
    let apply = merged.gen_state_for_apply();
    let Interface::LinuxBridge(apply_bridge) =
        apply.profile("br0").expect("bridge in apply state")
    else {
        panic!("br0 is not a bridge in apply state");
    };
    assert_eq!(
        apply_bridge.bridge.as_ref().expect("bridge section").vlan,
        Some(crate::LinuxBridgePortVlan::default())
    );

    let mut current_trunk = current;
    let Interface::LinuxBridge(current_bridge) =
        current_trunk.interfaces.get_mut("br0").expect("br0")
    else {
        panic!("br0 is not a bridge");
    };
    current_bridge.bridge.as_mut().expect("bridge config").vlan =
        Some(crate::LinuxBridgePortVlan {
            mode: Some(LinuxBridgeVlanMode::Trunk),
            enable_native: Some(true),
            tag: Some(400),
            trunk_tags: Some(vec![LinuxBridgeVlanTrunkTag::Id(100)]),
        });
    let access: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "br0",
            "type": "linux-bridge",
            "state": "up",
            "bridge": {"vlan": {"mode": "access", "tag": 400}}
        }]
    }))
    .expect("bridge access fragment");
    let merged =
        crate::MergedNetworkState::new(access, current_trunk, Some(saved))
            .expect("merged bridge VLAN mode change");
    assert!(merged.gen_state_for_apply().profile("br0").is_some());
}

#[test]
fn bridge_inferred_vlan_filtering_controls_recreate_decision() {
    let state = bridge_state(
        serde_json::json!({
            "ports": [{
                "name": "eth1",
                "vlan": {"mode": "access", "tag": 305}
            }]
        }),
        &["eth1"],
    );
    let Interface::LinuxBridge(bridge) =
        state.interfaces.get("br0").expect("bridge")
    else {
        panic!("br0 is not a bridge");
    };
    assert!(bridge.vlan_filtering_enabled());
    assert!(!bridge.need_delete_before_change(bridge));

    let cleared = bridge_state(
        serde_json::json!({
            "ports": [{
                "name": "eth1",
                "vlan": {}
            }]
        }),
        &["eth1"],
    );
    let Interface::LinuxBridge(cleared_bridge) =
        cleared.interfaces.get("br0").expect("bridge")
    else {
        panic!("br0 is not a bridge");
    };
    assert!(!cleared_bridge.vlan_filtering_enabled());
    assert!(cleared_bridge.need_delete_before_change(bridge));
}
