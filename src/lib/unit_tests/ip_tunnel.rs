// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{
    Interface, Ip6TunnelFlag, IpTunnelInterface, IpTunnelMode,
    MergedNetworkState, NetworkState, NipartInterface,
};

const IP_TUNNEL_DOC: &str = include_str!("../../../docs/features/ip-tunnel.md");

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

fn tunnel_state(config: serde_json::Value) -> NetworkState {
    state(json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "ip_tun0",
                "type": "ip-tunnel",
                "state": "up",
                "ip-tunnel": config
            }
        ]
    }))
}

fn tunnel_interface(state: &NetworkState, name: &str) -> IpTunnelInterface {
    let Interface::IpTunnel(iface) =
        state.interfaces.get(name).expect("tunnel")
    else {
        panic!("{name} is not an IP tunnel interface");
    };
    iface.clone()
}

#[test]
fn documented_ip_tunnel_examples_parse_and_validate() {
    let mut examples = Vec::new();
    let mut remainder = IP_TUNNEL_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    assert_eq!(examples.len(), 2, "unexpected IP tunnel documentation");
    for (index, example) in examples.iter().enumerate() {
        let state = NetworkState::from_yaml(example.as_bytes()).unwrap_or_else(
            |error| panic!("IP tunnel example {index} does not parse: {error}"),
        );
        state.validate().unwrap_or_else(|error| {
            panic!("IP tunnel example {index} is invalid: {error}")
        });
    }
}

#[test]
fn ip_tunnel_schema_supports_documented_properties_and_modes() {
    let yaml = r#"
version: 1
interfaces:
- name: base0
  type: dummy
  state: up
- name: ip_tun0
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: ip6ip6
    base-iface: base0
    local: 2001:db8::1
    remote: 2001:db8::2
    ttl: "42"
    tos: 22
    flow-label: "0x12345"
    ip6tun-flags:
    - ign-encap-limit
    - use-orig-tclass
    - use-orig-flowlabel
    - mip6-dev
    - rcv-dscp-copy
    - use-orig-fw-mark
    - allow-local-remote
    - cap-xmit
    - cap-rcv
    - cap-per-packet
    pmtu-disc: "true"
    encap-limit: "4"
    fwmark: "0x10"
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse IP tunnel");
    let tunnel = tunnel_interface(&state, "ip_tun0");
    let config = tunnel.ip_tunnel.as_ref().expect("ip-tunnel config");
    assert_eq!(config.mode, Some(IpTunnelMode::Ip6ip6));
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.local, Some("2001:db8::1".parse().expect("local")));
    assert_eq!(config.remote, Some("2001:db8::2".parse().expect("remote")));
    assert_eq!(config.ttl, Some(42));
    assert_eq!(config.tos, Some(22));
    assert_eq!(config.flow_label, Some(0x12345));
    assert_eq!(
        config.ip6tun_flags.as_deref(),
        Some(
            [
                Ip6TunnelFlag::IgnEncapLimit,
                Ip6TunnelFlag::UseOrigTclass,
                Ip6TunnelFlag::UseOrigFlowlabel,
                Ip6TunnelFlag::Mip6Dev,
                Ip6TunnelFlag::RcvDscpCopy,
                Ip6TunnelFlag::UseOrigFwMark,
                Ip6TunnelFlag::AllowLocalRemote,
                Ip6TunnelFlag::CapXmit,
                Ip6TunnelFlag::CapRcv,
                Ip6TunnelFlag::CapPerPacket,
            ]
            .as_slice()
        )
    );
    assert_eq!(config.pmtu_disc, Some(true));
    assert_eq!(config.encap_limit, Some(4));
    assert_eq!(config.fwmark, Some(16));

    let encoded = state.to_yaml().expect("serialize IP tunnel");
    for expected in [
        "type: ip-tunnel",
        "mode: ip6ip6",
        "base-iface: base0",
        "local: 2001:db8::1",
        "remote: 2001:db8::2",
        "ttl: 42",
        "tos: 22",
        "flow-label: 74565",
        "ign-encap-limit",
        "allow-local-remote",
        "cap-per-packet",
        "pmtu-disc: true",
        "encap-limit: 4",
        "fwmark: 16",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse IP tunnel");
    assert_eq!(reparsed, state);

    for (mode, local, remote) in [
        ("ipip", "192.0.2.1", "192.0.2.2"),
        ("sit", "192.0.2.1", "192.0.2.2"),
        ("ip6ip6", "2001:db8::1", "2001:db8::2"),
        ("ipip6", "2001:db8::1", "2001:db8::2"),
    ] {
        let state = tunnel_state(json!({
            "mode": mode,
            "local": local,
            "remote": remote
        }));
        state
            .validate()
            .unwrap_or_else(|error| panic!("valid mode {mode}: {error}"));
    }
}

#[test]
fn ip_tunnel_validation_rejects_invalid_configuration() {
    let valid_ipv6 = tunnel_state(json!({
        "mode": "ipip6",
        "base-iface": "base0",
        "local": "2001:db8::1",
        "remote": "2001:db8::2",
        "ttl": 255,
        "tos": 255,
        "flow-label": 0xFFFFF,
        "ip6tun-flags": ["ign-encap-limit"],
        "pmtu-disc": false,
        "encap-limit": 255,
        "fwmark": u32::MAX
    }));
    valid_ipv6.validate().expect("valid IP tunnel extremes");

    for (name, config) in [
        (
            "wrong IPv6 local for ipip",
            json!({"mode": "ipip", "local": "2001:db8::1"}),
        ),
        (
            "wrong IPv6 remote for sit",
            json!({"mode": "sit", "remote": "2001:db8::2"}),
        ),
        (
            "wrong IPv4 local for ip6ip6",
            json!({"mode": "ip6ip6", "local": "192.0.2.1"}),
        ),
        (
            "wrong IPv4 remote for ipip6",
            json!({"mode": "ipip6", "remote": "192.0.2.2"}),
        ),
        (
            "flow label exceeds 20 bits",
            json!({"mode": "ip6ip6", "flow-label": 0x100000}),
        ),
        (
            "empty base-iface",
            json!({"mode": "ipip", "base-iface": ""}),
        ),
        (
            "control base-iface",
            json!({"mode": "ipip", "base-iface": "base0\n"}),
        ),
        (
            "non-zero ttl with nopmtudisc",
            json!({"mode": "ipip", "ttl": 42, "pmtu-disc": false}),
        ),
    ] {
        let error = tunnel_state(config)
            .validate()
            .expect_err(&format!("{name} must fail validation"));
        assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
    }

    let flow_label_error = tunnel_state(json!({
        "mode": "ipip",
        "flow-label": 0x100000
    }))
    .validate()
    .expect_err("flow label overflow");
    assert!(
        flow_label_error.to_string().contains("Flow label"),
        "{flow_label_error}"
    );

    let missing_section = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "ip_tun0",
            "type": "ip-tunnel",
            "state": "up"
        }]
    }));
    assert!(missing_section.validate().is_err());

    let missing_mode = tunnel_state(json!({"local": "192.0.2.1"}));
    assert!(missing_mode.validate().is_err());

    let missing_parent = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "ip_tun0",
            "type": "ip-tunnel",
            "state": "up",
            "ip-tunnel": {
                "mode": "ipip",
                "base-iface": "missing0",
                "local": "192.0.2.1",
                "remote": "192.0.2.2"
            }
        }]
    }));
    assert!(missing_parent.validate().is_err());

    for unknown in [
        r#"
version: 1
interfaces:
- name: ip_tun0
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: ipip
    unknown: true
"#,
        r#"
version: 1
interfaces:
- name: ip_tun0
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: unknown-mode
"#,
        r#"
version: 1
interfaces:
- name: ip_tun0
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: ip6ip6
    ip6tun-flags:
    - unknown-flag
"#,
    ] {
        assert!(
            NetworkState::from_yaml(unknown.as_bytes()).is_err(),
            "{unknown}"
        );
    }
}

#[test]
fn ip_tunnel_partial_update_preserves_saved_configuration() {
    let saved = tunnel_state(json!({
        "mode": "ipip",
        "base-iface": "base0",
        "local": "192.0.2.1",
        "remote": "192.0.2.2",
        "ttl": 42,
        "tos": 22,
        "pmtu-disc": true,
        "fwmark": 7
    }));
    let fragment = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "ip_tun0",
            "type": "ip-tunnel",
            "state": "up",
            "ip-tunnel": {
                "ttl": 50
            }
        }]
    }));
    let merged =
        MergedNetworkState::new(fragment, NetworkState::empty(), Some(saved))
            .expect("merge partial IP tunnel update");
    let durable = merged.gen_state_for_save();
    let config = tunnel_interface(&durable, "ip_tun0")
        .ip_tunnel
        .expect("merged ip-tunnel config");
    assert_eq!(config.mode, Some(IpTunnelMode::Ipip));
    assert_eq!(config.base_iface.as_deref(), Some("base0"));
    assert_eq!(config.local, Some("192.0.2.1".parse().expect("local")));
    assert_eq!(config.remote, Some("192.0.2.2".parse().expect("remote")));
    assert_eq!(config.ttl, Some(50));
    assert_eq!(config.tos, Some(22));
    assert_eq!(config.pmtu_disc, Some(true));
    assert_eq!(config.fwmark, Some(7));
}

#[test]
fn ip_tunnel_recreation_compares_desired_properties() {
    let observed = tunnel_state(json!({
        "mode": "ip6ip6",
        "base-iface": "base0",
        "local": "2001:db8::1",
        "remote": "2001:db8::2",
        "ttl": 42,
        "tos": 22,
        "flow-label": 4224,
        "ip6tun-flags": [
            "ign-encap-limit",
            "cap-xmit",
            "cap-rcv"
        ],
        "encap-limit": 4,
        "fwmark": 9
    }));
    let observed_tunnel = observed.interfaces.get("ip_tun0").expect("tunnel");

    let identical = tunnel_state(json!({
        "mode": "ip6ip6",
        "base-iface": "base0",
        "local": "2001:db8::1",
        "remote": "2001:db8::2",
        "ttl": 42,
        "tos": 22,
        "flow-label": 4224,
        "ip6tun-flags": ["ign-encap-limit"],
        "encap-limit": 4,
        "fwmark": 9
    }));
    let identical_tunnel = identical.interfaces.get("ip_tun0").expect("tunnel");
    assert!(
        !identical_tunnel.need_delete_before_change(observed_tunnel),
        "read-only cap flags must not recreate the tunnel"
    );

    let with_cap_only = tunnel_state(json!({
        "mode": "ip6ip6",
        "base-iface": "base0",
        "local": "2001:db8::1",
        "remote": "2001:db8::2",
        "ttl": 42,
        "tos": 22,
        "flow-label": 4224,
        "ip6tun-flags": ["ign-encap-limit", "cap-xmit"],
        "encap-limit": 4,
        "fwmark": 9
    }));
    assert!(
        !with_cap_only
            .interfaces
            .get("ip_tun0")
            .expect("tunnel")
            .need_delete_before_change(observed_tunnel)
    );

    for (name, patch) in [
        ("mode", json!({"mode": "ipip6"})),
        ("base-iface", json!({"base-iface": "base1"})),
        ("local", json!({"local": "2001:db8::3"})),
        ("remote", json!({"remote": "2001:db8::4"})),
        ("ttl", json!({"ttl": 43})),
        ("tos", json!({"tos": 23})),
        ("flow-label", json!({"flow-label": 4225})),
        ("flags", json!({"ip6tun-flags": ["mip6-dev"]})),
        ("encap-limit", json!({"encap-limit": 5})),
        ("fwmark", json!({"fwmark": 10})),
    ] {
        let mut config = serde_json::to_value(
            tunnel_interface(&observed, "ip_tun0")
                .ip_tunnel
                .as_ref()
                .expect("observed config"),
        )
        .expect("serialize observed config");
        let object = config.as_object_mut().expect("config object");
        for (key, value) in patch.as_object().expect("patch object") {
            object.insert(key.clone(), value.clone());
        }
        let mut desired = observed.clone();
        let Interface::IpTunnel(iface) =
            desired.interfaces.get_mut("ip_tun0").expect("tunnel")
        else {
            panic!("ip_tun0");
        };
        iface.ip_tunnel =
            Some(serde_json::from_value(config).expect("patched config"));
        let desired_tunnel = desired.interfaces.get("ip_tun0").expect("tunnel");
        assert!(
            desired_tunnel.need_delete_before_change(observed_tunnel),
            "changing {name} must recreate the tunnel"
        );
    }

    let ipv4_observed = tunnel_state(json!({
        "mode": "ipip",
        "local": "192.0.2.1",
        "remote": "192.0.2.2",
        "ttl": 42,
        "tos": 22,
        "pmtu-disc": true,
        "fwmark": 7
    }));
    let ipv4_observed_tunnel =
        ipv4_observed.interfaces.get("ip_tun0").expect("tunnel");
    let ipv4_changed = tunnel_state(json!({
        "mode": "ipip",
        "local": "192.0.2.1",
        "remote": "192.0.2.2",
        "ttl": 42,
        "tos": 22,
        "pmtu-disc": false,
        "fwmark": 7
    }));
    assert!(
        ipv4_changed
            .interfaces
            .get("ip_tun0")
            .expect("tunnel")
            .need_delete_before_change(ipv4_observed_tunnel)
    );
    let ipv4_ignored = tunnel_state(json!({
        "mode": "ipip",
        "local": "192.0.2.1",
        "remote": "192.0.2.2",
        "ttl": 42,
        "tos": 22,
        "pmtu-disc": true,
        "fwmark": 7,
        "flow-label": 42,
        "encap-limit": 8,
        "ip6tun-flags": ["mip6-dev"]
    }));
    assert!(
        !ipv4_ignored
            .interfaces
            .get("ip_tun0")
            .expect("tunnel")
            .need_delete_before_change(ipv4_observed_tunnel),
        "IPv6-only properties must not recreate an IPv4 tunnel"
    );
}

#[test]
fn ip_tunnel_reapply_matches_observed_kernel_capability_flags() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "ip_tun0",
                "type": "ip-tunnel",
                "state": "up",
                "ip-tunnel": {
                    "mode": "ip6ip6",
                    "base-iface": "base0",
                    "local": "2001:db8::1",
                    "remote": "2001:db8::2",
                    "ttl": 64,
                    "flow-label": 4224,
                    "ip6tun-flags": ["ign-encap-limit"],
                    "encap-limit": 4,
                    "fwmark": 0
                }
            }
        ]
    }));
    let current = state(json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "ip_tun0",
                "type": "ip-tunnel",
                "state": "up",
                "ip-tunnel": {
                    "mode": "ip6ip6",
                    "base-iface": "base0",
                    "local": "2001:db8::1",
                    "remote": "2001:db8::2",
                    "ttl": 64,
                    "flow-label": 4224,
                    "ip6tun-flags": [
                        "ign-encap-limit",
                        "cap-xmit",
                        "cap-rcv"
                    ],
                    "encap-limit": 4,
                    "fwmark": 0
                }
            }
        ]
    }));
    let merged =
        MergedNetworkState::new(desired.clone(), current, Some(desired))
            .expect("merged idempotent IP tunnel");
    assert!(
        merged.gen_state_for_apply().interfaces.is_empty(),
        "matching observed tunnel must plan no interface changes"
    );
}
