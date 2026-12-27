// SPDX-License-Identifier: Apache-2.0

use crate::{
    Interface, IpsecConfig, IpsecInterface, NetworkState, merge_network_states,
};

const PSK: &str = "TOP_SECRET_PSK";

fn schema_yaml() -> String {
    format!(
        r#"---
version: 1
interfaces:
- name: hosta_conn
  type: ipsec
  state: up
  ipv4:
    enabled: true
    dhcp: true
  ipv6:
    enabled: false
    dhcp: false
    autoconf: false
  ipsec:
    remote: 192.0.2.253
    remote-id: '@hostb-psk.example.org'
    remote-pubkey: right-rsa
    remote-cert: right-cert
    local: 192.0.2.250
    local-id: '@hosta-psk.example.org'
    local-pubkey: left-rsa
    local-cert: left-cert
    psk: {PSK}
    ipsec-interface: ipsec9
    ike-rekey-time: 24h
    child-life-time: 24h
    proposals: aes256-sha256
    esp-proposals: aes256-sha256
    dpd-delay: "1"
    dpd-timeout: 60
    dpd-action: restart
    remote-ts:
    - 0.0.0.0/0
    - 10.0.0.0/24[icmp]
    local-ts:
    - 192.0.2.250/32
    send-cert: always
    remote-ca: CA"#
    )
}

#[test]
fn ipsec_schema_round_trips_and_redacts_psk() {
    let mut state: NetworkState =
        NetworkState::from_yaml(schema_yaml().as_bytes())
            .expect("parse IPsec schema");
    let Interface::Ipsec(iface) =
        state.interfaces.get("hosta_conn").expect("hosta_conn")
    else {
        panic!("hosta_conn is not IPsec");
    };
    let config = iface.ipsec.as_ref().expect("ipsec config");
    assert_eq!(config.remote, "192.0.2.253");
    assert_eq!(config.remote_id.as_deref(), Some("@hostb-psk.example.org"));
    assert_eq!(config.remote_pubkey.as_deref(), Some("right-rsa"));
    assert_eq!(config.remote_cert.as_deref(), Some("right-cert"));
    assert_eq!(config.local.as_deref(), Some("192.0.2.250"));
    assert_eq!(config.local_id.as_deref(), Some("@hosta-psk.example.org"));
    assert_eq!(config.local_pubkey.as_deref(), Some("left-rsa"));
    assert_eq!(config.local_cert.as_deref(), Some("left-cert"));
    assert_eq!(config.psk.as_deref(), Some(PSK));
    assert_eq!(config.ipsec_interface.as_deref(), Some("ipsec9"));
    assert_eq!(config.ike_rekey_time.as_deref(), Some("24h"));
    assert_eq!(config.child_life_time.as_deref(), Some("24h"));
    assert_eq!(config.proposals.as_deref(), Some("aes256-sha256"));
    assert_eq!(config.esp_proposals.as_deref(), Some("aes256-sha256"));
    assert_eq!(config.dpd_delay, Some(1));
    assert_eq!(config.dpd_timeout, Some(60));
    assert_eq!(config.dpd_action.as_deref(), Some("restart"));
    assert_eq!(
        config.remote_ts.as_deref(),
        Some(
            ["0.0.0.0/0".to_owned(), "10.0.0.0/24[icmp]".to_owned()].as_slice()
        )
    );
    assert_eq!(
        config.local_ts.as_deref(),
        Some(["192.0.2.250/32".to_owned()].as_slice())
    );
    assert_eq!(config.send_cert.as_deref(), Some("always"));
    assert_eq!(config.remote_ca.as_deref(), Some("CA"));

    let encoded = state.to_yaml().expect("serialize");
    assert!(encoded.contains("ipsec:"), "{encoded}");
    assert!(encoded.contains("remote-id:"), "{encoded}");
    assert!(encoded.contains("ipsec-interface: ipsec9"), "{encoded}");
    assert!(encoded.contains("ike-rekey-time: 24h"), "{encoded}");
    assert!(
        encoded.contains("esp-proposals: aes256-sha256"),
        "{encoded}"
    );

    let debug = format!("{config:?}");
    assert!(!debug.contains(PSK), "{debug}");
    assert!(debug.contains(crate::HIDE_SECRET_STR), "{debug}");

    let secrets = state.extract_secrets();
    let public = state.to_yaml().expect("public yaml");
    assert!(!public.contains(PSK), "{public}");
    let secret_yaml = secrets.to_yaml().expect("secrets yaml");
    assert!(secret_yaml.contains(PSK), "{secret_yaml}");
    state.merge_secrets(&secrets).expect("merge psk");
    let Interface::Ipsec(iface) =
        state.interfaces.get("hosta_conn").expect("hosta_conn")
    else {
        panic!("hosta_conn is not IPsec");
    };
    assert_eq!(
        iface
            .ipsec
            .as_ref()
            .and_then(|config| config.psk.as_deref()),
        Some(PSK)
    );

    state.hide_secrets();
    let hidden = state.to_yaml().expect("hidden yaml");
    assert!(!hidden.contains(PSK), "{hidden}");
    assert!(hidden.contains(crate::HIDE_SECRET_STR), "{hidden}");
}

#[test]
fn ipsec_rejects_libreswan_only_fields() {
    for field in [
        "left: 192.0.2.2",
        "right: 192.0.2.1",
        "ikev2: insist",
        "authby: secret",
        "nm-auto-defaults: true",
        "type: transport",
        "hostaddrfamily: ipv4",
        "leftmodecfgclient: true",
        "require-id-on-certificate: true",
        "leftsendcert: always",
        "rightca: CA",
        "leftprotoport: icmp",
    ] {
        let yaml = format!(
            "version: 1\ninterfaces:\n- name: conn\n  type: ipsec\n  state: \
             up\n  ipsec:\n    remote: 192.0.2.1\n    {field}\n"
        );
        NetworkState::from_yaml(yaml.as_bytes())
            .expect_err(&format!("{field} must be rejected"));
    }
}

#[test]
fn ipsec_dhcp_off_without_address_sanitizes_ipv4_disabled() {
    let mut iface: IpsecInterface = rmsd_yaml::from_str(
        r#"---
name: hosta_conn
state: up
ipv4:
  enabled: true
  dhcp: false
ipsec:
  remote: 192.0.2.253
  local: 192.0.2.250
  psk: TOP_SECRET"#,
    )
    .expect("parse ipsec");
    iface.sanitize(false);
    assert_eq!(
        iface.base.ipv4.as_ref().and_then(|ipv4| ipv4.enabled),
        Some(false)
    );
}

#[test]
fn ipsec_validation_rejects_missing_remote_and_bad_selectors() {
    let mut state = NetworkState::empty();
    state
        .interfaces
        .push(Interface::Ipsec(Box::new(IpsecInterface {
            base: crate::BaseInterface {
                name: "ipsec_conn_name_longer_than_fifteen".to_owned(),
                state: crate::InterfaceState::Up,
                ..crate::BaseInterface::default()
            },
            ipsec: Some(IpsecConfig {
                remote: "192.0.2.1".to_owned(),
                local_ts: Some(vec!["not-a-prefix".to_owned()]),
                ..IpsecConfig::default()
            }),
        })));
    let error = state.validate().expect_err("invalid selector must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);

    {
        let Interface::Ipsec(iface) = &mut state.interfaces.as_mut_slice()[0]
        else {
            unreachable!()
        };
        iface.ipsec.as_mut().unwrap().local_ts =
            Some(vec!["10.0.0.0/24[icmp]".to_owned()]);
    }
    state
        .validate()
        .expect("long IPsec profile name is allowed");

    {
        let Interface::Ipsec(iface) = &mut state.interfaces.as_mut_slice()[0]
        else {
            unreachable!()
        };
        iface.ipsec.as_mut().unwrap().remote.clear();
    }
    let error = state.validate().expect_err("empty remote must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);

    {
        let Interface::Ipsec(iface) = &mut state.interfaces.as_mut_slice()[0]
        else {
            unreachable!()
        };
        iface.ipsec = None;
    }
    let error = state.validate().expect_err("missing config must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
}

#[test]
fn ipsec_partial_merge_preserves_omitted_fields_and_psk() {
    let base: NetworkState = NetworkState::from_yaml(
        format!(
            "version: 1\ninterfaces:\n- name: conn\n  type: ipsec\n  state: \
             up\n  ipsec:\n    remote: 192.0.2.1\n    local: 192.0.2.2\n    \
             local-id: client\n    remote-id: server\n    psk: {PSK}\n"
        )
        .as_bytes(),
    )
    .expect("base");
    let fragment: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: conn
  type: ipsec
  state: up
  ipsec:
    local-ts:
    - 10.0.0.0/24
"#,
    )
    .expect("fragment");
    let merged = merge_network_states(base, fragment).expect("merge");
    let Interface::Ipsec(iface) = merged.interfaces.get("conn").expect("conn")
    else {
        panic!("conn is not IPsec");
    };
    let config = iface.ipsec.as_ref().expect("ipsec");
    assert_eq!(config.psk.as_deref(), Some(PSK));
    assert_eq!(
        config.local_ts.as_deref(),
        Some(["10.0.0.0/24".to_owned()].as_slice())
    );
    assert_eq!(config.remote, "192.0.2.1");
    assert_eq!(config.local_id.as_deref(), Some("client"));
}
