// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use zyri::{InterfaceIpv4, IpsecConfig};

use super::{
    IpsecInterfaceConfig, connection_name, parse_active_connections,
    render_swanctl_config,
};

fn config() -> IpsecInterfaceConfig {
    IpsecInterfaceConfig {
        profile: "site-a".to_owned(),
        up: true,
        ipsec: IpsecConfig {
            remote: "192.0.2.2".to_owned(),
            remote_id: Some("@hostb.example.org".to_owned()),
            local: Some("192.0.2.1".to_owned()),
            local_id: Some("@hosta.example.org".to_owned()),
            psk: Some("top-secret".to_owned()),
            ipsec_interface: Some("ipsec9".to_owned()),
            local_ts: Some(vec!["10.10.0.0/24".to_owned()]),
            remote_ts: Some(vec!["10.20.0.0/24".to_owned()]),
            dpd_delay: Some(30),
            dpd_action: Some("restart".to_owned()),
            child_life_time: Some("12h".to_owned()),
            proposals: Some("aes256-sha256".to_owned()),
            esp_proposals: Some("aes256-sha256".to_owned()),
            send_cert: Some("always".to_owned()),
            ..IpsecConfig::default()
        },
        ipv4: Some(InterfaceIpv4 {
            enabled: Some(true),
            dhcp: Some(false),
            addresses: None,
            ..InterfaceIpv4::default()
        }),
        ipv6: None,
    }
}

#[test]
fn render_maps_local_remote_fields_to_swanctl() {
    let connection = config();
    let mut configs = BTreeMap::new();
    configs.insert(connection.profile.clone(), connection);
    let names =
        BTreeMap::from([("site-a".to_owned(), connection_name("site-a"))]);
    let rendered = render_swanctl_config(&configs, &names);
    assert!(rendered.contains("connections {"), "{rendered}");
    assert!(rendered.contains("  site-a {"), "{rendered}");
    assert!(rendered.contains("version = 2"), "{rendered}");
    assert!(rendered.contains("local_addrs = 192.0.2.1"), "{rendered}");
    assert!(rendered.contains("remote_addrs = 192.0.2.2"), "{rendered}");
    assert!(rendered.contains("auth = psk"), "{rendered}");
    assert!(
        rendered.contains("id = fqdn:hosta.example.org"),
        "{rendered}"
    );
    assert!(
        rendered.contains("id = fqdn:hostb.example.org"),
        "{rendered}"
    );
    assert!(rendered.contains("proposals = aes256-sha256"), "{rendered}");
    assert!(
        rendered.contains("esp_proposals = aes256-sha256"),
        "{rendered}"
    );
    assert!(rendered.contains("local_ts = 10.10.0.0/24"), "{rendered}");
    assert!(rendered.contains("remote_ts = 10.20.0.0/24"), "{rendered}");
    assert!(rendered.contains("dpd_delay = 30s"), "{rendered}");
    assert!(rendered.contains("if_id_in = "), "{rendered}");
    assert!(rendered.contains("if_id_out = "), "{rendered}");
    assert!(rendered.contains("dpd_action = restart"), "{rendered}");
    assert!(rendered.contains("close_action = restart"), "{rendered}");
    assert!(rendered.contains("life_time = 12h"), "{rendered}");
    assert!(rendered.contains("start_action = none"), "{rendered}");
    assert!(
        rendered.contains("\n    send_cert = always\n"),
        "{rendered}"
    );
    assert!(!rendered.contains("      send_cert = always"), "{rendered}");
    assert!(rendered.contains("secrets {"), "{rendered}");
    assert!(rendered.contains("secret = top-secret"), "{rendered}");
}

#[test]
fn encoded_connection_name_is_safe_and_deterministic() {
    assert_eq!(connection_name("site-a"), "site-a");
    let encoded = connection_name("site a/with spaces");
    assert!(encoded.starts_with("zyri-"), "{encoded}");
    assert!(
        encoded
            .chars()
            .all(|character| character.is_ascii_alphanumeric()
                || character == '-')
    );
    assert_eq!(encoded, connection_name("site a/with spaces"));
}

#[test]
fn active_connections_require_established_ike_and_installed_child() {
    let output = r#"site-a: #1, ESTABLISHED, IKEv2, abc_i def_r
  local  'hosta' @ 192.0.2.1[4500]
  site-a: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-128
    local  10.10.0.0/24
    remote 10.20.0.0/24
site-b: #2, CONNECTING, IKEv2, 111_i 222_r
  site-b: #2, reqid 2, INSTALLED, TUNNEL, ESP:AES_GCM_16-128
site-c: #3, ESTABLISHED, IKEv2, 333_i 444_r
  site-c: #3, reqid 3, REKEYED, TUNNEL, ESP:AES_GCM_16-128
"#;
    let active = parse_active_connections(output);
    assert_eq!(active, BTreeSet::from(["site-a".to_owned()]));
}

#[test]
fn invalid_configuration_is_rejected_before_swanctl_runs() {
    let mut invalid = config();
    invalid.ipsec.remote.clear();
    assert!(invalid.validate().is_err());

    let mut invalid = config();
    invalid.ipsec.local_ts = Some(vec![String::new()]);
    assert!(invalid.validate().is_err());

    let mut invalid = config();
    invalid.ipsec.psk = Some("bad\nsecret".to_owned());
    assert!(invalid.validate().is_err());

    let mut invalid = config();
    invalid.ipsec.ipsec_interface = Some("bad name".to_owned());
    assert!(invalid.validate().is_err());
}

#[test]
fn debug_configuration_redacts_psk() {
    let debug = format!("{:?}", config());
    assert!(!debug.contains("top-secret"), "{debug}");
    assert!(debug.contains(zyri::HIDE_SECRET_STR), "{debug}");
}
