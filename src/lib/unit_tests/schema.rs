// SPDX-License-Identifier: Apache-2.0

use crate::{
    NetworkState, NipartInterface, NipartWaitOnline, NipartWaitOnlineCondition,
    merge_network_states,
};

#[test]
fn wait_online_uses_nipart_defaults_and_round_trips() {
    let defaults: NetworkState =
        NetworkState::from_yaml(b"version: 1\nwait-online: {}\n")
            .expect("parse default wait-online");
    let wait_online = defaults.wait_online.expect("wait-online");
    assert_eq!(wait_online.timeout_sec, 30);
    assert_eq!(wait_online.conditions, [NipartWaitOnlineCondition::Gateway]);

    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
wait-online:
  timeout-sec: 45
  conditions:
  - gateway4
  - gateway6
"#,
    )
    .expect("parse wait-online configuration");
    assert_eq!(
        state.wait_online,
        Some(NipartWaitOnline {
            timeout_sec: 45,
            conditions: vec![
                NipartWaitOnlineCondition::Gateway4,
                NipartWaitOnlineCondition::Gateway6,
            ],
        })
    );

    let encoded = state.to_yaml().expect("serialize wait-online");
    assert!(encoded.contains("wait-online:\n"), "{encoded}");
    assert!(encoded.contains("timeout-sec: 45\n"), "{encoded}");
    assert!(encoded.contains("- gateway4\n"), "{encoded}");
    assert!(encoded.contains("- gateway6\n"), "{encoded}");
}

#[test]
fn wait_online_is_preserved_or_replaced_by_partial_merge() {
    let base: NetworkState = NetworkState::from_yaml(
        br#"version: 1
wait-online:
  timeout-sec: 10
  conditions: [gateway4]
"#,
    )
    .expect("base state");
    let unrelated: NetworkState =
        NetworkState::from_yaml(b"version: 1\ninterfaces: []\n")
            .expect("fragment");
    let merged = merge_network_states(base.clone(), unrelated)
        .expect("merge unrelated fragment");
    assert_eq!(merged.wait_online, base.wait_online);

    let replacement: NetworkState = NetworkState::from_yaml(
        br#"version: 1
wait-online:
  timeout-sec: 5
  conditions: [gateway6]
"#,
    )
    .expect("replacement");
    let merged =
        merge_network_states(base, replacement).expect("merge replacement");
    assert_eq!(
        merged.wait_online,
        Some(NipartWaitOnline {
            timeout_sec: 5,
            conditions: vec![NipartWaitOnlineCondition::Gateway6],
        })
    );
}

#[test]
fn flat_nmstate_yaml_round_trips_through_typed_interfaces() {
    let yaml = r#"
version: 1
interfaces:
- name: br0
  type: linux-bridge
  state: up
  bridge:
    ports:
    - name: port0
- name: port0
  type: dummy
  state: up
- name: vlan10
  type: vlan
  state: up
  vlan:
    id: 10
    base-iface: br0
- name: wlan0
  type: wifi-phy
  state: up
- name: Home
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    auth-type: WPA2-PSK
    password: correct horse
    base-iface: wlan0
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse state");
    assert_eq!(state.interfaces.len(), 5);
    assert_eq!(
        state.interfaces.get("br0").expect("bridge").ports(),
        Some(vec!["port0"])
    );
    assert_eq!(
        state.interfaces.get("vlan10").expect("vlan").iface_type(),
        crate::InterfaceType::Vlan
    );
    let encoded = state.to_yaml().expect("serialize state");
    assert!(
        encoded.contains("- name: br0\n  type: linux-bridge\n"),
        "{encoded}"
    );
    assert!(
        encoded.contains("- name: wlan0\n  type: wifi-phy\n"),
        "{encoded}"
    );
    assert!(encoded.contains("type: linux-bridge\n"), "{encoded}");
    assert!(encoded.contains("type: wifi-cfg\n"), "{encoded}");
    assert!(encoded.contains("base-iface: br0\n"), "{encoded}");
}

#[test]
fn interface_fragments_merge_without_dropping_base_fields() {
    let base: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ipv4:
    enabled: true
    address:
    - ip: 192.0.2.10
      prefix-length: 24
"#,
    )
    .expect("base state");
    let fragment: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  mtu: 1400
"#,
    )
    .expect("fragment");
    let merged = merge_network_states(base, fragment).expect("merge");
    let eth0 = merged.interfaces.get("eth0").expect("eth0");
    assert_eq!(eth0.base().mtu, Some(1400));
    assert_eq!(eth0.addresses().len(), 1);
}

#[test]
fn static_addresses_exclude_kernel_ipv6_link_local() {
    let state = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: true
    address:
    - ip: fe80::1
      prefix-length: 64
    - ip: 2001:db8::10
      prefix-length: 64
"#,
    )
    .expect("parse observed state");
    let eth0 = state.interfaces.get("eth0").expect("eth0");
    assert_eq!(
        eth0.addresses()
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.10/24", "2001:db8::10/64"]
    );
}

#[test]
fn dns_fragments_merge_field_by_field() {
    let base: NetworkState = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 192.0.2.53
    search:
    - old.example
    options:
    - ndots:2
"#,
    )
    .expect("base DNS");
    let fragment: NetworkState = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    search:
    - new.example
"#,
    )
    .expect("DNS fragment");
    let merged = merge_network_states(base, fragment).expect("merge");
    let resolver = merged.resolver().expect("resolver");
    assert_eq!(
        resolver.servers,
        vec!["192.0.2.53".parse::<std::net::IpAddr>().expect("server")]
    );
    assert_eq!(resolver.search_domains, ["new.example"]);
    assert_eq!(resolver.options, ["ndots:2"]);
}

#[test]
fn extracted_secrets_round_trip_through_public_yaml() {
    let yaml = r#"
version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
- name: Home
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    auth-type: WPA2-PSK
    password: correct horse
    base-iface: wlan0
"#;
    let mut state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse");
    let secrets = state.extract_secrets();
    let public = state.to_yaml().expect("public YAML");
    let hidden = secrets.to_yaml().expect("secret YAML");
    assert!(!public.contains("correct horse"));
    assert!(hidden.contains("correct horse"));

    let mut parsed: NetworkState =
        NetworkState::from_yaml(public.as_bytes()).expect("parse public");
    let parsed_secrets: NetworkState =
        NetworkState::from_yaml(hidden.as_bytes()).expect("parse secrets");
    parsed
        .merge_secrets(&parsed_secrets)
        .expect("merge secrets");
    assert_eq!(
        parsed
            .interfaces
            .wifi_cfg("Home")
            .and_then(|interface| interface.wifi())
            .and_then(|wifi| wifi.password.as_deref()),
        Some("correct horse")
    );
}

#[test]
fn wireguard_nipart_query_properties_parse_and_are_cleared() {
    let yaml = r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    public-key: JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=
    private-key: 6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=
    listen-port: 51820
    peers:
    - endpoint: 192.0.2.1:51820
      public-key: 8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=
      last-handshake: 32 seconds ago
      rx-bytes: 1024
      tx-bytes: 2048
      protocol-version: 1
"#;
    let mut state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse");
    let crate::Interface::Wireguard(wireguard) =
        state.interfaces.get("wg0").expect("wg0")
    else {
        panic!("wg0 is not WireGuard");
    };
    let wireguard = wireguard.wireguard.as_ref().expect("wireguard section");
    assert_eq!(
        wireguard.public_key.as_deref(),
        Some("JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=")
    );
    let peer = &wireguard.peers.as_ref().expect("peers")[0];
    assert_eq!(peer.last_handshake.as_deref(), Some("32 seconds ago"));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(2048));
    assert_eq!(peer.protocol_version, Some(1));

    state.clear_wireguard_query_values();
    let crate::Interface::Wireguard(wireguard) =
        state.interfaces.get("wg0").expect("wg0")
    else {
        panic!("wg0 is not WireGuard");
    };
    let wireguard = wireguard.wireguard.as_ref().expect("wireguard section");
    assert!(wireguard.public_key.is_none());
    let peer = &wireguard.peers.as_ref().expect("peers")[0];
    assert!(peer.last_handshake.is_none());
    assert!(peer.rx_bytes.is_none());
    assert!(peer.tx_bytes.is_none());
    assert!(peer.protocol_version.is_none());
}
