// SPDX-License-Identifier: Apache-2.0

use crate::{NetworkState, from_yaml, merge_network_states, to_yaml};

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
    let state: NetworkState = from_yaml(yaml.as_bytes()).expect("parse state");
    assert_eq!(state.interfaces.len(), 5);
    assert_eq!(
        state
            .interfaces
            .get("br0")
            .expect("bridge")
            .virtual_link()
            .expect("config")
            .expect("bridge config")
            .ports(),
        ["port0"]
    );
    assert_eq!(
        state.interfaces.get("vlan10").expect("vlan").iface_type(),
        crate::InterfaceType::Vlan
    );
    let encoded = to_yaml(&state).expect("serialize state");
    assert!(encoded.contains("type: linux-bridge\n"), "{encoded}");
    assert!(encoded.contains("type: wifi-cfg\n"), "{encoded}");
    assert!(encoded.contains("base-iface: br0\n"), "{encoded}");
}

#[test]
fn interface_fragments_merge_without_dropping_base_fields() {
    let base: NetworkState = from_yaml(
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
    let fragment: NetworkState = from_yaml(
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
    let mut state: NetworkState = from_yaml(yaml.as_bytes()).expect("parse");
    let secrets = state.extract_secrets();
    let public = to_yaml(&state).expect("public YAML");
    let hidden = to_yaml(&secrets).expect("secret YAML");
    assert!(!public.contains("correct horse"));
    assert!(hidden.contains("correct horse"));

    let mut parsed: NetworkState =
        from_yaml(public.as_bytes()).expect("parse public");
    let parsed_secrets: NetworkState =
        from_yaml(hidden.as_bytes()).expect("parse secrets");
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
