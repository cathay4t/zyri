// SPDX-License-Identifier: Apache-2.0

use crate::{
    NetworkState, NipartInterface, NipartWaitOnline, NipartWaitOnlineCondition,
    merge_network_states,
};

#[test]
fn ipv4_forwarding_accepts_bool_and_string_and_round_trips() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ipv4:
    enabled: "true"
    dhcp: "false"
    forwarding: "true"
- name: eth1
  type: ethernet
  state: up
  ipv4:
    enabled: true
    forwarding: false
"#,
    )
    .expect("parse IPv4 forwarding");
    let eth0 = state.interfaces.get("eth0").expect("eth0");
    assert_eq!(
        eth0.base().ipv4.as_ref().and_then(|ipv4| ipv4.forwarding),
        Some(true)
    );
    let eth1 = state.interfaces.get("eth1").expect("eth1");
    assert_eq!(
        eth1.base().ipv4.as_ref().and_then(|ipv4| ipv4.forwarding),
        Some(false)
    );
    let encoded = state.to_yaml().expect("serialize IPv4 forwarding");
    assert!(encoded.contains("forwarding: true\n"), "{encoded}");
    assert!(encoded.contains("forwarding: false\n"), "{encoded}");
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse");
    assert_eq!(reparsed, state);
}

#[test]
fn ipv6_forwarding_is_rejected() {
    let result = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ipv6:
    enabled: true
    forwarding: true
"#,
    );
    assert!(result.is_err(), "IPv6 forwarding must not be accepted");
}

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
fn empty_dns_resolver_fragment_disables_merged_ownership() {
    let base: NetworkState = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 127.0.0.1
  cache:
    enabled: true
    bind: 127.0.0.1:53
"#,
    )
    .expect("base DNS");
    let empty: NetworkState =
        NetworkState::from_yaml(b"version: 1\ndns-resolver: {}\n")
            .expect("empty DNS");
    let merged = merge_network_states(base, empty).expect("merge");
    assert_eq!(merged.dns_resolver, Some(crate::DnsResolver::default()));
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

#[test]
fn route_rules_use_nipart_yaml_names_and_infer_family() {
    let yaml = r#"
version: 1
route-rules:
  config:
  - ip-from: 198.51.100.10/32
    ip-to: 203.0.113.0/24
    priority: 100
    route-table: 100
  - family: ipv4
    fwmark: 16
    fwmask: 255
    priority: 101
    route-table: 101
    iif: eth0
  - family: ipv4
    priority: 102
    action: blackhole
  - family: ipv4
    ip-from: 192.0.2.0/24
    priority: 103
    route-table: 102
    suppress-prefix-length: 24
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse route rules");
    let rules = state
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .expect("route-rules.config");
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].family, None);
    assert_eq!(rules[0].source.as_deref(), Some("198.51.100.10/32"));
    assert_eq!(rules[0].destination.as_deref(), Some("203.0.113.0/24"));
    assert_eq!(rules[0].table_id, Some(100));
    assert_eq!(rules[1].fwmark, Some(16));
    assert_eq!(rules[1].fwmask, Some(255));
    assert_eq!(rules[1].iif.as_deref(), Some("eth0"));
    assert_eq!(rules[2].action, Some(crate::RouteRuleAction::Blackhole));
    assert_eq!(rules[2].table_id, None);
    assert_eq!(rules[3].suppress_prefix_length, Some(24));

    let encoded = state.to_yaml().expect("serialize route rules");
    assert!(encoded.contains("ip-from: 198.51.100.10/32\n"), "{encoded}");
    assert!(encoded.contains("ip-to: 203.0.113.0/24\n"), "{encoded}");
    assert!(encoded.contains("route-table: 100\n"), "{encoded}");
    assert!(encoded.contains("action: blackhole\n"), "{encoded}");
    assert!(
        encoded.contains("suppress-prefix-length: 24\n"),
        "{encoded}"
    );
}

#[test]
fn stringified_yaml_scalars_follow_nipart_deserializers() {
    let yaml = r#"
version: 1
wait-online:
  timeout-sec: "45"
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: eth0
    metric: "-1"
    table-id: "100"
route-rules:
  config:
  - family: ipv4
    ip-from: 192.0.2.10/32
    ip-to: 198.51.100.0/24
    priority: "100"
    route-table: "0x64"
    fwmark: "0x10"
    fwmask: "0xff"
    suppress-prefix-length: "24"
interfaces:
- name: eth0
  type: ethernet
  state: up
  mtu: "1500"
  ipv4:
    enabled: "yes"
    dhcp: "off"
    auto-gateway: "true"
    auto-dns: "false"
    auto-dns-priority: "10"
    auto-route-metric: "-1"
    address:
    - ip: 192.0.2.10
      prefix-length: "24"
  ipv6:
    enabled: "on"
    dhcp: "no"
    autoconf: "y"
    auto-route-metric: "1024"
    dhcp-request-prefix-delegation: "1"
- name: bond0
  type: bond
  state: up
  bond:
    mode: active-backup
    options:
      miimon: "100"
      updelay: "200"
      downdelay: "300"
      min-links: "2"
      use-carrier: "0"
- name: br0
  type: linux-bridge
  state: up
  bridge:
    options:
      vlan-filtering: "yes"
      vlan-default-pvid: "1"
      multicast-snooping: "true"
      stp:
        enabled: "true"
        forward-delay: "15"
        hello-time: "2"
        max-age: "20"
        priority: "32768"
    ports:
    - name: eth1
      vlan:
        tag: "100"
        mode: trunk
- name: vlan10
  type: vlan
  state: up
  vlan:
    id: "10"
    base-iface: br0
- name: vrf0
  type: vrf
  state: up
  vrf:
    table-id: "500"
- name: vxlan0
  type: vxlan
  state: up
  vxlan:
    id: "42"
    destination-port: "4789"
    learning: "off"
- name: wg0
  type: wireguard
  state: up
  wireguard:
    listen-port: "51820"
    fwmark: "0x10"
    peers:
    - public-key: peerkey
      persistent-keepalive: "25"
      rx-bytes: "1024"
      tx-bytes: "0x800"
      protocol-version: "1"
      allowed-ips:
      - ip: 10.0.0.0
        prefix-length: "24"
- name: mac0
  type: macsec
  state: up
  macsec:
    cak: 00112233445566778899aabbccddeeff
    ckn: 00112233445566778899aabbccddeeff
    key-server-priority: "10"
    can-be-key-server: "yes"
    replay-window: "0x20"
    encrypt: "false"
- name: Home
  type: wifi-cfg
  state: up
  wifi:
    ssid: 12345
    password: 12345678
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse state");
    assert_eq!(
        state.wait_online.as_ref().expect("wait-online").timeout_sec,
        45
    );
    let route = &state.routes.config.as_ref().expect("routes")[0];
    assert_eq!(route.metric, Some(-1));
    assert_eq!(route.table_id, Some(100));
    let rule = &state
        .route_rules
        .as_ref()
        .expect("route-rules")
        .config
        .as_ref()
        .expect("rule config")[0];
    assert_eq!(rule.priority, Some(100));
    assert_eq!(rule.source.as_deref(), Some("192.0.2.10/32"));
    assert_eq!(rule.destination.as_deref(), Some("198.51.100.0/24"));
    assert_eq!(rule.table_id, Some(0x64));
    assert_eq!(rule.fwmark, Some(0x10));
    assert_eq!(rule.fwmask, Some(0xff));
    assert_eq!(rule.suppress_prefix_length, Some(24));
    let encoded = state.to_yaml().expect("serialize state");
    assert!(encoded.contains("ip-from: 192.0.2.10/32\n"), "{encoded}");
    assert!(encoded.contains("ip-to: 198.51.100.0/24\n"), "{encoded}");
    assert!(encoded.contains("route-table: 100\n"), "{encoded}");

    let eth0 = state.interfaces.get("eth0").expect("eth0");
    assert_eq!(eth0.base().mtu, Some(1500));
    let ipv4 = eth0.base().ipv4.as_ref().expect("ipv4");
    assert_eq!(ipv4.enabled, Some(true));
    assert_eq!(ipv4.dhcp, Some(false));
    assert_eq!(ipv4.auto_gateway, Some(true));
    assert_eq!(ipv4.auto_dns, Some(false));
    assert_eq!(ipv4.auto_dns_priority, Some(10));
    assert_eq!(ipv4.auto_route_metric, Some(-1));
    assert_eq!(
        ipv4.addresses.as_ref().expect("addresses")[0].prefix_length,
        24
    );
    let ipv6 = eth0.base().ipv6.as_ref().expect("ipv6");
    assert_eq!(ipv6.enabled, Some(true));
    assert_eq!(ipv6.dhcp, Some(false));
    assert_eq!(ipv6.autoconf, Some(true));
    assert_eq!(ipv6.auto_route_metric, Some(1024));
    assert_eq!(ipv6.dhcp_request_prefix_delegation, Some(true));

    let crate::Interface::Bond(bond) =
        state.interfaces.get("bond0").expect("bond0")
    else {
        panic!("bond0 is not a bond");
    };
    let options = bond
        .bond
        .as_ref()
        .expect("bond")
        .options
        .as_ref()
        .expect("options");
    assert_eq!(options.miimon, Some(100));
    assert_eq!(options.updelay, Some(200));
    assert_eq!(options.downdelay, Some(300));
    assert_eq!(options.min_links, Some(2));
    assert_eq!(options.use_carrier, Some(false));

    let crate::Interface::LinuxBridge(bridge) =
        state.interfaces.get("br0").expect("br0")
    else {
        panic!("br0 is not a bridge");
    };
    let bridge = bridge.bridge.as_ref().expect("bridge");
    let options = bridge.options.as_ref().expect("bridge options");
    assert_eq!(options.vlan_filtering, Some(true));
    assert_eq!(options.vlan_default_pvid, Some(1));
    assert_eq!(options.multicast_snooping, Some(true));
    let stp = options.stp.as_ref().expect("stp");
    assert_eq!(stp.enabled, Some(true));
    assert_eq!(stp.forward_delay, Some(15));
    assert_eq!(stp.hello_time, Some(2));
    assert_eq!(stp.max_age, Some(20));
    assert_eq!(stp.priority, Some(32768));
    let port_vlan = bridge.ports.as_ref().expect("ports")[0]
        .vlan
        .as_ref()
        .expect("port vlan");
    assert_eq!(port_vlan.tag, Some(100));

    let crate::Interface::Vlan(vlan) =
        state.interfaces.get("vlan10").expect("vlan10")
    else {
        panic!("vlan10 is not a VLAN");
    };
    assert_eq!(vlan.vlan.as_ref().expect("vlan").id, Some(10));

    let crate::Interface::Vrf(vrf) =
        state.interfaces.get("vrf0").expect("vrf0")
    else {
        panic!("vrf0 is not a VRF");
    };
    assert_eq!(vrf.vrf.as_ref().expect("vrf").table_id, 500);

    let crate::Interface::Vxlan(vxlan) =
        state.interfaces.get("vxlan0").expect("vxlan0")
    else {
        panic!("vxlan0 is not a VXLAN");
    };
    let vxlan = vxlan.vxlan.as_ref().expect("vxlan");
    assert_eq!(vxlan.id, Some(42));
    assert_eq!(vxlan.destination_port, Some(4789));
    assert_eq!(vxlan.learning, Some(false));

    let crate::Interface::Wireguard(wireguard) =
        state.interfaces.get("wg0").expect("wg0")
    else {
        panic!("wg0 is not WireGuard");
    };
    let wireguard = wireguard.wireguard.as_ref().expect("wireguard");
    assert_eq!(wireguard.listen_port, Some(51820));
    assert_eq!(wireguard.fwmark, Some(0x10));
    let peer = &wireguard.peers.as_ref().expect("peers")[0];
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(0x800));
    assert_eq!(peer.protocol_version, Some(1));
    assert_eq!(
        peer.allowed_ips.as_ref().expect("allowed IPS")[0].prefix_length,
        24
    );

    let crate::Interface::Macsec(macsec) =
        state.interfaces.get("mac0").expect("mac0")
    else {
        panic!("mac0 is not MACsec");
    };
    let macsec = macsec.macsec.as_ref().expect("macsec");
    assert_eq!(macsec.key_server_priority, Some(10));
    assert!(macsec.can_be_key_server);
    assert_eq!(macsec.replay_window, 0x20);
    assert!(!macsec.encrypt);

    let wifi = state
        .interfaces
        .wifi_cfg("Home")
        .and_then(|interface| interface.wifi())
        .expect("Wi-Fi config");
    assert_eq!(wifi.ssid, "12345");
    assert_eq!(wifi.password.as_deref(), Some("12345678"));
}

#[test]
fn bond_schema_supports_documented_options_and_ports() {
    let yaml = r#"
version: 1
interfaces:
- name: bond0
  type: bond
  state: up
  bond:
    mode: 802.3ad
    options:
      miimon: 100
      updelay: 100
      downdelay: 100
      use_carrier: true
      arp_interval: 0
      arp_ip_target: ""
      arp_all_targets: any
      arp_validate: none
      arp_missed_max: 2
      fail_over_mac: none
      primary: eth1
      primary_reselect: always
      lacp_rate: fast
      lacp_active: true
      xmit_hash_policy: layer3+4
      ad_select: actor_port_prio
      ad_actor_sys_prio: 100
      ad_actor_system: 02:00:00:00:00:01
      ad_user_port_key: 5
      all_slaves_active: delivered
      min_links: 2
      lp_interval: 2
      packets_per_slave: 3
      resend_igmp: 3
      num_grat_arp: 2
      num_unsol_na: 2
      peer_notif_delay: 100
      tlb_dynamic_lb: true
      ns_ip6_target:
      - "fd00::1"
      - "fd00::2"
    ports:
    - name: eth1
      priority: 5
      queue-id: 1
    - name: eth2
      priority: -1
      queue-id: 2
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse bond");
    let crate::Interface::Bond(bond) =
        state.interfaces.get("bond0").expect("bond0")
    else {
        panic!("bond0 is not a bond");
    };
    let config = bond.bond.as_ref().expect("bond config");
    assert_eq!(config.mode, Some(crate::BondMode::Lacp));
    let ports = config.ports.as_ref().expect("ports");
    assert_eq!(ports.len(), 2);
    assert_eq!(ports[0].name, "eth1");
    assert_eq!(ports[0].priority, Some(5));
    assert_eq!(ports[0].queue_id, Some(1));
    assert_eq!(ports[1].priority, Some(-1));
    assert_eq!(ports[1].queue_id, Some(2));

    let options = config.options.as_ref().expect("bond options");
    assert_eq!(options.miimon, Some(100));
    assert_eq!(options.updelay, Some(100));
    assert_eq!(options.downdelay, Some(100));
    assert_eq!(options.use_carrier, Some(true));
    assert_eq!(options.arp_interval, Some(0));
    assert_eq!(options.arp_ip_target.as_deref(), Some(""));
    assert_eq!(options.arp_all_targets, Some(crate::BondArpAllTargets::Any));
    assert_eq!(options.arp_validate, Some(crate::BondArpValidate::None));
    assert_eq!(options.arp_missed_max, Some(2));
    assert_eq!(options.fail_over_mac, Some(crate::BondFailOverMac::None));
    assert_eq!(options.primary.as_deref(), Some("eth1"));
    assert_eq!(
        options.primary_reselect,
        Some(crate::BondPrimaryReselect::Always)
    );
    assert_eq!(options.lacp_rate, Some(crate::BondLacpRate::Fast));
    assert_eq!(options.lacp_active, Some(true));
    assert_eq!(
        options.xmit_hash_policy,
        Some(crate::BondXmitHashPolicy::Layer34)
    );
    assert_eq!(options.ad_select, Some(crate::BondAdSelect::ActorPortPrio));
    assert_eq!(options.ad_actor_sys_prio, Some(100));
    assert_eq!(
        options.ad_actor_system.as_deref(),
        Some("02:00:00:00:00:01")
    );
    assert_eq!(options.ad_user_port_key, Some(5));
    assert_eq!(
        options.all_ports_active,
        Some(crate::BondAllPortActive::Delivered)
    );
    assert_eq!(options.min_links, Some(2));
    assert_eq!(options.lp_interval, Some(2));
    assert_eq!(options.packets_per_port, Some(3));
    assert_eq!(options.resend_igmp, Some(3));
    assert_eq!(options.num_grat_arp, Some(2));
    assert_eq!(options.num_unsol_na, Some(2));
    assert_eq!(options.peer_notif_delay, Some(100));
    assert_eq!(options.tlb_dynamic_lb, Some(true));
    assert_eq!(
        options.ns_ip6_target.as_deref(),
        Some(
            [
                "fd00::1".parse().expect("IPv6 target"),
                "fd00::2".parse().expect("IPv6 target"),
            ]
            .as_slice()
        )
    );

    let encoded = state.to_yaml().expect("serialize bond");
    for expected in [
        "all_slaves_active: delivered",
        "arp_all_targets: any",
        "arp_validate: none",
        "lacp_rate: fast",
        "primary_reselect: always",
        "packets_per_slave: 3",
        "xmit_hash_policy: layer3+4",
        "queue-id: 1",
    ] {
        assert!(
            encoded.contains(expected),
            "missing {expected:?} in {encoded}"
        );
    }
    let reparsed: NetworkState =
        NetworkState::from_yaml(encoded.as_bytes()).expect("reparse bond");
    assert_eq!(reparsed, state);
}

#[test]
fn bond_schema_accepts_numeric_value_and_legacy_aliases() {
    let yaml = r#"
version: 1
interfaces:
- name: bond0
  type: bond
  state: up
  bond:
    mode: 1
    options:
      all_ports_active: 1
      arp_all_targets: 1
      arp_validate: 5
      fail_over_mac: 2
      primary_reselect: 2
      lacp_rate: 1
      xmit_hash_policy: 2
      ad_select: 3
      packets_per_port: 4
      min-links: "3"
      use-carrier: "yes"
- name: bond1
  type: bond
  state: up
  bond:
    mode: lacp
    options:
      arp_validate: filter_backup
      all_slaves_active: 0
      packets_per_slave: 0
- name: bond2
  type: bond
  state: up
  bond:
    mode: "0"
    options:
      updelay: "0x10"
"#;
    let state: NetworkState =
        NetworkState::from_yaml(yaml.as_bytes()).expect("parse aliases");
    let crate::Interface::Bond(bond0) =
        state.interfaces.get("bond0").expect("bond0")
    else {
        panic!("bond0 is not a bond");
    };
    let bond0 = bond0.bond.as_ref().expect("bond0 config");
    assert_eq!(bond0.mode, Some(crate::BondMode::ActiveBackup));
    let options = bond0.options.as_ref().expect("bond0 options");
    assert_eq!(
        options.all_ports_active,
        Some(crate::BondAllPortActive::Delivered)
    );
    assert_eq!(options.arp_all_targets, Some(crate::BondArpAllTargets::All));
    assert_eq!(
        options.arp_validate,
        Some(crate::BondArpValidate::FilterActive)
    );
    assert_eq!(options.fail_over_mac, Some(crate::BondFailOverMac::Follow));
    assert_eq!(
        options.primary_reselect,
        Some(crate::BondPrimaryReselect::Failure)
    );
    assert_eq!(options.lacp_rate, Some(crate::BondLacpRate::Fast));
    assert_eq!(
        options.xmit_hash_policy,
        Some(crate::BondXmitHashPolicy::Layer23)
    );
    assert_eq!(options.ad_select, Some(crate::BondAdSelect::ActorPortPrio));
    assert_eq!(options.packets_per_port, Some(4));
    assert_eq!(options.min_links, Some(3));
    assert_eq!(options.use_carrier, Some(true));

    let crate::Interface::Bond(bond1) =
        state.interfaces.get("bond1").expect("bond1")
    else {
        panic!("bond1 is not a bond");
    };
    let bond1 = bond1.bond.as_ref().expect("bond1 config");
    assert_eq!(bond1.mode, Some(crate::BondMode::Lacp));
    let options = bond1.options.as_ref().expect("bond1 options");
    assert_eq!(
        options.arp_validate,
        Some(crate::BondArpValidate::FilterBackup)
    );
    assert_eq!(
        options.all_ports_active,
        Some(crate::BondAllPortActive::Dropped)
    );
    assert_eq!(options.packets_per_port, Some(0));

    let crate::Interface::Bond(bond2) =
        state.interfaces.get("bond2").expect("bond2")
    else {
        panic!("bond2 is not a bond");
    };
    let bond2 = bond2.bond.as_ref().expect("bond2 config");
    assert_eq!(bond2.mode, Some(crate::BondMode::BalanceRr));
    assert_eq!(
        bond2.options.as_ref().expect("bond2 options").updelay,
        Some(16)
    );
}

#[test]
fn documented_dns_cache_example_parses_and_validates() {
    let state = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    search:
    - example.org
    server:
    - 127.0.0.1
    options:
    - trust-ad
  cache:
    enabled: true
    bind: 127.0.0.1:53
    max-cache-size: 4096
    load-etc-hosts: true
    fallback:
      auto-dns: true
      nameservers:
      - 192.0.2.53
    groups:
    - name: corp
      domains:
      - corp.example.org
      nameservers:
      - 192.0.2.54
"#,
    )
    .expect("parse documented DNS example");
    state.validate().expect("documented DNS example is valid");
    let cache = state.cache().expect("cache").expect("enabled cache");
    assert!(cache.fallback_auto_dns);
    assert!(cache.load_etc_hosts);
    assert_eq!(cache.max_entries, 4096);
    let default = cache
        .groups
        .iter()
        .find(|group| group.id == "default")
        .expect("fallback group");
    assert_eq!(
        default.upstreams[0].address,
        "192.0.2.53".parse::<std::net::IpAddr>().expect("server")
    );
    let corp = cache
        .groups
        .iter()
        .find(|group| group.id == "corp")
        .expect("corp group");
    assert_eq!(corp.domains, ["corp.example.org"]);
    assert_eq!(
        corp.upstreams[0].address,
        "192.0.2.54".parse::<std::net::IpAddr>().expect("server")
    );
}

#[test]
fn dns_cache_defaults_follow_the_documented_schema() {
    let state = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 127.0.0.1
  cache:
    enabled: true
"#,
    )
    .expect("parse cache defaults");
    let dns = state.dns_resolver.as_ref().expect("dns resolver");
    let config = dns.cache.as_ref().expect("cache config");
    assert_eq!(config.bind, "127.0.0.1:53");
    assert_eq!(config.max_cache_size, Some(4096));
    assert!(config.load_etc_hosts);
    assert!(config.fallback.auto_dns);
    assert!(!config.fallback.disable_ipv6);
    state.validate().expect("cache defaults are valid");
    let cache = state.cache().expect("cache").expect("enabled cache");
    assert!(cache.load_etc_hosts);
    assert!(cache.fallback_auto_dns);
    assert!(!cache.fallback_disable_ipv6);
}

#[test]
fn enabled_dns_cache_requires_bind_as_first_server() {
    let invalid = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 192.0.2.53
    - 127.0.0.1
  cache:
    enabled: true
    bind: 127.0.0.1:53
"#,
    )
    .expect("parse cache state");
    let error = invalid.validate().expect_err("bind is not first server");
    assert!(
        error.message().contains("must be the first entry"),
        "{error}"
    );

    let missing = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  cache:
    enabled: true
    bind: 127.0.0.1:53
"#,
    )
    .expect("parse cache state without server");
    let error = missing.validate().expect_err("server must be defined");
    assert!(
        error.message().contains("config.server is not defined"),
        "{error}"
    );

    let valid = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 127.0.0.1
    - 192.0.2.53
  cache:
    enabled: true
    bind: 127.0.0.1:53
"#,
    )
    .expect("parse valid cache state");
    valid.validate().expect("cache bind is first server");

    let disabled = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  cache:
    enabled: false
"#,
    )
    .expect("parse disabled cache");
    disabled
        .validate()
        .expect("disabled cache does not require resolver server");
}

#[test]
fn dns_cache_group_flags_and_nameserver_ports_are_mapped() {
    let state = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 127.0.0.1
  cache:
    enabled: true
    bind: 127.0.0.1:53
    fallback:
      auto-dns: false
      disable-ipv6: true
      nameservers:
      - 192.0.2.53:5353
    groups:
    - name: corp
      domains:
      - corp.example.org
      nameservers:
      - 192.0.2.54
      disable-ipv6: true
      from-dhcp: true
"#,
    )
    .expect("parse cache flags");
    state.validate().expect("cache flags are valid");
    let cache = state.cache().expect("cache").expect("enabled cache");
    assert!(!cache.fallback_auto_dns);
    assert!(cache.fallback_disable_ipv6);
    let default = cache
        .groups
        .iter()
        .find(|group| group.id == "default")
        .expect("fallback group");
    assert_eq!(default.upstreams[0].port, 5353);
    let corp = cache
        .groups
        .iter()
        .find(|group| group.id == "corp")
        .expect("corp group");
    assert!(corp.disable_ipv6);
    assert!(corp.from_dhcp);
    assert_eq!(corp.upstreams[0].port, 53);
}

#[test]
fn invalid_dns_resolver_server_and_cache_bind_are_rejected() {
    let invalid_server = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - dns.example.org
"#,
    )
    .expect("parse invalid server");
    invalid_server
        .validate()
        .expect_err("resolver server must be an IP address");

    let invalid_bind = NetworkState::from_yaml(
        br#"version: 1
dns-resolver:
  config:
    server:
    - 127.0.0.1
  cache:
    enabled: true
    bind: 127.0.0.1
"#,
    )
    .expect("parse invalid bind");
    let error = invalid_bind
        .validate()
        .expect_err("cache bind requires a port");
    assert!(error.message().contains("invalid DNS cache bind address"));
}
