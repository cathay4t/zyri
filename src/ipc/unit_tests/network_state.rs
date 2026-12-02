// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use zyri::{
    AddressId, InterfaceKind, InterfaceProfile, IpFamily, IpPrefix, LinkId,
    LinkIncarnation, LinkSelector, LinkUdevState, NETWORK_STATE_VERSION,
    NetworkNamespaceId, NetworkState as ZyriNetworkState, ObservationCounts,
    ObservedAddress, ObservedLink, ObservedRoute, ObservedSnapshot, RouteId,
    StaticRoute, StaticRule, UdevState, WifiDesired, WifiProfile, WifiSecurity,
};

use super::{NetworkState, network_state_to_yaml};
use crate::WifiStatus;

#[test]
fn running_state_uses_nipart_schema_names() {
    let namespace = NetworkNamespaceId::new(1, 2);
    let link = LinkId::new(namespace, 7, LinkIncarnation::new(3));
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let snapshot = ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: vec![ObservedLink {
            id: link,
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }],
        addresses: vec![ObservedAddress {
            id: AddressId {
                link,
                address,
                prefix_len: 24,
            },
            link,
            family: IpFamily::Ipv4,
            address,
            prefix_len: 24,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
            preferred_lifetime_seconds: Some(u32::MAX),
            valid_lifetime_seconds: Some(u32::MAX),
        }],
        routes: vec![ObservedRoute {
            id: RouteId {
                network_namespace: namespace,
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: Some(100),
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            source: None,
            output_link: Some(link),
            protocol: "dhcp".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
            lifetime_seconds: None,
        }],
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    };
    let state = NetworkState::from_observed(&snapshot, &WifiStatus::default());
    let yaml = network_state_to_yaml(&state).expect("serialize state");
    assert!(yaml.contains("version: 1\n"), "{yaml}");
    assert!(yaml.contains("type: ethernet\n"), "{yaml}");
    assert!(yaml.contains("state: up\n"), "{yaml}");
    assert!(yaml.contains("link-state: up\n"), "{yaml}");
    assert!(yaml.contains("mac-address: 02:00:00:00:00:01\n"), "{yaml}");
    assert!(yaml.contains("prefix-length: 24\n"), "{yaml}");
    assert!(yaml.contains("next-hop-interface: eth0\n"), "{yaml}");
    assert!(yaml.contains("next-hop-address: 192.0.2.1\n"), "{yaml}");
    assert!(yaml.contains("table-id: 254\n"), "{yaml}");
}

#[test]
fn network_state_round_trips_through_nipart_yaml() {
    let address = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
        .expect("address");
    let destination =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
            .expect("destination");
    let desired = ZyriNetworkState {
        version: NETWORK_STATE_VERSION,
        profiles: vec![InterfaceProfile {
            id: "loopback".to_owned(),
            selector: LinkSelector::Name("lo".to_owned()),
            kind: InterfaceKind::Loopback,
            up: true,
            auto_connect: false,
            mtu: None,
            mac_address: None,
            addresses: vec![address],
            dhcp4: None,
            ipv6: None,
        }],
        wifi: Vec::new(),
        routes: vec![StaticRoute {
            profile: "loopback".to_owned(),
            destination: Some(destination),
            gateway: None,
            preferred_source: None,
            table: 100,
            metric: Some(42),
        }],
        rules: vec![StaticRule {
            profile: None,
            family: IpFamily::Ipv4,
            priority: Some(4242),
            table: 100,
            source: Some(destination),
            destination: None,
            iifname: None,
            oifname: None,
            fwmark: None,
            fwmask: None,
        }],
        resolver: None,
        cache: None,
    };
    let state = NetworkState::from_network_state(&desired);
    let yaml = network_state_to_yaml(&state).expect("serialize desired");
    assert!(yaml.contains("routes:\n  config:\n"), "{yaml}");
    assert!(yaml.contains("route-rules:\n  config:\n"), "{yaml}");
    let parsed: NetworkState =
        crate::from_yaml(yaml.as_bytes()).expect("parse desired YAML");
    let decoded = parsed.to_network_state(None).expect("decode desired");
    assert_eq!(decoded, desired);

    let empty = NetworkState::from_network_state(&ZyriNetworkState::empty());
    let empty_yaml =
        network_state_to_yaml(&empty).expect("serialize empty state");
    assert!(empty_yaml.contains("version: 1\n"), "{empty_yaml}");
    assert!(empty_yaml.contains("interfaces: []\n"), "{empty_yaml}");
}

#[test]
fn wifi_secrets_round_trip_with_auth_type_and_priority_order() {
    let desired = ZyriNetworkState {
        version: NETWORK_STATE_VERSION,
        profiles: vec![InterfaceProfile {
            id: "wlan".to_owned(),
            selector: LinkSelector::Name("wlan0".to_owned()),
            kind: InterfaceKind::Wifi,
            up: true,
            auto_connect: true,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: None,
            ipv6: None,
        }],
        wifi: vec![WifiDesired {
            profile: "wlan".to_owned(),
            enabled: true,
            networks: vec![
                WifiProfile {
                    ssid: "Office".to_owned(),
                    security: WifiSecurity::Wpa3Psk,
                    password: Some("office secret".to_owned()),
                    priority: 20,
                    bssid: None,
                    hidden: false,
                    roaming: true,
                    roaming_threshold_dbm: -70,
                },
                WifiProfile {
                    ssid: "Home".to_owned(),
                    security: WifiSecurity::Wpa2Psk,
                    password: Some("home secret".to_owned()),
                    priority: 10,
                    bssid: Some("02:00:00:00:00:01".to_owned()),
                    hidden: true,
                    roaming: true,
                    roaming_threshold_dbm: -70,
                },
            ],
        }],
        routes: Vec::new(),
        rules: Vec::new(),
        resolver: None,
        cache: None,
    };

    let mut state = NetworkState::from_network_state(&desired);
    let secrets = state.extract_secrets();
    let state_yaml = network_state_to_yaml(&state).expect("public YAML");
    let secret_yaml = network_state_to_yaml(&secrets).expect("secret YAML");
    assert!(!state_yaml.contains("home secret"), "{state_yaml}");
    assert!(!state_yaml.contains("office secret"), "{state_yaml}");
    assert!(secret_yaml.contains("home secret"), "{secret_yaml}");
    assert!(secret_yaml.contains("office secret"), "{secret_yaml}");

    let mut parsed = crate::from_yaml::<NetworkState>(state_yaml.as_bytes())
        .expect("parse public YAML");
    let parsed_secrets =
        crate::from_yaml::<NetworkState>(secret_yaml.as_bytes())
            .expect("parse secret YAML");
    parsed
        .merge_secrets(&parsed_secrets)
        .expect("merge secrets");
    let decoded = parsed.to_network_state(None).expect("decode desired");
    let wifi = &decoded.wifi[0];
    assert_eq!(
        wifi.networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        vec!["Home", "Office"]
    );
    assert_eq!(wifi.networks[0].security, WifiSecurity::Wpa2Psk);
    assert_eq!(wifi.networks[0].password.as_deref(), Some("home secret"));
    assert!(wifi.networks[0].hidden);
    assert_eq!(wifi.networks[0].bssid.as_deref(), Some("02:00:00:00:00:01"));
    assert_eq!(wifi.networks[1].security, WifiSecurity::Wpa3Psk);
    assert_eq!(wifi.networks[1].password.as_deref(), Some("office secret"));
}
