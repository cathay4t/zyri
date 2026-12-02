// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use zyri_model::{
    AddressId, DESIRED_STATE_VERSION, DesiredState, InterfaceKind,
    InterfaceProfile, IpFamily, IpPrefix, LinkId, LinkIncarnation,
    LinkSelector, LinkUdevState, NetworkNamespaceId, ObservationCounts,
    ObservedAddress, ObservedLink, ObservedRoute, ObservedSnapshot, RouteId,
    StaticRoute, StaticRule, UdevState,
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
fn desired_state_round_trips_through_nipart_yaml() {
    let address = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
        .expect("address");
    let destination =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
            .expect("destination");
    let desired = DesiredState {
        version: DESIRED_STATE_VERSION,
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
    let state = NetworkState::from_desired(&desired);
    let yaml = network_state_to_yaml(&state).expect("serialize desired");
    assert!(yaml.contains("routes:\n  config:\n"), "{yaml}");
    assert!(yaml.contains("route-rules:\n  config:\n"), "{yaml}");
    let parsed: NetworkState =
        crate::from_yaml(yaml.as_bytes()).expect("parse desired YAML");
    let decoded = parsed.to_desired(None).expect("decode desired");
    assert_eq!(decoded, desired);

    let empty = NetworkState::from_desired(&DesiredState::empty());
    let empty_yaml =
        network_state_to_yaml(&empty).expect("serialize empty state");
    assert!(empty_yaml.contains("version: 1\n"), "{empty_yaml}");
    assert!(empty_yaml.contains("interfaces: []\n"), "{empty_yaml}");
}
