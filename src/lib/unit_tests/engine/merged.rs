// SPDX-License-Identifier: Apache-2.0

use super::MergedNetworkState;
use crate::{
    AddressId, DesiredState, InterfaceKind, InterfaceProfile, IpFamily,
    IpPrefix, LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
    NetworkNamespaceId, ObservationCounts, ObservedLink, ObservedSnapshot,
    UdevState,
};

fn namespace() -> NetworkNamespaceId {
    NetworkNamespaceId::new(1, 2)
}

fn link() -> LinkId {
    LinkId::new(namespace(), 7, LinkIncarnation::new(3))
}

fn address() -> IpPrefix {
    IpPrefix::new("192.0.2.10".parse().expect("address"), 24).expect("prefix")
}

fn desired() -> DesiredState {
    DesiredState {
        version: crate::DESIRED_STATE_VERSION,
        profiles: vec![InterfaceProfile {
            id: "lan".to_owned(),
            selector: LinkSelector::Name("eth0".to_owned()),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: false,
            mtu: None,
            mac_address: None,
            addresses: vec![address()],
            dhcp4: None,
            ipv6: None,
        }],
        wifi: Vec::new(),
        virtual_links: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        resolver: None,
        cache: None,
    }
}

fn snapshot() -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace(),
        links: vec![ObservedLink {
            id: link(),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: false,
            carrier: true,
            running: false,
            oper_state: "DOWN".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn merged_state_plans_and_generates_save_state() {
    let desired = desired();
    let merged = MergedNetworkState::new(desired.clone(), None, snapshot())
        .expect("merge state");
    let plan = merged.plan().expect("plan");
    assert!(!plan.is_empty());
    assert_eq!(merged.gen_state_for_apply(), desired);
    assert_eq!(merged.gen_state_for_save(), desired);

    let expected_address = AddressId {
        link: link(),
        address: address().address,
        prefix_len: address().prefix_len,
    };
    assert!(plan.resources.iter().any(|resource| {
        resource.expectations.iter().any(|expectation| {
            matches!(
                expectation,
                crate::engine::NetworkExpectation::Address { id, present: true }
                    if *id == expected_address
            )
        })
    }));
    let _ = IpFamily::Ipv4;
}

#[test]
fn revert_plans_previous_state() {
    let merged = MergedNetworkState::new(desired(), None, snapshot())
        .expect("merge state");
    let revert = merged.revert().expect("revert plan");
    assert!(revert.is_empty());
}

#[test]
fn merged_state_exposes_stage_views() {
    let desired = desired();
    let merged = MergedNetworkState::new(
        desired.clone(),
        Some(desired.clone()),
        snapshot(),
    )
    .expect("merge state");

    assert!(merged.gen_state_for_apply().is_empty());
    assert!(merged.gen_diff().is_empty());
    assert_eq!(merged.gen_state_for_verify(), desired);
    assert_eq!(merged.gen_state_for_save(), desired);
    assert_eq!(merged.generate_revert(), desired);
}
