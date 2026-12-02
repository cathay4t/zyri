// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::{
    AddressId, IFA_F_DADFAILED, IFA_F_TENTATIVE, IpFamily, IpPrefix, LinkId,
    LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
    ObservedAddress, ObservedLink, UdevState,
};

fn observed_link() -> ObservedLink {
    let namespace = NetworkNamespaceId::new(1, 2);
    ObservedLink {
        id: LinkId::new(namespace, 7, LinkIncarnation::new(42)),
        name: "eth0".to_owned(),
        alternative_names: vec!["lan0".to_owned()],
        kind: Some("ethernet".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some("aa:bb:cc:dd:ee:ff".to_owned()),
        permanent_mac: Some("AA-BB-CC-DD-EE-FF".to_owned()),
        sysfs_path: Some("/sys/devices/pci0/net/eth0".to_owned()),
        admin_up: true,
        carrier: true,
        running: true,
        oper_state: "UP".to_owned(),
        udev: LinkUdevState {
            state: UdevState::Ready,
            identity: Some("net/eth0".to_owned()),
            initialized_usec: Some(10),
        },
        wifi_phy: None,
        address_network_key: None,
        phy_authorized: true,
    }
}

#[test]
fn selectors_match_durable_identities_not_only_names() {
    let link = observed_link();

    assert!(
        LinkSelector::PermanentMac("aa:bb:cc:dd:ee:ff".to_owned())
            .matches(&link)
    );
    assert!(
        LinkSelector::SysfsPath("/sys/devices/pci0/net/eth0/".to_owned())
            .matches(&link)
    );
    assert!(LinkSelector::Name("eth0".to_owned()).matches(&link));
    assert!(LinkSelector::AlternativeName("lan0".to_owned()).matches(&link));
    assert!(!LinkSelector::Name("eth1".to_owned()).matches(&link));
}

#[test]
fn only_ready_udev_state_is_applicable() {
    let mut link = observed_link();
    assert!(link.is_ready());

    link.udev.state = UdevState::Pending;
    assert!(!link.is_ready());
    link.udev.state = UdevState::Unavailable;
    assert!(!link.is_ready());
}

#[test]
fn duplicate_address_flags_control_preference() {
    let address = ObservedAddress {
        id: AddressId {
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(42),
            ),
            address: IpAddr::V6("2001:db8::10".parse().expect("address")),
            prefix_len: 64,
        },
        link: LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(42),
        ),
        family: IpFamily::Ipv6,
        address: IpAddr::V6("2001:db8::10".parse().expect("address")),
        prefix_len: 64,
        scope: "universe".to_owned(),
        flags: IFA_F_TENTATIVE,
        label: None,
        preferred_lifetime_seconds: Some(3600),
        valid_lifetime_seconds: Some(7200),
    };
    assert!(address.is_tentative());
    assert!(!address.is_preferred());

    let failed = ObservedAddress {
        flags: IFA_F_DADFAILED,
        ..address.clone()
    };
    assert!(failed.is_dad_failed());
    assert!(!failed.is_preferred());

    let deprecated = ObservedAddress {
        flags: 0,
        preferred_lifetime_seconds: Some(0),
        ..address
    };
    assert!(!deprecated.is_preferred());
}

#[test]
fn prefix_validation_and_family_are_consistent() {
    let prefix = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24)
        .expect("valid IPv4 prefix");
    assert_eq!(prefix.family(), IpFamily::Ipv4);
    assert_eq!(prefix.to_string(), "192.0.2.1/24");

    IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)
        .expect_err("invalid IPv4 prefix length");
}
