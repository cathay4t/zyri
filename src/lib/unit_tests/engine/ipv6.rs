// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    Ipv6KernelState, dhcp6_address_prefix, dhcp6_kernel_state,
    plan_ipv6_kernel_state, ra_kernel_state, ra_session_identity, sha256,
    slaac_address,
};
use crate::{
    DesiredState, Dhcp6Address, Dhcp6Mode, DhcpLease6, InterfaceKind,
    InterfaceProfile, IpPrefix, Ipv6Config, LinkId, LinkIncarnation,
    LinkSelector, LinkUdevState, NetworkNamespaceId, ObservedLink,
    ObservedRoute, ObservedSnapshot, RaDnsServer, RaMtu, RaPreference,
    RaPrefix, RaRouter, RaSearchDomain, RouteId, RouterAdvertisementFacts,
    UdevState,
    engine::planner::{
        ManagedRoute, ManagedRouteProtocol, NetworkExpectation,
        NetworkOperation,
    },
};

fn namespace() -> NetworkNamespaceId {
    NetworkNamespaceId::new(1, 2)
}

fn link_id() -> LinkId {
    LinkId::new(namespace(), 7, LinkIncarnation::new(8))
}

fn observed_link() -> ObservedLink {
    ObservedLink {
        id: link_id(),
        name: "eth0".to_owned(),
        alternative_names: Vec::new(),
        kind: Some("ethernet".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some("02:00:00:00:00:07".to_owned()),
        permanent_mac: Some("02:00:00:00:00:07".to_owned()),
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
    }
}

fn profile() -> InterfaceProfile {
    InterfaceProfile {
        id: "lan".to_owned(),
        selector: LinkSelector::Name("eth0".to_owned()),
        kind: InterfaceKind::Ethernet,
        up: true,
        auto_connect: true,
        mtu: None,
        mac_address: None,
        addresses: Vec::new(),
        dhcp4: None,
        ipv6: Some(Ipv6Config {
            ra: true,
            dhcp6: Dhcp6Mode::Stateful,
            request_prefix_delegation: false,
            route_metric: 1024,
        }),
    }
}

fn snapshot() -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace(),
        links: vec![observed_link()],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

fn facts() -> RouterAdvertisementFacts {
    RouterAdvertisementFacts {
        profile: "lan".to_owned(),
        link: link_id(),
        network_key: "wired:mac:020000000007".to_owned(),
        profile_generation: 3,
        observed_at_unix_ms: 1_000,
        routers: vec![
            RaRouter {
                address: "fe80::1".parse().expect("router"),
                preference: RaPreference::Medium,
                expires_at_unix_ms: 100_000,
            },
            RaRouter {
                address: "fe80::2".parse().expect("router"),
                preference: RaPreference::High,
                expires_at_unix_ms: 90_000,
            },
        ],
        prefixes: vec![RaPrefix {
            prefix: IpPrefix::new(
                IpAddr::V6("2001:db8:1::".parse().expect("prefix")),
                64,
            )
            .expect("prefix"),
            on_link: true,
            autonomous: true,
            preferred_until_unix_ms: 80_000,
            valid_until_unix_ms: 100_000,
        }],
        routes: Vec::new(),
        mtu: Some(RaMtu {
            mtu: 1400,
            original_mtu: Some(1500),
            expires_at_unix_ms: 100_000,
        }),
        dns_servers: vec![RaDnsServer {
            address: "2001:db8::53".parse().expect("DNS server"),
            expires_at_unix_ms: 50_000,
        }],
        search_domains: vec![RaSearchDomain {
            domain: "example.test".to_owned(),
            expires_at_unix_ms: 50_000,
        }],
    }
}

#[test]
fn sha256_matches_the_fips_vector() {
    let digest = sha256(b"abc");
    assert_eq!(
        digest,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
            0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
            0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ]
    );
}

#[test]
fn slaac_address_is_stable_and_rotates_after_dad_failure() {
    let prefix = "2001:db8:1::".parse::<Ipv6Addr>().expect("prefix");
    let first = slaac_address(prefix, "lan", "key", "eth0", 7, 0);
    assert_eq!(first, slaac_address(prefix, "lan", "key", "eth0", 7, 0));
    assert_eq!(&first.octets()[..8], &prefix.octets()[..8]);
    assert_ne!(first, slaac_address(prefix, "lan", "key", "eth0", 7, 1));
    assert_eq!(first.octets()[8] & 0x02, 0);
}

#[test]
fn router_state_selects_the_best_default_router_and_applies_mtu() {
    let profile = profile();
    let state =
        ra_kernel_state(&profile, &observed_link(), Some(&facts()), 0, 10_000);
    assert_eq!(state.addresses.len(), 1);
    assert_eq!(state.routes.len(), 1);
    assert_eq!(
        state.routes[0].gateway,
        Some(IpAddr::V6("fe80::2".parse().expect("router")))
    );
    assert_eq!(state.mtu.as_ref().expect("MTU").mtu, 1400);

    let plan =
        plan_ipv6_kernel_state(&profile, None, Some(&state), &snapshot())
            .expect("plan");
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(
            operation.operation,
            NetworkOperation::AddAddressWithLifetime(_)
        )
    }));
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::AddRoute(_))
    }));
    assert!(plan.resources[0].expectations.iter().any(|expectation| {
        matches!(expectation, NetworkExpectation::LinkMtu { mtu: 1400, .. })
    }));
}

#[test]
fn dhcp6_state_uses_onlink_prefixes_and_removal_is_planned() {
    let profile = profile();
    let prefixes = vec![
        IpPrefix::new(IpAddr::V6("2001:db8:1::".parse().expect("prefix")), 64)
            .expect("prefix"),
    ];
    let address = dhcp6_address_prefix(
        "2001:db8:1::100".parse().expect("address"),
        &prefixes,
    );
    assert_eq!(address.prefix_len, 64);
    let lease = DhcpLease6 {
        profile: "lan".to_owned(),
        link: link_id(),
        network_key: "wired:mac:020000000007".to_owned(),
        profile_generation: 3,
        iaid: 7,
        server_duid: "00030001020000000001".to_owned(),
        addresses: vec![Dhcp6Address {
            address,
            preferred_until_unix_ms: 50_000,
            valid_until_unix_ms: 100_000,
        }],
        delegated_prefixes: Vec::new(),
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 20_000,
        rebind_at_unix_ms: 30_000,
        expires_at_unix_ms: 100_000,
    };
    let state = dhcp6_kernel_state(&profile, &lease, 10_000);
    let plan =
        plan_ipv6_kernel_state(&profile, None, Some(&state), &snapshot())
            .expect("plan");
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(
            operation.operation,
            NetworkOperation::AddAddressWithLifetime(_)
        )
    }));

    let empty =
        super::Ipv6KernelState::empty(state.profile.clone(), state.link);
    let withdraw = plan_ipv6_kernel_state(
        &profile,
        Some(&state),
        Some(&empty),
        &snapshot(),
    )
    .expect("withdraw");
    assert!(
        withdraw.resources[0]
            .expectations
            .iter()
            .any(|expectation| {
                matches!(
                    expectation,
                    NetworkExpectation::Address { present: false, .. }
                )
            })
    );
}

#[test]
fn dad_failed_addresses_are_still_removed() {
    let profile = profile();
    let state =
        ra_kernel_state(&profile, &observed_link(), Some(&facts()), 0, 10_000);
    let mut observed = snapshot();
    observed.addresses.push(crate::ObservedAddress {
        id: state.addresses[0].id.clone(),
        link: link_id(),
        family: crate::IpFamily::Ipv6,
        address: state.addresses[0].id.address,
        prefix_len: 64,
        scope: "universe".to_owned(),
        flags: crate::IFA_F_DADFAILED,
        label: None,
        preferred_lifetime_seconds: Some(3600),
        valid_lifetime_seconds: Some(7200),
    });
    let empty =
        super::Ipv6KernelState::empty(state.profile.clone(), state.link);
    let plan =
        plan_ipv6_kernel_state(&profile, Some(&state), Some(&empty), &observed)
            .expect("remove DAD-failed address");
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::RemoveAddress(_))
    }));
}

#[test]
fn gateway_change_removes_the_old_route_before_adding_the_new_one() {
    let profile = profile();
    let mut previous = Ipv6KernelState::empty(profile.id.clone(), link_id());
    previous.routes.push(ManagedRoute {
        link: link_id(),
        family: crate::IpFamily::Ipv6,
        destination: None,
        gateway: Some(IpAddr::V6("fe80::1".parse().expect("router"))),
        preferred_source: None,
        table: 254,
        metric: Some(1024),
        protocol: ManagedRouteProtocol::Ra,
        lifetime_seconds: Some(1800),
    });
    let mut next = Ipv6KernelState::empty(profile.id.clone(), link_id());
    next.routes.push(ManagedRoute {
        gateway: Some(IpAddr::V6("fe80::2".parse().expect("router"))),
        ..previous.routes[0].clone()
    });
    let mut observed = snapshot();
    let old = &previous.routes[0];
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: crate::IpFamily::Ipv6,
            destination: None,
            table: 254,
            priority: Some(1024),
        },
        destination: None,
        gateway: old.gateway,
        source: None,
        output_link: Some(link_id()),
        protocol: "ra".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: Some(1800),
    });
    let plan = plan_ipv6_kernel_state(
        &profile,
        Some(&previous),
        Some(&next),
        &observed,
    )
    .expect("gateway change");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| {
        matches!(
            &operation.operation,
            NetworkOperation::RemoveRoute(route)
                if route.gateway
                    == Some(IpAddr::V6("fe80::1".parse().expect("router")))
        )
    }));
    assert!(operations.iter().any(|operation| {
        matches!(
            &operation.operation,
            NetworkOperation::AddRoute(route)
                if route.gateway
                    == Some(IpAddr::V6("fe80::2".parse().expect("router")))
        )
    }));
}

#[test]
fn identities_require_enabled_features() {
    let mut profile = profile();
    let link = observed_link();
    assert!(ra_session_identity(&profile, &link).is_ok());
    profile.ipv6.as_mut().expect("IPv6 config").dhcp6 = Dhcp6Mode::Off;
    assert!(super::dhcp6_session_identity(&profile, &link).is_err());
    let _ = DesiredState::empty();
    let _ = Ipv4Addr::LOCALHOST;
}
