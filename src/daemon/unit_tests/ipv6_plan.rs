// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zyri::{
    Dhcp6Address, Dhcp6Mode, DhcpLease6, Interface, InterfaceKind, IpFamily,
    IpPrefix, Ipv6Config, LinkId, LinkSelector, ManagedRoute,
    ManagedRouteProtocol, NetworkExpectation, NetworkOperation, NetworkState,
    RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRoute, RaRouter,
    RaSearchDomain, RouteEntry, RouterAdvertisementFacts, dhcp6_address_prefix,
};

use super::{
    Ipv6KernelState, dhcp6_kernel_state, plan_ipv6_kernel_state,
    ra_kernel_state, sha256, slaac_address,
};
use crate::test_support::{interface, live_interface, running_state};

fn link_id() -> LinkId {
    LinkId::new(7)
}

fn observed_link() -> Interface {
    live_interface(7, "eth0", InterfaceKind::Ethernet, true)
}

fn profile() -> Interface {
    interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        Some(Ipv6Config {
            ra: true,
            dhcp6: Dhcp6Mode::Stateful,
            request_prefix_delegation: false,
            route_metric: 1024,
        }),
    )
}

fn snapshot() -> NetworkState {
    running_state(vec![observed_link()])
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
    assert!(plan.resources[0].expectations().iter().any(|expectation| {
        matches!(expectation, NetworkExpectation::LinkMtu { mtu: 1400, .. })
    }));
}

#[test]
fn router_state_collapses_routes_with_the_same_destination_and_metric() {
    let destination =
        IpPrefix::new(IpAddr::V6("2001:db8:2::".parse().expect("prefix")), 64)
            .expect("prefix");
    let mut facts = facts();
    facts.routes = vec![
        RaRoute {
            destination,
            gateway: "fe80::1".parse().expect("gateway"),
            preference: RaPreference::Medium,
            expires_at_unix_ms: 100_000,
        },
        RaRoute {
            destination,
            gateway: "fe80::2".parse().expect("gateway"),
            preference: RaPreference::Medium,
            expires_at_unix_ms: 90_000,
        },
    ];

    let state =
        ra_kernel_state(&profile(), &observed_link(), Some(&facts), 0, 10_000);
    let advertised = state
        .routes
        .iter()
        .filter(|route| route.destination.is_some())
        .collect::<Vec<_>>();
    assert_eq!(advertised.len(), 1);
    assert_eq!(
        advertised[0].gateway,
        Some(IpAddr::V6("fe80::1".parse().expect("gateway")))
    );
    assert_eq!(advertised[0].metric, Some(1124));
    let plan =
        plan_ipv6_kernel_state(&profile(), None, Some(&state), &snapshot())
            .expect("plan");
    let route_operations = plan.resources[0]
        .operations
        .iter()
        .filter(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::AddRoute(route)
                    if route.destination.is_some()
            )
        })
        .count();
    assert_eq!(route_operations, 1);

    // Different preferences use different metrics, so both routes can coexist.
    facts.routes[0].preference = RaPreference::High;
    let state =
        ra_kernel_state(&profile(), &observed_link(), Some(&facts), 0, 10_000);
    let advertised = state
        .routes
        .iter()
        .filter(|route| route.destination.is_some())
        .collect::<Vec<_>>();
    assert_eq!(advertised.len(), 2);
    assert_eq!(advertised[0].metric, Some(1024));
    assert_eq!(advertised[1].metric, Some(1124));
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
            .expectations()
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
fn gateway_change_removes_the_old_route_before_adding_the_new_one() {
    let profile = profile();
    let mut previous =
        Ipv6KernelState::empty(profile.profile_id().to_owned(), link_id());
    previous.routes.push(ManagedRoute {
        link: link_id(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv6,
        destination: None,
        gateway: Some(IpAddr::V6("fe80::1".parse().expect("router"))),
        preferred_source: None,
        table: 254,
        metric: Some(1024),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Ra,
        lifetime_seconds: Some(1800),
        multipath: Vec::new(),
    });
    let mut next =
        Ipv6KernelState::empty(profile.profile_id().to_owned(), link_id());
    next.routes.push(ManagedRoute {
        gateway: Some(IpAddr::V6("fe80::2".parse().expect("router"))),
        ..previous.routes[0].clone()
    });
    let mut observed = snapshot();
    let old = &previous.routes[0];
    observed.routes.running = Some(vec![RouteEntry {
        state: None,
        destination: Some("::/0".to_owned()),
        next_hop_interface: Some("eth0".to_owned()),
        next_hop_address: old.gateway.map(|gateway| gateway.to_string()),
        metric: Some(1024),
        table_id: Some(254),
        route_type: None,
        source: None,
        ..Default::default()
    }]);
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
fn lifetime_refresh_replaces_the_route_without_removing_it() {
    let profile = profile();
    let mut previous =
        Ipv6KernelState::empty(profile.profile_id().to_owned(), link_id());
    previous.routes.push(ManagedRoute {
        link: link_id(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv6,
        destination: None,
        gateway: Some(IpAddr::V6("fe80::1".parse().expect("router"))),
        preferred_source: None,
        table: 254,
        metric: Some(1024),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Ra,
        lifetime_seconds: Some(1800),
        multipath: Vec::new(),
    });
    let mut next =
        Ipv6KernelState::empty(profile.profile_id().to_owned(), link_id());
    next.routes.push(ManagedRoute {
        lifetime_seconds: Some(1700),
        ..previous.routes[0].clone()
    });
    let mut observed = snapshot();
    let old = &previous.routes[0];
    observed.routes.running = Some(vec![RouteEntry {
        state: None,
        destination: Some("::/0".to_owned()),
        next_hop_interface: Some("eth0".to_owned()),
        next_hop_address: old.gateway.map(|gateway| gateway.to_string()),
        metric: Some(1024),
        table_id: Some(254),
        route_type: None,
        source: None,
        ..Default::default()
    }]);
    let plan = plan_ipv6_kernel_state(
        &profile,
        Some(&previous),
        Some(&next),
        &observed,
    )
    .expect("lifetime refresh");
    let operations = &plan.resources[0].operations;
    assert!(
        !operations.iter().any(|operation| {
            matches!(&operation.operation, NetworkOperation::RemoveRoute(_))
        }),
        "lifetime refresh must not remove a route that is still present"
    );
    assert!(
        operations.iter().any(|operation| {
            matches!(&operation.operation, NetworkOperation::AddRoute(_))
        }),
        "lifetime refresh must replace the route expiry"
    );
}

#[test]
fn identities_require_enabled_features() {
    let mut profile = profile();
    let link = observed_link();
    profile.base_mut().ipv6.as_mut().expect("IPv6 config").dhcp = Some(false);
    assert!(super::dhcp6_session_identity(&profile, &link).is_err());
    let _ = Ipv4Addr::LOCALHOST;
}
