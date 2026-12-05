// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use crate::{
    BaseInterface, EthernetInterface, Interface, InterfaceState, IpFamily,
    IpPrefix, LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
    MergedNetworkState, NetworkDnsClient, NetworkDnsResolver,
    NetworkNamespaceId, NetworkRoute, NetworkRouteRule, NetworkRouteRules,
    NetworkRoutes, NetworkState, ObservedLink, ObservedRoute, ObservedRule,
    ObservedSnapshot, RouteId, RuleId, StaticRoute, UdevState,
    engine::NetworkOperation, tests::support::interface,
};

const DESTINATION: &str = "198.51.100.0/24";

fn namespace() -> NetworkNamespaceId {
    NetworkNamespaceId::new(1, 2)
}

fn link_id() -> LinkId {
    LinkId::new(namespace(), 7, LinkIncarnation::new(3))
}

fn snapshot() -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace(),
        links: vec![ObservedLink {
            id: link_id(),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            controller: None,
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
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

fn observed_route(
    destination: &str,
    gateway: Option<&str>,
    metric: Option<u32>,
) -> ObservedRoute {
    let (address, prefix) = destination.split_once('/').expect("prefix");
    let destination = IpPrefix::new(
        address.parse().expect("destination"),
        prefix.parse().expect("prefix length"),
    )
    .expect("prefix");
    ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: Some(destination),
            table: 100,
            priority: metric,
        },
        destination: Some(destination),
        gateway: gateway.map(|value| value.parse().expect("gateway")),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    }
}

fn base_interface(name: &str, profile: &str) -> Interface {
    Interface::Ethernet(EthernetInterface {
        base: BaseInterface {
            name: name.to_owned(),
            kernel_iface_name: name.to_owned(),
            profile_name: Some(profile.to_owned()),
            state: InterfaceState::Up,
            ..BaseInterface::default()
        },
    })
}

fn saved_with_resources() -> NetworkState {
    let mut iface = base_interface("eth0", "lan");
    iface.base_mut().mtu = Some(1400);
    let mut saved = NetworkState::from_interfaces(vec![iface]);
    let (destination, prefix) = DESTINATION.split_once('/').expect("prefix");
    saved
        .set_configured_routes(vec![StaticRoute {
            profile: "lan".to_owned(),
            destination: Some(
                IpPrefix::new(
                    destination.parse().expect("destination"),
                    prefix.parse().expect("prefix length"),
                )
                .expect("prefix"),
            ),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            preferred_source: None,
            table: 100,
            metric: Some(42),
        }])
        .expect("routes");
    saved.set_configured_rules(vec![crate::StaticRule {
        family: IpFamily::Ipv4,
        priority: Some(200),
        table: 100,
        source: Some(
            IpPrefix::new("192.0.2.10".parse().expect("source"), 32)
                .expect("prefix"),
        ),
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: None,
        fwmask: None,
    }]);
    saved.dns_resolver = Some(NetworkDnsResolver {
        running: None,
        config: Some(NetworkDnsClient {
            server: Some(vec!["192.0.2.53".to_owned()]),
            search: Some(vec!["example.test".to_owned()]),
            options: Some(vec!["ndots:2".to_owned()]),
        }),
        cache: None,
    });
    saved
}

#[test]
fn partial_interface_apply_preserves_unrelated_resources() {
    let saved = saved_with_resources();
    let mut desired =
        NetworkState::from_interfaces(vec![base_interface("eth0", "lan")]);
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");

    let apply = merged.gen_state_for_apply();
    assert!(apply.routes.config.is_none());
    assert!(apply.route_rules.is_none());
    assert!(apply.dns_resolver.is_none());

    let durable = merged.gen_state_for_save();
    assert_eq!(
        durable.profile("lan").expect("lan").mtu().unwrap(),
        Some(1500)
    );
    assert_eq!(durable.configured_routes().expect("routes").len(), 1);
    assert_eq!(durable.configured_rules().expect("rules").len(), 1);
    assert_eq!(
        durable.resolver().expect("resolver").servers,
        vec!["192.0.2.53".parse::<IpAddr>().expect("server")]
    );
    let plan = merged.plan().expect("plan");
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::RemoveRoute(_)
                    | NetworkOperation::RemoveRule(_)
            )
        })
    }));
}

#[test]
fn route_only_partial_apply_uses_saved_interface_and_is_additive() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.routes = NetworkRoutes {
        running: None,
        config: Some(vec![NetworkRoute {
            state: None,
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,
        }]),
    };
    desired.validate().expect("partial route state is valid");

    let mut observed = snapshot();
    observed.routes.push(observed_route(
        DESTINATION,
        Some("198.51.100.1"),
        Some(42),
    ));
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        Some(saved),
        observed,
    )
    .expect("merged");
    let durable = merged.gen_state_for_save();
    assert!(durable.profile("lan").is_some());
    let routes = durable.configured_routes().expect("routes");
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().any(|route| route.destination.is_some_and(
        |destination| destination.to_string() == "203.0.113.0/24"
    )));
    assert!(routes.iter().any(|route| {
        route
            .destination
            .is_some_and(|destination| destination.to_string() == DESTINATION)
    }));

    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRoute(_))
        })
    }));
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::RemoveRoute(_)
                    | NetworkOperation::AddAddress(_)
                    | NetworkOperation::RemoveAddress(_)
                    | NetworkOperation::SetMtu { .. }
                    | NetworkOperation::SetMacAddress { .. }
            )
        })
    }));
}

#[test]
fn empty_route_config_preserves_saved_routes() {
    let saved = saved_with_resources();
    let desired = NetworkState {
        routes: NetworkRoutes {
            running: None,
            config: Some(Vec::new()),
        },
        ..NetworkState::empty()
    };
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    assert!(!merged.routes.is_changed());
    assert_eq!(
        merged
            .gen_state_for_save()
            .configured_routes()
            .expect("routes")
            .len(),
        1
    );
}

#[test]
fn absent_route_removes_only_matching_saved_route() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.routes = NetworkRoutes {
        running: None,
        config: Some(vec![NetworkRoute {
            state: Some(crate::NetworkRouteState::Absent),
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,
        }]),
    };
    let mut observed = snapshot();
    observed.routes.push(observed_route(
        DESTINATION,
        Some("198.51.100.1"),
        Some(42),
    ));
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        Some(saved),
        observed,
    )
    .expect("merged");
    assert!(merged.routes.is_changed());
    assert!(
        merged
            .gen_state_for_save()
            .configured_routes()
            .expect("routes")
            .is_empty()
    );
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn partial_route_reapply_inherits_saved_metric() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.routes = NetworkRoutes {
        running: None,
        config: Some(vec![NetworkRoute {
            state: None,
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: Some("198.51.100.1".to_owned()),
            metric: None,
            table_id: None,
            route_type: None,
            source: None,
        }]),
    };
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    let routes = merged
        .gen_state_for_save()
        .configured_routes()
        .expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].metric, Some(42));
    assert_eq!(routes[0].table, 100);
}

#[test]
fn route_rule_changes_are_additive_and_remove_by_filter() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.route_rules = Some(NetworkRouteRules {
        config: Some(vec![NetworkRouteRule {
            state: None,
            family: Some(crate::NetworkAddressFamily::Ipv4),
            source: Some("203.0.113.10/32".to_owned()),
            destination: None,
            priority: Some(300),
            table_id: Some(200),
            fwmark: None,
            fwmask: None,
            action: None,
            iif: None,
            suppress_prefix_length: None,
        }]),
    });
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    assert_eq!(
        merged
            .gen_state_for_save()
            .configured_rules()
            .expect("rules")
            .len(),
        2
    );

    let mut remove = NetworkState::empty();
    remove.route_rules = Some(NetworkRouteRules {
        config: Some(vec![NetworkRouteRule {
            state: Some(crate::NetworkRouteState::Absent),
            family: Some(crate::NetworkAddressFamily::Ipv4),
            source: Some("192.0.2.10/32".to_owned()),
            destination: None,
            priority: None,
            table_id: Some(100),
            fwmark: None,
            fwmask: None,
            action: None,
            iif: None,
            suppress_prefix_length: None,
        }]),
    });
    let merged = MergedNetworkState::new(
        remove,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved_with_resources()),
        snapshot(),
    )
    .expect("merged");
    assert!(
        merged
            .gen_state_for_save()
            .configured_rules()
            .expect("rules")
            .is_empty()
    );
}

#[test]
fn dns_fields_merge_partially_and_empty_object_disables_ownership() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.dns_resolver = Some(NetworkDnsResolver {
        running: None,
        config: Some(NetworkDnsClient {
            server: None,
            search: Some(vec!["new.example".to_owned()]),
            options: None,
        }),
        cache: None,
    });
    let desired_for_repeat = desired.clone();
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved.clone()),
        snapshot(),
    )
    .expect("merged");
    let durable = merged.gen_state_for_save();
    let resolver = durable.resolver().expect("resolver");
    assert_eq!(
        resolver.servers,
        vec!["192.0.2.53".parse::<IpAddr>().expect("server")]
    );
    assert_eq!(resolver.search_domains, vec!["new.example"]);
    assert_eq!(resolver.options, vec!["ndots:2"]);

    let repeated = MergedNetworkState::new(
        desired_for_repeat,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(durable),
        snapshot(),
    )
    .expect("repeated merged");
    assert!(!repeated.dns_resolver.is_changed());
    assert!(!repeated.gen_state_for_apply().dns_resolver.is_some());

    let mut disable = NetworkState::empty();
    disable.dns_resolver = Some(NetworkDnsResolver::default());
    let merged = MergedNetworkState::new(
        disable,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    assert!(merged.gen_state_for_save().dns_resolver.is_none());
}

fn observed_rule(source: &str) -> ObservedRule {
    let (address, prefix) = source.split_once('/').expect("prefix");
    ObservedRule {
        id: RuleId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            priority: Some(200),
            table: 100,
        },
        source: Some(
            IpPrefix::new(
                address.parse().expect("source"),
                prefix.parse().expect("prefix length"),
            )
            .expect("prefix"),
        ),
        destination: None,
        iifname: Some("eth0".to_owned()),
        oifname: None,
        fwmark: None,
        fwmask: None,
        action: "to_table".to_owned(),
        flags: 0,
    }
}

#[test]
fn absent_interface_cleans_up_rules_bound_to_it() {
    let mut saved = saved_with_resources();
    saved
        .route_rules
        .as_mut()
        .and_then(|rules| rules.config.as_mut())
        .expect("saved rules")[0]
        .iif = Some("lan".to_owned());
    let mut absent = base_interface("eth0", "lan");
    absent.base_mut().state = crate::InterfaceState::Absent;
    let desired = NetworkState::from_interfaces(vec![absent]);
    let mut observed = snapshot();
    observed.rules.push(observed_rule("192.0.2.10/32"));
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        Some(saved),
        observed,
    )
    .expect("merged");
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRule(_))
        })
    }));
}

#[test]
fn absent_route_can_remove_a_route_on_a_current_only_profile() {
    let mut desired = NetworkState::empty();
    desired.routes = NetworkRoutes {
        running: None,
        config: Some(vec![NetworkRoute {
            state: Some(crate::NetworkRouteState::Absent),
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("eth0".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,
        }]),
    };
    let mut observed = snapshot();
    observed.routes.push(observed_route(
        DESTINATION,
        Some("198.51.100.1"),
        Some(42),
    ));
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        None,
        observed,
    )
    .expect("merged");
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn positive_route_to_absent_profile_is_rejected() {
    let saved = saved_with_resources();
    let mut absent = base_interface("eth0", "lan");
    absent.base_mut().state = crate::InterfaceState::Absent;
    let mut desired = NetworkState::from_interfaces(vec![absent]);
    desired.routes = NetworkRoutes {
        running: None,
        config: Some(vec![NetworkRoute {
            state: None,
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,
        }]),
    };
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    let error = merged.plan().expect_err("positive route to absent profile");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
}

#[test]
fn absent_interface_cleans_up_its_saved_routes() {
    let saved = saved_with_resources();
    let mut absent = base_interface("eth0", "lan");
    absent.base_mut().state = crate::InterfaceState::Absent;
    let desired = NetworkState::from_interfaces(vec![absent]);
    let mut observed = snapshot();
    observed.routes.push(observed_route(
        DESTINATION,
        Some("198.51.100.1"),
        Some(42),
    ));
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        Some(saved),
        observed,
    )
    .expect("merged");
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn omitted_saved_profiles_are_not_in_auxiliary_phases() {
    let mut saved = saved_with_resources();
    saved.interfaces.push(interface(
        "ghost0",
        LinkSelector::Name("ghost0".to_owned()),
        crate::InterfaceKind::Dummy,
        true,
        false,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let mut desired =
        NetworkState::from_interfaces(vec![base_interface("eth0", "lan")]);
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    let aux = merged.gen_aux_state();
    assert!(aux.profile("ghost0").is_none());
    let previous = merged.gen_aux_previous().expect("aux previous");
    assert!(previous.profile("ghost0").is_none());
}

#[test]
fn omitted_saved_profile_is_not_planned_by_partial_apply() {
    let mut saved = saved_with_resources();
    saved.interfaces.push(interface(
        "missing0",
        LinkSelector::Name("missing0".to_owned()),
        crate::InterfaceKind::Ethernet,
        true,
        false,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let mut desired =
        NetworkState::from_interfaces(vec![base_interface("eth0", "lan")]);
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged");
    merged
        .plan()
        .expect("unrelated saved profile must not be resolved");
}
