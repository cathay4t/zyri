// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use crate::{
    BaseInterface, DnsResolver, DnsResolverClient, EthernetInterface,
    Interface, InterfaceKind, InterfaceState, IpFamily, IpPrefix, LinkSelector,
    MergedNetworkState, NetworkOperation, NetworkState, RouteEntry,
    RouteRuleEntry, RouteRules, Routes, StaticRoute, WifiConfig, WifiState,
    tests::support::{interface, live_interface, running_state},
};

const DESTINATION: &str = "198.51.100.0/24";

fn snapshot() -> NetworkState {
    running_state(vec![live_interface(
        7,
        "eth0",
        InterfaceKind::Ethernet,
        true,
    )])
}

fn observed_route(
    destination: &str,
    gateway: Option<&str>,
    metric: Option<u32>,
) -> RouteEntry {
    RouteEntry {
        state: None,
        destination: Some(destination.to_owned()),
        next_hop_interface: Some("eth0".to_owned()),
        next_hop_address: gateway.map(str::to_owned),
        metric: metric.map(i64::from),
        table_id: Some(100),
        route_type: None,
        source: None,
        ..Default::default()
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
            profile: Some("lan".to_owned()),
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

            ..Default::default()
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
        action: None,
        suppress_prefix_length: None,
    }]);
    saved.dns_resolver = Some(DnsResolver {
        running: None,
        config: Some(DnsResolverClient {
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
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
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
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: None,
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    desired.validate().expect("partial route state is valid");

    let mut observed = snapshot();
    observed
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(observed_route(DESTINATION, Some("198.51.100.1"), Some(42)));
    let merged =
        MergedNetworkState::new(desired, observed.clone(), Some(saved))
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
        routes: Routes {
            running: None,
            config: Some(Vec::new()),
        },
        ..NetworkState::empty()
    };
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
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
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: Some(crate::RouteState::Absent),
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    let mut observed = snapshot();
    observed
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(observed_route(DESTINATION, Some("198.51.100.1"), Some(42)));
    let merged =
        MergedNetworkState::new(desired, observed.clone(), Some(saved))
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
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: None,
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: Some("198.51.100.1".to_owned()),
            metric: None,
            table_id: None,
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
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
    desired.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![RouteRuleEntry {
            state: None,
            family: Some(crate::AddressFamily::Ipv4),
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
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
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
    remove.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![RouteRuleEntry {
            state: Some(crate::RouteRuleState::Absent),
            family: Some(crate::AddressFamily::Ipv4),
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
        snapshot(),
        Some(saved_with_resources()),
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

fn rule_entry(
    state: Option<crate::RouteRuleState>,
    source: Option<&str>,
    priority: Option<i64>,
    table: Option<u32>,
) -> RouteRuleEntry {
    RouteRuleEntry {
        state,
        family: Some(crate::AddressFamily::Ipv4),
        source: source.map(str::to_owned),
        destination: None,
        priority,
        table_id: table,
        fwmark: None,
        fwmask: None,
        action: None,
        iif: None,
        suppress_prefix_length: None,
    }
}

#[test]
fn default_firewall_mask_is_equivalent_to_no_mask() {
    let mut desired = NetworkState::empty();
    desired.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![RouteRuleEntry {
            state: None,
            family: Some(crate::AddressFamily::Ipv4),
            source: None,
            destination: None,
            priority: Some(102),
            table_id: Some(100),
            fwmark: Some(32),
            fwmask: None,
            action: None,
            iif: None,
            suppress_prefix_length: None,
        }]),
    });
    let mut observed = snapshot();
    let mut running = observed_rule("192.0.2.10/32");
    running.source = None;
    running.priority = Some(102);
    running.table_id = Some(100);
    running.fwmark = Some(32);
    running.fwmask = Some(u32::MAX);
    running.iif = None;
    observed.route_rules = Some(RouteRules {
        running: Some(vec![running]),
        config: None,
    });
    let mut saved = NetworkState::empty();
    saved.set_configured_rules(vec![crate::StaticRule {
        family: IpFamily::Ipv4,
        priority: Some(102),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: Some(32),
        fwmask: None,
        action: None,
        suppress_prefix_length: None,
    }]);
    let merged = MergedNetworkState::new(desired, observed, Some(saved))
        .expect("merged");
    assert!(
        merged
            .gen_state_for_save()
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .is_some_and(|rules| {
                rules.iter().any(|rule| {
                    rule.priority == Some(102)
                        && rule.fwmark == Some(32)
                        && rule.fwmask.is_none()
                })
            })
    );
    assert!(!merged.route_rules.is_changed());
}

#[test]
fn absent_rule_removes_running_kernel_rule_not_in_saved() {
    let mut desired = NetworkState::empty();
    desired.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![rule_entry(
            Some(crate::RouteRuleState::Absent),
            Some("192.0.2.10/32"),
            None,
            Some(100),
        )]),
    });
    let mut observed = snapshot();
    observed.route_rules = Some(RouteRules {
        running: Some(vec![observed_rule("192.0.2.10/32")]),
        config: None,
    });
    let merged =
        MergedNetworkState::new(desired, observed, None).expect("merged");
    assert!(merged.route_rules.is_changed());
    assert!(
        merged
            .gen_state_for_save()
            .configured_rules()
            .expect("rules")
            .is_empty()
    );
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRule(_))
        })
    }));
}

#[test]
fn ignored_rule_is_unmanaged_without_kernel_removal() {
    let mut desired = NetworkState::empty();
    desired.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![rule_entry(
            Some(crate::RouteRuleState::Ignore),
            Some("192.0.2.10/32"),
            Some(200),
            Some(100),
        )]),
    });
    let mut observed = snapshot();
    observed.route_rules = Some(RouteRules {
        running: Some(vec![observed_rule("192.0.2.10/32")]),
        config: None,
    });
    let merged = MergedNetworkState::new(
        desired,
        observed,
        Some(saved_with_resources()),
    )
    .expect("merged");
    assert!(
        merged
            .gen_state_for_save()
            .configured_rules()
            .expect("rules")
            .is_empty()
    );
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            !matches!(
                operation.operation,
                NetworkOperation::AddRule(_) | NetworkOperation::RemoveRule(_)
            )
        })
    }));
}

#[test]
fn dns_fields_merge_partially_and_empty_object_disables_ownership() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.dns_resolver = Some(DnsResolver {
        running: None,
        config: Some(DnsResolverClient {
            server: None,
            search: Some(vec!["new.example".to_owned()]),
            options: None,
        }),
        cache: None,
    });
    let desired_for_repeat = desired.clone();
    let merged =
        MergedNetworkState::new(desired, snapshot(), Some(saved.clone()))
            .expect("merged");
    let durable = merged.gen_state_for_save();
    let resolver = durable.resolver().expect("resolver");
    assert_eq!(
        resolver.servers,
        vec!["192.0.2.53".parse::<IpAddr>().expect("server")]
    );
    assert_eq!(resolver.search_domains, vec!["new.example"]);
    assert_eq!(resolver.options, vec!["ndots:2"]);

    let repeated =
        MergedNetworkState::new(desired_for_repeat, snapshot(), Some(durable))
            .expect("repeated merged");
    assert!(!repeated.dns_resolver.is_changed());
    assert!(!repeated.gen_state_for_apply().dns_resolver.is_some());

    let mut disable = NetworkState::empty();
    disable.dns_resolver = Some(DnsResolver::default());
    let merged = MergedNetworkState::new(disable, snapshot(), Some(saved))
        .expect("merged");
    assert!(merged.gen_state_for_save().dns_resolver.is_none());
}

#[test]
fn dns_running_only_does_not_disable_saved_ownership() {
    let mut saved = saved_with_resources();
    let resolver = saved.dns_resolver.as_mut().expect("saved resolver");
    resolver.config.as_mut().expect("saved config").server =
        Some(vec!["127.0.0.1".to_owned()]);
    resolver.cache = Some(crate::DnsCacheConfig {
        enabled: true,
        bind: "127.0.0.1:53".to_owned(),
        ..crate::DnsCacheConfig::default()
    });
    let mut desired = NetworkState::empty();
    desired.dns_resolver = Some(DnsResolver {
        running: Some(DnsResolverClient {
            server: Some(vec!["198.51.100.53".to_owned()]),
            search: None,
            options: None,
        }),
        config: None,
        cache: None,
    });
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged");
    let durable = merged.gen_state_for_save();
    let dns = durable.dns_resolver.as_ref().expect("saved DNS remains");
    assert!(dns.config.is_some());
    let cache = dns.cache.as_ref().expect("saved cache remains");
    assert!(cache.enabled);
    assert!(!merged.dns_resolver.is_changed());
}

fn observed_rule(source: &str) -> RouteRuleEntry {
    RouteRuleEntry {
        state: None,
        family: Some(crate::AddressFamily::Ipv4),
        source: Some(source.to_owned()),
        destination: None,
        priority: Some(200),
        table_id: Some(100),
        fwmark: None,
        fwmask: None,
        action: None,
        iif: Some("eth0".to_owned()),
        suppress_prefix_length: None,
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
    observed
        .route_rules
        .get_or_insert_with(RouteRules::default)
        .running
        .get_or_insert_with(Vec::new)
        .push(observed_rule("192.0.2.10/32"));
    let merged =
        MergedNetworkState::new(desired, observed.clone(), Some(saved))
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
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: Some(crate::RouteState::Absent),
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("eth0".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    let mut observed = snapshot();
    observed
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(observed_route(DESTINATION, Some("198.51.100.1"), Some(42)));
    let merged = MergedNetworkState::new(desired, observed.clone(), None)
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
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: None,
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(100),
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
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
    observed
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(observed_route(DESTINATION, Some("198.51.100.1"), Some(42)));
    let merged =
        MergedNetworkState::new(desired, observed.clone(), Some(saved))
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
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged");
    let aux = merged.gen_aux_state();
    assert!(aux.desired.profile("ghost0").is_none());
    let previous = aux.previous.expect("aux previous");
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
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged");
    merged
        .plan()
        .expect("unrelated saved profile must not be resolved");
}

#[test]
fn memory_only_wifi_l3_apply_ignores_saved_routes_for_other_ssids() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
                "name": "Connected",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {"enabled": true, "dhcp": true},
                "wifi": {"ssid": "Connected", "base-iface": "wlan0"}
            },
            {
                "name": "Disconnected",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Disconnected", "base-iface": "wlan0"}
            }
        ],
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "Disconnected",
                "next-hop-address": "192.0.2.1"
            }]
        }
    }))
    .expect("saved Wi-Fi state");
    let mut observed = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    if let Interface::WifiPhy(phy) =
        observed.interfaces.get_mut("wlan0").expect("wlan0")
    {
        phy.wifi = Some(WifiConfig {
            ssid: "Connected".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let mut projected = saved.clone();
    projected.bind_wifi_profiles(Some(&observed));
    projected.project_connected_wifi_profiles(&observed);

    let mut memory_only = NetworkState::empty();
    memory_only.version = projected.version;
    memory_only.interfaces.push(
        projected
            .interfaces
            .wifi_cfg("Connected")
            .expect("connected profile")
            .clone(),
    );
    memory_only
        .interfaces
        .push(projected.profile("wlan0").expect("projected PHY").clone());
    let merged =
        MergedNetworkState::from_observed(memory_only, Some(saved), observed)
            .expect("merged memory-only Wi-Fi state");
    let plan = merged.plan().expect("plan");
    let destinations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => {
                route.destination.map(|prefix| prefix.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !destinations.contains(&DESTINATION.to_owned()),
        "saved route for another SSID leaked into the projected apply: \
         {destinations:?}"
    );
}

#[test]
fn partial_route_reapply_inherits_extended_properties() {
    let mut saved = saved_with_resources();
    {
        let routes = saved.routes.config.as_mut().expect("saved config");
        let route = &mut routes[0];
        route.weight = Some(2);
        route.cwnd = Some(20);
        route.initcwnd = Some(10);
        route.initrwnd = Some(30);
        route.mtu = Some(1400);
        route.quickack = Some(true);
        route.advmss = Some(1360);
    }
    let mut desired = NetworkState::empty();
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            destination: Some(DESTINATION.to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: Some("198.51.100.1".to_owned()),
            ..Default::default()
        }]),
    };
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged");
    let routes = merged
        .gen_state_for_save()
        .configured_routes()
        .expect("routes");
    assert_eq!(routes.len(), 1);
    let route = &routes[0];
    assert_eq!(route.weight, Some(2));
    assert_eq!(route.cwnd, Some(20));
    assert_eq!(route.initcwnd, Some(10));
    assert_eq!(route.initrwnd, Some(30));
    assert_eq!(route.mtu, Some(1400));
    assert_eq!(route.quickack, Some(true));
    assert_eq!(route.advmss, Some(1360));
}

#[test]
fn absent_empty_next_hop_address_matches_routes_without_gateway() {
    let mut saved = saved_with_resources();
    let routes = saved.routes.config.as_mut().expect("saved routes");
    routes.push(RouteEntry {
        destination: Some("203.0.113.0/24".to_owned()),
        next_hop_interface: Some("lan".to_owned()),
        metric: Some(50),
        table_id: Some(100),
        ..Default::default()
    });
    let mut desired = NetworkState::empty();
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: Some(crate::RouteState::Absent),
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: Some(String::new()),
            table_id: Some(100),
            ..Default::default()
        }]),
    };
    let mut observed = snapshot();
    observed
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(RouteEntry {
            destination: Some("203.0.113.0/24".to_owned()),
            next_hop_interface: Some("eth0".to_owned()),
            next_hop_address: Some("0.0.0.0".to_owned()),
            metric: Some(50),
            table_id: Some(100),
            ..Default::default()
        });
    let merged = MergedNetworkState::new(desired, observed, Some(saved))
        .expect("merged");
    let routes = merged
        .gen_state_for_save()
        .configured_routes()
        .expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile.as_deref(), Some("lan"));
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn route_destination_is_sanitized_and_metric_change_replaces_saved_route() {
    let saved = saved_with_resources();
    let mut desired = NetworkState::empty();
    desired.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            destination: Some("198.51.100.1/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: Some("198.51.100.1".to_owned()),
            metric: Some(50),
            table_id: Some(100),
            ..Default::default()
        }]),
    };
    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged");
    let routes = merged
        .gen_state_for_save()
        .configured_routes()
        .expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].metric, Some(50));
    assert_eq!(
        routes[0]
            .destination
            .map(|destination| destination.to_string()),
        Some("198.51.100.0/24".to_owned())
    );
}

#[test]
fn partial_bond_fragment_is_validated_after_merging_saved_state() {
    let saved: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: bond0
  type: bond
  state: up
  bond:
    mode: active-backup
    options:
      miimon: 100
    ports:
    - name: port0
      priority: 5
      queue-id: 1
- name: port0
  type: dummy
  state: up
"#,
    )
    .expect("saved bond");
    let fragment: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: bond0
  type: bond
  state: up
  bond:
    ports:
    - name: port0
      priority: 10
      queue-id: 2
"#,
    )
    .expect("partial bond fragment");
    let merged = MergedNetworkState::new(
        fragment.clone(),
        NetworkState::empty(),
        Some(saved),
    )
    .expect("partial bond merge");
    let durable = merged.gen_state_for_save();
    let Interface::Bond(bond) = durable.profile("bond0").expect("merged bond")
    else {
        panic!("bond0 is not a bond");
    };
    assert_eq!(
        bond.bond.as_ref().and_then(|bond| bond.mode),
        Some(crate::BondMode::ActiveBackup)
    );
    assert!(
        MergedNetworkState::new(fragment, NetworkState::empty(), None).is_err(),
        "new bond without mode must fail validation"
    );
}
