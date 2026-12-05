// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::{
    NetworkExpectation, NetworkOperation, ProfileBootState, classify_profile,
    plan_apply, plan_boot_rules, plan_carrier_activation, plan_dhcp4_lease,
    plan_profile_restore, verify_plan,
};
use crate::{
    Dhcp4Config, Dhcp4Route, DhcpLease4, Interface, InterfaceKind, IpPrefix,
    LinkId, LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
    NetworkState, ObservedAddress, ObservedLink, ObservedRoute, ObservedRule,
    ObservedSnapshot, RouteId, RuleId, StaticRoute, StaticRule, UdevState,
    WifiDesired, WifiPhyObservation, WifiProfile, WifiSecurity,
    tests::support::{interface, state},
};

fn namespace() -> NetworkNamespaceId {
    NetworkNamespaceId::new(1, 2)
}

fn link_id() -> LinkId {
    LinkId::new(namespace(), 7, LinkIncarnation::new(42))
}

fn observed_link(carrier: bool) -> ObservedLink {
    ObservedLink {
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
        carrier,
        running: carrier,
        oper_state: if carrier { "UP" } else { "DOWN" }.to_owned(),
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

fn snapshot(carrier: bool) -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace(),
        links: vec![observed_link(carrier)],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

fn address() -> IpPrefix {
    IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
        .expect("address")
}

fn desired() -> NetworkState {
    state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            Some(1500),
            Some("02:00:00:00:00:01".to_owned()),
            vec![address()],
            None,
            None,
        )],
        vec![StaticRoute {
            profile: "lan".to_owned(),
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: None,
        }],
        Vec::new(),
        Vec::new(),
    )
}

fn clear_l3(state: &mut NetworkState, profile: &str) {
    let interface = state.interfaces.get_mut(profile).expect("profile");
    interface.base_mut().ipv4 = None;
    interface.base_mut().ipv6 = None;
    state.routes.config = None;
}

fn set_selector_name(interface: &mut Interface, name: &str) {
    interface.base_mut().name = name.to_owned();
    interface.base_mut().kernel_iface_name = name.to_owned();
}

#[test]
fn wifi_static_layer3_waits_for_an_authorized_association() {
    let desired = state(
        vec![interface(
            "lan",
            LinkSelector::Name("wlan0".to_owned()),
            InterfaceKind::Wifi,
            true,
            true,
            Some(1500),
            Some("02:00:00:00:00:01".to_owned()),
            vec![address()],
            None,
            None,
        )],
        vec![StaticRoute {
            profile: "lan".to_owned(),
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: None,
        }],
        Vec::new(),
        vec![WifiDesired {
            profile: "lan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa2Psk,
                password: Some("correct horse".to_owned()),
                priority: 0,
                bssid: None,
                hidden: false,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }],
    );
    let mut unassociated = snapshot(false);
    unassociated.links[0].name = "wlan0".to_owned();
    unassociated.links[0].kind = Some("wlan".to_owned());
    unassociated.links[0].wifi_phy = Some(WifiPhyObservation {
        name: "phy0".to_owned(),
        index: Some(0),
        device_path: None,
        mac_address: Some("02:00:00:00:00:01".to_owned()),
    });
    unassociated.links[0].phy_authorized = false;
    let plan = plan_apply(&desired, None, &unassociated).expect("plan");
    assert!(plan.resources.iter().all(|resource| {
        !resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));

    unassociated.links[0].carrier = true;
    unassociated.links[0].running = true;
    unassociated.links[0].oper_state = "UP".to_owned();
    unassociated.links[0].phy_authorized = true;
    unassociated.links[0].address_network_key =
        Some("ssid:486f6d65".to_owned());
    let plan = plan_apply(&desired, None, &unassociated).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddAddress(_))
        })
    }));
}

#[test]
fn boot_classification_distinguishes_absent_and_udev_states() {
    let desired = desired();
    let profile = desired.profile("lan").expect("lan");
    let mut observed = snapshot(true);
    let expected = [
        (UdevState::KernelSeen, ProfileBootState::KernelSeen),
        (UdevState::Pending, ProfileBootState::UdevPending),
        (UdevState::Unavailable, ProfileBootState::UdevUnavailable),
        (UdevState::Ready, ProfileBootState::Ready),
    ];
    for (udev, state) in expected {
        observed.links[0].udev.state = udev;
        assert_eq!(classify_profile(profile, &observed).state, state);
    }
    observed.links.clear();
    assert_eq!(
        classify_profile(profile, &observed).state,
        ProfileBootState::Absent
    );
}

#[test]
fn boot_classification_reports_ambiguous_selector_matches() {
    let desired = desired();
    let mut observed = snapshot(true);
    let mut duplicate = observed.links[0].clone();
    duplicate.id = LinkId::new(namespace(), 8, LinkIncarnation::new(43));
    observed.links.push(duplicate);
    assert_eq!(
        classify_profile(desired.profile("lan").expect("lan"), &observed).state,
        ProfileBootState::Ambiguous
    );
}

#[test]
fn ready_profile_restore_does_not_require_missing_profiles() {
    let mut desired = desired();
    desired.interfaces.push(interface(
        "missing",
        LinkSelector::Name("missing0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let plan = plan_profile_restore(&desired, &snapshot(true), "lan")
        .expect("ready profile plan");
    assert!(!plan.is_empty());
}

#[test]
fn unchanged_state_is_a_no_op() {
    let desired = desired();
    let id = AddressId {
        link: link_id(),
        address: address().address,
        prefix_len: 24,
    };
    let mut observed = snapshot(true);
    observed.addresses.push(ObservedAddress {
        id: id.clone(),
        link: link_id(),
        family: IpFamily::Ipv4,
        address: id.address,
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });

    let plan = plan_apply(&desired, Some(&desired), &observed)
        .expect("plan unchanged state");
    assert!(plan.is_empty());
}

#[test]
fn carrier_down_defers_l3_but_plans_link_up() {
    let mut observed = snapshot(false);
    observed.links[0].admin_up = false;
    let plan = plan_apply(&desired(), None, &observed).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::SetAdminState { .. }
            )
        })
    }));
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn carrier_down_still_cleans_up_l3_resources_removed_from_network_state() {
    let previous = desired();
    let mut desired = previous.clone();
    clear_l3(&mut desired, "lan");
    let id = AddressId {
        link: link_id(),
        address: address().address,
        prefix_len: 24,
    };
    let mut observed = snapshot(false);
    observed.addresses.push(ObservedAddress {
        id: id.clone(),
        link: link_id(),
        family: IpFamily::Ipv4,
        address: id.address,
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });

    let plan = plan_apply(&desired, Some(&previous), &observed)
        .expect("deferred cleanup plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveAddress(_))
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn carrier_activation_plans_only_layer3() {
    let plan =
        plan_carrier_activation(&desired(), None, &snapshot(true), link_id())
            .expect("plan carrier activation")
            .expect("matching carrier profile");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn carrier_activation_reports_no_match_after_a_transient_event() {
    assert!(
        plan_carrier_activation(&desired(), None, &snapshot(false), link_id(),)
            .expect("plan")
            .is_none()
    );
}

#[test]
fn route_rules_are_global_and_not_carrier_gated() {
    let mut desired = desired();
    let mut rules = desired.configured_rules().expect("rules");
    rules.push(StaticRule {
        family: IpFamily::Ipv4,
        priority: Some(4242),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: Some("eth0".to_owned()),
        fwmark: None,
        fwmask: None,
    });
    desired.set_configured_rules(rules);
    let deferred = plan_apply(&desired, None, &snapshot(false))
        .expect("carrier-down plan");
    assert!(deferred.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRule(_))
        })
    }));
    let boot_rules = plan_boot_rules(
        &desired,
        &snapshot(false),
        &std::collections::BTreeSet::new(),
    )
    .expect("boot rules");
    assert!(boot_rules.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRule(_))
        })
    }));
}

#[test]
fn inverse_plan_removes_new_resources_in_reverse_order() {
    let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
    let inverse = plan.inverse();
    assert!(matches!(
        inverse.first(),
        Some(NetworkOperation::RemoveRoute(_))
    ));
    assert!(inverse.iter().any(|operation| matches!(
        operation,
        NetworkOperation::RemoveAddress(_)
    )));
}

#[test]
fn verification_rejects_missing_expected_resources() {
    let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
    let error = verify_plan(&plan, &snapshot(true))
        .expect_err("empty observed state cannot verify");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn removed_profile_plans_managed_address_and_route_cleanup() {
    let previous = desired();
    let id = AddressId {
        link: link_id(),
        address: address().address,
        prefix_len: 24,
    };
    let mut observed = snapshot(true);
    observed.addresses.push(ObservedAddress {
        id: id.clone(),
        link: link_id(),
        family: IpFamily::Ipv4,
        address: id.address,
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });

    let plan = plan_apply(&NetworkState::empty(), Some(&previous), &observed)
        .expect("cleanup plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveAddress(_))
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn unresolved_pending_and_duplicate_links_fail_before_mutation() {
    let missing =
        plan_apply(&missing_selector("missing0"), None, &snapshot(true))
            .expect_err("missing link");
    assert_eq!(missing.code(), crate::ErrorCode::DependencyUnavailable);

    let mut pending = snapshot(true);
    pending.links[0].udev.state = UdevState::Pending;
    let error =
        plan_apply(&desired(), None, &pending).expect_err("pending link");
    assert_eq!(error.code(), crate::ErrorCode::DependencyUnavailable);

    let mut duplicate = desired();
    duplicate.interfaces.push(interface(
        "duplicate",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let error = plan_apply(&duplicate, None, &snapshot(true))
        .expect_err("duplicate link ownership");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn boot_route_satisfies_desired_static_route_and_verifies() {
    let desired = desired();
    let id = AddressId {
        link: link_id(),
        address: address().address,
        prefix_len: 24,
    };
    let mut observed = snapshot(true);
    observed.addresses.push(ObservedAddress {
        id,
        link: link_id(),
        family: IpFamily::Ipv4,
        address: address().address,
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id()),
        protocol: "boot".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });

    let plan = plan_apply(&desired, None, &observed).expect("plan");
    assert!(
        plan.resources
            .iter()
            .all(|resource| resource.operations.is_empty())
    );
    assert!(plan.resources.iter().any(|resource| {
        resource.expectations.iter().any(|expectation| {
            matches!(
                expectation,
                NetworkExpectation::Route { present: true, .. }
            )
        })
    }));
    verify_plan(&plan, &observed).expect("running boot route must verify");
}

#[test]
fn conflicting_preexisting_route_fails_before_replacement() {
    let mut observed = snapshot(true);
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });
    let error = plan_apply(&desired(), None, &observed)
        .expect_err("conflicting route must fail");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn selector_change_cleans_the_previous_link_before_using_the_new_one() {
    let previous = desired();
    let mut desired = previous.clone();
    set_selector_name(desired.interfaces.get_mut("lan").expect("lan"), "eth1");
    let id = AddressId {
        link: link_id(),
        address: address().address,
        prefix_len: 24,
    };
    let mut observed = snapshot(true);
    observed.addresses.push(ObservedAddress {
        id: id.clone(),
        link: link_id(),
        family: IpFamily::Ipv4,
        address: id.address,
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: None,
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });
    let mut replacement = observed.links[0].clone();
    replacement.id = LinkId::new(namespace(), 8, LinkIncarnation::new(43));
    replacement.name = "eth1".to_owned();
    observed.links.push(replacement);

    let plan = plan_apply(&desired, Some(&previous), &observed).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::RemoveAddress(removed)
                    if removed.link == link_id()
            )
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::AddAddress(added)
                    if added.link.ifindex == 8
            )
        })
    }));
}

fn dhcp_profile() -> Interface {
    interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        Some(Dhcp4Config::default()),
        None,
    )
}

fn dhcp_lease(address: [u8; 4], gateway: [u8; 4]) -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: link_id(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 7,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::from(address)), 24)
            .expect("lease address"),
        server: Ipv4Addr::from(gateway),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::from(gateway)),
        }],
        dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
        search_domains: vec!["example.test".to_owned()],
        mtu: Some(1400),
        original_mtu: Some(1500),
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 3_600_000,
    }
}

fn dhcp_observed(
    lease: &DhcpLease4,
    include_address: bool,
    include_route: bool,
) -> ObservedSnapshot {
    let mut observed = snapshot(true);
    if include_address {
        observed.addresses.push(ObservedAddress {
            id: AddressId {
                link: lease.link,
                address: lease.address.address,
                prefix_len: lease.address.prefix_len,
            },
            link: lease.link,
            family: IpFamily::Ipv4,
            address: lease.address.address,
            prefix_len: lease.address.prefix_len,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
            preferred_lifetime_seconds: None,
            valid_lifetime_seconds: None,
        });
    }
    if include_route && let Some(route) = lease.routes.first() {
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: route.destination,
                table: 254,
                priority: Some(lease.route_metric),
            },
            destination: route.destination,
            gateway: route.gateway.map(IpAddr::V4),
            source: None,
            output_link: Some(lease.link),
            protocol: "dhcp".to_owned(),
            scope: if route.destination.is_some() {
                "link".to_owned()
            } else {
                "universe".to_owned()
            },
            kind: "unicast".to_owned(),
            flags: 0,
            lifetime_seconds: None,
        });
    }
    observed
}

#[test]
fn dhcp_acquire_plans_address_default_route_and_mtu() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let plan = plan_dhcp4_lease(&profile, None, Some(&lease), &snapshot(true))
        .expect("acquire plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|operation| &operation.operation)
        .collect::<Vec<_>>();
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddAddress(id) if id.address == lease.address.address
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddRoute(route) if route.destination.is_none()
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::SetMtu { mtu: 1400, .. }
    )));
}

#[test]
fn explicit_profile_mtu_overrides_the_dhcp_mtu_option() {
    let mut profile = dhcp_profile();
    profile.base_mut().mtu = Some(1300);
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let plan = plan_dhcp4_lease(&profile, None, Some(&lease), &snapshot(true))
        .expect("DHCP plan with explicit MTU");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            !matches!(operation.operation, NetworkOperation::SetMtu { .. })
        })
    }));
}

#[test]
fn dhcp_route_does_not_replace_a_static_route_with_the_same_key() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut observed = snapshot(true);
    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: Some(lease.route_metric),
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        source: None,
        output_link: Some(link_id()),
        protocol: "static".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });
    let error = plan_dhcp4_lease(&profile, None, Some(&lease), &observed)
        .expect_err("static route ownership conflict");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn dhcp_renewal_repairs_a_route_removed_before_the_address() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let observed = dhcp_observed(&lease, true, false);
    let plan =
        plan_dhcp4_lease(&profile, Some(&lease), Some(&lease), &observed)
            .expect("renewal repair");
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::AddRoute(_))
    }));
    assert!(!plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::AddAddress(_))
    }));
}

#[test]
fn dhcp_expiry_withdraws_address_route_and_managed_mtu() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut observed = dhcp_observed(&lease, true, true);
    observed.links[0].mtu = Some(1400);
    let plan = plan_dhcp4_lease(&profile, Some(&lease), None, &observed)
        .expect("expiry plan");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::RemoveAddress(_)
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::RemoveRoute(_)
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::SetMtu { mtu: 1500, .. }
    )));
}

#[test]
fn dhcp_expiry_keeps_an_identical_static_address() {
    let mut profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    profile.base_mut().ipv4 = Some(crate::Ipv4 {
        enabled: Some(true),
        addresses: Some(vec![crate::IpAddrConfig {
            ip: lease.address.address,
            prefix_length: lease.address.prefix_len,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..crate::Ipv4::default()
    });
    let observed = dhcp_observed(&lease, true, true);
    let plan = plan_dhcp4_lease(&profile, Some(&lease), None, &observed)
        .expect("expiry with static address");
    assert!(plan.resources[0].operations.iter().all(|operation| {
        !matches!(operation.operation, NetworkOperation::RemoveAddress(_))
    }));
    assert!(plan.resources[0].expectations.iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::Address { present: true, .. }
        )
    }));
}

#[test]
fn dhcp_replacement_swaps_the_default_route() {
    let profile = dhcp_profile();
    let old = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let new = dhcp_lease([192, 0, 2, 11], [192, 0, 2, 2]);
    let observed = dhcp_observed(&old, true, true);
    let plan = plan_dhcp4_lease(&profile, Some(&old), Some(&new), &observed)
        .expect("replacement plan");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::RemoveRoute(route)
            if route.gateway == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    )));
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::AddRoute(route)
            if route.gateway == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    )));
}

fn missing_selector(name: &str) -> NetworkState {
    let mut state = desired();
    set_selector_name(state.interfaces.get_mut("lan").expect("lan"), name);
    state
}

use crate::{AddressId, IpFamily};

fn _rule_for_type_coverage() -> ObservedRule {
    ObservedRule {
        id: RuleId {
            network_namespace: namespace(),
            family: IpFamily::Ipv4,
            priority: Some(1000),
            table: 100,
        },
        source: None,
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: None,
        fwmask: None,
        action: "to_table".to_owned(),
        flags: 0,
    }
}
