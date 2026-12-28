// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    AddressId, IpFamily, IpPrefix, LinkId, ManagedRoute, ManagedRule,
    NetworkOperation,
};
use zyri_integ_tests::support::{NetworkNamespace, TestRuntime, netns};
use zyri_netconf::{NetworkExecutor, ObserverConfig, ObserverHandle};

const LINK: &str = "m04d0";

#[rstest]
fn static_ipv4_ipv6_links_addresses_routes_and_rules(netns: NetworkNamespace) {
    netns.run("static_ipv4_ipv6_links_addresses_routes_and_rules", || {
        run_ip(&["link", "add", LINK, "type", "dummy"]);
        run_ip(&["link", "set", LINK, "up"]);
        let link = LinkId::new(ifindex(LINK));
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);

        executor
            .execute(&NetworkOperation::SetMtu { link, mtu: 1400 }, deadline())
            .expect("set MTU");
        executor
            .execute(
                &NetworkOperation::SetMacAddress {
                    link,
                    address: "02:00:00:00:04:01".to_owned(),
                },
                deadline(),
            )
            .expect("set MAC");

        let ipv4 = AddressId {
            link,
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            prefix_len: 24,
        };
        let ipv6 = AddressId {
            link,
            address: IpAddr::V6("2001:db8::10".parse().expect("IPv6 address")),
            prefix_len: 64,
        };
        for address in [&ipv4, &ipv6] {
            executor
                .execute(
                    &NetworkOperation::AddAddress(address.clone()),
                    deadline(),
                )
                .expect("add address");
        }

        let ipv4_route = ManagedRoute {
            link,
            link_name: LINK.to_owned(),
            family: IpFamily::Ipv4,
            destination: Some(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
                    .expect("IPv4 route"),
            ),
            gateway: None,
            preferred_source: None,
            table: 100,
            metric: Some(42),
            weight: None,
            route_type: None,
            cwnd: None,
            initcwnd: None,
            initrwnd: None,
            mtu: None,
            quickack: None,
            advmss: None,
            protocol: zyri::ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        };
        let ipv6_route = ManagedRoute {
            link,
            link_name: LINK.to_owned(),
            family: IpFamily::Ipv6,
            destination: Some(
                IpPrefix::new(
                    IpAddr::V6(
                        "2001:db8:2::".parse::<Ipv6Addr>().expect("IPv6 route"),
                    ),
                    64,
                )
                .expect("IPv6 prefix"),
            ),
            gateway: None,
            preferred_source: None,
            table: 100,
            metric: Some(42),
            weight: None,
            route_type: None,
            cwnd: None,
            initcwnd: None,
            initrwnd: None,
            mtu: None,
            quickack: None,
            advmss: None,
            protocol: zyri::ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        };
        executor
            .execute(
                &NetworkOperation::AddRoute(ipv4_route.clone()),
                deadline(),
            )
            .expect("add IPv4 route");
        executor
            .execute(
                &NetworkOperation::AddRoute(ipv6_route.clone()),
                deadline(),
            )
            .expect("add IPv6 route");

        let rule = ManagedRule {
            family: IpFamily::Ipv4,
            priority: Some(4242),
            table: 100,
            source: None,
            destination: None,
            iifname: None,
            oifname: None,
            fwmark: None,
            fwmask: None,
            action: None,
            suppress_prefix_length: None,
        };
        executor
            .execute(&NetworkOperation::AddRule(rule.clone()), deadline())
            .expect("add IPv4 rule");

        assert!(
            command_output("ip", &["link", "show", "dev", LINK])
                .contains("mtu 1400")
        );
        assert!(
            command_output("ip", &["link", "show", "dev", LINK])
                .to_ascii_lowercase()
                .contains("02:00:00:00:04:01")
        );
        assert!(
            command_output("ip", &["-4", "address", "show", "dev", LINK])
                .contains("192.0.2.10/24")
        );
        assert!(
            command_output("ip", &["-6", "address", "show", "dev", LINK])
                .contains("2001:db8::10/64")
        );
        assert!(
            command_output("ip", &["-4", "route", "show", "table", "100"])
                .contains("198.51.100.0/24")
        );
        assert!(
            command_output("ip", &["-6", "route", "show", "table", "100"])
                .contains("2001:db8:2::/64")
        );
        assert!(
            command_output("ip", &["-4", "rule", "show"]).contains("4242:")
        );

        executor
            .execute(&NetworkOperation::RemoveRule(rule), deadline())
            .expect("remove rule");
        executor
            .execute(&NetworkOperation::RemoveRoute(ipv6_route), deadline())
            .expect("remove IPv6 route");
        executor
            .execute(&NetworkOperation::RemoveRoute(ipv4_route), deadline())
            .expect("remove IPv4 route");
        for address in [ipv6, ipv4] {
            executor
                .execute(&NetworkOperation::RemoveAddress(address), deadline())
                .expect("remove address");
        }

        assert!(
            !command_output("ip", &["-4", "address", "show", "dev", LINK])
                .contains("192.0.2.10/24")
        );
        assert!(
            !command_output("ip", &["-6", "address", "show", "dev", LINK])
                .contains("2001:db8::10/64")
        );
        assert!(
            !command_output("ip", &["-4", "rule", "show"]).contains("4242:")
        );
    });
}

#[rstest]
fn route_delete_matches_routes_owned_by_other_kernel_protocols(
    netns: NetworkNamespace,
) {
    netns.run(
        "route_delete_matches_routes_owned_by_other_kernel_protocols",
        || {
            run_ip(&["link", "add", LINK, "type", "dummy"]);
            run_ip(&["link", "set", LINK, "up"]);
            run_ip(&[
                "-6",
                "route",
                "add",
                "2001:db8:99::/64",
                "dev",
                LINK,
                "table",
                "100",
                "proto",
                "ra",
            ]);
            let link = LinkId::new(ifindex(LINK));
            let route = ManagedRoute {
                link,
                link_name: LINK.to_owned(),
                family: IpFamily::Ipv6,
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V6(
                            "2001:db8:99::"
                                .parse::<Ipv6Addr>()
                                .expect("IPv6 route"),
                        ),
                        64,
                    )
                    .expect("IPv6 prefix"),
                ),
                gateway: None,
                preferred_source: None,
                table: 100,
                metric: None,
                weight: None,
                route_type: None,
                cwnd: None,
                initcwnd: None,
                initrwnd: None,
                mtu: None,
                quickack: None,
                advmss: None,
                protocol: zyri::ManagedRouteProtocol::Static,
                lifetime_seconds: None,
                multipath: Vec::new(),
            };
            NetworkExecutor::new()
                .execute(
                    &NetworkOperation::RemoveRoute(route),
                    Instant::now() + Duration::from_secs(3),
                )
                .expect("remove kernel-owned route");
            assert!(
                !command_output("ip", &["-6", "route", "show", "table", "100"])
                    .contains("2001:db8:99::/64")
            );
        },
    );
}

#[rstest]
fn adding_an_existing_static_route_is_idempotent(netns: NetworkNamespace) {
    netns.run("adding_an_existing_static_route_is_idempotent", || {
        run_ip(&["link", "add", LINK, "type", "dummy"]);
        run_ip(&["link", "set", LINK, "up"]);
        let link = LinkId::new(ifindex(LINK));
        let route = ManagedRoute {
            link,
            link_name: LINK.to_owned(),
            family: IpFamily::Ipv4,
            destination: Some(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
                    .expect("IPv4 route"),
            ),
            gateway: None,
            preferred_source: None,
            table: 100,
            metric: Some(42),
            weight: None,
            route_type: None,
            cwnd: None,
            initcwnd: None,
            initrwnd: None,
            mtu: None,
            quickack: None,
            advmss: None,
            protocol: zyri::ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        };
        let executor = NetworkExecutor::new();
        for _ in 0..2 {
            executor
                .execute(
                    &NetworkOperation::AddRoute(route.clone()),
                    Instant::now() + Duration::from_secs(3),
                )
                .expect("idempotent static route add");
        }
    });
}

#[rstest]
fn ipv4_forwarding_round_trips_through_sysctl_and_observer(
    netns: NetworkNamespace,
) {
    netns.run(
        "ipv4_forwarding_round_trips_through_sysctl_and_observer",
        || {
            run_ip(&["link", "add", LINK, "type", "dummy"]);
            run_ip(&["link", "set", LINK, "up"]);
            let link = LinkId::new(ifindex(LINK));
            let executor = NetworkExecutor::new();
            let runtime = TestRuntime::new();
            let observer = runtime
                .run(ObserverHandle::start(ObserverConfig::default()))
                .expect("start observer");

            for forwarding in [true, false] {
                executor
                    .execute(
                        &NetworkOperation::SetIpv4Forwarding {
                            link,
                            link_name: LINK.to_owned(),
                            forwarding,
                        },
                        Instant::now() + Duration::from_secs(3),
                    )
                    .expect("set IPv4 forwarding");
                let expected = if forwarding { "1\n" } else { "0\n" };
                let observed_value = std::fs::read_to_string(format!(
                    "/proc/sys/net/ipv4/conf/{LINK}/forwarding"
                ))
                .expect("read forwarding sysctl");
                assert_eq!(observed_value, expected);
                let state = observer
                    .fresh(Duration::from_secs(3))
                    .expect("fresh state");
                let observed = state
                    .interface_by_name(LINK)
                    .expect("observed forwarding link");
                assert_eq!(
                    observed
                        .base()
                        .ipv4
                        .as_ref()
                        .and_then(|ipv4| ipv4.forwarding),
                    Some(forwarding)
                );
            }
        },
    );
}

fn run_ip(arguments: &[&str]) {
    let status = Command::new("ip")
        .args(arguments)
        .status()
        .unwrap_or_else(|error| panic!("run ip {arguments:?}: {error}"));
    assert_ip_success(status, arguments);
}

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run {program} {arguments:?}: {error}"));
    assert_output_success(output.status, program, arguments);
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn assert_ip_success(status: ExitStatus, arguments: &[&str]) {
    assert!(status.success(), "ip {arguments:?} failed with {status}");
}

fn assert_output_success(
    status: ExitStatus,
    program: &str,
    arguments: &[&str],
) {
    assert!(
        status.success(),
        "{program} {arguments:?} failed with {status}"
    );
}

fn ifindex(name: &str) -> u32 {
    let output = command_output("ip", &["-o", "link", "show", "dev", name]);
    output
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}
