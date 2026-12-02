// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use zyri_engine::{ManagedRoute, ManagedRule, NetworkOperation};
use zyri_linux::NetworkExecutor;
use zyri_model::{
    AddressId, IpFamily, IpPrefix, LinkId, LinkIncarnation, NetworkNamespaceId,
};

const CHILD_ENV: &str = "ZYRI_M04_NETNS_CHILD";
const TEST_NAME: &str = "static_ipv4_ipv6_links_addresses_routes_and_rules";
const LINK: &str = "m04d0";

#[test]
fn static_ipv4_ipv6_links_addresses_routes_and_rules() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }

    run_ip(&["link", "add", LINK, "type", "dummy"]);
    run_ip(&["link", "set", LINK, "up"]);
    let link = LinkId::new(
        current_namespace(),
        ifindex(LINK),
        LinkIncarnation::new(1),
    );
    link_incarnation_is_not_kernel_visible(link);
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
            .execute(&NetworkOperation::AddAddress(address.clone()), deadline())
            .expect("add address");
    }

    let ipv4_route = ManagedRoute {
        link,
        family: IpFamily::Ipv4,
        destination: Some(
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
                .expect("IPv4 route"),
        ),
        gateway: None,
        preferred_source: None,
        table: 100,
        metric: Some(42),
        protocol: zyri_engine::ManagedRouteProtocol::Static,
        lifetime_seconds: None,
    };
    let ipv6_route = ManagedRoute {
        link,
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
        protocol: zyri_engine::ManagedRouteProtocol::Static,
        lifetime_seconds: None,
    };
    executor
        .execute(&NetworkOperation::AddRoute(ipv4_route.clone()), deadline())
        .expect("add IPv4 route");
    executor
        .execute(&NetworkOperation::AddRoute(ipv6_route.clone()), deadline())
        .expect("add IPv6 route");

    let rule = ManagedRule {
        network_namespace: current_namespace(),
        family: IpFamily::Ipv4,
        priority: Some(4242),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: None,
        fwmask: None,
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
    assert!(command_output("ip", &["-4", "rule", "show"]).contains("4242:"));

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
    assert!(!command_output("ip", &["-4", "rule", "show"]).contains("4242:"));
}

fn link_incarnation_is_not_kernel_visible(link: LinkId) {
    assert_ne!(link.ifindex, 0);
    assert_eq!(link.incarnation, LinkIncarnation::new(1));
}

fn run_in_network_namespace() {
    let executable = env::current_exe().expect("current test executable");
    let mut command = if effective_uid() == 0 {
        let mut command = Command::new("unshare");
        command.env(CHILD_ENV, "1");
        command.args([
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    } else {
        let mut command = Command::new("sudo");
        command.args([
            "-n",
            "env",
            "ZYRI_M04_NETNS_CHILD=1",
            "unshare",
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    };
    let status = command.status().expect("launch network-namespace test");
    assert!(
        status.success(),
        "network-namespace child failed with {status}"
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

fn current_namespace() -> NetworkNamespaceId {
    let metadata =
        fs::metadata("/proc/self/ns/net").expect("network namespace");
    NetworkNamespaceId::new(metadata.dev(), metadata.ino())
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}
