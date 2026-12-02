// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "dns-cache")]

use std::{
    collections::HashMap,
    env,
    net::IpAddr,
    process::{Command, ExitStatus},
    time::Duration,
};

use zyri_netconf::{
    dns::RoutePath,
    linux::{ObserverConfig, ObserverHandle, lookup_route_path},
};

const CHILD_ENV: &str = "ZYRI_M12_ROUTE_CHILD";
const TEST_NAME: &str = "live_dns_route_fingerprint_changes";
const DESTINATION: &str = "192.0.2.53";

#[test]
#[ignore = "requires root and a private network namespace"]
fn live_dns_route_fingerprint_changes() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }
    let _cleanup = Cleanup;
    ip(&["link", "add", "zdns0", "type", "dummy"]);
    ip(&["link", "add", "zdns1", "type", "dummy"]);
    ip(&["link", "set", "zdns0", "up"]);
    ip(&["link", "set", "zdns1", "up"]);
    ip(&["addr", "add", "198.51.100.1/24", "dev", "zdns0"]);
    ip(&["addr", "add", "198.51.100.2/24", "dev", "zdns1"]);
    ip(&["addr", "add", "198.51.100.3/24", "dev", "zdns1"]);
    ip(&[
        "route",
        "add",
        "192.0.2.53/32",
        "dev",
        "zdns0",
        "table",
        "100",
    ]);
    ip(&[
        "route",
        "add",
        "192.0.2.53/32",
        "dev",
        "zdns1",
        "table",
        "101",
    ]);
    ip(&["rule", "add", "priority", "2000", "table", "100"]);

    let observer =
        ObserverHandle::start(ObserverConfig::default()).expect("observer");
    let first = lookup(&observer);
    assert_eq!(first, lookup(&observer), "unchanged path must be stable");
    assert!(matches!(
        first,
        RoutePath::Unicast {
            table: 100,
            ref kind,
            ..
        } if kind == "unicast"
    ));

    // The same rule with a replaced route changes the output interface.
    ip(&[
        "route",
        "replace",
        "192.0.2.53/32",
        "dev",
        "zdns1",
        "table",
        "100",
    ]);
    let replaced = lookup(&observer);
    assert_ne!(first, replaced, "route replacement must change path");

    // A more-specific policy rule selects a different table.
    ip(&["rule", "add", "priority", "1999", "table", "101"]);
    let ruled = lookup(&observer);
    assert!(matches!(ruled, RoutePath::Unicast { table: 101, .. }));
    assert_ne!(replaced, ruled, "policy rule change must change path");

    // An unrelated route does not alter the selected path.
    ip(&[
        "route",
        "add",
        "203.0.113.0/24",
        "dev",
        "zdns0",
        "table",
        "101",
    ]);
    assert_eq!(
        ruled,
        lookup(&observer),
        "unrelated route changed fingerprint"
    );

    // Preferred source changes are part of the fingerprint.
    ip(&[
        "route",
        "replace",
        "192.0.2.53/32",
        "dev",
        "zdns1",
        "table",
        "101",
        "src",
        "198.51.100.3",
    ]);
    let sourced = lookup(&observer);
    assert_ne!(ruled, sourced, "source address change must change path");
    assert!(matches!(
        sourced,
        RoutePath::Unicast {
            source: Some(IpAddr::V4(address)),
            ..
        } if address.to_string() == "198.51.100.3"
    ));

    // Bringing the selected output interface down changes or removes the path.
    ip(&["link", "set", "zdns1", "down"]);
    let down = lookup(&observer);
    assert_ne!(sourced, down, "interface down must change path");
}

struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["rule", "del", "priority", "1999"])
            .status();
        let _ = Command::new("ip")
            .args(["rule", "del", "priority", "2000"])
            .status();
        let _ = Command::new("ip")
            .args(["route", "flush", "table", "100"])
            .status();
        let _ = Command::new("ip")
            .args(["route", "flush", "table", "101"])
            .status();
        let _ = Command::new("ip").args(["link", "del", "zdns0"]).status();
        let _ = Command::new("ip").args(["link", "del", "zdns1"]).status();
    }
}

fn lookup(observer: &ObserverHandle) -> RoutePath {
    let snapshot = observer
        .fresh(Duration::from_secs(3))
        .expect("fresh observation");
    let links = snapshot
        .links
        .iter()
        .map(|link| (link.id.ifindex, link.id))
        .collect::<HashMap<_, _>>();
    lookup_route_path(
        DESTINATION.parse().expect("destination"),
        None,
        None,
        &links,
    )
    .expect("route lookup")
}

fn ip(arguments: &[&str]) {
    let status = Command::new("ip").args(arguments).status().expect("run ip");
    assert!(status.success(), "ip {arguments:?} failed with {status}");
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
            "--ignored",
            "--nocapture",
        ]);
        command
    } else {
        let mut command = Command::new("sudo");
        command.args([
            "-n",
            "env",
            "ZYRI_M12_ROUTE_CHILD=1",
            "unshare",
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--ignored",
            "--nocapture",
        ]);
        command
    };
    let status: ExitStatus =
        command.status().expect("launch network-namespace test");
    assert!(
        status.success(),
        "network-namespace child failed with {status}"
    );
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}
