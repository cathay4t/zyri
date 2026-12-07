// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap, net::IpAddr, process::Command, time::Duration,
};

use rstest::rstest;
use zyri_integ_tests::support::{NetworkNamespace, TestRuntime, netns};
use zyri_netconf::{
    dns::RoutePath,
    linux::{ObserverConfig, ObserverHandle, lookup_route_path},
};

const DESTINATION: &str = "192.0.2.53";

#[rstest]
fn live_dns_route_fingerprint_changes(netns: NetworkNamespace) {
    netns.run("live_dns_route_fingerprint_changes", || {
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

        let runtime = TestRuntime::new();
        let observer = runtime
            .run(ObserverHandle::start(ObserverConfig::default()))
            .expect("observer");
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

        // Bringing the selected output interface down changes or removes the
        // path.
        ip(&["link", "set", "zdns1", "down"]);
        let down = lookup(&observer);
        assert_ne!(sourced, down, "interface down must change path");
    });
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
        .interfaces
        .iter()
        .map(|interface| (interface.base().ifindex, interface.link_id()))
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
