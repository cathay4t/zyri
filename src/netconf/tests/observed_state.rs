// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    env,
    net::{IpAddr, Ipv4Addr},
    process::{Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{IpPrefix, ObservedSnapshot};
use zyri_netconf::linux::{ObserverConfig, ObserverHandle};

const CHILD_ENV: &str = "ZYRI_M03_NETNS_CHILD";
const TEST_NAME: &str = "network_observer_tracks_cached_and_fresh_state";

#[test]
fn cached_snapshot_contains_current_namespace_state() {
    let observer = ObserverHandle::start(ObserverConfig::default())
        .expect("start observed-state service");
    let snapshot = observer.snapshot().expect("cached snapshot");
    assert_ne!(snapshot.network_namespace.inode, 0);
    assert!(has_link(&snapshot, "lo"));
    assert_snapshot_consistency(&snapshot);

    let fresh = observer
        .fresh(Duration::from_secs(3))
        .expect("fresh snapshot");
    assert!(fresh.generation >= snapshot.generation);
    assert!(fresh.captured_at_unix_ms > 0);
    assert_snapshot_consistency(&fresh);
}

#[test]
fn network_observer_tracks_cached_and_fresh_state() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }

    run_ip(&["link", "add", "dummy0", "type", "dummy"]);
    run_ip(&["link", "set", "dummy0", "up"]);

    let observer = ObserverHandle::start(ObserverConfig::default())
        .expect("start observed-state service");
    let initial = observer.snapshot().expect("initial snapshot");
    assert_ne!(initial.network_namespace.device, 0);
    assert_ne!(initial.network_namespace.inode, 0);
    assert!(has_link(&initial, "lo"));
    assert!(has_link(&initial, "dummy0"));
    assert_snapshot_consistency(&initial);

    run_ip(&["address", "add", "192.0.2.10/24", "dev", "dummy0"]);
    run_ip(&["route", "add", "198.51.100.0/24", "dev", "dummy0"]);
    let changed = observer
        .wait_for_change(initial.generation, Duration::from_secs(3))
        .expect("wait for published generation");
    assert!(changed.generation > initial.generation);
    let cached =
        wait_for_snapshot(&observer, Duration::from_secs(3), |snapshot| {
            has_address(snapshot, "192.0.2.10", 24)
                && snapshot.routes.iter().any(|route| {
                    route.destination.is_some_and(|destination| {
                        destination
                            == IpPrefix::new(
                                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                                24,
                            )
                            .expect("valid prefix")
                    })
                })
        });
    assert!(cached.generation > initial.generation);
    assert_snapshot_consistency(&cached);

    run_ip(&["address", "add", "192.0.2.20/32", "dev", "dummy0"]);
    let fresh = observer
        .fresh(Duration::from_secs(3))
        .expect("fresh snapshot");
    assert!(fresh.generation >= cached.generation);
    assert!(has_address(&fresh, "192.0.2.20", 32));
    assert_snapshot_consistency(&fresh);

    run_ip(&["address", "del", "192.0.2.20/32", "dev", "dummy0"]);
    let after_delete = observer
        .fresh(Duration::from_secs(3))
        .expect("fresh snapshot after address deletion");
    assert!(!has_address(&after_delete, "192.0.2.20", 32));

    let previous = after_delete
        .links
        .iter()
        .find(|link| link.name == "dummy0")
        .expect("dummy0 before replacement")
        .id;
    run_ip(&["link", "delete", "dummy0"]);
    wait_for_snapshot(&observer, Duration::from_secs(3), |snapshot| {
        !has_link(snapshot, "dummy0")
    });
    run_ip(&["link", "add", "dummy0", "type", "dummy"]);
    let recreated =
        wait_for_snapshot(&observer, Duration::from_secs(3), |snapshot| {
            has_link(snapshot, "dummy0")
        });
    let replacement = recreated
        .links
        .iter()
        .find(|link| link.name == "dummy0")
        .expect("replacement dummy0")
        .id;
    assert_ne!(previous.incarnation, replacement.incarnation);
    if previous.ifindex == replacement.ifindex {
        assert_ne!(previous, replacement);
    }
    assert_snapshot_consistency(&recreated);

    let health = observer.health();
    assert!(health.source_events > 0);
    assert!(health.monitor_connected);
}

#[rstest]
#[case(24)]
#[case(32)]
fn ipv4_prefix_boundaries_are_reported(#[case] prefix_len: u8) {
    let prefix = IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), prefix_len)
        .expect("valid IPv4 prefix");
    assert_eq!(prefix.prefix_len, prefix_len);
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
            "ZYRI_M03_NETNS_CHILD=1",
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

fn assert_ip_success(status: ExitStatus, arguments: &[&str]) {
    assert!(status.success(), "ip {arguments:?} failed with {status}");
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

fn has_link(snapshot: &ObservedSnapshot, name: &str) -> bool {
    snapshot.links.iter().any(|link| link.name == name)
}

fn has_address(
    snapshot: &ObservedSnapshot,
    address: &str,
    prefix_len: u8,
) -> bool {
    let address = address.parse::<IpAddr>().expect("valid expected address");
    snapshot.addresses.iter().any(|observed| {
        observed.address == address && observed.prefix_len == prefix_len
    })
}

fn wait_for_snapshot(
    observer: &ObserverHandle,
    timeout: Duration,
    predicate: impl Fn(&ObservedSnapshot) -> bool,
) -> ObservedSnapshot {
    let deadline = Instant::now() + timeout;
    loop {
        let snapshot = observer.snapshot().expect("cached snapshot");
        if predicate(&snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for observed snapshot condition"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_snapshot_consistency(snapshot: &ObservedSnapshot) {
    let link_ids = snapshot
        .links
        .iter()
        .map(|link| link.id)
        .collect::<HashSet<_>>();
    assert!(link_ids.len() == snapshot.links.len());
    assert!(snapshot.links.iter().all(|link| {
        link.id.network_namespace == snapshot.network_namespace
    }));
    assert!(snapshot.addresses.iter().all(|address| {
        address.id.link == address.link && link_ids.contains(&address.link)
    }));
    assert!(snapshot.routes.iter().all(|route| {
        route.id.network_namespace == snapshot.network_namespace
            && route
                .output_link
                .is_none_or(|link| link_ids.contains(&link))
    }));
    assert!(snapshot.rules.iter().all(|rule| {
        rule.id.network_namespace == snapshot.network_namespace
    }));
}
