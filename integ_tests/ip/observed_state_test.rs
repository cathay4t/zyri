// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    process::{Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{IpPrefix, NetworkState};
use zyri_integ_tests::support::{NetworkNamespace, TestRuntime, netns};
use zyri_netconf::linux::{ObserverConfig, ObserverHandle};

#[rstest]
fn cached_state_contains_current_namespace_state() {
    let runtime = TestRuntime::new();
    let observer = runtime
        .run(ObserverHandle::start(ObserverConfig::default()))
        .expect("start observed-state service");
    let state = observer.snapshot().expect("cached state");
    assert!(has_link(&state, "lo"));
    assert_state_consistency(&state);

    let fresh = observer.fresh(Duration::from_secs(3)).expect("fresh state");
    assert_state_consistency(&fresh);
}

#[rstest]
fn network_observer_tracks_cached_and_fresh_state(netns: NetworkNamespace) {
    netns.run("network_observer_tracks_cached_and_fresh_state", || {
        run_ip(&["link", "add", "dummy0", "type", "dummy"]);
        run_ip(&["link", "set", "dummy0", "up"]);

        let runtime = TestRuntime::new();
        let observer = runtime
            .run(ObserverHandle::start(ObserverConfig::default()))
            .expect("start observed-state service");
        let initial = observer.snapshot().expect("initial state");
        assert!(has_link(&initial, "lo"));
        assert!(has_link(&initial, "dummy0"));
        assert_state_consistency(&initial);

        run_ip(&["address", "add", "192.0.2.10/24", "dev", "dummy0"]);
        run_ip(&["route", "add", "198.51.100.0/24", "dev", "dummy0"]);
        let cached =
            wait_for_state(&observer, Duration::from_secs(3), |state| {
                has_address(state, "192.0.2.10", 24)
                    && state
                        .routes
                        .running
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|route| {
                            route.destination.as_deref()
                                == Some("198.51.100.0/24")
                        })
            });
        assert_state_consistency(&cached);

        run_ip(&["address", "add", "192.0.2.20/32", "dev", "dummy0"]);
        let fresh =
            observer.fresh(Duration::from_secs(3)).expect("fresh state");
        assert!(has_address(&fresh, "192.0.2.20", 32));
        assert_state_consistency(&fresh);

        run_ip(&["address", "del", "192.0.2.20/32", "dev", "dummy0"]);
        let after_delete = observer
            .fresh(Duration::from_secs(3))
            .expect("fresh state after address deletion");
        assert!(!has_address(&after_delete, "192.0.2.20", 32));

        run_ip(&["link", "delete", "dummy0"]);
        wait_for_state(&observer, Duration::from_secs(3), |state| {
            !has_link(state, "dummy0")
        });
        run_ip(&["link", "add", "dummy0", "type", "dummy"]);
        let recreated =
            wait_for_state(&observer, Duration::from_secs(3), |state| {
                has_link(state, "dummy0")
            });
        assert_state_consistency(&recreated);

        let health = observer.health();
        assert!(health.source_events > 0);
        assert!(health.monitor_connected);
    });
}

#[rstest]
#[case(24)]
#[case(32)]
fn ipv4_prefix_boundaries_are_reported(#[case] prefix_len: u8) {
    let prefix = IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), prefix_len)
        .expect("valid IPv4 prefix");
    assert_eq!(prefix.prefix_len, prefix_len);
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

fn has_link(state: &NetworkState, name: &str) -> bool {
    state.interface_by_name(name).is_some()
}

fn has_address(state: &NetworkState, address: &str, prefix_len: u8) -> bool {
    let address = address.parse::<IpAddr>().expect("valid expected address");
    state.interfaces.iter().any(|interface| {
        interface
            .base()
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_deref())
            .into_iter()
            .flatten()
            .chain(
                interface
                    .base()
                    .ipv6
                    .as_ref()
                    .and_then(|ipv6| ipv6.addresses.as_deref())
                    .into_iter()
                    .flatten(),
            )
            .any(|item| item.ip == address && item.prefix_length == prefix_len)
    })
}

fn wait_for_state(
    observer: &ObserverHandle,
    timeout: Duration,
    predicate: impl Fn(&NetworkState) -> bool,
) -> NetworkState {
    let deadline = Instant::now() + timeout;
    loop {
        let state = observer.snapshot().expect("cached state");
        if predicate(&state) {
            return state;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for observed-state condition"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_state_consistency(state: &NetworkState) {
    let link_ids = state
        .interfaces
        .iter()
        .map(|interface| interface.link_id())
        .collect::<HashSet<_>>();
    assert_eq!(link_ids.len(), state.interfaces.len());
    for interface in &state.interfaces {
        assert!(!interface.name().is_empty());
        assert_ne!(interface.base().ifindex, 0);
    }
}
