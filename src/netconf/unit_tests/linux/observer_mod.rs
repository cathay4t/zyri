// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri::{
    BaseInterface, ErrorCode, EthernetInterface, Interface, LinkSelector,
    NetworkState, ObservationFacet, ObservationSource,
};

use super::{ObservationPhase, ObserverConfig, ObserverHandle, Shared};

#[tokio::test]
async fn invalid_observer_policy_is_rejected_without_starting_a_task() {
    let result = ObserverHandle::start(ObserverConfig {
        startup_timeout: Duration::ZERO,
        ..ObserverConfig::default()
    })
    .await;
    let error = match result {
        Ok(_) => panic!("invalid observer policy was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[tokio::test]
async fn burst_events_leave_one_coalesced_refresh_signal() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    for _ in 0..50 {
        shared.observation(
            ObservationSource::Rtnetlink,
            &[ObservationFacet::Links],
            None,
        );
    }
    assert_eq!(shared.health().source_events, 50);
    assert_eq!(shared.health().coalesced_events, 50);

    tokio::time::timeout(Duration::from_millis(50), shared.dirty.notified())
        .await
        .expect("one refresh signal");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            shared.dirty.notified(),
        )
        .await
        .is_err(),
        "burst must not enqueue one refresh per source event"
    );
}

#[test]
fn observation_phase_tracks_the_active_facet() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    assert_eq!(shared.observation_phase(), ObservationPhase::Idle);
    shared.set_observation_phase(ObservationPhase::Routes);
    assert_eq!(shared.observation_phase().as_str(), "routes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_fresh_returns_a_snapshot() {
    let observer = ObserverHandle::start(ObserverConfig::default())
        .await
        .expect("start");
    let snapshot = observer
        .fresh_async(Duration::from_secs(2))
        .await
        .expect("fresh snapshot");
    assert!(!snapshot.interfaces.is_empty());
    observer.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_reconnects_after_disconnect() {
    let observer = ObserverHandle::start(ObserverConfig::default())
        .await
        .expect("start");
    assert!(observer.health().monitor_connected);
    observer.force_monitor_disconnect();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let health = observer.health();
        if health.monitor_connected && health.reconnect_count > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "monitor did not reconnect"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observer_shutdown_is_bounded() {
    let observer = ObserverHandle::start(ObserverConfig::default())
        .await
        .expect("start");
    let started = std::time::Instant::now();
    observer.shutdown(Duration::from_secs(2)).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!observer.health().monitor_connected);
}

fn observed_ethernet_with_carrier(
    ifindex: u32,
    name: &str,
    mac: &str,
    carrier: bool,
) -> NetworkState {
    NetworkState::from_interfaces(vec![Interface::Ethernet(
        EthernetInterface {
            base: BaseInterface {
                name: name.to_owned(),
                ifindex,
                permanent_mac_address: Some(mac.to_owned()),
                carrier,
                ..BaseInterface::default()
            },
        },
    )])
}

fn observed_ethernet(ifindex: u32, name: &str, mac: &str) -> NetworkState {
    observed_ethernet_with_carrier(ifindex, name, mac, false)
}

fn observed_bridge(ifindex: u32, name: &str, mac: &str) -> NetworkState {
    NetworkState::from_interfaces(vec![Interface::LinuxBridge(
        zyri::LinuxBridgeInterface {
            base: BaseInterface {
                name: name.to_owned(),
                ifindex,
                permanent_mac_address: Some(mac.to_owned()),
                ..BaseInterface::default()
            },
            bridge: Some(zyri::LinuxBridgeConfig::default()),
        },
    )])
}

#[test]
fn reused_ifindex_receives_a_new_link_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.publish(observed_ethernet(7, "eth0", "02:00:00:00:00:01"));
    let first = shared
        .cached_state()
        .expect("first state")
        .state
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();

    shared.publish(observed_ethernet(7, "eth0", "02:00:00:00:00:02"));
    let reused = shared
        .cached_state()
        .expect("reused state")
        .state
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    assert_ne!(first, reused);
    assert_eq!(first.ifindex, reused.ifindex);
}

#[test]
fn published_state_returns_the_assigned_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    let published =
        shared.publish(observed_ethernet(7, "eth0", "02:00:00:00:00:01"));
    let cached = shared.cached_state().expect("cached state").state;
    assert_eq!(
        published
            .interface_by_name("eth0")
            .expect("published eth0")
            .link_id(),
        cached
            .interface_by_name("eth0")
            .expect("cached eth0")
            .link_id()
    );
}

#[test]
fn stable_ifindex_identity_keeps_its_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.publish(observed_ethernet(7, "eth0", "02:00:00:00:00:01"));
    let first = shared
        .cached_state()
        .expect("first state")
        .state
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    shared.publish(observed_ethernet(7, "eth0", "02:00:00:00:00:01"));
    let second = shared
        .cached_state()
        .expect("second state")
        .state
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    assert_eq!(first, second);
}

#[test]
fn virtual_link_mac_change_keeps_its_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.publish(observed_bridge(7, "br0", "02:00:00:00:00:01"));
    let first = shared
        .cached_state()
        .expect("first state")
        .state
        .interface_by_name("br0")
        .expect("br0")
        .link_id();

    shared.publish(observed_bridge(7, "br0", "02:00:00:00:00:02"));
    let second = shared
        .cached_state()
        .expect("second state")
        .state
        .interface_by_name("br0")
        .expect("br0")
        .link_id();
    assert_eq!(first, second);
}

#[test]
fn carrier_transitions_are_coalesced_by_link() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.publish(observed_ethernet_with_carrier(
        7,
        "eth0",
        "02:00:00:00:00:01",
        false,
    ));
    shared.publish(observed_ethernet_with_carrier(
        7,
        "eth0",
        "02:00:00:00:00:01",
        true,
    ));
    shared.publish(observed_ethernet_with_carrier(
        7,
        "eth0",
        "02:00:00:00:00:01",
        false,
    ));
    let (transitions, overflow) = shared.take_link_transitions();
    assert!(!overflow);
    assert_eq!(transitions.len(), 2);
    assert!(transitions[0].is_up());
    assert!(transitions[1].is_down());
}

#[test]
fn filtered_reconciliation_view_keeps_only_managed_links() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.publish(NetworkState::from_interfaces(vec![
        Interface::Ethernet(EthernetInterface {
            base: BaseInterface {
                name: "eth0".to_owned(),
                ifindex: 7,
                ..BaseInterface::default()
            },
        }),
        Interface::Ethernet(EthernetInterface {
            base: BaseInterface {
                name: "eth1".to_owned(),
                ifindex: 8,
                ..BaseInterface::default()
            },
        }),
    ]));
    shared.set_link_interest(Some(vec![LinkSelector::Name("eth1".to_owned())]));
    let full = shared.cached_state().expect("full state");
    let filtered = shared.filtered_state().expect("filtered state");
    assert_eq!(full.state.interfaces.len(), 2);
    assert_eq!(filtered.state.interfaces.len(), 1);
    assert!(filtered.state.interface_by_name("eth1").is_some());
    assert!(filtered.state.interface_by_name("eth0").is_none());
}
