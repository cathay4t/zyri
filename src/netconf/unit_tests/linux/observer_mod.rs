// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri::{
    BaseInterface, ErrorCode, EthernetInterface, Interface, LinkSelector,
    NetworkState, ObservationSource, WifiPhyInterface,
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
        shared.observation(ObservationSource::Rtnetlink);
    }
    assert_eq!(shared.health().source_events, 50);
    assert_eq!(shared.health().coalesced_events, 50);

    tokio::time::timeout(Duration::from_millis(50), shared.change.notified())
        .await
        .expect("one refresh signal");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            shared.change.notified(),
        )
        .await
        .is_err(),
        "burst must not enqueue one refresh per source event"
    );
}

#[test]
fn link_and_udev_monitors_pause_independently() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    shared.set_udev_monitor_active(false);
    assert!(shared.link_monitor_active());
    assert!(!shared.udev_monitor_active());
    shared.set_link_monitor_active(false);
    assert!(!shared.link_monitor_active());
    assert!(!shared.udev_monitor_active());
    shared.set_udev_monitor_active(true);
    assert!(!shared.link_monitor_active());
    assert!(shared.udev_monitor_active());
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

fn observed_ethernet(ifindex: u32, name: &str, mac: &str) -> NetworkState {
    NetworkState::from_interfaces(vec![Interface::Ethernet(
        EthernetInterface {
            base: BaseInterface {
                name: name.to_owned(),
                ifindex,
                permanent_mac_address: Some(mac.to_owned()),
                ..BaseInterface::default()
            },
        },
    )])
}

fn observed_wifi(ifindex: u32, name: &str, mac: &str) -> NetworkState {
    NetworkState::from_interfaces(vec![Interface::WifiPhy(WifiPhyInterface {
        base: BaseInterface {
            name: name.to_owned(),
            ifindex,
            permanent_mac_address: Some(mac.to_owned()),
            ..BaseInterface::default()
        },
        wifi: None,
    })])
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
    let first = shared
        .prepare_state(observed_ethernet(7, "eth0", "02:00:00:00:00:01"))
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();

    let reused = shared
        .prepare_state(observed_ethernet(7, "eth0", "02:00:00:00:00:02"))
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    assert_ne!(first, reused);
    assert_eq!(first.ifindex, reused.ifindex);
}

#[test]
fn stable_ifindex_identity_keeps_its_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    let first = shared
        .prepare_state(observed_ethernet(7, "eth0", "02:00:00:00:00:01"))
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    let second = shared
        .prepare_state(observed_ethernet(7, "eth0", "02:00:00:00:00:01"))
        .interface_by_name("eth0")
        .expect("eth0")
        .link_id();
    assert_eq!(first, second);
}

#[test]
fn physical_link_rename_and_type_glitch_keep_the_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    let first = shared
        .prepare_state(observed_wifi(7, "wlp194s0", "02:00:00:00:00:01"))
        .interface_by_name("wlp194s0")
        .expect("wlp194s0")
        .link_id();
    let renamed = shared
        .prepare_state(observed_wifi(7, "wlan0", "02:00:00:00:00:01"))
        .interface_by_name("wlan0")
        .expect("wlan0")
        .link_id();
    assert_eq!(first, renamed);

    let misclassified = shared
        .prepare_state(observed_ethernet(7, "wlan0", "02:00:00:00:00:01"))
        .interface_by_name("wlan0")
        .expect("wlan0")
        .link_id();
    assert_eq!(first, misclassified);
}

#[test]
fn virtual_link_mac_change_keeps_its_incarnation() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    let first = shared
        .prepare_state(observed_bridge(7, "br0", "02:00:00:00:00:01"))
        .interface_by_name("br0")
        .expect("br0")
        .link_id();

    let second = shared
        .prepare_state(observed_bridge(7, "br0", "02:00:00:00:00:02"))
        .interface_by_name("br0")
        .expect("br0")
        .link_id();
    assert_eq!(first, second);
}

#[test]
fn filtered_reconciliation_view_keeps_only_managed_links() {
    let shared = Arc::new(Shared::new(ObserverConfig::default()));
    let full = NetworkState::from_interfaces(vec![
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
    ]);
    shared.set_link_interest(Some(vec![LinkSelector::Name("eth1".to_owned())]));
    assert_eq!(full.interfaces.len(), 2);
    let filtered = shared.filter_state_owned(full);
    assert_eq!(filtered.interfaces.len(), 1);
    assert!(filtered.interface_by_name("eth1").is_some());
    assert!(filtered.interface_by_name("eth0").is_none());
}
