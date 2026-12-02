// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri_model::{
    ErrorCode, NetworkNamespaceId, ObservationFacet, ObservationSource,
};

use super::{ObserverConfig, ObserverHandle, Shared};

#[test]
fn invalid_observer_policy_is_rejected_without_starting_a_task() {
    let result = ObserverHandle::start(ObserverConfig {
        startup_timeout: Duration::ZERO,
        ..ObserverConfig::default()
    });
    let error = match result {
        Ok(_) => panic!("invalid observer policy was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[tokio::test]
async fn burst_events_leave_one_coalesced_refresh_signal() {
    let shared = Arc::new(Shared::new(
        NetworkNamespaceId::new(1, 2),
        ObserverConfig::default(),
    ));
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
fn monitor_reconnects_after_disconnect() {
    let observer =
        ObserverHandle::start(ObserverConfig::default()).expect("start");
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
        std::thread::sleep(Duration::from_millis(20));
    }
}
