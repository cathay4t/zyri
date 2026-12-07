// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::{ReconcileKind, channel, channel_with_capacity};

#[test]
fn ingress_preserves_fifo_order_and_drains_a_batch() {
    let (sender, receiver) = channel_with_capacity(4);
    sender.notify_observation(1);
    sender.notify_job_activity(2);
    assert_eq!(
        receiver
            .recv_timeout(Duration::ZERO)
            .expect("observation event")
            .kind(),
        ReconcileKind::Observation
    );
    assert_eq!(
        receiver
            .recv_timeout(Duration::ZERO)
            .expect("job event")
            .kind(),
        ReconcileKind::JobActivity
    );
}

#[test]
fn full_ingress_coalesces_notifications_instead_of_blocking() {
    let (sender, receiver) = channel_with_capacity(1);
    sender.notify_observation(1);
    sender.notify_observation(2);
    assert_eq!(sender.coalesced(), 1);
    assert_eq!(receiver.drain().len(), 1);
    assert_eq!(receiver.counters(), (1, 1));
    assert!(receiver.take_dirty());
}

#[test]
fn production_ingress_has_the_documented_capacity() {
    let (sender, receiver) = channel();
    for generation in 0..1024 {
        sender.notify_observation(generation);
    }
    sender.notify_observation(2048);
    assert_eq!(sender.coalesced(), 1);
    assert_eq!(receiver.drain().len(), 1024);
}

#[test]
fn full_ingress_reports_busy_for_control_events() {
    let (sender, receiver) = channel_with_capacity(1);
    sender.notify_observation(1);
    let error = sender.notify_control(2).expect_err("control must be busy");
    assert_eq!(error.code(), zyri::ErrorCode::Busy);
    assert_eq!(sender.busy(), 1);
    assert_eq!(receiver.drain().len(), 1);
}

#[test]
fn reliable_results_and_shutdown_backpressure_until_admitted() {
    let (sender, receiver) = channel_with_capacity(1);
    sender.notify_observation(1);
    let producer = std::thread::spawn(move || {
        sender.notify_operation_result(2);
        sender.shutdown();
    });
    std::thread::sleep(Duration::from_millis(20));
    let first = receiver.drain();
    assert_eq!(first.len(), 1);
    let second = receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("operation result");
    assert_eq!(second.kind(), ReconcileKind::OperationResult);
    let third = receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("shutdown");
    assert_eq!(third.kind(), ReconcileKind::Control);
    producer.join().expect("producer");
}

#[test]
fn typed_events_use_distinct_identities_and_classes() {
    let observation = super::ReconcileEvent::observation(1);
    let control = super::ReconcileEvent::control(2);
    assert_ne!(observation.metadata().event_id, control.metadata().event_id);
    assert_eq!(observation.kind().class(), zyri::EventClass::Observation);
    assert_eq!(control.kind().class(), zyri::EventClass::Control);
}
