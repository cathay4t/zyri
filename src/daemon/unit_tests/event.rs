// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use tokio::sync::Notify;

use super::{EventBus, EventRecvError, ReconcileKind};
use crate::switch::Endpoint;

fn start_bus() -> (
    EventBus,
    super::EventSender,
    super::EventReceiver,
    std::thread::JoinHandle<Result<(), crate::switch::SwitchError>>,
) {
    let mut bus = EventBus::new();
    let receiver = bus.take_receiver(Endpoint::Commander);
    let sender = bus.sender(Endpoint::Monitor);
    let switch = bus.take_switch();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let handle = std::thread::spawn(move || switch.run(stop, notify));
    (bus, sender, receiver, handle)
}

#[tokio::test]
async fn ingress_preserves_fifo_order_and_drains_a_batch() {
    let (bus, sender, mut receiver, handle) = start_bus();
    sender.notify_observation(1);
    sender.notify_task_activity(2);
    assert_eq!(
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("observation event")
            .kind(),
        ReconcileKind::Observation
    );
    assert_eq!(
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("task event")
            .kind(),
        ReconcileKind::TaskActivity
    );
    drop(sender);
    drop(bus);
    handle.join().expect("switch").expect("switch");
}

#[tokio::test]
async fn unbounded_ingress_accepts_many_events_without_coalescing() {
    let (bus, sender, mut receiver, handle) = start_bus();
    for generation in 0..1024 {
        sender.notify_observation(generation);
    }
    for _ in 0..1024 {
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("event");
    }
    drop(sender);
    drop(bus);
    handle.join().expect("switch").expect("switch");
}

#[tokio::test]
async fn reliable_results_and_shutdown_are_not_dropped() {
    let (bus, sender, mut receiver, handle) = start_bus();
    sender.notify_observation(1);
    sender.notify_operation_result(2);
    assert_eq!(
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("observation")
            .kind(),
        ReconcileKind::Observation
    );
    assert_eq!(
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("operation result")
            .kind(),
        ReconcileKind::OperationResult
    );
    sender.shutdown().await;
    let event = receiver
        .recv_until(Duration::from_secs(1))
        .await
        .expect("shutdown");
    assert_eq!(event.kind(), ReconcileKind::Control);
    drop(sender);
    drop(bus);
    handle.join().expect("switch").expect("switch");
}

#[tokio::test]
async fn typed_events_use_distinct_identities() {
    let (bus, sender, mut receiver, handle) = start_bus();
    sender.notify_observation(1);
    sender.notify_operation_result(2);
    let first = receiver
        .recv_until(Duration::from_secs(1))
        .await
        .expect("first");
    let second = receiver
        .recv_until(Duration::from_secs(1))
        .await
        .expect("second");
    assert_ne!(first.event_id(), second.event_id());
    assert_ne!(first.task_id(), second.task_id());
    assert_eq!(first.kind(), ReconcileKind::Observation);
    assert_eq!(second.kind(), ReconcileKind::OperationResult);
    drop(sender);
    drop(bus);
    handle.join().expect("switch").expect("switch");
}

#[tokio::test]
async fn timeout_does_not_consume_a_future_event() {
    let (bus, sender, mut receiver, handle) = start_bus();
    assert_eq!(
        receiver.recv_until(Duration::ZERO).await.unwrap_err(),
        EventRecvError::Timeout
    );
    sender.notify_observation(1);
    assert_eq!(
        receiver
            .recv_until(Duration::from_secs(1))
            .await
            .expect("event")
            .kind(),
        ReconcileKind::Observation
    );
    drop(sender);
    drop(bus);
    handle.join().expect("switch").expect("switch");
}
