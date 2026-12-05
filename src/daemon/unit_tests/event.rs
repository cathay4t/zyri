// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::{ReconcileEvent, channel, channel_with_capacity};

#[test]
fn ingress_preserves_fifo_order_and_drains_a_batch() {
    let (sender, receiver) = channel_with_capacity(4);
    sender.notify(ReconcileEvent::Observation(1));
    sender.notify(ReconcileEvent::JobActivity(2));
    assert_eq!(
        receiver
            .recv_timeout(Duration::ZERO)
            .expect("observation event"),
        ReconcileEvent::Observation(1)
    );
    assert_eq!(
        receiver.recv_timeout(Duration::ZERO).expect("job event"),
        ReconcileEvent::JobActivity(2)
    );
}

#[test]
fn full_ingress_coalesces_notifications_instead_of_blocking() {
    let (sender, receiver) = channel_with_capacity(1);
    sender.notify(ReconcileEvent::Observation(1));
    sender.notify(ReconcileEvent::JobActivity(2));
    assert_eq!(sender.dropped(), 1);
    assert_eq!(receiver.drain(), 1);
    assert_eq!(receiver.counters(), (1, 1));
}

#[test]
fn production_ingress_has_the_documented_capacity() {
    let (sender, receiver) = channel();
    for generation in 0..1024 {
        sender.notify(ReconcileEvent::Observation(generation));
    }
    sender.notify(ReconcileEvent::Shutdown);
    assert_eq!(sender.dropped(), 1);
    assert_eq!(receiver.drain(), 1024);
}
