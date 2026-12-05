// SPDX-License-Identifier: Apache-2.0

//! Bounded event ingress shared by observation, workers, and timers.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    time::Duration,
};

use zyri_ipc::EVENT_QUEUE_CAPACITY;

/// Events that wake the single reconciliation owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileEvent {
    /// The observed snapshot reached a new generation.
    Observation(u64),
    /// A detached worker changed or completed its runtime state.
    JobActivity(u64),
    /// Wi-Fi association or network key changed.
    WifiNetworkChanged(u64),
    /// The daemon is shutting down.
    Shutdown,
}

#[derive(Debug)]
struct EventCounters {
    dropped: AtomicU64,
    received: AtomicU64,
}

/// Cloneable producer end of the bounded reconciliation ingress.
#[derive(Clone)]
pub(crate) struct EventSender {
    sender: SyncSender<ReconcileEvent>,
    counters: Arc<EventCounters>,
}

/// Consumer end owned by the reconciliation thread.
pub(crate) struct EventReceiver {
    receiver: Receiver<ReconcileEvent>,
    counters: Arc<EventCounters>,
}

/// Creates the one bounded FIFO ingress used for reconciliation events.
pub(crate) fn channel() -> (EventSender, EventReceiver) {
    channel_with_capacity(EVENT_QUEUE_CAPACITY)
}

pub(crate) fn channel_with_capacity(
    capacity: usize,
) -> (EventSender, EventReceiver) {
    assert!(capacity > 0, "event ingress capacity must be non-zero");
    let (sender, receiver) = mpsc::sync_channel(capacity);
    let counters = Arc::new(EventCounters {
        dropped: AtomicU64::new(0),
        received: AtomicU64::new(0),
    });
    (
        EventSender {
            sender,
            counters: Arc::clone(&counters),
        },
        EventReceiver { receiver, counters },
    )
}

impl EventSender {
    /// Publishes an event without blocking. A full ingress is already a
    /// scheduled wake-up, so the latest notification may be coalesced.
    pub(crate) fn notify(&self, event: ReconcileEvent) {
        if let Err(TrySendError::Full(_)) = self.sender.try_send(event) {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the number of coalesced notifications.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn dropped(&self) -> u64 {
        self.counters.dropped.load(Ordering::Relaxed)
    }
}

impl EventReceiver {
    /// Waits for the next event or the supplied deadline.
    pub(crate) fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ReconcileEvent, RecvTimeoutError> {
        let event = self.receiver.recv_timeout(timeout)?;
        self.counters.received.fetch_add(1, Ordering::Relaxed);
        Ok(event)
    }

    /// Drains all immediately available events so one reconcile covers the
    /// whole batch.
    pub(crate) fn drain(&self) -> usize {
        let mut drained = 0;
        loop {
            match self.receiver.try_recv() {
                Ok(_) => {
                    drained += 1;
                    self.counters.received.fetch_add(1, Ordering::Relaxed);
                }
                Err(
                    mpsc::TryRecvError::Empty
                    | mpsc::TryRecvError::Disconnected,
                ) => return drained,
            }
        }
    }

    /// Returns the number of received and coalesced notifications.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn counters(&self) -> (u64, u64) {
        (
            self.counters.received.load(Ordering::Relaxed),
            self.counters.dropped.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
#[path = "unit_tests/event.rs"]
mod tests;
