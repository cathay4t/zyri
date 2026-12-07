// SPDX-License-Identifier: Apache-2.0

//! Bounded event ingress shared by observation, workers, and timers.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use tokio::sync::mpsc::{self, Receiver, Sender, error::TrySendError};
#[cfg(test)]
use zyri::EventClass;
use zyri::{
    Error, ErrorCode, EventId, EventMetadata, EventResource, Retryability,
};
use zyri_ipc::{EVENT_QUEUE_CAPACITY, EventIngressStatus};

static NEXT_EVENT_ID: AtomicU64 = AtomicU64::new(1);

fn next_event_id() -> EventId {
    EventId::new(NEXT_EVENT_ID.fetch_add(1, Ordering::Relaxed).max(1))
}

/// Typed event payload reduced by the reconciliation owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileKind {
    /// The observed snapshot reached a new generation.
    Observation,
    /// A detached job changed or completed its runtime state.
    JobActivity,
    /// A protocol or operation worker produced a terminal result.
    OperationResult,
    /// Administrative control that must not be dropped.
    Control,
}

impl ReconcileKind {
    #[cfg(test)]
    const fn class(self) -> EventClass {
        match self {
            Self::Observation => EventClass::Observation,
            Self::JobActivity => EventClass::ReconcileHint,
            Self::OperationResult => EventClass::OperationResult,
            Self::Control => EventClass::Control,
        }
    }
}

/// Typed event that wakes the single reconciliation owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconcileEvent {
    metadata: EventMetadata,
    kind: ReconcileKind,
}

impl ReconcileEvent {
    fn new(kind: ReconcileKind, generation: u64) -> Self {
        Self {
            metadata: EventMetadata::root(
                next_event_id(),
                EventResource::Global,
                generation,
                None,
            ),
            kind,
        }
    }

    /// Creates a coalescible observation notification.
    pub(crate) fn observation(generation: u64) -> Self {
        Self::new(ReconcileKind::Observation, generation)
    }

    /// Creates a coalescible detached-job notification.
    pub(crate) fn job_activity(generation: u64) -> Self {
        Self::new(ReconcileKind::JobActivity, generation)
    }

    /// Creates an operation result that must not be dropped.
    pub(crate) fn operation_result(generation: u64) -> Self {
        Self::new(ReconcileKind::OperationResult, generation)
    }

    /// Creates an administrative control event.
    pub(crate) fn control(generation: u64) -> Self {
        Self::new(ReconcileKind::Control, generation)
    }

    /// Creates a daemon shutdown event.
    pub(crate) fn shutdown() -> Self {
        Self::control(0)
    }

    /// Returns the typed payload kind.
    pub(crate) const fn kind(&self) -> ReconcileKind {
        self.kind
    }

    /// Returns the event metadata used for diagnostics and tracing.
    #[cfg(test)]
    pub(crate) const fn metadata(&self) -> &EventMetadata {
        &self.metadata
    }
}

#[derive(Debug)]
struct EventCounters {
    capacity: usize,
    received: AtomicU64,
    coalesced: AtomicU64,
    busy: AtomicU64,
    backpressured: AtomicU64,
    disconnected: AtomicU64,
    dirty: AtomicBool,
}

impl EventCounters {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            received: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            backpressured: AtomicU64::new(0),
            disconnected: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> EventIngressStatus {
        EventIngressStatus {
            capacity: self.capacity,
            received: self.received.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            busy: self.busy.load(Ordering::Relaxed),
            backpressured: self.backpressured.load(Ordering::Relaxed),
            disconnected: self.disconnected.load(Ordering::Relaxed),
            dirty: self.dirty.load(Ordering::Relaxed),
        }
    }
}

enum PublishError {
    Full(ReconcileEvent),
    Disconnected,
}

/// Cloneable producer end of the bounded reconciliation ingress.
#[derive(Clone)]
pub(crate) struct EventSender {
    sender: Sender<ReconcileEvent>,
    counters: Arc<EventCounters>,
}

/// Failure to receive another event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventRecvError {
    Timeout,
    Disconnected,
}

/// Consumer end owned by the reconciliation task.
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
    let (sender, receiver) = mpsc::channel(capacity);
    let counters = Arc::new(EventCounters::new(capacity));
    (
        EventSender {
            sender,
            counters: Arc::clone(&counters),
        },
        EventReceiver { receiver, counters },
    )
}

impl EventSender {
    fn try_publish(&self, event: ReconcileEvent) -> Result<(), PublishError> {
        match self.sender.try_send(event) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(event)) => Err(PublishError::Full(event)),
            Err(TrySendError::Closed(_)) => {
                self.counters.disconnected.fetch_add(1, Ordering::Relaxed);
                Err(PublishError::Disconnected)
            }
        }
    }

    fn coalesce(&self, mut event: ReconcileEvent) {
        match self.try_publish(event) {
            Ok(()) => {}
            Err(PublishError::Full(returned)) => {
                event = returned;
                if event.kind() == ReconcileKind::Observation {
                    self.counters.dirty.store(true, Ordering::Release);
                }
                self.counters.coalesced.fetch_add(1, Ordering::Relaxed);
            }
            Err(PublishError::Disconnected) => {}
        }
    }

    /// Publishes a coalescible observation notification.
    pub(crate) fn notify_observation(&self, generation: u64) {
        self.coalesce(ReconcileEvent::observation(generation));
    }

    /// Publishes a coalescible detached-job notification.
    pub(crate) fn notify_job_activity(&self, generation: u64) {
        self.coalesce(ReconcileEvent::job_activity(generation));
    }

    /// Publishes an operation result, waiting for ingress capacity.
    pub(crate) fn notify_operation_result(&self, generation: u64) {
        self.send_reliable(ReconcileEvent::operation_result(generation));
    }

    /// Publishes a control event or returns a retryable busy error.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn notify_control(&self, generation: u64) -> Result<(), Error> {
        self.try_publish(ReconcileEvent::control(generation))
            .map_err(|error| match error {
                PublishError::Full(_) => {
                    self.counters.busy.fetch_add(1, Ordering::Relaxed);
                    Error::new(
                        ErrorCode::Busy,
                        "daemon event ingress is saturated",
                        Retryability::AfterDelay,
                    )
                }
                PublishError::Disconnected => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "daemon event receiver is unavailable",
                    Retryability::AfterExternalChange,
                ),
            })
    }

    /// Publishes shutdown, waiting until the reconciliation owner accepts it.
    pub(crate) async fn shutdown(&self) {
        let _ = self.sender.send(ReconcileEvent::shutdown()).await;
    }

    fn send_reliable(&self, mut event: ReconcileEvent) {
        loop {
            match self.try_publish(event) {
                Ok(()) => return,
                Err(PublishError::Full(returned)) => {
                    event = returned;
                    self.counters.backpressured.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(1));
                }
                Err(PublishError::Disconnected) => return,
            }
        }
    }

    /// Returns a snapshot of ingress admission counters.
    #[must_use]
    pub(crate) fn status(&self) -> EventIngressStatus {
        self.counters.snapshot()
    }

    /// Returns the number of coalesced notifications.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn coalesced(&self) -> u64 {
        self.counters.coalesced.load(Ordering::Relaxed)
    }

    /// Returns the number of control events rejected as busy.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn busy(&self) -> u64 {
        self.counters.busy.load(Ordering::Relaxed)
    }
}

impl EventReceiver {
    /// Waits for the next event or the supplied deadline.
    pub(crate) async fn recv_until(
        &mut self,
        timeout: Duration,
    ) -> Result<ReconcileEvent, EventRecvError> {
        let event = tokio::time::timeout(timeout, self.receiver.recv())
            .await
            .map_err(|_| EventRecvError::Timeout)?
            .ok_or(EventRecvError::Disconnected)?;
        self.counters.received.fetch_add(1, Ordering::Relaxed);
        Ok(event)
    }

    /// Drains all immediately available events so one reconcile covers the
    /// whole batch.
    pub(crate) fn drain(&mut self) -> Vec<ReconcileEvent> {
        let mut drained = Vec::new();
        loop {
            match self.receiver.try_recv() {
                Ok(event) => {
                    drained.push(event);
                    self.counters.received.fetch_add(1, Ordering::Relaxed);
                }
                Err(
                    mpsc::error::TryRecvError::Empty
                    | mpsc::error::TryRecvError::Disconnected,
                ) => return drained,
            }
        }
    }

    /// Clears and returns whether an observation was coalesced while the
    /// previous batch was being reduced.
    pub(crate) fn take_dirty(&self) -> bool {
        self.counters.dirty.swap(false, Ordering::AcqRel)
    }

    /// Returns the number of received and coalesced notifications.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn counters(&self) -> (u64, u64) {
        (
            self.counters.received.load(Ordering::Relaxed),
            self.counters.coalesced.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
#[path = "unit_tests/event.rs"]
mod tests;
