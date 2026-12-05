// SPDX-License-Identifier: Apache-2.0

//! Event metadata and low-overhead change notification helpers.

use std::{fmt, sync::Arc, time::Instant};

use crate::{LinkId, NetworkNamespaceId};

/// Unique identifier for one concrete event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(u64);

impl EventId {
    /// Constructs an event identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the opaque identifier value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Identifier shared by every event in one causal chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootEventId(u64);

impl RootEventId {
    /// Constructs a root event identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the opaque identifier value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RootEventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Logical event class. The class determines admission on a full ingress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventClass {
    /// API or administrative control that must not be dropped.
    Control,
    /// Kernel, udev, or protocol observation that may be coalesced.
    Observation,
    /// Result produced by a protocol worker.
    ProtocolResult,
    /// Result produced by an apply, cleanup, or verification worker.
    OperationResult,
    /// A deadline owned by the central timer manager.
    Timer,
    /// A coalescible request to reconcile one resource.
    ReconcileHint,
}

/// Admission behavior when the shared event ingress is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionPolicy {
    /// Try to enqueue and return a retryable busy error when full.
    TrySendThenBusy,
    /// Mark the resource dirty and discard the raw event.
    MarkDirtyAndDrop,
    /// Producer waits for capacity while its deadline remains active.
    Backpressure,
    /// Keep the timer pending until it is accepted or invalidated.
    RetainUntilAccepted,
    /// Coalesce the request before it reaches the shared ingress.
    Coalesce,
}

impl EventClass {
    /// Returns the admission behavior for this event class.
    #[must_use]
    pub const fn admission_policy(self) -> AdmissionPolicy {
        match self {
            Self::Control => AdmissionPolicy::TrySendThenBusy,
            Self::Observation => AdmissionPolicy::MarkDirtyAndDrop,
            Self::ProtocolResult | Self::OperationResult => {
                AdmissionPolicy::Backpressure
            }
            Self::Timer => AdmissionPolicy::RetainUntilAccepted,
            Self::ReconcileHint => AdmissionPolicy::Coalesce,
        }
    }
}

/// Stable resource identity carried by an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EventResource {
    /// One live kernel link.
    Link(LinkId),
    /// One configured logical profile.
    Profile(String),
    /// One network namespace.
    Namespace(NetworkNamespaceId),
    /// No single resource, for example daemon shutdown.
    Global,
}

/// Common metadata attached to every event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMetadata {
    pub event_id: EventId,
    pub root_event_id: RootEventId,
    pub resource: EventResource,
    pub generation: u64,
    pub source_sequence: Option<u64>,
    pub observed_at: Instant,
}

impl EventMetadata {
    /// Creates a root event and makes its event ID the root ID.
    #[must_use]
    pub fn root(
        event_id: EventId,
        resource: EventResource,
        generation: u64,
        source_sequence: Option<u64>,
    ) -> Self {
        Self {
            event_id,
            root_event_id: RootEventId::new(event_id.get()),
            resource,
            generation,
            source_sequence,
            observed_at: Instant::now(),
        }
    }

    /// Creates a derived event in the same causal chain as `self`.
    #[must_use]
    pub fn derived_from(
        &self,
        event_id: EventId,
        resource: EventResource,
        generation: u64,
        source_sequence: Option<u64>,
    ) -> Self {
        Self {
            event_id,
            root_event_id: self.root_event_id,
            resource,
            generation,
            source_sequence,
            observed_at: Instant::now(),
        }
    }

    /// Returns whether this event is current for `resource` and `generation`.
    #[must_use]
    pub fn is_current_for(
        &self,
        resource: &EventResource,
        generation: u64,
    ) -> bool {
        &self.resource == resource && self.generation == generation
    }
}

type NotifyCallback = dyn Fn(u64) + Send + Sync + 'static;

/// Cheap cloneable callback used to wake an event owner.
#[derive(Clone, Default)]
pub struct ChangeNotify(Option<Arc<NotifyCallback>>);

impl ChangeNotify {
    /// Creates a notification callback.
    #[must_use]
    pub fn new<F>(callback: F) -> Self
    where
        F: Fn(u64) + Send + Sync + 'static,
    {
        Self(Some(Arc::new(callback)))
    }

    /// Invokes the callback with the newest observed revision.
    pub fn notify(&self, revision: u64) {
        if let Some(callback) = &self.0 {
            callback(revision);
        }
    }

    /// Returns whether a callback is installed.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }
}

impl fmt::Debug for ChangeNotify {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChangeNotify")
            .field("configured", &self.is_configured())
            .finish()
    }
}

#[cfg(test)]
#[path = "unit_tests/event.rs"]
mod tests;
