// SPDX-License-Identifier: Apache-2.0

//! Daemon event bus backed by the dedicated event switch.
//!
//! The switch owns one shared ingress receiver and one egress sender per
//! endpoint. Producers hold `to_switch` clones through [`EventSender`]; the
//! commander consumes its own `from_switch` receiver through
//! [`EventReceiver`].

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::mpsc::{
    UnboundedReceiver, UnboundedSender, error::TryRecvError,
};
use zyri_ipc::EventIngressStatus;

pub(crate) use crate::switch::ReconcileKind;
use crate::switch::{
    self, Endpoint, Event, EventClass, EventId, EventPayload, Switch,
    SwitchCounters, TaskId,
};

const ALL_ENDPOINTS: &[Endpoint] = &[
    Endpoint::Api,
    Endpoint::Commander,
    Endpoint::Monitor,
    Endpoint::Dhcp4,
    Endpoint::Dhcp6,
    Endpoint::Wifi,
    Endpoint::Apply,
    Endpoint::Log,
];

/// Typed event used by the existing reconciliation owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconcileEvent {
    event_id: EventId,
    task_id: TaskId,
    kind: ReconcileKind,
}

impl ReconcileEvent {
    pub(crate) const fn kind(&self) -> ReconcileKind {
        self.kind
    }

    #[cfg(test)]
    pub(crate) const fn event_id(&self) -> EventId {
        self.event_id
    }

    #[cfg(test)]
    pub(crate) const fn task_id(&self) -> TaskId {
        self.task_id
    }
}

/// One endpoint's stable switch sender.
#[derive(Clone)]
pub(crate) struct EventSender {
    endpoint: Endpoint,
    tx: UnboundedSender<Event>,
    counters: Arc<SwitchCounters>,
}

impl EventSender {
    fn publish(&self, kind: ReconcileKind, generation: u64) {
        let event = Event::reconcile(
            self.endpoint,
            Endpoint::Commander,
            generation,
            kind,
        );
        let _ = self.tx.send(event);
    }

    pub(crate) fn notify_observation(&self, generation: u64) {
        self.publish(ReconcileKind::Observation, generation);
    }

    pub(crate) fn notify_job_activity(&self, generation: u64) {
        self.publish(ReconcileKind::JobActivity, generation);
    }

    pub(crate) fn notify_operation_result(&self, generation: u64) {
        self.publish(ReconcileKind::OperationResult, generation);
    }

    pub(crate) async fn shutdown(&self) {
        let _ = self.tx.send(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Commander,
            None,
            0,
            EventClass::Control,
            EventPayload::Shutdown,
        ));
    }

    pub(crate) fn status(&self) -> EventIngressStatus {
        let status = self.counters.snapshot();
        EventIngressStatus {
            capacity: 0,
            received: status.received,
            coalesced: 0,
            busy: 0,
            backpressured: 0,
            disconnected: status.disconnected,
            dirty: false,
        }
    }
}

/// Failure to receive another reconciliation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventRecvError {
    Timeout,
    Disconnected,
}

/// Commander endpoint's switch receiver.
pub(crate) struct EventReceiver {
    rx: UnboundedReceiver<Event>,
}

impl EventReceiver {
    pub(crate) async fn recv_until(
        &mut self,
        timeout: Duration,
    ) -> Result<ReconcileEvent, EventRecvError> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let event = tokio::time::timeout(remaining, self.rx.recv())
                .await
                .map_err(|_| EventRecvError::Timeout)?
                .ok_or(EventRecvError::Disconnected)?;
            if let Some(reconcile) = reconcile_event(event) {
                return Ok(reconcile);
            }
            if Instant::now() >= deadline {
                return Err(EventRecvError::Timeout);
            }
        }
    }

    pub(crate) fn drain(&mut self) -> Vec<ReconcileEvent> {
        let mut drained = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(event) => {
                    if let Some(reconcile) = reconcile_event(event) {
                        drained.push(reconcile);
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                    return drained;
                }
            }
        }
    }

    pub(crate) fn take_dirty(&self) -> bool {
        false
    }
}

/// Owner of the switch and all endpoint channel ends.
pub(crate) struct EventBus {
    switch: Option<Switch>,
    senders: HashMap<Endpoint, UnboundedSender<Event>>,
    receivers: HashMap<Endpoint, UnboundedReceiver<Event>>,
    counters: Arc<SwitchCounters>,
}

impl EventBus {
    pub(crate) fn new() -> Self {
        let (switch, ports, counters) = switch::switch(ALL_ENDPOINTS);
        let mut senders = HashMap::new();
        let mut receivers = HashMap::new();
        for (endpoint, port) in ports {
            senders.insert(endpoint, port.tx);
            receivers.insert(endpoint, port.rx);
        }
        Self {
            switch: Some(switch),
            senders,
            receivers,
            counters,
        }
    }

    pub(crate) fn sender(&self, endpoint: Endpoint) -> EventSender {
        EventSender {
            endpoint,
            tx: self.senders[&endpoint].clone(),
            counters: Arc::clone(&self.counters),
        }
    }

    pub(crate) fn take_receiver(
        &mut self,
        endpoint: Endpoint,
    ) -> EventReceiver {
        let rx = self
            .receivers
            .remove(&endpoint)
            .expect("endpoint receiver must exist");
        EventReceiver { rx }
    }

    pub(crate) fn take_switch(&mut self) -> Switch {
        self.switch.take().expect("event switch must exist")
    }

    /// Closes every endpoint channel owned by the bus.
    ///
    /// Producers outside the bus must drop their handles before the switch
    /// thread can observe a closed ingress.
    pub(crate) fn close(&mut self) {
        self.senders.clear();
        self.receivers.clear();
    }
}

fn reconcile_event(event: Event) -> Option<ReconcileEvent> {
    let kind = match event.payload {
        EventPayload::Reconcile(kind) => kind,
        EventPayload::Shutdown => ReconcileKind::Control,
        EventPayload::Ping { .. } | EventPayload::Pong { .. } => return None,
    };
    Some(ReconcileEvent {
        event_id: event.event_id,
        task_id: event.task_id,
        kind,
    })
}

#[cfg(test)]
#[path = "unit_tests/event.rs"]
mod tests;
