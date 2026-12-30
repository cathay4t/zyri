// SPDX-License-Identifier: Apache-2.0

//! Daemon event bus backed by the dedicated event switch.
//!
//! The switch owns one shared ingress receiver and one egress sender per
//! endpoint. Producers hold `to_switch` clones through [`EventSender`]; each
//! endpoint drains its own `from_switch` receiver through [`EventReceiver`].

#[cfg(test)]
use std::time::Instant;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::mpsc::{
    UnboundedReceiver, UnboundedSender, error::TryRecvError,
};
use zyri::{LinkId, LinkSelector};
use zyri_ipc::{EventIngressStatus, Reply, Request};

pub(crate) use crate::switch::ReconcileKind;
use crate::{
    access::PeerIdentity,
    switch::{
        self, ApplyEvent, Dhcp4Event, Dhcp4SessionSpec, Dhcp6Event,
        Dhcp6SessionSpec, Endpoint, Event, EventClass, EventId, EventPayload,
        IpsecEvent, LinkEvent, LogEvent, MacsecEvent, ObservationSnapshot,
        ObserveEvent, ObserveMode, OperationEvent, Switch, SwitchCounters,
        TaskId, WifiEvent,
    },
};

/// Typed reconciliation hint used while endpoint migration is in progress.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconcileEvent {
    event_id: EventId,
    task_id: TaskId,
    kind: ReconcileKind,
}

#[cfg(test)]
impl ReconcileEvent {
    #[cfg(test)]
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
    shutting_down: Arc<AtomicBool>,
}

impl EventSender {
    fn send_event(&self, event: Event) {
        if self.shutting_down.load(Ordering::Acquire)
            && self.endpoint == Endpoint::Commander
            && event.dst == Endpoint::Commander
            && event.class != EventClass::Control
            && !matches!(&event.payload, EventPayload::Observe(_))
        {
            return;
        }
        let class = event.class;
        if self.tx.send(event).is_err() {
            log::warn!(
                target: "zyrid",
                "event switch ingress is closed; dropping {class} event from \
                 {}",
                self.endpoint
            );
        }
    }

    /// Marks the commander as shutting down so it stops publishing internal
    /// commander-to-commander work.
    pub(crate) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    fn publish(&self, kind: ReconcileKind, generation: u64) {
        self.send_event(Event::reconcile(
            self.endpoint,
            Endpoint::Commander,
            generation,
            kind,
        ));
    }

    pub(crate) fn notify_observation(&self, generation: u64) {
        self.publish(ReconcileKind::Observation, generation);
    }

    #[cfg(test)]
    pub(crate) fn notify_task_activity(&self, generation: u64) {
        self.publish(ReconcileKind::TaskActivity, generation);
    }

    #[cfg(test)]
    pub(crate) fn notify_operation_result(&self, generation: u64) {
        self.publish(ReconcileKind::OperationResult, generation);
    }

    /// Tells the monitor that the observation snapshot changed.
    pub(crate) fn notify_monitor_observation(&self, generation: u64) {
        self.send_event(Event::link_event(
            self.endpoint,
            Endpoint::Monitor,
            TaskId::new(),
            generation,
            EventClass::Notification,
            LinkEvent::Observation { generation },
        ));
    }

    /// Sends one API request to the commander.
    pub(crate) fn send_api_request(
        &self,
        task_id: TaskId,
        deadline: Duration,
        request: Request,
        peer: PeerIdentity,
    ) {
        self.send_event(Event::api_request(
            self.endpoint,
            Endpoint::Commander,
            task_id,
            0,
            deadline,
            request,
            peer,
        ));
    }

    /// Sends the terminal reply for one API task.
    pub(crate) fn send_api_reply(
        &self,
        task_id: TaskId,
        generation: u64,
        reply: Reply,
    ) {
        self.send_event(Event::api_reply(
            self.endpoint,
            Endpoint::Api,
            task_id,
            generation,
            reply,
        ));
    }

    /// Sends a fire-and-forget cancellation for one API task.
    pub(crate) fn send_api_cancel(
        &self,
        task_id: TaskId,
        operation: &'static str,
    ) {
        self.send_event(Event::api_cancel(
            self.endpoint,
            Endpoint::Commander,
            task_id,
            operation,
        ));
    }

    /// Registers a link-up wait with the monitor.
    pub(crate) fn wait_link_up(
        &self,
        task_id: TaskId,
        generation: u64,
        selector: LinkSelector,
        hold_for: Option<Duration>,
    ) {
        self.send_event(Event::link_event(
            self.endpoint,
            Endpoint::Monitor,
            task_id,
            generation,
            EventClass::Request,
            LinkEvent::WaitUp { selector, hold_for },
        ));
    }

    /// Registers a link-down wait with the monitor.
    #[allow(dead_code)]
    pub(crate) fn wait_link_down(
        &self,
        task_id: TaskId,
        generation: u64,
        selector: LinkSelector,
        hold_for: Duration,
    ) {
        self.send_event(Event::link_event(
            self.endpoint,
            Endpoint::Monitor,
            task_id,
            generation,
            EventClass::Request,
            LinkEvent::WaitDown { selector, hold_for },
        ));
    }

    /// Replies that a registered wait is satisfied.
    pub(crate) fn wait_satisfied(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        link: Option<LinkId>,
        name: String,
        up: bool,
    ) {
        self.send_event(Event::link_event(
            self.endpoint,
            dst,
            task_id,
            generation,
            EventClass::Reply,
            LinkEvent::Satisfied { link, name, up },
        ));
    }

    /// Requests one live network-state snapshot from the commander.
    pub(crate) fn query_observation(
        &self,
        task_id: TaskId,
        timeout: Duration,
        mode: ObserveMode,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Commander,
            Some(timeout),
            0,
            EventClass::Request,
            EventPayload::Observe(ObserveEvent::Query { mode }),
        ));
    }

    /// Replies to one live network-state query.
    pub(crate) fn reply_observation(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        result: Result<ObservationSnapshot, zyri::Error>,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            0,
            EventClass::Reply,
            EventPayload::Observe(ObserveEvent::Reply { result }),
        ));
    }

    /// Updates the observer's reconciliation link filter.
    pub(crate) fn set_observation_link_interest(
        &self,
        selectors: Option<Vec<LinkSelector>>,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Commander,
            None,
            0,
            EventClass::Notification,
            EventPayload::Observe(ObserveEvent::SetLinkInterest { selectors }),
        ));
    }

    /// Pauses or resumes the observer's long-lived rtnetlink monitor.
    pub(crate) fn set_observation_link_monitor_active(&self, active: bool) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Commander,
            None,
            0,
            EventClass::Control,
            EventPayload::Observe(ObserveEvent::SetLinkMonitorActive {
                active,
            }),
        ));
    }

    /// Pauses or resumes the observer's long-lived udev event monitor.
    pub(crate) fn set_observation_udev_monitor_active(&self, active: bool) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Commander,
            None,
            0,
            EventClass::Control,
            EventPayload::Observe(ObserveEvent::SetUdevMonitorActive {
                active,
            }),
        ));
    }

    /// Requests the current DHCPv4 endpoint status.
    pub(crate) fn query_dhcp4(&self, task_id: TaskId, _deadline: Duration) {
        self.notify_dhcp4(
            Endpoint::Dhcp4,
            task_id,
            0,
            EventClass::Request,
            Dhcp4Event::Query,
        );
    }

    /// Requests the current DHCPv6 endpoint status.
    pub(crate) fn query_dhcp6(&self, task_id: TaskId, _deadline: Duration) {
        self.notify_dhcp6(
            Endpoint::Dhcp6,
            task_id,
            0,
            EventClass::Request,
            Dhcp6Event::Query,
        );
    }

    /// Replaces the desired DHCPv4 session set.
    pub(crate) fn sync_dhcp4(
        &self,
        dst: Endpoint,
        generation: u64,
        class: EventClass,
        task_id: TaskId,
        sessions: Vec<Dhcp4SessionSpec>,
    ) {
        self.notify_dhcp4(
            dst,
            task_id,
            generation,
            class,
            Dhcp4Event::Sync { sessions },
        );
    }

    /// Publishes a DHCPv4 lease or session event.
    pub(crate) fn notify_dhcp4(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        class: EventClass,
        event: Dhcp4Event,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            class,
            EventPayload::Dhcp4(event),
        ));
    }

    /// Replaces the desired DHCPv6 session set.
    pub(crate) fn sync_dhcp6(
        &self,
        dst: Endpoint,
        generation: u64,
        class: EventClass,
        task_id: TaskId,
        sessions: Vec<Dhcp6SessionSpec>,
    ) {
        self.notify_dhcp6(
            dst,
            task_id,
            generation,
            class,
            Dhcp6Event::Sync { sessions },
        );
    }

    /// Publishes a DHCPv6 lease or session event.
    pub(crate) fn notify_dhcp6(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        class: EventClass,
        event: Dhcp6Event,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            class,
            EventPayload::Dhcp6(event),
        ));
    }

    /// Submits work to the apply executor.
    pub(crate) fn send_apply(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Option<Duration>,
        event: ApplyEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Apply,
            timeout,
            generation,
            EventClass::Request,
            EventPayload::Apply(event),
        ));
    }

    /// Cancels one submitted apply task.
    pub(crate) fn cancel_apply(&self, task_id: TaskId) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Apply,
            None,
            0,
            EventClass::Notification,
            EventPayload::Apply(ApplyEvent::Cancel),
        ));
    }

    /// Replies with the terminal apply result.
    pub(crate) fn reply_operation(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        operation: u64,
        result: Result<(), zyri::Error>,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            EventClass::Reply,
            EventPayload::Operation(OperationEvent::Completed {
                operation,
                result,
            }),
        ));
    }

    /// Publishes operation progress or cancellation.
    pub(crate) fn notify_operation(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        class: EventClass,
        event: OperationEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            class,
            EventPayload::Operation(event),
        ));
    }

    /// Publishes a Wi-Fi association event.
    pub(crate) fn notify_wifi(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        class: EventClass,
        event: WifiEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            class,
            EventPayload::Wifi(event),
        ));
    }

    /// Sends one Wi-Fi command to the Wi-Fi endpoint.
    pub(crate) fn send_wifi_command(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Option<Duration>,
        event: WifiEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Wifi,
            timeout,
            generation,
            EventClass::Request,
            EventPayload::Wifi(event),
        ));
    }

    /// Cancels one Wi-Fi connect operation.
    pub(crate) fn cancel_wifi_connect(&self, task_id: TaskId) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Wifi,
            None,
            0,
            EventClass::Notification,
            EventPayload::Wifi(WifiEvent::Cancel),
        ));
    }

    /// Sends one command to the supervised MACsec endpoint.
    pub(crate) fn send_macsec_command(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Duration,
        event: MacsecEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Macsec,
            Some(timeout),
            generation,
            EventClass::Request,
            EventPayload::Macsec(event),
        ));
    }

    /// Replies with the result of one MACsec endpoint command.
    pub(crate) fn reply_macsec(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        event: MacsecEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            EventClass::Reply,
            EventPayload::Macsec(event),
        ));
    }

    /// Sends one command to the supervised IPsec endpoint.
    pub(crate) fn send_ipsec_command(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Duration,
        event: IpsecEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            Endpoint::Ipsec,
            Some(timeout),
            generation,
            EventClass::Request,
            EventPayload::Ipsec(event),
        ));
    }

    /// Replies with the result of one IPsec endpoint command.
    pub(crate) fn reply_ipsec(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        event: IpsecEvent,
    ) {
        self.send_event(Event::new(
            EventId::new(),
            task_id,
            self.endpoint,
            dst,
            None,
            generation,
            EventClass::Reply,
            EventPayload::Ipsec(event),
        ));
    }

    /// Sends one diagnostic line. Internal lines use [`TaskId::nil`].
    pub(crate) fn log(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        level: log::Level,
        target: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.send_event(Event::log(
            self.endpoint,
            dst,
            task_id,
            generation,
            LogEvent {
                for_event_id: None,
                level,
                target: target.into(),
                message: message.into(),
            },
        ));
    }

    /// Relays one API-correlated log line to the waiting API connection.
    pub(crate) fn send_api_log(
        &self,
        task_id: TaskId,
        generation: u64,
        event: LogEvent,
    ) {
        self.send_event(Event::log(
            self.endpoint,
            Endpoint::Api,
            task_id,
            generation,
            event,
        ));
    }

    /// Sends one diagnostic line tied to a concrete event.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) fn log_for_event(
        &self,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        for_event_id: EventId,
        level: log::Level,
        target: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.send_event(Event::log(
            self.endpoint,
            dst,
            task_id,
            generation,
            LogEvent {
                for_event_id: Some(for_event_id),
                level,
                target: target.into(),
                message: message.into(),
            },
        ));
    }

    pub(crate) async fn shutdown(&self) {
        self.shutdown_to(Endpoint::Commander);
    }

    /// Confirms that this endpoint stopped.
    pub(crate) fn notify_stopped(&self) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Commander,
            None,
            0,
            EventClass::Control,
            EventPayload::EndpointStopped(self.endpoint),
        ));
    }

    /// Sends a shutdown control event to one endpoint.
    pub(crate) fn shutdown_to(&self, dst: Endpoint) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            dst,
            None,
            0,
            EventClass::Control,
            EventPayload::Shutdown,
        ));
    }

    /// Requests that the switch thread stop after all earlier events.
    pub(crate) fn stop_switch(&self) {
        self.send_event(Event::new(
            EventId::new(),
            TaskId::new(),
            self.endpoint,
            Endpoint::Log,
            None,
            0,
            EventClass::Control,
            EventPayload::StopSwitch,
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

/// Failure to receive another switch event.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventRecvError {
    Timeout,
    Disconnected,
}

/// One endpoint's switch receiver.
pub(crate) struct EventReceiver {
    rx: UnboundedReceiver<Event>,
}

impl EventReceiver {
    /// Receives the next raw event, waiting no longer than `timeout`.
    #[cfg(test)]
    pub(crate) async fn recv_event_until(
        &mut self,
        timeout: Duration,
    ) -> Result<Event, EventRecvError> {
        tokio::time::timeout(timeout, self.rx.recv())
            .await
            .map_err(|_| EventRecvError::Timeout)?
            .ok_or(EventRecvError::Disconnected)
    }

    /// Receives the next raw event.
    pub(crate) async fn recv_event(&mut self) -> Option<Event> {
        self.rx.recv().await
    }

    /// Drains every immediately available raw event.
    pub(crate) fn drain_events(&mut self) -> Vec<Event> {
        let mut drained = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(event) => drained.push(event),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                    return drained;
                }
            }
        }
    }

    /// Receives the next reconciliation hint, skipping unrelated events.
    #[cfg(test)]
    pub(crate) async fn recv_until(
        &mut self,
        timeout: Duration,
    ) -> Result<ReconcileEvent, EventRecvError> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let event = self.recv_event_until(remaining).await?;
            if let Some(reconcile) = reconcile_event(event) {
                return Ok(reconcile);
            }
            if Instant::now() >= deadline {
                return Err(EventRecvError::Timeout);
            }
        }
    }
}

/// Owner of the switch and all endpoint channel ends.
pub(crate) struct EventBus {
    switch: Option<Switch>,
    senders: [Option<UnboundedSender<Event>>; Endpoint::COUNT],
    receivers: [Option<UnboundedReceiver<Event>>; Endpoint::COUNT],
    counters: Arc<SwitchCounters>,
    shutting_down: Arc<AtomicBool>,
}

impl EventBus {
    pub(crate) fn new() -> Self {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (switch, mut ports, counters) =
            switch::switch(&Endpoint::ALL, Arc::clone(&shutting_down));
        let mut senders = std::array::from_fn(|_| None);
        let mut receivers = std::array::from_fn(|_| None);
        for endpoint in Endpoint::ALL {
            let port = ports[endpoint.index()]
                .take()
                .expect("endpoint port must exist");
            senders[endpoint.index()] = Some(port.tx);
            receivers[endpoint.index()] = Some(port.rx);
        }
        Self {
            switch: Some(switch),
            senders,
            receivers,
            counters,
            shutting_down,
        }
    }

    pub(crate) fn sender(&self, endpoint: Endpoint) -> EventSender {
        EventSender {
            endpoint,
            tx: self.senders[endpoint.index()]
                .as_ref()
                .expect("endpoint sender must exist")
                .clone(),
            counters: Arc::clone(&self.counters),
            shutting_down: Arc::clone(&self.shutting_down),
        }
    }

    pub(crate) fn take_receiver(
        &mut self,
        endpoint: Endpoint,
    ) -> EventReceiver {
        let rx = self
            .receivers
            .get_mut(endpoint.index())
            .and_then(Option::take)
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
        self.senders.fill_with(|| None);
        self.receivers.fill_with(|| None);
    }
}

#[cfg(test)]
fn reconcile_event(event: Event) -> Option<ReconcileEvent> {
    let kind = match event.payload {
        EventPayload::Reconcile(kind) => kind,
        EventPayload::Shutdown => ReconcileKind::Control,
        EventPayload::Link(LinkEvent::Observation { .. }) => {
            ReconcileKind::Observation
        }
        EventPayload::Api(_)
        | EventPayload::Link(_)
        | EventPayload::Dhcp4(_)
        | EventPayload::Dhcp6(_)
        | EventPayload::Wifi(_)
        | EventPayload::Macsec(_)
        | EventPayload::Ipsec(_)
        | EventPayload::Observe(_)
        | EventPayload::Log(_)
        | EventPayload::Operation(_)
        | EventPayload::Apply(_)
        | EventPayload::Ping { .. }
        | EventPayload::Pong { .. }
        | EventPayload::EndpointStopped(_)
        | EventPayload::StopSwitch => return None,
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
