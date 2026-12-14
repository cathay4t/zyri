// SPDX-License-Identifier: Apache-2.0

//! Monitor endpoint: link readiness waits and the low-frequency link audit.
//!
//! The monitor does not own desired or protocol state. It answers wait
//! requests from any endpoint and emits explicit link observations only when
//! that endpoint asked for them.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::task::JoinHandle;
use zyri::{
    Interface, InterfaceState, InterfaceType, LinkId, LinkSelector,
    NetworkState,
};

use crate::{
    event::{EventReceiver, EventSender},
    observation::ObservationService,
    switch::{Endpoint, Event, EventId, EventPayload, LinkEvent, TaskId},
};

const ACTIVE_AUDIT_INTERVAL: Duration = Duration::from_secs(65);
const IDLE_SCANNER_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Up { hold_for: Option<Duration> },
    Down { hold_for: Duration },
}

struct WaitEntry {
    src: Endpoint,
    task_id: TaskId,
    event_id: EventId,
    generation: u64,
    selector: LinkSelector,
    kind: WaitKind,
    since: Option<Instant>,
}

impl WaitEntry {
    fn new(
        src: Endpoint,
        task_id: TaskId,
        event_id: EventId,
        generation: u64,
        selector: LinkSelector,
        kind: WaitKind,
    ) -> Self {
        Self {
            src,
            task_id,
            event_id,
            generation,
            selector,
            kind,
            since: None,
        }
    }

    /// Evaluates the wait against one observed link.
    fn evaluate(
        &mut self,
        interface: Option<&Interface>,
        now: Instant,
    ) -> Option<Satisfied> {
        let up = interface.is_some_and(link_is_up);
        match self.kind {
            WaitKind::Up { hold_for } => {
                if !up {
                    self.since = None;
                    return None;
                }
                let since = *self.since.get_or_insert(now);
                let hold = hold_for.unwrap_or(Duration::ZERO);
                if now.saturating_duration_since(since) >= hold {
                    Some(Satisfied {
                        link: interface.map(Interface::link_id),
                        name: interface.map_or_else(String::new, |link| {
                            link.name().to_owned()
                        }),
                        up: true,
                    })
                } else {
                    None
                }
            }
            WaitKind::Down { hold_for } => {
                if up {
                    self.since = None;
                    return None;
                }
                let since = *self.since.get_or_insert(now);
                if now.saturating_duration_since(since) >= hold_for {
                    Some(Satisfied {
                        link: interface.map(Interface::link_id),
                        name: interface.map_or_else(String::new, |link| {
                            link.name().to_owned()
                        }),
                        up: false,
                    })
                } else {
                    None
                }
            }
        }
    }

    fn next_deadline(&self, audit: Instant) -> Instant {
        let hold_deadline = match (self.kind, self.since) {
            (
                WaitKind::Up {
                    hold_for: Some(hold),
                },
                Some(since),
            )
            | (WaitKind::Down { hold_for: hold }, Some(since)) => {
                Some(since + hold)
            }
            _ => None,
        };
        hold_deadline.map_or(audit, |deadline| deadline.min(audit))
    }
}

struct Satisfied {
    link: Option<LinkId>,
    name: String,
    up: bool,
}

struct MonitorEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    observation: Arc<ObservationService>,
    waits: BTreeMap<TaskId, WaitEntry>,
    next_audit: Instant,
    active: bool,
}

impl MonitorEndpoint {
    fn new(
        events: EventReceiver,
        to_switch: EventSender,
        observation: Arc<ObservationService>,
    ) -> Self {
        Self {
            events,
            to_switch,
            observation,
            waits: BTreeMap::new(),
            next_audit: Instant::now() + ACTIVE_AUDIT_INTERVAL,
            active: false,
        }
    }

    async fn run(mut self) {
        self.observation.set_monitor_active(false);
        loop {
            let now = Instant::now();
            let wake = if self.waits.is_empty() {
                now + IDLE_SCANNER_INTERVAL
            } else {
                self.waits
                    .values()
                    .map(|wait| wait.next_deadline(self.next_audit))
                    .min()
                    .unwrap_or(now + ACTIVE_AUDIT_INTERVAL)
            };
            let sleep =
                tokio::time::sleep_until(tokio::time::Instant::from_std(wake));
            tokio::select! {
                event = self.events.recv_event() => {
                    let Some(event) = event else { return };
                    if !self.handle_event(event) {
                        return;
                    }
                }
                _ = sleep => {
                    self.audit().await;
                }
            }
        }
    }

    /// Returns false when the endpoint should stop.
    fn handle_event(&mut self, event: Event) -> bool {
        let Event {
            event_id,
            task_id,
            src,
            generation,
            payload,
            ..
        } = event;
        match payload {
            EventPayload::Shutdown => {
                self.to_switch.notify_stopped();
                return false;
            }
            EventPayload::Link(LinkEvent::Observation { .. }) => {
                self.check_waits();
            }
            EventPayload::Link(LinkEvent::WaitUp { selector, hold_for }) => {
                self.waits.insert(
                    task_id,
                    WaitEntry::new(
                        src,
                        task_id,
                        event_id,
                        generation,
                        selector,
                        WaitKind::Up { hold_for },
                    ),
                );
                self.wake();
            }
            EventPayload::Link(LinkEvent::WaitDown { selector, hold_for }) => {
                self.waits.insert(
                    task_id,
                    WaitEntry::new(
                        src,
                        task_id,
                        event_id,
                        generation,
                        selector,
                        WaitKind::Down { hold_for },
                    ),
                );
                self.check_waits();
            }
            EventPayload::Link(LinkEvent::Satisfied { .. })
            | EventPayload::Api(_)
            | EventPayload::Dhcp4(_)
            | EventPayload::Dhcp6(_)
            | EventPayload::Wifi(_)
            | EventPayload::Operation(_)
            | EventPayload::Apply(_)
            | EventPayload::Log(_)
            | EventPayload::Reconcile(_)
            | EventPayload::Ping { .. }
            | EventPayload::Pong { .. }
            | EventPayload::EndpointStopped(_)
            | EventPayload::StopSwitch => {}
        }
        true
    }

    /// Activates link monitoring and requests one fresh snapshot after idle.
    fn wake(&mut self) {
        if !self.active {
            self.active = true;
            self.observation.set_monitor_active(true);
            self.request_fresh();
        } else {
            self.check_waits();
        }
    }

    fn request_fresh(&self) {
        let observation = Arc::clone(&self.observation);
        tokio::spawn(async move {
            let _ = observation.fresh_async(Duration::from_secs(2)).await;
        });
    }

    fn check_waits(&mut self) {
        let Some((snapshot, _)) = self.observation.cached() else {
            return;
        };
        self.check_waits_in(&snapshot, Instant::now());
    }

    fn check_waits_in(&mut self, snapshot: &NetworkState, now: Instant) {
        let mut satisfied = Vec::new();
        for (task_id, wait) in &mut self.waits {
            let interface = snapshot
                .interfaces
                .iter()
                .find(|interface| wait.selector.matches(interface));
            if let Some(result) = wait.evaluate(interface, now) {
                satisfied.push((*task_id, result));
            }
        }
        for (task_id, result) in satisfied {
            let Some(wait) = self.waits.remove(&task_id) else {
                continue;
            };
            self.to_switch.log(
                Endpoint::Commander,
                TaskId::nil(),
                wait.generation,
                log::Level::Debug,
                "zyrid",
                format!(
                    "monitor satisfied wait {} for {}: up={}",
                    wait.event_id, result.name, result.up
                ),
            );
            self.to_switch.wait_satisfied(
                wait.src,
                wait.task_id,
                wait.generation,
                result.link,
                result.name,
                result.up,
            );
        }
        if self.waits.is_empty() && self.active {
            self.active = false;
            self.observation.set_monitor_active(false);
        }
    }

    async fn audit(&mut self) {
        if self.waits.is_empty() {
            // The observer owns the long-lived netlink socket. Keep a
            // lightweight periodic query while idle so a missed
            // notification cannot leave a registered selector stale.
            let _ = self.observation.fresh_async(Duration::from_secs(2)).await;
            return;
        }
        self.next_audit = Instant::now() + ACTIVE_AUDIT_INTERVAL;
        let _ = self.observation.fresh_async(Duration::from_secs(2)).await;
        self.check_waits();
    }
}

/// Starts the monitor endpoint on the current Tokio runtime.
pub(crate) fn start_monitor(
    events: EventReceiver,
    to_switch: EventSender,
    observation: Arc<ObservationService>,
) -> JoinHandle<()> {
    tokio::spawn(MonitorEndpoint::new(events, to_switch, observation).run())
}

/// The link-up predicate shared by waits and activation.
pub(crate) fn link_is_up(interface: &Interface) -> bool {
    if interface.base().udev_ready == Some(false) {
        return false;
    }
    if interface.iface_type().is_physical()
        || interface.iface_type() == InterfaceType::WifiPhy
    {
        interface.base().carrier
    } else {
        interface.base().state == InterfaceState::Up
    }
}

#[cfg(test)]
#[path = "unit_tests/monitor.rs"]
mod tests;
