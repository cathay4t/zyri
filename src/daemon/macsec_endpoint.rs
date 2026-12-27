// SPDX-License-Identifier: Apache-2.0

//! Supervised MACsec endpoint.
//!
//! The endpoint owns the only `MacsecService` instance. Desired-state
//! synchronization carries a generation; a command older than the last
//! applied generation is rejected without touching worker state.

use zyri::{Error, ErrorCode, Retryability};
use zyri_ipc::MacsecStatus;
use zyri_netconf::MacsecService;

use crate::{
    event::{EventReceiver, EventSender},
    switch::{Endpoint, EventPayload, MacsecEvent},
};

struct MacsecEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    service: MacsecService,
    last_generation: u64,
}

impl MacsecEndpoint {
    fn new(events: EventReceiver, to_switch: EventSender) -> Self {
        Self {
            events,
            to_switch,
            service: MacsecService::start(Vec::new())
                .expect("empty MACsec service starts without workers"),
            last_generation: 0,
        }
    }

    async fn run(mut self) {
        while let Some(event) = self.events.recv_event().await {
            let task_id = event.task_id;
            let generation = event.generation;
            match event.payload {
                EventPayload::Shutdown => break,
                EventPayload::Macsec(MacsecEvent::Sync {
                    generation,
                    configs,
                }) => {
                    let result = if generation < self.last_generation {
                        Err(Error::new(
                            ErrorCode::Cancelled,
                            format!(
                                "ignored stale MACsec generation \
                                 {generation}; already applied {}",
                                self.last_generation
                            ),
                            Retryability::AfterExternalChange,
                        ))
                    } else {
                        self.last_generation = generation;
                        self.service.configure(configs)
                    };
                    self.to_switch.reply_macsec(
                        Endpoint::Commander,
                        task_id,
                        generation,
                        MacsecEvent::SyncResult { generation, result },
                    );
                }
                EventPayload::Macsec(MacsecEvent::Status) => {
                    self.to_switch.reply_macsec(
                        Endpoint::Commander,
                        task_id,
                        generation,
                        MacsecEvent::StatusResult(Box::new(self.status())),
                    );
                }
                EventPayload::Macsec(
                    MacsecEvent::SyncResult { .. }
                    | MacsecEvent::StatusResult(_),
                ) => {}
                EventPayload::Api(_)
                | EventPayload::Link(_)
                | EventPayload::Dhcp4(_)
                | EventPayload::Dhcp6(_)
                | EventPayload::Wifi(_)
                | EventPayload::Ipsec(_)
                | EventPayload::Operation(_)
                | EventPayload::Apply(_)
                | EventPayload::Log(_)
                | EventPayload::Reconcile(_)
                | EventPayload::Observe(_)
                | EventPayload::Ping { .. }
                | EventPayload::Pong { .. }
                | EventPayload::EndpointStopped(_)
                | EventPayload::StopSwitch => {}
            }
        }
        self.service.shutdown();
        self.to_switch.notify_stopped();
    }

    fn status(&self) -> MacsecStatus {
        let mut links = self
            .service
            .status()
            .into_iter()
            .map(|status| zyri_ipc::MacsecLinkStatus {
                profile: status.profile,
                interface: status.interface,
                state: status.state,
                error: status.error,
            })
            .collect::<Vec<_>>();
        links.sort_by(|left, right| left.profile.cmp(&right.profile));
        MacsecStatus { links }
    }
}

/// Starts the supervised MACsec endpoint on the current Tokio runtime.
pub(crate) fn start_macsec_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(MacsecEndpoint::new(events, to_switch).run())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use tokio::sync::Notify;

    use super::*;
    use crate::{
        event::EventBus,
        switch::{Endpoint, EventPayload, MacsecEvent, TaskId},
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_generations_are_rejected_and_shutdown_is_acknowledged() {
        let mut bus = EventBus::new();
        let mut commander = bus.take_receiver(Endpoint::Commander);
        let macsec_events = bus.take_receiver(Endpoint::Macsec);
        let sender = bus.sender(Endpoint::Commander);
        let switch = bus.take_switch();
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let switch_thread =
            std::thread::spawn(move || switch.run(stop, notify));
        let endpoint =
            start_macsec_endpoint(macsec_events, bus.sender(Endpoint::Macsec));

        sender.send_macsec_command(
            TaskId::new(),
            2,
            Duration::from_secs(1),
            MacsecEvent::Sync {
                generation: 2,
                configs: Vec::new(),
            },
        );
        let first = commander
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("newer generation reply");
        let EventPayload::Macsec(MacsecEvent::SyncResult {
            generation: 2,
            result,
        }) = first.payload
        else {
            panic!("unexpected first reply: {first:?}");
        };
        assert!(result.is_ok());

        sender.send_macsec_command(
            TaskId::new(),
            1,
            Duration::from_secs(1),
            MacsecEvent::Sync {
                generation: 1,
                configs: Vec::new(),
            },
        );
        let second = commander
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("stale generation reply");
        let EventPayload::Macsec(MacsecEvent::SyncResult {
            generation: 1,
            result,
        }) = second.payload
        else {
            panic!("unexpected second reply: {second:?}");
        };
        assert_eq!(result.unwrap_err().code(), zyri::ErrorCode::Cancelled);

        sender.shutdown_to(Endpoint::Macsec);
        let stopped = commander
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("shutdown acknowledgement");
        assert!(matches!(
            stopped.payload,
            EventPayload::EndpointStopped(Endpoint::Macsec)
        ));
        endpoint.await.expect("MACsec endpoint stopped");

        drop(sender);
        drop(bus);
        switch_thread
            .join()
            .expect("switch thread")
            .expect("switch");
    }
}
