// SPDX-License-Identifier: Apache-2.0

//! Supervised IPsec endpoint.
//!
//! The endpoint owns the only `IpsecService` instance. Desired-state
//! synchronization carries a generation; a command older than the last
//! applied generation is rejected without touching worker state.

use std::path::PathBuf;

use zyri::{Error, ErrorCode, Retryability};
use zyri_ipc::IpsecStatus;
use zyri_netconf::IpsecService;

use crate::{
    event::{EventReceiver, EventSender},
    switch::{Endpoint, EventPayload, IpsecEvent},
};

struct IpsecEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    service: IpsecService,
    last_generation: u64,
}

impl IpsecEndpoint {
    fn new(
        events: EventReceiver,
        to_switch: EventSender,
        root: PathBuf,
    ) -> Self {
        Self {
            events,
            to_switch,
            service: IpsecService::new(root),
            last_generation: 0,
        }
    }

    async fn run(mut self) {
        while let Some(event) = self.events.recv_event().await {
            let task_id = event.task_id;
            let generation = event.generation;
            match event.payload {
                EventPayload::Shutdown => break,
                EventPayload::Ipsec(IpsecEvent::Sync {
                    generation,
                    configs,
                }) => {
                    let result = if generation < self.last_generation {
                        Err(Error::new(
                            ErrorCode::Cancelled,
                            format!(
                                "ignored stale IPsec generation {generation}; \
                                 already applied {}",
                                self.last_generation
                            ),
                            Retryability::AfterExternalChange,
                        ))
                    } else {
                        self.last_generation = generation;
                        self.service.configure(configs)
                    };
                    self.to_switch.reply_ipsec(
                        Endpoint::Commander,
                        task_id,
                        generation,
                        IpsecEvent::SyncResult { generation, result },
                    );
                }
                EventPayload::Ipsec(IpsecEvent::Status) => {
                    let status = self.status();
                    self.to_switch.reply_ipsec(
                        Endpoint::Commander,
                        task_id,
                        generation,
                        IpsecEvent::StatusResult(Box::new(status)),
                    );
                }
                EventPayload::Ipsec(
                    IpsecEvent::SyncResult { .. } | IpsecEvent::StatusResult(_),
                ) => {}
                EventPayload::Api(_)
                | EventPayload::Link(_)
                | EventPayload::Dhcp4(_)
                | EventPayload::Dhcp6(_)
                | EventPayload::Wifi(_)
                | EventPayload::Macsec(_)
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

    fn status(&mut self) -> IpsecStatus {
        let mut links = self
            .service
            .status()
            .into_iter()
            .map(|status| zyri_ipc::IpsecLinkStatus {
                profile: status.profile,
                state: status.state,
                error: status.error,
            })
            .collect::<Vec<_>>();
        links.sort_by(|left, right| left.profile.cmp(&right.profile));
        IpsecStatus { links }
    }
}

/// Starts the supervised IPsec endpoint on the current Tokio runtime.
pub(crate) fn start_ipsec_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
    root: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(IpsecEndpoint::new(events, to_switch, root).run())
}
