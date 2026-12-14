// SPDX-License-Identifier: Apache-2.0

//! Wi-Fi command and association endpoint.
//!
//! The commander publishes Wi-Fi commands through the event switch instead of
//! calling the Wi-Fi manager directly. Query replies stay correlated by task
//! ID, while explicit connects run as cancellable blocking operations.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use tokio::task::JoinHandle as TokioJoinHandle;
use zyri::{Error, ErrorCode, Retryability};

use crate::{
    configuration::ConfigurationService,
    event::{EventReceiver, EventSender},
    operation::{OperationHandle, next_operation_id},
    switch::{
        Endpoint, EventClass, EventPayload, TaskId, WifiEvent, WifiReply,
    },
};

const DEFAULT_WIFI_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
const WIFI_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct RunningConnect {
    task_id: TaskId,
    cancel: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct WifiEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    configuration: Arc<ConfigurationService>,
    connects: Mutex<BTreeMap<u64, RunningConnect>>,
}

impl WifiEndpoint {
    fn new(
        events: EventReceiver,
        to_switch: EventSender,
        configuration: Arc<ConfigurationService>,
    ) -> Self {
        Self {
            events,
            to_switch,
            configuration,
            connects: Mutex::new(BTreeMap::new()),
        }
    }

    async fn run(mut self) {
        loop {
            let Some(event) = self.events.recv_event().await else {
                break;
            };
            if matches!(event.payload, EventPayload::Shutdown) {
                break;
            }
            let EventPayload::Wifi(wifi_event) = event.payload else {
                continue;
            };
            match wifi_event {
                WifiEvent::QueryStatus { snapshot } => {
                    self.run_query(
                        event.task_id,
                        event.generation,
                        move |service| status(service, snapshot),
                    )
                    .await;
                }
                WifiEvent::QueryScan {
                    snapshot,
                    interface,
                    hidden_ssids,
                    dump,
                } => {
                    self.run_query(
                        event.task_id,
                        event.generation,
                        move |service| {
                            scan(
                                service,
                                *snapshot,
                                interface,
                                hidden_ssids,
                                dump,
                            )
                        },
                    )
                    .await;
                }
                WifiEvent::Control { enabled, snapshot } => {
                    self.run_query(
                        event.task_id,
                        event.generation,
                        move |service| control(service, enabled, *snapshot),
                    )
                    .await;
                }
                WifiEvent::Connect {
                    ssid,
                    password,
                    hidden,
                    snapshot,
                } => {
                    self.submit_connect(
                        event.task_id,
                        event.generation,
                        event.timeout,
                        ssid,
                        password,
                        hidden,
                        *snapshot,
                    );
                }
                WifiEvent::Cancel => self.cancel(event.task_id),
                WifiEvent::Configured
                | WifiEvent::LinkUp { .. }
                | WifiEvent::LinkDown { .. }
                | WifiEvent::Failed { .. }
                | WifiEvent::Reply(_) => {}
            }
            self.reap_finished();
        }
        self.shutdown().await;
        self.to_switch.notify_stopped();
    }

    async fn run_query<F>(&self, task_id: TaskId, generation: u64, query: F)
    where
        F: FnOnce(&ConfigurationService) -> Result<WifiReply, Error>
            + Send
            + 'static,
    {
        let configuration = Arc::clone(&self.configuration);
        let to_switch = self.to_switch.clone();
        // Wi-Fi status and scans may block on shuli or nl80211. Keep the
        // endpoint's asynchronous runtime free by running them off-thread.
        let task = tokio::task::spawn_blocking(move || {
            let result = query(&configuration);
            to_switch.notify_wifi(
                Endpoint::Commander,
                task_id,
                generation,
                EventClass::Reply,
                WifiEvent::Reply(result),
            );
        });
        if task.await.is_err() {
            log::warn!(
                target: "zyrid",
                "Wi-Fi query reply task failed for task {task_id}"
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_connect(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Option<Duration>,
        ssid: String,
        password: Option<String>,
        hidden: bool,
        snapshot: zyri::NetworkState,
    ) {
        let operation_id = next_operation_id();
        let deadline =
            Instant::now() + timeout.unwrap_or(DEFAULT_WIFI_CONNECT_TIMEOUT);
        let configuration = Arc::clone(&self.configuration);
        let to_switch = self.to_switch.clone();
        let operation = OperationHandle::new(
            operation_id,
            task_id,
            generation,
            deadline,
            to_switch.clone(),
        );
        let cancel = operation.cancel_flag();
        let handle = thread::Builder::new()
            .name(format!("zyri-wifi-{operation_id}"))
            .spawn(move || {
                let result = if !configuration.wifi_enabled() {
                    Err(Error::new(
                        ErrorCode::Conflict,
                        "WIFI is off",
                        Retryability::AfterExternalChange,
                    ))
                } else {
                    configuration.wifi_connect_direct(
                        &operation, ssid, password, hidden, &snapshot,
                    )
                };
                to_switch.reply_operation(
                    Endpoint::Commander,
                    task_id,
                    generation,
                    operation_id,
                    result,
                );
            });
        match handle {
            Ok(handle) => {
                self.connects
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        operation_id,
                        RunningConnect {
                            task_id,
                            cancel,
                            handle,
                        },
                    );
            }
            Err(error) => {
                self.to_switch.reply_operation(
                    Endpoint::Commander,
                    task_id,
                    generation,
                    operation_id,
                    Err(Error::from_io("spawn Wi-Fi connect thread", &error)),
                );
            }
        }
    }

    fn cancel(&self, task_id: TaskId) {
        let connects = self
            .connects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for connect in connects.values() {
            if connect.task_id == task_id {
                connect.cancel.store(true, Ordering::Release);
            }
        }
    }

    fn reap_finished(&self) {
        let mut connects = self
            .connects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let finished = connects
            .iter()
            .filter(|(_, connect)| connect.handle.is_finished())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in finished {
            if let Some(connect) = connects.remove(&id) {
                let _ = connect.handle.join();
            }
        }
    }

    async fn shutdown(&self) {
        let connects = {
            let mut connects = self
                .connects
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *connects)
        };
        for connect in connects.values() {
            connect.cancel.store(true, Ordering::Release);
        }
        let deadline = Instant::now() + WIFI_SHUTDOWN_TIMEOUT;
        for (id, connect) in connects {
            while !connect.handle.is_finished() {
                if Instant::now() >= deadline {
                    log::warn!(
                        target: "zyrid",
                        "Wi-Fi connect operation {id} did not stop before \
                         shutdown"
                    );
                    self.configuration.shutdown_wifi();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = connect.handle.join();
        }
        self.configuration.shutdown_wifi();
    }
}

fn status(
    service: &ConfigurationService,
    snapshot: Option<Box<zyri::NetworkState>>,
) -> Result<WifiReply, Error> {
    let mut snapshot = snapshot;
    if let Some(snapshot) = snapshot.as_mut() {
        service.overlay_wifi(snapshot);
    }
    let status = service.wifi_status(snapshot.as_deref());
    Ok(WifiReply::Status {
        status: Box::new(status),
        observed: snapshot,
    })
}

fn scan(
    service: &ConfigurationService,
    mut snapshot: zyri::NetworkState,
    interface: Option<String>,
    mut hidden_ssids: Vec<String>,
    dump: bool,
) -> Result<WifiReply, Error> {
    if !dump && !service.wifi_enabled() {
        return Err(Error::new(
            ErrorCode::Conflict,
            "WIFI is off",
            Retryability::AfterExternalChange,
        ));
    }
    service.overlay_wifi(&mut snapshot);
    let wifi = service.wifi_status(Some(&snapshot));
    let available = snapshot
        .interfaces
        .iter()
        .filter(|interface| {
            interface.iface_type() == zyri::InterfaceType::WifiPhy
        })
        .map(|interface| interface.name().to_owned())
        .collect::<Vec<_>>();
    if let Some(interface) = interface.as_deref()
        && !available.iter().any(|name| name == interface)
    {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("Wi-Fi interface {interface:?} is not present"),
            Retryability::Never,
        ));
    }
    let interfaces = interface
        .as_ref()
        .map_or_else(|| available.clone(), |name| vec![name.clone()]);
    if !dump {
        for link in &wifi.links {
            if let Some(observed) = &link.observed
                && !hidden_ssids.contains(&observed.ssid)
            {
                hidden_ssids.push(observed.ssid.clone());
            }
        }
    }
    let results = zyri_netconf::scan(&interfaces, &hidden_ssids, dump)?;
    let mut active_ssids = wifi
        .links
        .iter()
        .filter_map(|link| {
            link.observed.as_ref().map(|observed| observed.ssid.clone())
        })
        .collect::<Vec<_>>();
    active_ssids.sort();
    active_ssids.dedup();
    Ok(WifiReply::Scan {
        results,
        active_ssids,
    })
}

fn control(
    service: &ConfigurationService,
    enabled: bool,
    mut snapshot: zyri::NetworkState,
) -> Result<WifiReply, Error> {
    service.overlay_wifi(&mut snapshot);
    service.wifi_control(enabled, &snapshot)?;
    Ok(WifiReply::Control)
}

/// Starts the Wi-Fi command endpoint on the current Tokio runtime.
pub(crate) fn start_wifi_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
    configuration: Arc<ConfigurationService>,
) -> TokioJoinHandle<()> {
    tokio::spawn(WifiEndpoint::new(events, to_switch, configuration).run())
}
