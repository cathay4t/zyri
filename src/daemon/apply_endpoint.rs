// SPDX-License-Identifier: Apache-2.0

//! Apply executor endpoint.
//!
//! Each request runs on a newly spawned thread. The configuration service
//! holds the one global apply lock, so transactions are serialized while
//! query requests remain independent.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use tokio::task::JoinHandle as TokioJoinHandle;

use crate::{
    configuration::ConfigurationService,
    event::{EventReceiver, EventSender},
    operation::OperationHandle,
    switch::{ApplyEvent, Endpoint, EventPayload, TaskId},
};

const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_secs(120);
const APPLY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

static NEXT_OPERATION_ID: AtomicU64 = AtomicU64::new(1);

struct RunningOperation {
    task_id: TaskId,
    cancel: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct ApplyEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    configuration: Arc<ConfigurationService>,
    running: Mutex<BTreeMap<u64, RunningOperation>>,
}

impl ApplyEndpoint {
    fn new(
        events: EventReceiver,
        to_switch: EventSender,
        configuration: Arc<ConfigurationService>,
    ) -> Self {
        Self {
            events,
            to_switch,
            configuration,
            running: Mutex::new(BTreeMap::new()),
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
            if let EventPayload::Apply(request) = event.payload {
                if matches!(request, ApplyEvent::Cancel) {
                    self.cancel(event.task_id);
                } else {
                    self.submit(
                        event.task_id,
                        event.generation,
                        event.timeout,
                        request,
                    );
                }
            }
        }
        self.shutdown().await;
        self.to_switch.notify_stopped();
    }

    fn submit(
        &self,
        task_id: TaskId,
        generation: u64,
        timeout: Option<Duration>,
        request: ApplyEvent,
    ) {
        if matches!(request, ApplyEvent::Cancel) {
            return;
        }
        let operation_id =
            NEXT_OPERATION_ID.fetch_add(1, Ordering::AcqRel).max(1);
        let deadline =
            Instant::now() + timeout.unwrap_or(DEFAULT_APPLY_TIMEOUT);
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
            .name(format!("zyri-apply-{operation_id}"))
            .spawn(move || {
                let result = match request {
                    ApplyEvent::Apply { desired, options } => configuration
                        .apply_direct(&operation, *desired, options),
                    ApplyEvent::Up { name, snapshot } => {
                        configuration.up_direct(&operation, &name, &snapshot)
                    }
                    ApplyEvent::Down { name, snapshot } => {
                        configuration.down_direct(&operation, &name, &snapshot)
                    }
                    ApplyEvent::WifiConnect {
                        ssid,
                        password,
                        hidden,
                        snapshot,
                    } => configuration.wifi_connect_direct(
                        &operation, ssid, password, hidden, &snapshot,
                    ),
                    ApplyEvent::Cancel => unreachable!("cancel handled above"),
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
                self.running
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        operation_id,
                        RunningOperation {
                            task_id,
                            cancel,
                            handle,
                        },
                    );
            }
            Err(error) => {
                let error = zyri::Error::from_io(
                    "spawn apply operation thread",
                    &error,
                );
                self.to_switch.reply_operation(
                    Endpoint::Commander,
                    task_id,
                    generation,
                    operation_id,
                    Err(error),
                );
            }
        }
        self.reap_finished();
    }

    fn cancel(&self, task_id: TaskId) {
        let running = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for operation in running.values() {
            if operation.task_id == task_id {
                operation.cancel.store(true, Ordering::Release);
            }
        }
    }

    fn reap_finished(&self) {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let finished = running
            .iter()
            .filter(|(_, operation)| operation.handle.is_finished())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in finished {
            if let Some(operation) = running.remove(&id) {
                let _ = operation.handle.join();
            }
        }
    }

    async fn shutdown(&self) {
        let operations = {
            let mut running = self
                .running
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *running)
        };
        for operation in operations.values() {
            operation.cancel.store(true, Ordering::Release);
        }
        let deadline = Instant::now() + APPLY_SHUTDOWN_TIMEOUT;
        for (id, operation) in operations {
            while !operation.handle.is_finished() {
                if Instant::now() >= deadline {
                    log::warn!(
                        target: "zyrid",
                        "apply operation {id} did not stop before shutdown"
                    );
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = operation.handle.join();
        }
    }
}

/// Starts the apply executor endpoint on the current Tokio runtime.
pub(crate) fn start_apply_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
    configuration: Arc<ConfigurationService>,
) -> TokioJoinHandle<()> {
    tokio::spawn(ApplyEndpoint::new(events, to_switch, configuration).run())
}
