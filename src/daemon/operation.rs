// SPDX-License-Identifier: Apache-2.0

//! Operation context shared by apply and protocol endpoints.
//!
//! The context carries a deadline and cancellation flag without tying the
//! operation body to a scheduler. Apply threads and protocol endpoints
//! create their own context and publish progress through the event switch.

use std::{
    collections::HashMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    time::Instant,
};

use tokio::sync::oneshot;
use zyri::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_ipc::{Dhcp4Status, Ipv6Status};

use crate::{
    event::EventSender,
    switch::{
        Endpoint, EventClass, IpsecEvent, MacsecEvent, ObservationSnapshot,
        OperationEvent, TaskId, WifiReply,
    },
};

/// Common interface used by transaction bodies.
pub(crate) trait OperationContext: Send + Sync {
    fn id(&self) -> u64;

    fn deadline(&self) -> Instant;

    fn stage(&self, stage: &str) -> Result<(), Error>;

    fn is_cancelled(&self) -> bool;

    fn check_active(&self, operation: &str) -> Result<(), Error> {
        if self.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "operation {} was cancelled during {operation}",
                    self.id()
                ),
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation(operation)
                    .with_transaction_id(self.id().to_string()),
            ));
        }
        if Instant::now() >= self.deadline() {
            return Err(Error::new(
                ErrorCode::Timeout,
                format!("operation {} exceeded its deadline", self.id()),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation(operation)
                    .with_transaction_id(self.id().to_string()),
            ));
        }
        Ok(())
    }
}

static NEXT_OPERATION_ID: AtomicU64 = AtomicU64::new(1);

/// Allocates a process-local operation identifier.
pub(crate) fn next_operation_id() -> u64 {
    NEXT_OPERATION_ID.fetch_add(1, Ordering::AcqRel).max(1)
}

/// Context owned by one direct apply or protocol operation.
pub(crate) struct OperationHandle {
    id: u64,
    task_id: TaskId,
    generation: u64,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    to_switch: Option<EventSender>,
}

impl OperationHandle {
    pub(crate) fn new(
        id: u64,
        task_id: TaskId,
        generation: u64,
        deadline: Instant,
        to_switch: EventSender,
    ) -> Self {
        Self {
            id,
            task_id,
            generation,
            deadline,
            cancelled: Arc::new(AtomicBool::new(false)),
            to_switch: Some(to_switch),
        }
    }

    #[cfg(test)]
    pub(crate) fn detached(id: u64, deadline: Instant) -> Self {
        Self {
            id,
            task_id: TaskId::new(),
            generation: 0,
            deadline,
            cancelled: Arc::new(AtomicBool::new(false)),
            to_switch: None,
        }
    }

    pub(crate) fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }
}

impl OperationContext for OperationHandle {
    fn id(&self) -> u64 {
        self.id
    }

    fn deadline(&self) -> Instant {
        self.deadline
    }

    fn stage(&self, stage: &str) -> Result<(), Error> {
        self.check_active("stage")?;
        log::debug!(target: "zyrid", "operation {} entered stage {stage}", self.id);
        if let Some(to_switch) = self.to_switch.as_ref() {
            to_switch.notify_operation(
                Endpoint::Commander,
                self.task_id,
                self.generation,
                EventClass::Progress,
                OperationEvent::Progress {
                    operation: self.id,
                    stage: stage.to_owned(),
                },
            );
        }
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Completion slot for one apply request.
pub(crate) struct OperationWaiter {
    result: Mutex<Option<Result<(), Error>>>,
    changed: Condvar,
}

impl OperationWaiter {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            changed: Condvar::new(),
        }
    }

    fn complete(&self, result: Result<(), Error>) {
        let mut slot = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(result);
            self.changed.notify_all();
        }
    }

    /// Waits until the operation completes or the deadline expires.
    pub(crate) fn wait(
        &self,
        deadline: Instant,
    ) -> Result<Result<(), Error>, ()> {
        let mut slot = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(result) = slot.take() {
                return Ok(result);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let (next, timeout) = self
                .changed
                .wait_timeout(slot, deadline - now)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
            if timeout.timed_out() && slot.is_none() {
                return Err(());
            }
        }
    }
}

/// Apply requests waiting for their terminal operation result.
#[derive(Default)]
pub(crate) struct PendingOperations {
    map: Mutex<HashMap<TaskId, Arc<OperationWaiter>>>,
}

impl PendingOperations {
    pub(crate) fn register(&self, task_id: TaskId) -> Arc<OperationWaiter> {
        let waiter = Arc::new(OperationWaiter::new());
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id, Arc::clone(&waiter));
        waiter
    }

    pub(crate) fn complete(&self, task_id: TaskId, result: Result<(), Error>) {
        let waiter = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
        if let Some(waiter) = waiter {
            waiter.complete(result);
        }
    }

    pub(crate) fn remove(&self, task_id: TaskId) {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
    }
}

/// One terminal query response from a protocol endpoint.
#[derive(Debug, Clone)]
pub(crate) enum QueryReply {
    Dhcp4(Box<Dhcp4Status>),
    Dhcp6(Box<Ipv6Status>),
    Wifi(Result<WifiReply, Error>),
    Macsec(Result<MacsecEvent, Error>),
    Ipsec(Result<IpsecEvent, Error>),
}

pub(crate) struct QueryWaiter {
    reply: Mutex<Option<QueryReply>>,
    changed: Condvar,
}

impl QueryWaiter {
    fn new() -> Self {
        Self {
            reply: Mutex::new(None),
            changed: Condvar::new(),
        }
    }

    fn complete(&self, reply: QueryReply) {
        let mut slot = self
            .reply
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(reply);
            self.changed.notify_all();
        }
    }

    pub(crate) fn wait(&self, deadline: Instant) -> Result<QueryReply, ()> {
        let mut slot = self
            .reply
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(reply) = slot.take() {
                return Ok(reply);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let (next, timeout) = self
                .changed
                .wait_timeout(slot, deadline - now)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
            if timeout.timed_out() && slot.is_none() {
                return Err(());
            }
        }
    }
}

/// Shared commander-side request state.
#[derive(Clone, Default)]
pub(crate) struct CommanderState {
    pub operations: Arc<PendingOperations>,
    pub queries: Arc<PendingQueries>,
    pub observations: Arc<PendingObservationQueries>,
}

/// Query requests waiting for a protocol endpoint response.
#[derive(Default)]
pub(crate) struct PendingQueries {
    map: Mutex<HashMap<TaskId, Arc<QueryWaiter>>>,
}

impl PendingQueries {
    pub(crate) fn register(&self, task_id: TaskId) -> Arc<QueryWaiter> {
        let waiter = Arc::new(QueryWaiter::new());
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id, Arc::clone(&waiter));
        waiter
    }

    pub(crate) fn complete(&self, task_id: TaskId, reply: QueryReply) {
        let waiter = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
        if let Some(waiter) = waiter {
            waiter.complete(reply);
        }
    }

    pub(crate) fn remove(&self, task_id: TaskId) {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
    }
}

type ObservationResult = Result<ObservationSnapshot, Error>;

enum ObservationWaiter {
    Async(oneshot::Sender<ObservationResult>),
    Blocking(SyncSender<ObservationResult>),
}

/// Live state queries waiting for the commander's observation reply.
#[derive(Default)]
pub(crate) struct PendingObservationQueries {
    map: Mutex<HashMap<TaskId, ObservationWaiter>>,
}

impl PendingObservationQueries {
    pub(crate) fn register_async(
        &self,
        task_id: TaskId,
    ) -> oneshot::Receiver<ObservationResult> {
        let (reply, receiver) = oneshot::channel();
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id, ObservationWaiter::Async(reply));
        receiver
    }

    pub(crate) fn register_blocking(
        &self,
        task_id: TaskId,
    ) -> mpsc::Receiver<ObservationResult> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id, ObservationWaiter::Blocking(reply));
        receiver
    }

    pub(crate) fn complete(&self, task_id: TaskId, result: ObservationResult) {
        let waiter = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
        if let Some(waiter) = waiter {
            match waiter {
                ObservationWaiter::Async(reply) => {
                    let _ = reply.send(result);
                }
                ObservationWaiter::Blocking(reply) => {
                    let _ = reply.send(result);
                }
            }
        }
    }

    pub(crate) fn remove(&self, task_id: TaskId) {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
    }
}
