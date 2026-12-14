// SPDX-License-Identifier: Apache-2.0

//! Operation context shared by apply and protocol endpoints.
//!
//! The context carries a deadline and cancellation flag without tying the
//! operation body to the job manager. Apply threads and protocol endpoints
//! create their own context and publish progress through the event switch.

use std::{
    collections::HashMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use zyri::{Error, ErrorCode, ErrorContext, Retryability};

use crate::{
    event::EventSender,
    jobs::JobContext,
    switch::{Endpoint, EventClass, OperationEvent, TaskId},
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
                format!("operation {} was cancelled during {operation}", self.id()),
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

impl OperationContext for JobContext {
    fn id(&self) -> u64 {
        self.id().get()
    }

    fn deadline(&self) -> Instant {
        self.deadline()
    }

    fn stage(&self, stage: &str) -> Result<(), Error> {
        JobContext::stage(self, stage)
    }

    fn is_cancelled(&self) -> bool {
        JobContext::is_cancelled(self)
    }

    fn check_active(&self, operation: &str) -> Result<(), Error> {
        JobContext::check_active(self, operation)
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

    pub(crate) fn task_id(&self) -> TaskId {
        self.task_id
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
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

    pub(crate) fn complete(
        &self,
        task_id: TaskId,
        result: Result<(), Error>,
    ) {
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
