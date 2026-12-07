// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use crate::{
    Error, ErrorCause, ErrorCode, ErrorContext, NetworkState, Retryability,
    engine::{
        leases::ResourceLeaseManager,
        planner::{
            NetworkOperation, Plan, operation_is_satisfied, verification_error,
            verify_plan_details,
        },
    },
};

const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(5);
const VERIFICATION_INTERVAL: Duration = Duration::from_secs(1);
const VERIFICATION_REPAIR_DELAY: Duration = Duration::from_secs(5);
const VERIFICATION_SLEEP_SLICE: Duration = Duration::from_millis(100);
static NEXT_TRANSACTION_ID: AtomicU64 = AtomicU64::new(1);

/// Kernel adapter used by the transaction executor.
pub trait TransactionAdapter {
    /// Executes one reversible operation before the supplied deadline.
    fn execute(
        &self,
        operation: &NetworkOperation,
        deadline: Instant,
    ) -> Result<(), Error>;

    /// Returns a fresh observation after all operations have been applied.
    fn observe(&self, deadline: Instant) -> Result<NetworkState, Error>;
}

/// Job lifecycle callbacks used while the transaction runs.
pub trait TransactionHooks {
    /// Records the current transaction stage.
    fn stage(&self, stage: &str) -> Result<(), Error>;

    /// Returns whether the caller has requested cancellation.
    fn is_cancelled(&self) -> bool;

    /// Returns the absolute operation deadline.
    fn deadline(&self) -> Instant;

    /// Returns a stable transaction owner identifier.
    fn owner(&self) -> u64 {
        NEXT_TRANSACTION_ID.fetch_add(1, Ordering::AcqRel)
    }
}

/// Hooks for direct engine use and tests.
#[derive(Debug, Clone)]
pub struct SimpleHooks {
    deadline: Instant,
    cancelled: bool,
    stages: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl SimpleHooks {
    /// Creates hooks with no cancellation and one absolute deadline.
    #[must_use]
    pub fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            cancelled: false,
            stages: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// Cancels an active transaction.
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }

    /// Returns the stages observed by this hook instance.
    #[must_use]
    pub fn stages(&self) -> Vec<String> {
        self.stages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl TransactionHooks for SimpleHooks {
    fn stage(&self, stage: &str) -> Result<(), Error> {
        self.stages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(stage.to_owned());
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    fn deadline(&self) -> Instant {
        self.deadline
    }
}

/// Successful transaction summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionOutcome {
    pub operation_count: usize,
    pub resource_count: usize,
}

/// Executes, verifies, and commits a plan, rolling back every applied
/// operation if execution, verification, or commit fails.
pub fn execute_plan<A, H, C>(
    plan: &Plan,
    adapter: &A,
    leases: &ResourceLeaseManager,
    hooks: &H,
    commit: C,
) -> Result<TransactionOutcome, Error>
where
    A: TransactionAdapter + ?Sized,
    H: TransactionHooks + ?Sized,
    C: FnOnce() -> Result<(), Error>,
{
    execute_plan_with_verification(plan, adapter, leases, hooks, true, commit)
}

/// Executes and commits a plan without the post-apply verification stage.
///
/// Execution failures still trigger the normal inverse-operation rollback.
pub fn execute_plan_without_verify<A, H, C>(
    plan: &Plan,
    adapter: &A,
    leases: &ResourceLeaseManager,
    hooks: &H,
    commit: C,
) -> Result<TransactionOutcome, Error>
where
    A: TransactionAdapter + ?Sized,
    H: TransactionHooks + ?Sized,
    C: FnOnce() -> Result<(), Error>,
{
    execute_plan_with_verification(plan, adapter, leases, hooks, false, commit)
}

fn execute_plan_with_verification<A, H, C>(
    plan: &Plan,
    adapter: &A,
    leases: &ResourceLeaseManager,
    hooks: &H,
    verify: bool,
    commit: C,
) -> Result<TransactionOutcome, Error>
where
    A: TransactionAdapter + ?Sized,
    H: TransactionHooks + ?Sized,
    C: FnOnce() -> Result<(), Error>,
{
    hooks.stage("prepare")?;
    check_active(hooks, "prepare")?;

    let owner = hooks.owner();
    let mut acquired = Vec::new();
    let mut applied = Vec::new();
    let mut operation_count = 0;
    for resource in &plan.resources {
        let lease = match leases.try_acquire(resource.lease, owner) {
            Ok(lease) => lease,
            Err(error) => {
                return rollback_after_error(
                    adapter,
                    hooks,
                    &mut applied,
                    profile_error(resource.profile.as_deref(), error),
                );
            }
        };
        acquired.push(lease);
        if let Err(error) = hooks.stage("execute") {
            return rollback_after_error(adapter, hooks, &mut applied, error);
        }
        for planned in &resource.operations {
            if let Err(error) = check_active(hooks, "execute") {
                return rollback_after_error(
                    adapter,
                    hooks,
                    &mut applied,
                    error,
                );
            }
            if let Err(error) =
                adapter.execute(&planned.operation, hooks.deadline())
            {
                let rollback_probe_deadline = Instant::now() + ROLLBACK_TIMEOUT;
                let error = match adapter.observe(rollback_probe_deadline) {
                    Ok(observed)
                        if operation_is_satisfied(
                            &planned.operation,
                            &observed,
                        ) =>
                    {
                        applied.push(planned.inverse.clone());
                        operation_error(
                            resource.profile.as_deref(),
                            &planned.operation,
                            error,
                        )
                    }
                    Ok(_) => operation_error(
                        resource.profile.as_deref(),
                        &planned.operation,
                        error,
                    ),
                    Err(observe_error) => Error::new(
                        ErrorCode::StateCorrupt,
                        "failed operation outcome could not be verified",
                        Retryability::AfterExternalChange,
                    )
                    .with_context(
                        ErrorContext::default()
                            .with_operation("rollback")
                            .with_profile(
                                resource
                                    .profile
                                    .as_deref()
                                    .unwrap_or("namespace"),
                            )
                            .with_resource_id(planned.operation.resource_id()),
                    )
                    .with_cause(ErrorCause::new(format!(
                        "execute error: {error}; observation error: \
                         {observe_error}"
                    ))),
                };
                return rollback_after_error(
                    adapter,
                    hooks,
                    &mut applied,
                    error,
                );
            }
            operation_count += 1;
            applied.push(planned.inverse.clone());
        }
    }

    if verify {
        if let Err(error) = hooks.stage("verify") {
            return rollback_after_error(adapter, hooks, &mut applied, error);
        }
        if let Err(error) =
            verify_until_satisfied(plan, adapter, hooks, &mut applied)
        {
            return rollback_after_error(adapter, hooks, &mut applied, error);
        }
    }

    if let Err(error) = hooks.stage("finalize") {
        return rollback_after_error(adapter, hooks, &mut applied, error);
    }
    if let Err(error) = check_active(hooks, "finalize") {
        return rollback_after_error(adapter, hooks, &mut applied, error);
    }
    if let Err(error) = commit() {
        return rollback_after_error(adapter, hooks, &mut applied, error);
    }

    drop(acquired);
    Ok(TransactionOutcome {
        operation_count,
        resource_count: plan.resources.len(),
    })
}

fn verify_until_satisfied<A, H>(
    plan: &Plan,
    adapter: &A,
    hooks: &H,
    applied: &mut Vec<NetworkOperation>,
) -> Result<(), Error>
where
    A: TransactionAdapter + ?Sized,
    H: TransactionHooks + ?Sized,
{
    let started = Instant::now();
    let mut next_repair = Some(started + VERIFICATION_REPAIR_DELAY);
    let mut next_check = started;
    let mut last_failure = None;

    loop {
        if hooks.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "transaction verification was cancelled",
                Retryability::Never,
            )
            .with_context(ErrorContext::default().with_operation("verify")));
        }
        let now = Instant::now();
        if now >= hooks.deadline() {
            return Err(last_failure.unwrap_or_else(|| {
                Error::new(
                    ErrorCode::Timeout,
                    "transaction verification deadline elapsed",
                    Retryability::AfterDelay,
                )
                .with_context(ErrorContext::default().with_operation("verify"))
            }));
        }

        if now >= next_check {
            let observed = adapter.observe(hooks.deadline())?;
            let failures = verify_plan_details(plan, &observed);
            if failures.is_empty() {
                return Ok(());
            }
            last_failure = Some(verification_error(&failures));

            if next_repair.is_some_and(|deadline| now >= deadline) {
                for resource in &plan.resources {
                    for planned in &resource.operations {
                        if operation_is_satisfied(&planned.operation, &observed)
                        {
                            continue;
                        }
                        adapter
                            .execute(&planned.operation, hooks.deadline())?;
                        if !applied
                            .iter()
                            .any(|inverse| inverse == &planned.inverse)
                        {
                            applied.push(planned.inverse.clone());
                        }
                    }
                }
                next_repair = None;
                next_check = Instant::now();
                continue;
            }
            next_check = now + VERIFICATION_INTERVAL;
        }

        let now = Instant::now();
        let until_check = next_check.saturating_duration_since(now);
        let until_repair = next_repair.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(now)
        });
        let until_deadline = hooks.deadline().saturating_duration_since(now);
        let wait = until_check
            .min(until_repair)
            .min(until_deadline)
            .min(VERIFICATION_SLEEP_SLICE);
        if wait.is_zero() {
            continue;
        }
        std::thread::sleep(wait);
    }
}

fn check_active<H: TransactionHooks + ?Sized>(
    hooks: &H,
    operation: &str,
) -> Result<(), Error> {
    if hooks.is_cancelled() {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "transaction was cancelled",
            Retryability::Never,
        )
        .with_context(ErrorContext::default().with_operation(operation)));
    }
    if Instant::now() >= hooks.deadline() {
        return Err(Error::new(
            ErrorCode::Timeout,
            "transaction deadline elapsed",
            Retryability::AfterDelay,
        )
        .with_context(ErrorContext::default().with_operation(operation)));
    }
    Ok(())
}

fn rollback_after_error<A, H>(
    adapter: &A,
    hooks: &H,
    applied: &mut Vec<NetworkOperation>,
    original: Error,
) -> Result<TransactionOutcome, Error>
where
    A: TransactionAdapter + ?Sized,
    H: TransactionHooks + ?Sized,
{
    let _ = hooks.stage("rollback");
    let rollback_deadline = Instant::now() + ROLLBACK_TIMEOUT;
    let mut failures = Vec::new();
    while let Some(operation) = applied.pop() {
        if let Err(error) = adapter.execute(&operation, rollback_deadline) {
            failures.push(error);
        }
    }
    if failures.is_empty() {
        return Err(original);
    }
    let rollback_summary = failures
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    Err(Error::new(
        ErrorCode::StateCorrupt,
        format!(
            "transaction failed and {rollback_count} rollback operation(s) \
             also failed: {rollback_summary}",
            rollback_count = failures.len()
        ),
        Retryability::AfterExternalChange,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("rollback")
            .with_resource_id("transaction"),
    )
    .with_cause(ErrorCause::new(original.to_string())))
}

fn operation_error(
    profile: Option<&str>,
    operation: &NetworkOperation,
    error: Error,
) -> Error {
    error.with_context(
        ErrorContext::default()
            .with_operation("execute")
            .with_profile(profile.unwrap_or("namespace"))
            .with_resource_id(operation.resource_id()),
    )
}

fn profile_error(profile: Option<&str>, error: Error) -> Error {
    error.with_context(
        ErrorContext::default()
            .with_operation("acquire_resource_lease")
            .with_profile(profile.unwrap_or("namespace")),
    )
}

#[cfg(test)]
#[path = "../unit_tests/engine/transaction.rs"]
mod tests;
