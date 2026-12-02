// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use zyri_model::{
    Error, ErrorCause, ErrorCode, ErrorContext, ObservedSnapshot, Retryability,
};

use crate::{
    leases::ResourceLeaseManager,
    planner::{NetworkOperation, Plan, operation_is_satisfied, verify_plan},
};

const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(5);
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
    fn observe(&self, deadline: Instant) -> Result<ObservedSnapshot, Error>;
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

    if let Err(error) = hooks.stage("verify") {
        return rollback_after_error(adapter, hooks, &mut applied, error);
    }
    if let Err(error) = check_active(hooks, "verify") {
        return rollback_after_error(adapter, hooks, &mut applied, error);
    }
    let observed = match adapter.observe(hooks.deadline()) {
        Ok(observed) => observed,
        Err(error) => {
            return rollback_after_error(adapter, hooks, &mut applied, error);
        }
    };
    if let Err(error) = verify_plan(plan, &observed) {
        return rollback_after_error(adapter, hooks, &mut applied, error);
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
mod tests {
    use std::{
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use zyri_model::{
        DesiredState, Error, ErrorCode, InterfaceKind, InterfaceProfile,
        IpFamily, IpPrefix, LinkId, LinkIncarnation, LinkSelector,
        LinkUdevState, NetworkNamespaceId, ObservedAddress, ObservedLink,
        ObservedRoute, ObservedSnapshot, Retryability, RouteId, StaticRoute,
        UdevState,
    };

    use super::{
        SimpleHooks, TransactionAdapter, TransactionHooks, execute_plan,
    };
    use crate::{
        leases::ResourceLeaseManager,
        planner::{NetworkOperation, plan_apply},
    };

    fn namespace() -> NetworkNamespaceId {
        NetworkNamespaceId::new(11, 12)
    }

    fn link_id(index: u32) -> LinkId {
        LinkId::new(namespace(), index, LinkIncarnation::new(u64::from(index)))
    }

    fn link(index: u32, name: &str) -> ObservedLink {
        ObservedLink {
            id: link_id(index),
            name: name.to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some(format!("02:00:00:00:00:{index:02x}")),
            permanent_mac: Some(format!("02:00:00:00:00:{index:02x}")),
            sysfs_path: None,
            admin_up: false,
            carrier: true,
            running: false,
            oper_state: "DOWN".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }
    }

    fn initial_snapshot() -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace(),
            links: vec![link(1, "eth0"), link(2, "eth1")],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: Default::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn profile(index: u32) -> InterfaceProfile {
        InterfaceProfile {
            id: format!("lan{index}"),
            selector: LinkSelector::Name(format!("eth{}", index - 1)),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: false,
            mtu: None,
            mac_address: None,
            addresses: vec![
                IpPrefix::new(
                    format!("192.0.2.{index}").parse().expect("address"),
                    24,
                )
                .expect("prefix"),
            ],
            dhcp4: None,
            ipv6: None,
        }
    }

    fn desired(indices: &[u32]) -> DesiredState {
        let profiles = indices.iter().copied().map(profile).collect();
        let routes = indices
            .iter()
            .map(|index| StaticRoute {
                profile: format!("lan{index}"),
                destination: None,
                gateway: Some(
                    format!("192.0.2.{index}").parse().expect("gateway"),
                ),
                preferred_source: None,
                table: 254,
                metric: None,
            })
            .collect();
        DesiredState {
            version: zyri_model::DESIRED_STATE_VERSION,
            wifi: Vec::new(),
            profiles,
            routes,
            rules: Vec::new(),
            resolver: None,
            cache: None,
        }
    }

    struct FakeAdapter {
        snapshot: Mutex<ObservedSnapshot>,
        fail_at: Mutex<Option<usize>>,
        fail_always: AtomicBool,
        fail_after_apply: AtomicBool,
        operations: Mutex<Vec<NetworkOperation>>,
        count: AtomicUsize,
        ignore_operations: AtomicBool,
        on_execute: Mutex<Option<Box<dyn Fn() + Send>>>,
    }

    impl FakeAdapter {
        fn new(snapshot: ObservedSnapshot) -> Self {
            Self {
                snapshot: Mutex::new(snapshot),
                fail_at: Mutex::new(None),
                fail_always: AtomicBool::new(false),
                fail_after_apply: AtomicBool::new(false),
                operations: Mutex::new(Vec::new()),
                count: AtomicUsize::new(0),
                ignore_operations: AtomicBool::new(false),
                on_execute: Mutex::new(None),
            }
        }

        fn operations(&self) -> Vec<NetworkOperation> {
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl TransactionAdapter for FakeAdapter {
        fn execute(
            &self,
            operation: &NetworkOperation,
            _deadline: Instant,
        ) -> Result<(), Error> {
            let index = self.count.fetch_add(1, Ordering::AcqRel) + 1;
            let exact_failure = self
                .fail_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some_and(|fail_at| fail_at == index);
            let repeated_failure = self.fail_always.load(Ordering::Acquire)
                && self
                    .fail_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_some_and(|fail_at| index >= fail_at);
            let injected_failure = exact_failure || repeated_failure;
            if injected_failure
                && !self.fail_after_apply.load(Ordering::Acquire)
            {
                return Err(Error::new(
                    ErrorCode::Io,
                    "injected operation failure",
                    Retryability::AfterDelay,
                ));
            }
            if let Some(callback) = self
                .on_execute
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                callback();
            }
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(operation.clone());
            if !self.ignore_operations.load(Ordering::Acquire) {
                apply_operation(
                    &mut self
                        .snapshot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    operation,
                );
            }
            if injected_failure {
                return Err(Error::new(
                    ErrorCode::Io,
                    "operation applied before its acknowledgement failed",
                    Retryability::AfterDelay,
                ));
            }
            Ok(())
        }

        fn observe(
            &self,
            _deadline: Instant,
        ) -> Result<ObservedSnapshot, Error> {
            Ok(self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone())
        }
    }

    fn apply_operation(
        snapshot: &mut ObservedSnapshot,
        operation: &NetworkOperation,
    ) {
        match operation {
            NetworkOperation::SetAdminState { link, up } => {
                if let Some(item) =
                    snapshot.links.iter_mut().find(|item| item.id == *link)
                {
                    item.admin_up = *up;
                }
            }
            NetworkOperation::AddAddress(id) => {
                if !snapshot.addresses.iter().any(|item| item.id == *id) {
                    snapshot.addresses.push(ObservedAddress {
                        id: id.clone(),
                        link: id.link,
                        family: IpFamily::of(id.address),
                        address: id.address,
                        prefix_len: id.prefix_len,
                        scope: "universe".to_owned(),
                        flags: 0,
                        label: None,
                        preferred_lifetime_seconds: None,
                        valid_lifetime_seconds: None,
                    });
                }
            }
            NetworkOperation::AddAddressWithLifetime(address) => {
                let id = &address.id;
                if let Some(item) =
                    snapshot.addresses.iter_mut().find(|item| item.id == *id)
                {
                    item.preferred_lifetime_seconds =
                        address.preferred_lifetime_seconds;
                    item.valid_lifetime_seconds =
                        address.valid_lifetime_seconds;
                } else {
                    snapshot.addresses.push(ObservedAddress {
                        id: id.clone(),
                        link: id.link,
                        family: IpFamily::of(id.address),
                        address: id.address,
                        prefix_len: id.prefix_len,
                        scope: "universe".to_owned(),
                        flags: 0,
                        label: None,
                        preferred_lifetime_seconds: address
                            .preferred_lifetime_seconds,
                        valid_lifetime_seconds: address.valid_lifetime_seconds,
                    });
                }
            }
            NetworkOperation::RemoveAddress(id) => {
                snapshot.addresses.retain(|item| item.id != *id);
            }
            NetworkOperation::AddRoute(route) => {
                if !snapshot.routes.iter().any(|item| {
                    item.output_link == Some(route.link)
                        && item.destination == route.destination
                        && item.gateway == route.gateway
                        && item.id.table == route.table
                }) {
                    snapshot.routes.push(ObservedRoute {
                        id: RouteId {
                            network_namespace: namespace(),
                            family: route.family,
                            destination: route.destination,
                            table: route.table,
                            priority: route.metric,
                        },
                        destination: route.destination,
                        gateway: route.gateway,
                        source: route.preferred_source,
                        output_link: Some(route.link),
                        protocol: match route.protocol {
                            crate::planner::ManagedRouteProtocol::Static => {
                                "static"
                            }
                            crate::planner::ManagedRouteProtocol::Dhcp => {
                                "dhcp"
                            }
                            crate::planner::ManagedRouteProtocol::Ra => "ra",
                        }
                        .to_owned(),
                        scope: "universe".to_owned(),
                        kind: "unicast".to_owned(),
                        flags: 0,
                        lifetime_seconds: None,
                    });
                }
            }
            NetworkOperation::RemoveRoute(route) => {
                snapshot.routes.retain(|item| {
                    !(item.output_link == Some(route.link)
                        && item.destination == route.destination
                        && item.gateway == route.gateway
                        && item.id.table == route.table)
                });
            }
            NetworkOperation::SetMtu { .. }
            | NetworkOperation::SetMacAddress { .. }
            | NetworkOperation::AddRule(_)
            | NetworkOperation::RemoveRule(_) => {}
        }
    }

    fn hooks() -> SimpleHooks {
        SimpleHooks::new(Instant::now() + Duration::from_secs(2))
    }

    #[test]
    fn successful_apply_commits_and_idempotent_reapply_is_empty() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        let leases = ResourceLeaseManager::new();
        let desired = desired(&[1]);
        let plan = plan_apply(&desired, None, &initial).expect("plan");
        let outcome =
            execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
                .expect("transaction");
        assert!(outcome.operation_count >= 3);

        let after = adapter.observe(Instant::now()).expect("observed");
        let replan =
            plan_apply(&desired, Some(&desired), &after).expect("replan");
        assert!(replan.is_empty());
    }

    #[test]
    fn verification_failure_rolls_back_applied_operations() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        adapter.ignore_operations.store(true, Ordering::Release);
        let leases = ResourceLeaseManager::new();
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");

        let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
            .expect_err("verification must fail");
        assert_eq!(error.code(), ErrorCode::Conflict);
        let operations = adapter.operations();
        assert!(operations.len() > plan.resources[0].operations.len());
        assert!(matches!(
            operations.last(),
            Some(NetworkOperation::SetAdminState { up: false, .. })
        ));
    }

    #[test]
    fn partial_route_failure_rolls_back_prior_address_and_link_changes() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
        *adapter
            .fail_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(plan.resources[0].operations.len());
        let leases = ResourceLeaseManager::new();

        let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
            .expect_err("operation must fail");
        assert_eq!(error.code(), ErrorCode::Io);
        assert!(adapter.operations().iter().any(|operation| {
            matches!(operation, NetworkOperation::RemoveAddress(_))
        }));
        assert!(!leases.is_leased(plan.resources[0].lease));
    }

    #[test]
    fn address_failure_rolls_back_the_link_change() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
        let fail_at = plan.resources[0]
            .operations
            .iter()
            .position(|operation| {
                matches!(operation.operation, NetworkOperation::AddAddress(_))
            })
            .expect("address operation")
            + 1;
        *adapter
            .fail_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fail_at);
        let leases = ResourceLeaseManager::new();

        let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
            .expect_err("address operation must fail");
        assert_eq!(error.code(), ErrorCode::Io);
        assert!(matches!(
            adapter.operations().last(),
            Some(NetworkOperation::SetAdminState { up: false, .. })
        ));
        assert!(!leases.is_leased(plan.resources[0].lease));
    }

    #[test]
    fn failed_acknowledgement_rolls_back_the_observed_mutation() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
        *adapter
            .fail_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(plan.resources[0].operations.len());
        adapter.fail_after_apply.store(true, Ordering::Release);
        let leases = ResourceLeaseManager::new();

        let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
            .expect_err("operation acknowledgement must fail");
        assert_eq!(error.code(), ErrorCode::Io);
        let observed = adapter.observe(Instant::now()).expect("final state");
        assert!(!observed.links[0].admin_up);
        assert!(observed.addresses.is_empty());
        assert!(observed.routes.is_empty());
        assert!(!leases.is_leased(plan.resources[0].lease));
    }

    #[test]
    fn cancellation_stops_before_the_next_operation_and_rolls_back() {
        let initial = initial_snapshot();
        let adapter = Arc::new(FakeAdapter::new(initial.clone()));
        let flag = Arc::new(AtomicBool::new(false));
        let callback_flag = Arc::clone(&flag);
        *adapter
            .on_execute
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(Box::new(move || {
                callback_flag.store(true, Ordering::Release);
            }));

        struct FlagHooks {
            flag: Arc<AtomicBool>,
            deadline: Instant,
        }
        impl TransactionHooks for FlagHooks {
            fn stage(&self, _stage: &str) -> Result<(), Error> {
                Ok(())
            }
            fn is_cancelled(&self) -> bool {
                self.flag.load(Ordering::Acquire)
            }
            fn deadline(&self) -> Instant {
                self.deadline
            }
        }

        let hooks = FlagHooks {
            flag,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
        let leases = ResourceLeaseManager::new();
        let error =
            execute_plan(&plan, adapter.as_ref(), &leases, &hooks, || Ok(()))
                .expect_err("transaction must cancel");
        assert_eq!(error.code(), ErrorCode::Cancelled);
    }

    #[test]
    fn unrelated_link_transactions_run_concurrently() {
        let initial = initial_snapshot();
        let adapter = Arc::new(FakeAdapter::new(initial.clone()));
        let leases = Arc::new(ResourceLeaseManager::new());
        let barrier = Arc::new(Barrier::new(2));
        let callback_count = Arc::new(AtomicUsize::new(0));
        let callback_barrier = Arc::clone(&barrier);
        let callback_counter = Arc::clone(&callback_count);
        *adapter
            .on_execute
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(Box::new(move || {
                if callback_counter.fetch_add(1, Ordering::AcqRel) < 2 {
                    callback_barrier.wait();
                }
            }));

        let first_plan =
            plan_apply(&desired(&[1]), None, &initial).expect("first plan");
        let second_plan =
            plan_apply(&desired(&[2]), None, &initial).expect("second plan");
        let first_adapter = Arc::clone(&adapter);
        let first_leases = Arc::clone(&leases);
        let first = thread::spawn(move || {
            execute_plan(
                &first_plan,
                first_adapter.as_ref(),
                &first_leases,
                &hooks(),
                || Ok(()),
            )
        });
        barrier.wait();
        let second_adapter = Arc::clone(&adapter);
        let second_leases = Arc::clone(&leases);
        let second = thread::spawn(move || {
            execute_plan(
                &second_plan,
                second_adapter.as_ref(),
                &second_leases,
                &hooks(),
                || Ok(()),
            )
        });
        barrier.wait();
        first.join().expect("first").expect("first succeeds");
        second.join().expect("second").expect("second succeeds");
    }

    #[test]
    fn rollback_failure_is_not_reported_as_success() {
        let initial = initial_snapshot();
        let adapter = FakeAdapter::new(initial.clone());
        adapter.ignore_operations.store(true, Ordering::Release);
        adapter.fail_always.store(true, Ordering::Release);
        *adapter
            .fail_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(2);
        let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
        let leases = ResourceLeaseManager::new();
        let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
            .expect_err("rollback failure must remain a failure");
        assert_eq!(error.code(), ErrorCode::StateCorrupt);
    }
}
