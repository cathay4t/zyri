// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use zyri::{
    Error, ErrorCode, Interface, InterfaceKind, IpFamily, IpPrefix,
    LinkSelector, NetworkOperation, NetworkState, Retryability, RouteEntry,
    StaticRoute, plan_apply, verify_plan_details,
};

use super::{
    SimpleHooks, TransactionAdapter, TransactionHooks, execute_plan,
    execute_plan_without_verify,
};
use crate::{
    leases::ResourceLeaseManager,
    test_support::{
        configured_state, interface, live_interface, running_state,
    },
};

fn link(index: u32, name: &str) -> Interface {
    let mut interface =
        live_interface(index, name, InterfaceKind::Ethernet, true);
    interface.base_mut().state = zyri::InterfaceState::Down;
    interface.base_mut().mac_address =
        Some(format!("02:00:00:00:00:{index:02x}"));
    interface.base_mut().permanent_mac_address =
        Some(format!("02:00:00:00:00:{index:02x}"));
    interface
}

fn initial_snapshot() -> NetworkState {
    running_state(vec![link(1, "eth0"), link(2, "eth1")])
}

fn profile(index: u32) -> Interface {
    interface(
        &format!("lan{index}"),
        LinkSelector::Name(format!("eth{}", index - 1)),
        InterfaceKind::Ethernet,
        true,
        false,
        None,
        None,
        vec![
            IpPrefix::new(
                format!("192.0.2.{index}").parse().expect("address"),
                24,
            )
            .expect("prefix"),
        ],
        None,
        None,
    )
}

fn desired(indices: &[u32]) -> NetworkState {
    let profiles = indices.iter().copied().map(profile).collect();
    let routes = indices
        .iter()
        .map(|index| StaticRoute {
            profile: Some(format!("lan{index}")),
            destination: None,
            gateway: Some(format!("192.0.2.{index}").parse().expect("gateway")),
            preferred_source: None,
            table: 254,
            metric: None,

            ..Default::default()
        })
        .collect();
    configured_state(profiles, routes, Vec::new(), Vec::new())
}

struct FakeAdapter {
    snapshot: Mutex<NetworkState>,
    fail_at: Mutex<Option<usize>>,
    fail_always: AtomicBool,
    fail_after_apply: AtomicBool,
    operations: Mutex<Vec<NetworkOperation>>,
    count: AtomicUsize,
    ignore_operations: AtomicBool,
    apply_after_attempt: Mutex<Option<usize>>,
    on_execute: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl FakeAdapter {
    fn new(snapshot: NetworkState) -> Self {
        Self {
            snapshot: Mutex::new(snapshot),
            fail_at: Mutex::new(None),
            fail_always: AtomicBool::new(false),
            fail_after_apply: AtomicBool::new(false),
            operations: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
            ignore_operations: AtomicBool::new(false),
            apply_after_attempt: Mutex::new(None),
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
        if injected_failure && !self.fail_after_apply.load(Ordering::Acquire) {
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
        let apply_after = *self
            .apply_after_attempt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.ignore_operations.load(Ordering::Acquire)
            && apply_after.is_none_or(|after| index > after)
        {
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

    fn observe(&self, _deadline: Instant) -> Result<NetworkState, Error> {
        Ok(self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone())
    }
}

fn apply_operation(snapshot: &mut NetworkState, operation: &NetworkOperation) {
    match operation {
        NetworkOperation::SetAdminState { link, up } => {
            if let Some(interface) = snapshot
                .interfaces
                .as_mut_slice()
                .iter_mut()
                .find(|interface| interface.link_id() == *link)
            {
                interface.base_mut().state = if *up {
                    zyri::InterfaceState::Up
                } else {
                    zyri::InterfaceState::Down
                };
            }
        }
        NetworkOperation::AddAddress(id) => {
            let Some(interface) = snapshot
                .interfaces
                .as_mut_slice()
                .iter_mut()
                .find(|interface| interface.link_id() == id.link)
            else {
                return;
            };
            let base = interface.base_mut();
            let family = IpFamily::of(id.address);
            let addresses = match family {
                IpFamily::Ipv4 => base
                    .ipv4
                    .get_or_insert_with(|| zyri::InterfaceIpv4 {
                        enabled: Some(true),
                        ..zyri::InterfaceIpv4::default()
                    })
                    .addresses
                    .get_or_insert_with(Vec::new),
                IpFamily::Ipv6 => base
                    .ipv6
                    .get_or_insert_with(|| zyri::InterfaceIpv6 {
                        enabled: Some(true),
                        ..zyri::InterfaceIpv6::default()
                    })
                    .addresses
                    .get_or_insert_with(Vec::new),
            };
            if !addresses.iter().any(|address| {
                address.ip == id.address
                    && address.prefix_length == id.prefix_len
            }) {
                addresses.push(zyri::InterfaceIpAddr {
                    ip: id.address,
                    prefix_length: id.prefix_len,
                    valid_life_time: None,
                    preferred_life_time: None,
                });
            }
        }
        NetworkOperation::AddAddressWithLifetime(address) => {
            apply_operation(
                snapshot,
                &NetworkOperation::AddAddress(address.id.clone()),
            );
        }
        NetworkOperation::RemoveAddress(id) => {
            let Some(interface) = snapshot
                .interfaces
                .as_mut_slice()
                .iter_mut()
                .find(|interface| interface.link_id() == id.link)
            else {
                return;
            };
            let base = interface.base_mut();
            for addresses in [
                base.ipv4.as_mut().and_then(|ipv4| ipv4.addresses.as_mut()),
                base.ipv6.as_mut().and_then(|ipv6| ipv6.addresses.as_mut()),
            ]
            .into_iter()
            .flatten()
            {
                addresses.retain(|address| {
                    address.ip != id.address
                        || address.prefix_length != id.prefix_len
                });
            }
        }
        NetworkOperation::AddRoute(route) => {
            snapshot.routes.running.get_or_insert_with(Vec::new).push(
                RouteEntry {
                    state: None,
                    destination: Some(route.destination.map_or_else(
                        || match route.family {
                            IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                            IpFamily::Ipv6 => "::/0".to_owned(),
                        },
                        |destination| destination.to_string(),
                    )),
                    next_hop_interface: Some(route.link_name.clone()),
                    next_hop_address: route
                        .gateway
                        .map(|gateway| gateway.to_string()),
                    metric: route.metric.map(i64::from),
                    table_id: Some(route.table),
                    route_type: None,
                    source: route
                        .preferred_source
                        .map(|source| source.to_string()),

                    ..Default::default()
                },
            );
        }
        NetworkOperation::RemoveRoute(route) => {
            if let Some(routes) = snapshot.routes.running.as_mut() {
                routes.retain(|item| {
                    item.next_hop_interface.as_deref()
                        != Some(route.link_name.as_str())
                        || item.destination
                            != Some(route.destination.map_or_else(
                                || match route.family {
                                    IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                                    IpFamily::Ipv6 => "::/0".to_owned(),
                                },
                                |destination| destination.to_string(),
                            ))
                        || network_gateway(item) != route.gateway
                        || item.table_id != Some(route.table)
                });
            }
        }
        NetworkOperation::SetLinkName { link, name } => {
            if let Some(interface) = snapshot
                .interfaces
                .as_mut_slice()
                .iter_mut()
                .find(|interface| interface.link_id() == *link)
            {
                interface.base_mut().name.clone_from(name);
            }
        }
        NetworkOperation::SetIpv4Forwarding {
            link, forwarding, ..
        } => {
            if let Some(interface) = snapshot
                .interfaces
                .as_mut_slice()
                .iter_mut()
                .find(|interface| interface.link_id() == *link)
            {
                interface
                    .base_mut()
                    .ipv4
                    .get_or_insert_with(|| zyri::InterfaceIpv4 {
                        enabled: Some(true),
                        ..zyri::InterfaceIpv4::default()
                    })
                    .forwarding = Some(*forwarding);
            }
        }
        NetworkOperation::SetMtu { .. }
        | NetworkOperation::SetMacAddress { .. }
        | NetworkOperation::AddRule(_)
        | NetworkOperation::RemoveRule(_)
        | NetworkOperation::CreateVirtualLink(_)
        | NetworkOperation::DeleteVirtualLink(_)
        | NetworkOperation::SetController { .. }
        | NetworkOperation::SetBondPort { .. }
        | NetworkOperation::SetBridgePort { .. }
        | NetworkOperation::SetBridgeVlan { .. }
        | NetworkOperation::SetWireguard { .. }
        | NetworkOperation::SetEthtoolFeatures { .. }
        | NetworkOperation::SetEthtoolCoalesce { .. }
        | NetworkOperation::SetEthtoolRing { .. }
        | NetworkOperation::SetEthtoolFec { .. } => {}
    }
}

fn network_gateway(route: &RouteEntry) -> Option<std::net::IpAddr> {
    route
        .next_hop_address
        .as_deref()
        .and_then(|value| value.parse().ok())
        .filter(|address: &std::net::IpAddr| !address.is_unspecified())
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
    let outcome = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
        .expect("transaction");
    assert!(outcome.operation_count >= 3);

    let after = adapter.observe(Instant::now()).expect("observed");
    let replan = plan_apply(&desired, Some(&desired), &after).expect("replan");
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
fn no_verify_commits_without_observing_divergent_state() {
    let initial = initial_snapshot();
    let adapter = FakeAdapter::new(initial.clone());
    adapter.ignore_operations.store(true, Ordering::Release);
    let leases = ResourceLeaseManager::new();
    let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");

    execute_plan_without_verify(&plan, &adapter, &leases, &hooks(), || Ok(()))
        .expect("no-verify transaction");
    assert!(!adapter.operations().is_empty());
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
    assert!(
        !observed
            .interfaces
            .get("eth0")
            .expect("eth0")
            .base()
            .state
            .is_up()
    );
    assert!(observed.routes.running.as_ref().is_none_or(Vec::is_empty));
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

#[test]
fn verification_reports_every_failed_expectation() {
    let initial = initial_snapshot();
    let adapter = FakeAdapter::new(initial.clone());
    adapter.ignore_operations.store(true, Ordering::Release);
    let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
    let failures = verify_plan_details(&plan, &initial);
    assert!(failures.len() > 1, "test plan must have several failures");
    let leases = ResourceLeaseManager::new();

    let error = execute_plan(&plan, &adapter, &leases, &hooks(), || Ok(()))
        .expect_err("verification must fail");
    assert_eq!(error.code(), ErrorCode::Conflict);
    assert!(
        error
            .to_string()
            .contains(&format!("{} expectation(s)", failures.len())),
        "verification error must include every failed expectation: {error}"
    );
}

#[test]
fn unsatisfied_operations_are_repaired_once_at_five_seconds() {
    let initial = initial_snapshot();
    let adapter = FakeAdapter::new(initial.clone());
    let plan = plan_apply(&desired(&[1]), None, &initial).expect("plan");
    let original_operations = plan.resources[0].operations.len();
    *adapter
        .apply_after_attempt
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(original_operations);
    let leases = ResourceLeaseManager::new();
    let hooks = SimpleHooks::new(Instant::now() + Duration::from_secs(7));
    let started = Instant::now();

    execute_plan(&plan, &adapter, &leases, &hooks, || Ok(()))
        .expect("verification repair must converge");
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "delta repair must wait for the five-second checkpoint"
    );
    assert!(adapter.operations().len() > original_operations);
    assert!(!leases.is_leased(plan.resources[0].lease));
}
