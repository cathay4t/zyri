use std::sync::{Arc, RwLock};
#[cfg(feature = "core-network")]
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(feature = "core-network")]
use zyri_engine::{
    ActivationTracker, NetworkOperation, Plan, ResourceLeaseKey,
    ResourceLeaseManager, SimpleHooks, TransactionAdapter, TransactionHooks,
    classify_profile, execute_plan, plan_apply, plan_boot_rules,
    plan_carrier_activation, plan_profile_restore,
};
use zyri_model::{DesiredState, Error, ErrorCode, Retryability};
#[cfg(feature = "core-network")]
use zyri_model::{ErrorContext, LinkId, ObservedSnapshot};
#[cfg(feature = "core-network")]
use zyri_proto::{BootActivationState, BootActivationStatus, JobId};
use zyri_proto::{JobDetails, PersistenceStatus};

#[cfg(feature = "core-network")]
use crate::jobs::{APPLY_JOB_STAGES, JobContext};
#[cfg(feature = "core-network")]
use crate::persistence::PendingTransaction;
use crate::persistence::{LoadedConfiguration, PersistenceStore};
use crate::{jobs::JobManager, observation::ObservationService};

#[cfg(feature = "core-network")]
const RECONCILE_INTERVAL: Duration = Duration::from_millis(100);
#[cfg(feature = "core-network")]
const BOOT_JOB_DEADLINE_MS: u64 = 30_000;

#[derive(Debug, Clone, Default)]
struct CommittedState {
    revision: u64,
    desired: Option<DesiredState>,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Default)]
struct BootRuntime {
    statuses: Vec<BootActivationStatus>,
    active: BTreeSet<ResourceLeaseKey>,
    attempted: BTreeSet<(ResourceLeaseKey, u64, u64)>,
    jobs: BTreeMap<ResourceLeaseKey, JobId>,
    completed_states: BTreeMap<ResourceLeaseKey, BootActivationState>,
    errors: BTreeMap<String, Error>,
    explicitly_applied_revision: Option<u64>,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Clone)]
struct BootResourceMetadata {
    lease: ResourceLeaseKey,
    resource_name: String,
    generation: u64,
    active_after_success: bool,
    carrier_ready: bool,
}

/// Durable committed desired state and network transaction coordinator.
pub(crate) struct ConfigurationService {
    state: RwLock<CommittedState>,
    #[cfg(feature = "core-network")]
    commit_lock: Mutex<()>,
    #[cfg(feature = "core-network")]
    observation: Arc<ObservationService>,
    persistence: Arc<PersistenceStore>,
    #[cfg(feature = "core-network")]
    leases: ResourceLeaseManager,
    #[cfg(feature = "core-network")]
    activation: Mutex<ActivationTracker>,
    #[cfg(feature = "core-network")]
    executor: zyri_linux::NetworkExecutor,
    #[cfg(feature = "core-network")]
    boot: Mutex<BootRuntime>,
}

impl ConfigurationService {
    /// Creates the coordinator around the daemon observation service.
    pub(crate) fn new(
        observation: Arc<ObservationService>,
        persistence: Arc<PersistenceStore>,
        loaded: Option<LoadedConfiguration>,
    ) -> Self {
        #[cfg(not(feature = "core-network"))]
        let _ = observation;
        let state = loaded.map_or_else(CommittedState::default, |loaded| {
            CommittedState {
                revision: loaded.revision,
                desired: Some(loaded.desired),
            }
        });
        Self {
            state: RwLock::new(state),
            #[cfg(feature = "core-network")]
            commit_lock: Mutex::new(()),
            #[cfg(feature = "core-network")]
            observation,
            persistence,
            #[cfg(feature = "core-network")]
            leases: ResourceLeaseManager::new(),
            #[cfg(feature = "core-network")]
            activation: Mutex::new(ActivationTracker::new()),
            #[cfg(feature = "core-network")]
            executor: zyri_linux::NetworkExecutor::new(),
            #[cfg(feature = "core-network")]
            boot: Mutex::new(BootRuntime::default()),
        }
    }

    /// Returns the current non-secret desired state.
    pub(crate) fn show(&self) -> (u64, Option<DesiredState>) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.revision, state.desired.clone())
    }

    /// Returns a stable status summary without secret material.
    pub(crate) fn summary(&self) -> String {
        let (revision, desired) = self.show();
        let summary = match desired {
            None => "no desired configuration loaded".to_owned(),
            Some(desired) => format!(
                "revision {revision}: {} interfaces, {} routes, {} rules",
                desired.profiles.len(),
                desired.routes.len(),
                desired.rules.len()
            ),
        };
        if self.persistence.status().state
            == zyri_proto::PersistenceState::Degraded
        {
            format!("{summary} (degraded restore)")
        } else {
            summary
        }
    }

    /// Returns non-secret durable-state health and latest boot status.
    pub(crate) fn persistence_status(&self) -> PersistenceStatus {
        let status = self.persistence.status();
        #[cfg(feature = "core-network")]
        {
            let mut status = status;
            let boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut statuses = boot.statuses.clone();
            for activation in &mut statuses {
                let key = activation.link.map(ResourceLeaseKey::Link);
                if let Some(error) = boot.errors.get(&activation.profile) {
                    activation.state = BootActivationState::Failed;
                    activation.error = Some(error.clone());
                } else if key.is_some_and(|key| boot.active.contains(&key)) {
                    activation.state = BootActivationState::Applying;
                } else if let Some(state) =
                    key.and_then(|key| boot.completed_states.get(&key))
                {
                    activation.state = *state;
                }
                activation.job_id =
                    key.and_then(|key| boot.jobs.get(&key).copied());
            }
            status.boot_activations = statuses;
            if !boot.errors.is_empty() {
                status.state = zyri_proto::PersistenceState::Degraded;
                if status.error.is_none() {
                    status.error = boot.errors.values().next().cloned();
                }
            }
            status
        }
        #[cfg(not(feature = "core-network"))]
        {
            status
        }
    }

    /// Returns the persisted root-only secret sentinel.
    pub(crate) fn secret_material(&self) -> Result<String, Error> {
        self.persistence.secret_material()
    }

    /// Validates and enqueues an asynchronous apply transaction.
    pub(crate) fn start_apply(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        configuration: DesiredState,
        job_deadline_ms: u64,
    ) -> Result<JobDetails, Error> {
        configuration.validate()?;
        #[cfg(not(feature = "core-network"))]
        {
            let _ = (manager, job_deadline_ms);
            Err(Error::new(
                ErrorCode::UnsupportedCapability,
                "network apply requires the core-network feature",
                Retryability::Never,
            ))
        }
        #[cfg(feature = "core-network")]
        {
            let service = Arc::clone(self);
            manager.start_job(
                job_deadline_ms,
                APPLY_JOB_STAGES,
                move |context| service.apply(context, &configuration),
            )
        }
    }

    /// Starts the daemon reconciliation thread.
    #[cfg(feature = "core-network")]
    pub(crate) fn start_reconciler(
        self: &Arc<Self>,
        manager: Arc<JobManager>,
        stop: Arc<AtomicBool>,
    ) -> Result<JoinHandle<()>, Error> {
        let service = Arc::clone(self);
        thread::Builder::new()
            .name("zyrid-config-reconciler".to_owned())
            .spawn(move || {
                let mut processed_generation = 0;
                while !stop.load(Ordering::Acquire) {
                    if let Some((snapshot, _)) = service.observation.cached()
                        && snapshot.generation > processed_generation
                    {
                        let _ = service
                            .reconcile_boot_activation(&manager, &snapshot);
                        let _ =
                            service.reconcile_auto_connect(&manager, &snapshot);
                        processed_generation = snapshot.generation;
                    }
                    match service.observation.wait_for_change(
                        processed_generation,
                        RECONCILE_INTERVAL,
                    ) {
                        Ok(snapshot) => {
                            let _ = service
                                .reconcile_boot_activation(&manager, &snapshot);
                            let _ = service
                                .reconcile_auto_connect(&manager, &snapshot);
                            processed_generation = snapshot.generation;
                        }
                        Err(error) if error.code() == ErrorCode::Timeout => {}
                        Err(_) => thread::sleep(RECONCILE_INTERVAL),
                    }
                }
            })
            .map_err(|error| {
                Error::from_io("spawn configuration reconciler", &error)
            })
    }

    #[cfg(feature = "core-network")]
    fn apply(
        self: &Arc<Self>,
        context: &JobContext,
        desired: &DesiredState,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_job(error, context.id()))?;
        let (base_revision, previous) = self.show();
        let plan = plan_apply(desired, previous.as_ref(), &observed)
            .map_err(|error| with_job(error, context.id()))?;
        let transaction_id = context.id().get();
        let journal_transaction = previous.as_ref() != Some(desired);
        if journal_transaction {
            self.persistence
                .begin_transaction(transaction_id, base_revision, desired)
                .map_err(|error| with_job(error, context.id()))?;
        }
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = JobHooks { context };
        let result =
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                self.commit_apply(base_revision, desired, transaction_id)
            })
            .map(|_| ())
            .map_err(|error| with_job(error, context.id()));
        if journal_transaction
            && result
                .as_ref()
                .is_err_and(|error| error.code() != ErrorCode::StateCorrupt)
        {
            let _ = self.persistence.finish_transaction(transaction_id);
        }
        result
    }

    #[cfg(feature = "core-network")]
    fn commit_apply(
        &self,
        base_revision: u64,
        desired: &DesiredState,
        transaction_id: u64,
    ) -> Result<(), Error> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != base_revision {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "configuration changed from revision {base_revision} to \
                     {} while apply was running",
                    state.revision
                ),
                Retryability::AfterExternalChange,
            ));
        }
        if state.desired.as_ref() == Some(desired) {
            return Ok(());
        }
        let revision = state.revision.checked_add(1).ok_or_else(|| {
            Error::new(
                ErrorCode::StateCorrupt,
                "configuration revision space is exhausted",
                Retryability::Never,
            )
        })?;
        let previous = state.desired.as_ref().map(|desired| {
            LoadedConfiguration::new(state.revision, desired.clone())
        });
        let current = LoadedConfiguration::new(revision, desired.clone());
        self.persistence.commit(previous.as_ref(), &current)?;
        state.revision = revision;
        state.desired = Some(desired.clone());
        drop(state);
        let _ = self.persistence.finish_transaction(transaction_id);
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.statuses.clear();
        boot.attempted.retain(|(_, attempted_revision, _)| {
            *attempted_revision == revision
        });
        boot.jobs.clear();
        boot.completed_states.clear();
        boot.errors.clear();
        boot.explicitly_applied_revision = Some(revision);
        Ok(())
    }

    #[cfg(feature = "core-network")]
    fn fresh(&self, deadline: Instant) -> Result<ObservedSnapshot, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "apply transaction has no remaining observation deadline",
                Retryability::AfterDelay,
            ));
        }
        self.observation
            .fresh(remaining)
            .map(|(snapshot, _)| snapshot)
    }

    /// Reconciles kernel state left behind by an interrupted apply.
    #[cfg(feature = "core-network")]
    pub(crate) fn recover_pending_transactions(&self) -> Result<(), Error> {
        let pending = self.persistence.pending_transactions()?;
        if pending.is_empty() {
            return Ok(());
        }
        let (revision, desired) = self.show();
        let current = desired.clone().unwrap_or_else(DesiredState::empty);
        for transaction in pending {
            if desired.as_ref() == Some(&transaction.target) {
                self.finish_pending_transaction(&transaction)?;
                continue;
            }
            let observed =
                self.fresh(Instant::now() + Duration::from_secs(5))?;
            let plan = match plan_apply(
                &current,
                Some(&transaction.target),
                &observed,
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    if self.persistence.policy()
                        == zyri_proto::RestorePolicy::FailClosed
                    {
                        return Err(error);
                    }
                    self.persistence.mark_recovery_error(error);
                    continue;
                }
            };
            let mut failed = None;
            for resource in plan.resources {
                let resource_plan = Plan {
                    resources: vec![resource],
                };
                let hooks =
                    SimpleHooks::new(Instant::now() + Duration::from_secs(5));
                if let Err(error) = execute_plan(
                    &resource_plan,
                    &HostAdapter {
                        observation: &self.observation,
                        executor: &self.executor,
                    },
                    &self.leases,
                    &hooks,
                    || self.commit_activation(revision),
                ) {
                    failed = Some(error);
                    break;
                }
            }
            if let Some(error) = failed {
                if self.persistence.policy()
                    == zyri_proto::RestorePolicy::FailClosed
                {
                    return Err(error);
                }
                self.persistence.mark_recovery_error(error);
                continue;
            }
            self.finish_pending_transaction(&transaction)?;
        }
        Ok(())
    }

    #[cfg(feature = "core-network")]
    fn finish_pending_transaction(
        &self,
        transaction: &PendingTransaction,
    ) -> Result<(), Error> {
        match self.persistence.finish_recovered_transaction(transaction) {
            Ok(()) => Ok(()),
            Err(error)
                if self.persistence.policy()
                    == zyri_proto::RestorePolicy::Degraded =>
            {
                self.persistence.mark_recovery_error(error);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "core-network")]
    pub(crate) fn reconcile_boot_activation(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &ObservedSnapshot,
    ) -> Result<(), Error> {
        let (revision, desired) = self.show();
        let Some(desired) = desired else {
            return Ok(());
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        let mut statuses = Vec::with_capacity(desired.profiles.len());
        let mut active_rule_profiles = BTreeSet::new();
        for profile in &desired.profiles {
            let readiness = classify_profile(profile, snapshot);
            if readiness.state == zyri_engine::ProfileBootState::Ready {
                let carrier = readiness.link.is_some_and(|link| {
                    snapshot
                        .links
                        .iter()
                        .find(|observed| observed.id == link)
                        .is_some_and(|observed| observed.carrier)
                });
                if !profile.auto_connect || carrier {
                    active_rule_profiles.insert(profile.id.clone());
                }
                let active_after_success = !profile.auto_connect || carrier;
                if !explicitly_applied {
                    match plan_profile_restore(&desired, snapshot, &profile.id)
                    {
                        Ok(plan) => {
                            for resource in plan.resources {
                                let lease = resource.lease;
                                if let Err(error) = self.start_boot_resource(
                                    manager,
                                    revision,
                                    Plan {
                                        resources: vec![resource],
                                    },
                                    BootResourceMetadata {
                                        lease,
                                        resource_name: profile.id.clone(),
                                        generation: 0,
                                        active_after_success,
                                        carrier_ready: carrier,
                                    },
                                ) {
                                    self.record_boot_error(
                                        profile.id.clone(),
                                        error,
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            self.record_boot_error(profile.id.clone(), error);
                        }
                    }
                }
            }
            statuses.push(boot_status(
                profile,
                readiness.state,
                readiness.link,
                readiness.link_name,
            ));
        }
        let rules_generation = boot_rules_generation(&active_rule_profiles);

        if !explicitly_applied {
            match plan_boot_rules(&desired, snapshot, &active_rule_profiles) {
                Ok(plan) => {
                    if plan.resources.is_empty() {
                        self.boot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .errors
                            .remove("routing rules");
                    }
                    for resource in plan.resources {
                        let lease = resource.lease;
                        if let Err(error) = self.start_boot_resource(
                            manager,
                            revision,
                            Plan {
                                resources: vec![resource],
                            },
                            BootResourceMetadata {
                                lease,
                                resource_name: "routing rules".to_owned(),
                                generation: rules_generation,
                                active_after_success: false,
                                carrier_ready: false,
                            },
                        ) {
                            self.record_boot_error(
                                "routing rules".to_owned(),
                                error,
                            );
                        }
                    }
                }
                Err(error) => {
                    self.record_boot_error("routing rules".to_owned(), error);
                }
            }
        }

        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for status in &statuses {
            if status.state != BootActivationState::Ready {
                boot.errors.remove(&status.profile);
            }
        }
        if explicitly_applied {
            for status in &statuses {
                if let Some(link) = status.link
                    && status.state == BootActivationState::Ready
                {
                    boot.attempted.insert((
                        ResourceLeaseKey::Link(link),
                        revision,
                        0,
                    ));
                }
            }
            boot.attempted.insert((
                ResourceLeaseKey::NamespaceRules(snapshot.network_namespace),
                revision,
                rules_generation,
            ));
            boot.explicitly_applied_revision = None;
        }
        for status in &mut statuses {
            let key = status.link.map(ResourceLeaseKey::Link);
            if let Some(error) = boot.errors.get(&status.profile) {
                status.state = BootActivationState::Failed;
                status.error = Some(error.clone());
            } else if key.is_some_and(|key| boot.active.contains(&key)) {
                status.state = BootActivationState::Applying;
            } else if status.state == BootActivationState::Ready
                && desired
                    .profile(&status.profile)
                    .is_some_and(|profile| profile.auto_connect)
                && !status.link.is_some_and(|link| {
                    snapshot
                        .links
                        .iter()
                        .find(|observed| observed.id == link)
                        .is_some_and(|observed| observed.carrier)
                })
            {
                status.state = BootActivationState::WaitingCarrier;
            } else if key.is_some_and(|key| boot.jobs.contains_key(&key)) {
                status.state = BootActivationState::Active;
            }
            status.job_id = key.and_then(|key| boot.jobs.get(&key).copied());
        }
        boot.statuses = statuses;
        Ok(())
    }

    #[cfg(feature = "core-network")]
    fn start_boot_resource(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        revision: u64,
        plan: Plan,
        metadata: BootResourceMetadata,
    ) -> Result<(), Error> {
        let resource = plan.resources.first().ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "boot restore received an empty resource plan",
                Retryability::Never,
            )
        })?;
        let lease = resource.lease;
        let metadata = BootResourceMetadata { lease, ..metadata };
        {
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if boot.active.contains(&lease)
                || boot.attempted.contains(&(
                    lease,
                    revision,
                    metadata.generation,
                ))
            {
                return Ok(());
            }
            boot.active.insert(lease);
            boot.attempted
                .insert((lease, revision, metadata.generation));
        }
        let service = Arc::clone(self);
        let finish_metadata = metadata.clone();
        let result = manager.start_job(
            BOOT_JOB_DEADLINE_MS,
            APPLY_JOB_STAGES,
            move |context| {
                let result =
                    service.restore_boot_resource(context, &plan, revision);
                service.finish_boot_resource(
                    finish_metadata,
                    revision,
                    result.as_ref().err().cloned(),
                );
                result
            },
        );
        match result {
            Ok(job) => {
                self.boot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .jobs
                    .insert(metadata.lease, job.id);
                Ok(())
            }
            Err(error) => {
                let mut boot = self
                    .boot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                boot.active.remove(&metadata.lease);
                boot.attempted.remove(&(
                    metadata.lease,
                    revision,
                    metadata.generation,
                ));
                Err(error)
            }
        }
    }

    #[cfg(feature = "core-network")]
    fn restore_boot_resource(
        &self,
        context: &JobContext,
        plan: &Plan,
        revision: u64,
    ) -> Result<(), Error> {
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = JobHooks { context };
        execute_plan(plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_job(error, context.id()))
    }

    #[cfg(feature = "core-network")]
    fn finish_boot_resource(
        &self,
        metadata: BootResourceMetadata,
        revision: u64,
        error: Option<Error>,
    ) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.active.remove(&metadata.lease);
        let current_revision = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision;
        if current_revision != revision {
            boot.attempted.remove(&(
                metadata.lease,
                revision,
                metadata.generation,
            ));
            return;
        }
        let succeeded = error.is_none();
        if let Some(error) = error {
            boot.errors.insert(metadata.resource_name.clone(), error);
            boot.attempted.remove(&(
                metadata.lease,
                revision,
                metadata.generation,
            ));
        } else {
            boot.errors.remove(&metadata.resource_name);
            boot.completed_states.insert(
                metadata.lease,
                if metadata.active_after_success {
                    BootActivationState::Active
                } else {
                    BootActivationState::WaitingCarrier
                },
            );
        }
        drop(boot);
        if succeeded
            && metadata.carrier_ready
            && let ResourceLeaseKey::Link(link) = metadata.lease
        {
            self.activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mark_attempted(link, revision);
        }
    }

    #[cfg(feature = "core-network")]
    fn record_boot_error(&self, resource_name: String, error: Error) {
        self.boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .errors
            .insert(resource_name, error);
    }

    #[cfg(feature = "core-network")]
    fn reconcile_auto_connect(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &ObservedSnapshot,
    ) -> Result<(), Error> {
        let (revision, desired) = self.show();
        let Some(desired) = desired else {
            return Ok(());
        };
        let mut activation = self
            .activation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .clone();
        let pending = activation
            .pending(&desired, snapshot, revision)
            .into_iter()
            .filter(|candidate| {
                !active_boot.contains(&ResourceLeaseKey::Link(candidate.link))
            })
            .collect::<Vec<_>>();
        for candidate in pending {
            if self
                .start_activation(
                    manager,
                    desired.clone(),
                    revision,
                    candidate.link,
                )
                .is_ok()
            {
                activation.mark_attempted(candidate.link, revision);
            }
        }
        Ok(())
    }

    #[cfg(feature = "core-network")]
    fn start_activation(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        desired: DesiredState,
        revision: u64,
        link: LinkId,
    ) -> Result<JobDetails, Error> {
        let service = Arc::clone(self);
        manager.start_job(30_000, APPLY_JOB_STAGES, move |context| {
            service.activate_carrier(context, &desired, revision, link)
        })
    }

    #[cfg(feature = "core-network")]
    fn activate_carrier(
        self: &Arc<Self>,
        context: &JobContext,
        desired: &DesiredState,
        revision: u64,
        link: LinkId,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_job(error, context.id()))?;
        let plan =
            plan_carrier_activation(desired, Some(desired), &observed, link)
                .map_err(|error| with_job(error, context.id()))?;
        let Some(plan) = plan else {
            self.activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_attempted(link, revision);
            return Ok(());
        };
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = JobHooks { context };
        execute_plan(&plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_job(error, context.id()))
    }

    #[cfg(feature = "core-network")]
    fn commit_activation(&self, revision: u64) -> Result<(), Error> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "saved configuration changed from revision {revision} to \
                     {} during carrier activation",
                    state.revision
                ),
                Retryability::AfterExternalChange,
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "core-network")]
fn boot_rules_generation(profiles: &BTreeSet<String>) -> u64 {
    let mut generation = 0xcbf2_9ce4_8422_2325_u64;
    for profile in profiles {
        for byte in profile.bytes() {
            generation ^= u64::from(byte);
            generation = generation.wrapping_mul(0x0000_0100_0000_01b3);
        }
        generation ^= 0xff;
        generation = generation.wrapping_mul(0x0000_0100_0000_01b3);
    }
    generation
}

#[cfg(feature = "core-network")]
fn boot_status(
    profile: &zyri_model::InterfaceProfile,
    state: zyri_engine::ProfileBootState,
    link: Option<LinkId>,
    link_name: Option<String>,
) -> BootActivationStatus {
    let state = match state {
        zyri_engine::ProfileBootState::Absent => BootActivationState::Absent,
        zyri_engine::ProfileBootState::KernelSeen => {
            BootActivationState::KernelSeen
        }
        zyri_engine::ProfileBootState::UdevPending => {
            BootActivationState::UdevPending
        }
        zyri_engine::ProfileBootState::UdevUnavailable => {
            BootActivationState::UdevUnavailable
        }
        zyri_engine::ProfileBootState::Ambiguous => {
            BootActivationState::Ambiguous
        }
        zyri_engine::ProfileBootState::Ready => BootActivationState::Ready,
    };
    BootActivationStatus {
        profile: profile.id.clone(),
        state,
        link,
        link_name,
        job_id: None,
        error: None,
    }
}

#[cfg(feature = "core-network")]
struct HostAdapter<'a> {
    observation: &'a ObservationService,
    executor: &'a zyri_linux::NetworkExecutor,
}

#[cfg(feature = "core-network")]
impl TransactionAdapter for HostAdapter<'_> {
    fn execute(
        &self,
        operation: &NetworkOperation,
        deadline: Instant,
    ) -> Result<(), Error> {
        if let Some(expected) = operation.link() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    "link identity validation has no remaining deadline",
                    Retryability::AfterDelay,
                ));
            }
            let snapshot = self.observation.fresh(remaining)?.0;
            if !snapshot.links.iter().any(|link| link.id == expected) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "target link incarnation {expected} disappeared before \
                         mutation"
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("validate_link_incarnation")
                        .with_resource_id(expected.to_string()),
                ));
            }
        }
        self.executor.execute(operation, deadline)
    }

    fn observe(&self, deadline: Instant) -> Result<ObservedSnapshot, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "verification has no remaining deadline",
                Retryability::AfterDelay,
            ));
        }
        self.observation
            .fresh(remaining)
            .map(|(snapshot, _)| snapshot)
    }
}

#[cfg(feature = "core-network")]
struct JobHooks<'a> {
    context: &'a JobContext,
}

#[cfg(feature = "core-network")]
impl TransactionHooks for JobHooks<'_> {
    fn stage(&self, stage: &str) -> Result<(), Error> {
        self.context.stage(stage)
    }

    fn is_cancelled(&self) -> bool {
        self.context.is_cancelled()
    }

    fn deadline(&self) -> Instant {
        self.context.deadline()
    }

    fn owner(&self) -> u64 {
        self.context.id().get()
    }
}

#[cfg(feature = "core-network")]
fn with_job(error: Error, job_id: JobId) -> Error {
    let source = error.context();
    let mut context = ErrorContext::default();
    if let Some(value) = source.operation() {
        context = context.with_operation(value);
    } else {
        context = context.with_operation("apply_transaction");
    }
    if let Some(value) = source.interface() {
        context = context.with_interface(value);
    }
    if let Some(value) = source.profile() {
        context = context.with_profile(value);
    }
    if let Some(value) = source.resource_id() {
        context = context.with_resource_id(value);
    }
    if let Some(value) = source.transaction_id() {
        context = context.with_transaction_id(value);
    }
    error.with_context(context.with_job_id(job_id.to_string()))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };

    #[cfg(feature = "core-network")]
    use zyri_model::{
        DESIRED_STATE_VERSION, InterfaceKind, InterfaceProfile, LinkId,
        LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
        ObservedLink, ObservedSnapshot, UdevState,
    };
    use zyri_model::{DesiredState, ErrorCode};

    use crate::{
        configuration::ConfigurationService,
        jobs::{JobManager, JobManagerConfig},
        observation::ObservationService,
        persistence::PersistenceStore,
    };

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn persistence() -> (Arc<PersistenceStore>, PathBuf) {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zyri-configuration-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        let (store, loaded) = PersistenceStore::open(
            path.clone(),
            zyri_proto::RestorePolicy::Degraded,
        )
        .expect("persistence store");
        assert!(loaded.is_none());
        (store, path)
    }

    #[test]
    fn show_config_is_empty_before_first_commit() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let (persistence, path) = persistence();
        let service = ConfigurationService::new(observation, persistence, None);
        assert_eq!(service.show(), (0, None));
        assert!(service.summary().contains("no desired"));
        fs::remove_dir_all(path).expect("remove state directory");
    }

    #[test]
    fn invalid_configuration_is_rejected_before_job_creation() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let (persistence, path) = persistence();
        let service =
            Arc::new(ConfigurationService::new(observation, persistence, None));
        let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
        let mut invalid = DesiredState::empty();
        invalid.version = 99;
        let error = service
            .start_apply(&manager, invalid, 2_000)
            .expect_err("invalid config");
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
        assert!(manager.list().is_empty());
        fs::remove_dir_all(path).expect("remove state directory");
    }

    #[cfg(not(feature = "core-network"))]
    #[test]
    fn apply_is_unsupported_without_core_network() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let (persistence, path) = persistence();
        let service =
            Arc::new(ConfigurationService::new(observation, persistence, None));
        let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
        let error = service
            .start_apply(&manager, DesiredState::empty(), 2_000)
            .expect_err("unsupported");
        assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
        fs::remove_dir_all(path).expect("remove state directory");
    }

    #[cfg(feature = "core-network")]
    #[test]
    fn carrier_activation_commit_does_not_rewrite_saved_configuration() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let (persistence, path) = persistence();
        let service = ConfigurationService::new(observation, persistence, None);
        let desired = DesiredState::empty();
        service
            .commit_apply(0, &desired, 1)
            .expect("initial configuration commit");
        assert_eq!(service.show(), (1, Some(desired.clone())));

        service
            .commit_activation(1)
            .expect("carrier activation commit");
        assert_eq!(service.show(), (1, Some(desired)));
        fs::remove_dir_all(path).expect("remove state directory");
    }

    #[cfg(feature = "core-network")]
    #[test]
    fn stale_link_incarnation_is_rejected_before_mutation() {
        use zyri_engine::{NetworkOperation, TransactionAdapter};

        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let snapshot = observation.cached().expect("snapshot").0;
        let link = snapshot
            .links
            .iter()
            .find(|link| link.mtu.is_some())
            .expect("link with MTU");
        let stale = LinkId::new(
            link.id.network_namespace,
            link.id.ifindex,
            LinkIncarnation::new(link.id.incarnation.get().wrapping_add(1)),
        );
        let executor = zyri_linux::NetworkExecutor::new();
        let adapter = super::HostAdapter {
            observation: &observation,
            executor: &executor,
        };
        let error = adapter
            .execute(
                &NetworkOperation::SetMtu {
                    link: stale,
                    mtu: link.mtu.expect("MTU"),
                },
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .expect_err("stale incarnation must fail");
        assert_eq!(error.code(), ErrorCode::Conflict);
    }

    #[cfg(feature = "core-network")]
    #[test]
    fn absent_and_udev_pending_profiles_are_visible_without_jobs() {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zyri-boot-status-{}-{sequence}",
            std::process::id()
        ));
        let desired = DesiredState {
            version: DESIRED_STATE_VERSION,
            profiles: vec![InterfaceProfile {
                id: "lan".to_owned(),
                selector: LinkSelector::Name("eth0".to_owned()),
                kind: InterfaceKind::Ethernet,
                up: true,
                auto_connect: true,
                mtu: None,
                mac_address: None,
                addresses: Vec::new(),
            }],
            routes: Vec::new(),
            rules: Vec::new(),
        };
        let (store, _) = PersistenceStore::open(
            path.clone(),
            zyri_proto::RestorePolicy::Degraded,
        )
        .expect("persistence");
        store
            .commit(
                None,
                &crate::persistence::LoadedConfiguration::new(
                    1,
                    desired.clone(),
                ),
            )
            .expect("persist desired state");
        let (persistence, loaded) = PersistenceStore::open(
            path.clone(),
            zyri_proto::RestorePolicy::Degraded,
        )
        .expect("reload persistence");
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let service = Arc::new(ConfigurationService::new(
            observation,
            persistence,
            loaded,
        ));
        let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
        let namespace = NetworkNamespaceId::new(1, 2);
        let mut snapshot = ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace,
            links: Vec::new(),
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: Default::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        };
        service
            .reconcile_boot_activation(&manager, &snapshot)
            .expect("absent reconciliation");
        assert_eq!(
            service.persistence_status().boot_activations[0].state,
            zyri_proto::BootActivationState::Absent
        );
        assert!(manager.list().is_empty());

        snapshot.links.push(ObservedLink {
            id: LinkId::new(namespace, 7, LinkIncarnation::new(1)),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: false,
            carrier: false,
            running: false,
            oper_state: "DOWN".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Pending,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
        });
        snapshot.generation = 2;
        service
            .reconcile_boot_activation(&manager, &snapshot)
            .expect("pending reconciliation");
        assert_eq!(
            service.persistence_status().boot_activations[0].state,
            zyri_proto::BootActivationState::UdevPending
        );
        assert!(manager.list().is_empty());

        snapshot.links[0].udev.state = UdevState::Ready;
        snapshot.generation = 3;
        service
            .reconcile_boot_activation(&manager, &snapshot)
            .expect("ready reconciliation");
        assert_eq!(manager.list().len(), 1);
        assert!(matches!(
            service.persistence_status().boot_activations[0].state,
            zyri_proto::BootActivationState::Applying
                | zyri_proto::BootActivationState::Failed
        ));
        fs::remove_dir_all(path).expect("remove state directory");
    }
}
