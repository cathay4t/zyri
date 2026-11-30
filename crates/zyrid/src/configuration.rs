use std::sync::Arc;
#[cfg(feature = "core-network")]
use std::{
    sync::{
        Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(feature = "core-network")]
use zyri_engine::{
    ActivationTracker, NetworkOperation, ResourceLeaseManager,
    TransactionAdapter, TransactionHooks, execute_plan, plan_apply,
    plan_carrier_activation,
};
use zyri_model::{DesiredState, Error, ErrorCode, Retryability};
#[cfg(feature = "core-network")]
use zyri_model::{ErrorContext, LinkId, ObservedSnapshot};
use zyri_proto::JobDetails;
#[cfg(feature = "core-network")]
use zyri_proto::JobId;

#[cfg(feature = "core-network")]
use crate::jobs::{APPLY_JOB_STAGES, JobContext};
use crate::{jobs::JobManager, observation::ObservationService};

#[cfg(feature = "core-network")]
const RECONCILE_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(feature = "core-network")]
#[derive(Debug, Clone, Default)]
struct CommittedState {
    revision: u64,
    desired: Option<DesiredState>,
}

/// In-memory committed desired state and network transaction coordinator.
pub(crate) struct ConfigurationService {
    #[cfg(feature = "core-network")]
    state: RwLock<CommittedState>,
    #[cfg(feature = "core-network")]
    commit_lock: Mutex<()>,
    #[cfg(feature = "core-network")]
    observation: Arc<ObservationService>,
    #[cfg(feature = "core-network")]
    leases: ResourceLeaseManager,
    #[cfg(feature = "core-network")]
    activation: Mutex<ActivationTracker>,
    #[cfg(feature = "core-network")]
    executor: zyri_linux::NetworkExecutor,
}

impl ConfigurationService {
    /// Creates the coordinator around the daemon observation service.
    pub(crate) fn new(observation: Arc<ObservationService>) -> Self {
        #[cfg(not(feature = "core-network"))]
        let _ = observation;
        Self {
            #[cfg(feature = "core-network")]
            state: RwLock::new(CommittedState::default()),
            #[cfg(feature = "core-network")]
            commit_lock: Mutex::new(()),
            #[cfg(feature = "core-network")]
            observation,
            #[cfg(feature = "core-network")]
            leases: ResourceLeaseManager::new(),
            #[cfg(feature = "core-network")]
            activation: Mutex::new(ActivationTracker::new()),
            #[cfg(feature = "core-network")]
            executor: zyri_linux::NetworkExecutor::new(),
        }
    }

    /// Returns the current non-secret in-memory desired state.
    pub(crate) fn show(&self) -> (u64, Option<DesiredState>) {
        #[cfg(not(feature = "core-network"))]
        {
            (0, None)
        }
        #[cfg(feature = "core-network")]
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.revision, state.desired.clone())
        }
    }

    /// Returns a stable status summary without secret material.
    pub(crate) fn summary(&self) -> String {
        let (revision, desired) = self.show();
        match desired {
            None => "no desired configuration loaded".to_owned(),
            Some(desired) => format!(
                "revision {revision}: {} interfaces, {} routes, {} rules",
                desired.profiles.len(),
                desired.routes.len(),
                desired.rules.len()
            ),
        }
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
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = JobHooks { context };
        execute_plan(&plan, &adapter, &self.leases, &hooks, || {
            self.commit_apply(base_revision, desired)
        })
        .map(|_| ())
        .map_err(|error| with_job(error, context.id()))
    }

    #[cfg(feature = "core-network")]
    fn commit_apply(
        &self,
        base_revision: u64,
        desired: &DesiredState,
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
        state.revision = state.revision.saturating_add(1);
        state.desired = Some(desired.clone());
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
        let pending = activation.pending(&desired, snapshot, revision);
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
    use std::sync::Arc;

    use zyri_model::{DesiredState, ErrorCode};
    #[cfg(feature = "core-network")]
    use zyri_model::{LinkId, LinkIncarnation};

    use crate::{
        configuration::ConfigurationService,
        jobs::{JobManager, JobManagerConfig},
        observation::ObservationService,
    };

    #[test]
    fn show_config_is_empty_before_first_commit() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let service = ConfigurationService::new(observation);
        assert_eq!(service.show(), (0, None));
        assert!(service.summary().contains("no desired"));
    }

    #[test]
    fn invalid_configuration_is_rejected_before_job_creation() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let service = Arc::new(ConfigurationService::new(observation));
        let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
        let mut invalid = DesiredState::empty();
        invalid.version = 99;
        let error = service
            .start_apply(&manager, invalid, 2_000)
            .expect_err("invalid config");
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
        assert!(manager.list().is_empty());
    }

    #[cfg(not(feature = "core-network"))]
    #[test]
    fn apply_is_unsupported_without_core_network() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let service = Arc::new(ConfigurationService::new(observation));
        let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
        let error = service
            .start_apply(&manager, DesiredState::empty(), 2_000)
            .expect_err("unsupported");
        assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    }

    #[cfg(feature = "core-network")]
    #[test]
    fn carrier_activation_commit_does_not_rewrite_saved_configuration() {
        let observation =
            Arc::new(ObservationService::start().expect("observer"));
        let service = ConfigurationService::new(observation);
        let desired = DesiredState::empty();
        service
            .commit_apply(0, &desired)
            .expect("initial configuration commit");
        assert_eq!(service.show(), (1, Some(desired.clone())));

        service
            .commit_activation(1)
            .expect("carrier activation commit");
        assert_eq!(service.show(), (1, Some(desired)));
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
}
