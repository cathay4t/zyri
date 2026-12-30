// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

use tokio::{
    runtime::Handle,
    sync::{Notify, mpsc as tokio_mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
};
use zyri::{
    ChangeNotify, Error, ErrorCode, InterfaceType, LinkSelector, NetworkState,
    ObservationHealth, ObservationSource, Retryability,
};

use super::{dump, monitor, udev};

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_NETLINK_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_RECONNECT_DELAY: Duration = Duration::from_millis(100);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(2);
const CHILD_TASK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const FRESH_QUEUE_CAPACITY: usize = 8;
pub(crate) const FACET_LINKS: u8 = 1 << 0;
pub(crate) const FACET_ADDRESSES: u8 = 1 << 1;
pub(crate) const FACET_ROUTES: u8 = 1 << 2;
pub(crate) const FACET_RULES: u8 = 1 << 3;
pub(crate) const FACET_WIFI_PHYS: u8 = 1 << 4;
pub(crate) const ALL_FACETS: u8 = FACET_LINKS
    | FACET_ADDRESSES
    | FACET_ROUTES
    | FACET_RULES
    | FACET_WIFI_PHYS;

/// Facet currently being queried by the observer coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ObservationPhase {
    Idle,
    Links,
    Wireguard,
    Addresses,
    Routes,
    Rules,
}

impl ObservationPhase {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Links => "links",
            Self::Wireguard => "wireguard",
            Self::Addresses => "addresses",
            Self::Routes => "routes",
            Self::Rules => "rules",
        }
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Links,
            2 => Self::Wireguard,
            3 => Self::Addresses,
            4 => Self::Routes,
            5 => Self::Rules,
            _ => Self::Idle,
        }
    }
}

/// Runtime policy for the current-network-namespace observer.
#[derive(Debug, Clone)]
pub struct ObserverConfig {
    pub startup_timeout: Duration,
    pub netlink_timeout: Duration,
    pub initial_reconnect_delay: Duration,
    pub maximum_reconnect_delay: Duration,
    /// Optional callback invoked when source events require reconciliation.
    pub change: ChangeNotify,
}

impl Default for ObserverConfig {
    fn default() -> Self {
        Self {
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            netlink_timeout: DEFAULT_NETLINK_TIMEOUT,
            initial_reconnect_delay: DEFAULT_RECONNECT_DELAY,
            maximum_reconnect_delay: MAX_RECONNECT_DELAY,
            change: ChangeNotify::default(),
        }
    }
}

impl ObserverConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.startup_timeout.is_zero()
            || self.netlink_timeout.is_zero()
            || self.initial_reconnect_delay.is_zero()
            || self.maximum_reconnect_delay < self.initial_reconnect_delay
        {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                "observer durations must be non-zero and reconnect delay must \
                 not exceed its maximum",
                Retryability::Never,
            ));
        }
        Ok(())
    }
}

/// Handle to the long-lived current-network-namespace observer.
pub struct ObserverHandle {
    shared: Arc<Shared>,
    fresh_tx: tokio_mpsc::Sender<FreshRequest>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ObserverHandle {
    /// Sets the managed link selectors used to filter the reconciliation view.
    pub fn set_link_interest(&self, selectors: Option<Vec<LinkSelector>>) {
        self.shared.set_link_interest(selectors);
    }

    /// Pauses or resumes the long-lived rtnetlink monitor.
    ///
    /// One-shot snapshot queries keep working while the monitor is paused.
    pub fn set_link_monitor_active(&self, active: bool) {
        self.shared.set_link_monitor_active(active);
    }

    /// Pauses or resumes the long-lived udev monitor.
    ///
    /// One-shot snapshot queries keep working while the monitor is paused.
    pub fn set_udev_monitor_active(&self, active: bool) {
        self.shared.set_udev_monitor_active(active);
    }

    /// Starts udev and rtnetlink observation and validates one initial query.
    pub async fn start(config: ObserverConfig) -> Result<Self, Error> {
        config.validate()?;
        let runtime = Handle::try_current().map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "observer requires an active Tokio runtime",
                Retryability::Never,
            )
        })?;
        let shared = Arc::new(Shared::new(config.clone()));
        let (fresh_tx, fresh_rx) = tokio_mpsc::channel(FRESH_QUEUE_CAPACITY);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_shared = Arc::clone(&shared);
        let task = runtime.spawn(async move {
            let result = run_coordinator(
                Arc::clone(&worker_shared),
                config,
                fresh_rx,
                ready_tx,
            )
            .await;
            if let Err(error) = result {
                worker_shared.fail(error);
            }
        });

        match tokio::time::timeout(shared.config.startup_timeout, ready_rx)
            .await
        {
            Ok(Ok(Ok(()))) => Ok(Self {
                shared,
                fresh_tx,
                task: Mutex::new(Some(task)),
            }),
            Ok(Ok(Err(error))) => {
                stop_observer_task(&shared, task, CHILD_TASK_SHUTDOWN_TIMEOUT)
                    .await;
                Err(error)
            }
            Ok(Err(_)) => {
                stop_observer_task(&shared, task, CHILD_TASK_SHUTDOWN_TIMEOUT)
                    .await;
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state task stopped during startup",
                    Retryability::AfterDelay,
                ))
            }
            Err(_) => {
                stop_observer_task(&shared, task, CHILD_TASK_SHUTDOWN_TIMEOUT)
                    .await;
                Err(Error::new(
                    ErrorCode::Timeout,
                    "timed out waiting for the initial observed snapshot",
                    Retryability::AfterDelay,
                ))
            }
        }
    }

    /// Stops the observer and waits for its tasks with a bounded timeout.
    pub async fn shutdown(&self, timeout: Duration) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            stop_observer_task(&self.shared, task, timeout).await;
        } else {
            self.shared.stop();
        }
    }

    /// Returns current observer health and coalescing counters.
    pub fn health(&self) -> ObservationHealth {
        self.shared.health()
    }

    /// Requests and waits for one direct kernel query.
    ///
    /// This blocks the calling thread. Async callers must use
    /// [`Self::fresh_async`] instead.
    pub fn fresh(&self, deadline: Duration) -> Result<NetworkState, Error> {
        if deadline.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "fresh observed-state query has no remaining deadline",
                Retryability::AfterDelay,
            ));
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let request = FreshRequest {
            expires_at: Instant::now() + deadline,
            reply: FreshReply::Blocking(reply_tx),
        };
        self.fresh_tx
            .try_send(request)
            .map_err(|error| match error {
                tokio_mpsc::error::TrySendError::Full(_) => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "fresh observation queue is saturated",
                    Retryability::AfterDelay,
                ),
                tokio_mpsc::error::TrySendError::Closed(_) => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state worker is unavailable",
                    Retryability::AfterDelay,
                ),
            })?;
        reply_rx
            .recv_timeout(deadline)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => Error::new(
                    ErrorCode::Timeout,
                    format!(
                        "fresh observed-state query exceeded its {deadline:?} \
                         deadline"
                    ),
                    Retryability::AfterDelay,
                ),
                mpsc::RecvTimeoutError::Disconnected => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state worker stopped during fresh query",
                    Retryability::AfterDelay,
                ),
            })?
    }

    /// Requests one direct kernel query without blocking a runtime worker.
    pub async fn fresh_async(
        &self,
        deadline: Duration,
    ) -> Result<NetworkState, Error> {
        if deadline.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "fresh observed-state query has no remaining deadline",
                Retryability::AfterDelay,
            ));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let request = FreshRequest {
            expires_at: Instant::now() + deadline,
            reply: FreshReply::Async(reply_tx),
        };
        self.fresh_tx
            .try_send(request)
            .map_err(|error| match error {
                tokio_mpsc::error::TrySendError::Full(_) => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "fresh observation queue is saturated",
                    Retryability::AfterDelay,
                ),
                tokio_mpsc::error::TrySendError::Closed(_) => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state worker is unavailable",
                    Retryability::AfterDelay,
                ),
            })?;
        match tokio::time::timeout(deadline, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "observed-state worker stopped during fresh query",
                Retryability::AfterDelay,
            )),
            Err(_) => Err(Error::new(
                ErrorCode::Timeout,
                format!(
                    "fresh observed-state query exceeded its {deadline:?} \
                     deadline"
                ),
                Retryability::AfterDelay,
            )),
        }
    }

    /// Requests one direct kernel query and applies the active link filter.
    pub fn fresh_for_reconcile(
        &self,
        deadline: Duration,
    ) -> Result<NetworkState, Error> {
        self.fresh(deadline)
            .map(|state| self.shared.filter_state_owned(state))
    }

    /// Requests one direct kernel query and applies the active link filter.
    pub async fn fresh_for_reconcile_async(
        &self,
        deadline: Duration,
    ) -> Result<NetworkState, Error> {
        self.fresh_async(deadline)
            .await
            .map(|state| self.shared.filter_state_owned(state))
    }

    #[cfg(test)]
    fn force_monitor_disconnect(&self) {
        self.shared.force_disconnect.notify_one();
    }
}

impl Drop for ObserverHandle {
    fn drop(&mut self) {
        self.shared.stop();
        let task = self
            .task
            .get_mut()
            .map_or_else(|poisoned| poisoned.into_inner().take(), Option::take);
        if let Some(task) = task {
            task.abort();
        }
    }
}

async fn stop_observer_task(
    shared: &Shared,
    mut task: JoinHandle<()>,
    timeout: Duration,
) {
    shared.stop();
    if tokio::time::timeout(timeout, &mut task).await.is_err() {
        log::warn!(
            target: "zyri-netconf",
            "observer task did not stop within {timeout:?}; aborting"
        );
        task.abort();
        let _ = task.await;
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ObservedLinkIdentity {
    name: String,
    permanent_mac: Option<String>,
    iface_type: InterfaceType,
}

impl ObservedLinkIdentity {
    fn from_interface(interface: &zyri::Interface) -> Self {
        Self {
            name: interface.name().to_owned(),
            permanent_mac: interface.base().permanent_mac_address.clone(),
            iface_type: interface.iface_type(),
        }
    }

    fn same_link(&self, other: &Self) -> bool {
        if !self.iface_type.is_physical() || !other.iface_type.is_physical() {
            return self.iface_type == other.iface_type
                && self.name == other.name;
        }
        match (&self.permanent_mac, &other.permanent_mac) {
            (Some(left), Some(right)) => left == right,
            _ => self.name == other.name,
        }
    }
}

pub(crate) struct Shared {
    config: ObserverConfig,
    link_interest: RwLock<Option<Vec<LinkSelector>>>,
    health: Mutex<ObservationHealth>,
    stop: AtomicBool,
    source_events: AtomicU64,
    refresh_count: AtomicU64,
    change_generation: AtomicU64,
    link_incarnations: Mutex<BTreeMap<u32, (ObservedLinkIdentity, u64)>>,
    next_link_incarnation: AtomicU64,
    observation_phase: AtomicU8,
    pub(super) change: Notify,
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) force_disconnect: Notify,
    pub(super) link_monitor_wake: Notify,
    pub(super) udev_monitor_wake: Notify,
    link_monitor_active: AtomicBool,
    udev_monitor_active: AtomicBool,
}

impl Shared {
    fn new(config: ObserverConfig) -> Self {
        Self {
            config,
            link_interest: RwLock::new(None),
            health: Mutex::new(ObservationHealth::default()),
            stop: AtomicBool::new(false),
            source_events: AtomicU64::new(0),
            refresh_count: AtomicU64::new(0),
            change_generation: AtomicU64::new(0),
            link_incarnations: Mutex::new(BTreeMap::new()),
            next_link_incarnation: AtomicU64::new(1),
            observation_phase: AtomicU8::new(ObservationPhase::Idle as u8),
            change: Notify::new(),
            shutdown: watch::channel(false).0,
            force_disconnect: Notify::new(),
            link_monitor_wake: Notify::new(),
            udev_monitor_wake: Notify::new(),
            link_monitor_active: AtomicBool::new(true),
            udev_monitor_active: AtomicBool::new(true),
        }
    }

    pub(super) fn observation(&self, source: ObservationSource) {
        self.source_events.fetch_add(1, Ordering::AcqRel);
        self.refresh_health();
        self.change.notify_one();
        if matches!(source, ObservationSource::Udev) {
            let mut health = self
                .health
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            health.udev_available = true;
        }
    }

    pub(super) fn set_monitor_connected(
        &self,
        connected: bool,
        reconnected: bool,
    ) {
        let mut health = self
            .health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        health.monitor_connected = connected;
        if reconnected {
            health.reconnect_count = health.reconnect_count.saturating_add(1);
        }
    }

    pub(super) fn set_observation_phase(&self, phase: ObservationPhase) {
        self.observation_phase.store(phase as u8, Ordering::Relaxed);
    }

    pub(super) fn observation_phase(&self) -> ObservationPhase {
        ObservationPhase::from_u8(
            self.observation_phase.load(Ordering::Relaxed),
        )
    }

    pub(super) fn set_udev_available(&self, available: bool) {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .udev_available = available;
    }

    pub(super) fn fail(&self, error: Error) {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_error = Some(error);
    }

    fn prepare_state(&self, mut state: NetworkState) -> NetworkState {
        self.assign_link_incarnations(&mut state);
        self.refresh_count.fetch_add(1, Ordering::AcqRel);
        self.refresh_health();
        state
    }

    fn notify_change(&self) {
        let generation =
            self.change_generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.config.change.notify(generation);
    }

    pub(super) fn filter_state_owned(
        &self,
        mut state: NetworkState,
    ) -> NetworkState {
        let interest = self
            .link_interest
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(selectors) = interest.as_deref() else {
            return state;
        };
        state.interfaces.retain(|interface| {
            selectors.iter().any(|selector| selector.matches(interface))
        });
        state
    }

    fn set_link_interest(&self, selectors: Option<Vec<LinkSelector>>) {
        *self
            .link_interest
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = selectors;
    }

    fn assign_link_incarnations(&self, state: &mut NetworkState) {
        let mut active = BTreeSet::new();
        let mut incarnations = self
            .link_incarnations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for interface in &mut state.interfaces {
            let ifindex = interface.base().ifindex;
            let identity = ObservedLinkIdentity::from_interface(interface);
            let base = interface.base_mut();
            if ifindex == 0 {
                base.link_incarnation = 0;
                continue;
            }
            let incarnation = incarnations
                .get(&ifindex)
                .filter(|(previous, _)| previous.same_link(&identity))
                .map_or_else(
                    || {
                        self.next_link_incarnation
                            .fetch_add(1, Ordering::AcqRel)
                            .max(1)
                    },
                    |(_, incarnation)| *incarnation,
                );
            incarnations.insert(ifindex, (identity, incarnation));
            base.link_incarnation = incarnation;
            active.insert(ifindex);
        }
        incarnations.retain(|ifindex, _| active.contains(ifindex));
    }

    fn refresh_health(&self) {
        let source_events = self.source_events.load(Ordering::Acquire);
        let refreshes = self.refresh_count.load(Ordering::Acquire);
        let mut health = self
            .health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        health.source_events = source_events;
        health.coalesced_events = source_events.saturating_sub(refreshes);
    }

    fn health(&self) -> ObservationHealth {
        self.refresh_health();
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.shutdown.send_replace(true);
    }

    pub(super) async fn wait_for_shutdown(&self) {
        let mut shutdown = self.shutdown.subscribe();
        if *shutdown.borrow() {
            return;
        }
        let _ = shutdown.changed().await;
    }

    pub(super) fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub(super) fn link_monitor_active(&self) -> bool {
        self.link_monitor_active.load(Ordering::Acquire)
    }

    pub(super) fn set_link_monitor_active(&self, active: bool) {
        let previous = self.link_monitor_active.swap(active, Ordering::AcqRel);
        if previous != active {
            self.link_monitor_wake.notify_one();
        }
    }

    pub(super) fn udev_monitor_active(&self) -> bool {
        self.udev_monitor_active.load(Ordering::Acquire)
    }

    pub(super) fn set_udev_monitor_active(&self, active: bool) {
        let previous = self.udev_monitor_active.swap(active, Ordering::AcqRel);
        if previous != active {
            self.udev_monitor_wake.notify_one();
        }
    }
}

enum FreshReply {
    Blocking(SyncSender<Result<NetworkState, Error>>),
    Async(oneshot::Sender<Result<NetworkState, Error>>),
}

impl FreshReply {
    fn send(self, result: Result<NetworkState, Error>) {
        match self {
            Self::Blocking(reply) => {
                let _ = reply.send(result);
            }
            Self::Async(reply) => {
                let _ = reply.send(result);
            }
        }
    }
}

struct FreshRequest {
    expires_at: Instant,
    reply: FreshReply,
}

async fn run_coordinator(
    shared: Arc<Shared>,
    config: ObserverConfig,
    fresh_rx: tokio_mpsc::Receiver<FreshRequest>,
    ready: oneshot::Sender<Result<(), Error>>,
) -> Result<(), Error> {
    let mut children = JoinSet::new();
    let result = run_coordinator_inner(
        Arc::clone(&shared),
        config,
        fresh_rx,
        ready,
        &mut children,
    )
    .await;
    shutdown_children(&shared, &mut children).await;
    result
}

async fn run_coordinator_inner(
    shared: Arc<Shared>,
    config: ObserverConfig,
    mut fresh_rx: tokio_mpsc::Receiver<FreshRequest>,
    ready: oneshot::Sender<Result<(), Error>>,
    children: &mut JoinSet<()>,
) -> Result<(), Error> {
    let startup_deadline = Instant::now() + config.startup_timeout;
    let udev_monitor = udev::open_monitor();
    let udev_available = udev_monitor.is_ok();
    shared.set_udev_available(udev_available);
    match udev_monitor {
        Ok(monitor) => {
            children.spawn(udev::watch(Arc::clone(&shared), monitor));
        }
        Err(error) => shared.fail(Error::new(
            ErrorCode::DependencyUnavailable,
            format!("open udev monitor failed: {error}"),
            Retryability::AfterDelay,
        )),
    }

    let session = monitor::connect_until(&shared, startup_deadline).await?;
    children.spawn(monitor::supervise(
        Arc::clone(&shared),
        config.clone(),
        session,
    ));

    let first_state =
        match dump::read_snapshot(&shared, udev_available, ALL_FACETS).await {
            Ok(state) => state,
            Err(error) => {
                let _ = ready.send(Err(error.clone()));
                return Err(error);
            }
        };
    shared.prepare_state(first_state);
    let _ = ready.send(Ok(()));

    loop {
        enum Wake {
            Shutdown,
            Change,
            Fresh(Option<FreshRequest>),
        }
        let wake = tokio::select! {
            _ = shared.wait_for_shutdown() => Wake::Shutdown,
            request = fresh_rx.recv() => Wake::Fresh(request),
            _ = shared.change.notified() => Wake::Change,
        };
        match wake {
            Wake::Shutdown => break,
            Wake::Fresh(None) => break,
            Wake::Fresh(Some(request)) => {
                handle_fresh_request(&shared, &config, udev_available, request)
                    .await;
            }
            Wake::Change => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                shared.notify_change();
            }
        }
    }
    Ok(())
}

async fn shutdown_children(shared: &Shared, children: &mut JoinSet<()>) {
    shared.stop();
    let deadline = Instant::now() + CHILD_TASK_SHUTDOWN_TIMEOUT;
    while !children.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            log::warn!(
                target: "zyri-netconf",
                "observer child tasks did not stop within \
                 {CHILD_TASK_SHUTDOWN_TIMEOUT:?}; aborting"
            );
            children.abort_all();
            while children.join_next().await.is_some() {}
            return;
        }
        match tokio::time::timeout(remaining, children.join_next()).await {
            Ok(Some(Ok(()))) => {}
            Ok(Some(Err(error))) => log::warn!(
                target: "zyri-netconf",
                "observer child task failed during shutdown: {error}"
            ),
            Ok(None) => return,
            Err(_) => {
                log::warn!(
                    target: "zyri-netconf",
                    "observer child tasks did not stop within \
                     {CHILD_TASK_SHUTDOWN_TIMEOUT:?}; aborting"
                );
                children.abort_all();
                while children.join_next().await.is_some() {}
                return;
            }
        }
    }
}

async fn handle_fresh_request(
    shared: &Arc<Shared>,
    config: &ObserverConfig,
    udev_available: bool,
    request: FreshRequest,
) {
    if Instant::now() >= request.expires_at {
        request.reply.send(Err(Error::new(
            ErrorCode::Timeout,
            "fresh observation request was queued past its deadline",
            Retryability::AfterDelay,
        )));
        return;
    }
    let remaining =
        request.expires_at.saturating_duration_since(Instant::now());
    let timeout = remaining.min(config.netlink_timeout);
    request
        .reply
        .send(fresh_state(shared, udev_available, timeout).await);
}

async fn fresh_state(
    shared: &Arc<Shared>,
    udev_available: bool,
    limit: Duration,
) -> Result<NetworkState, Error> {
    let state = tokio::time::timeout(
        limit,
        dump::read_snapshot(shared, udev_available, ALL_FACETS),
    )
    .await
    .map_err(|_| {
        Error::new(
            ErrorCode::Timeout,
            format!(
                "kernel observation of {} exceeded its {limit:?} deadline",
                shared.observation_phase().as_str()
            ),
            Retryability::AfterDelay,
        )
    })??;
    Ok(shared.prepare_state(state))
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_mod.rs"]
mod tests;
