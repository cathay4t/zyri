// SPDX-License-Identifier: Apache-2.0

mod dump;
mod incarnation;
mod monitor;
mod udev;

use std::{
    collections::VecDeque,
    fs,
    os::unix::fs::MetadataExt,
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use incarnation::IncarnationTracker;
use tokio::sync::{Notify, mpsc as tokio_mpsc};
use zyri_model::{
    Error, ErrorCode, NetworkNamespaceId, ObservationFacet, ObservationHealth,
    ObservationSource, ObservedSnapshot, Retryability,
};

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_NETLINK_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_RECONNECT_DELAY: Duration = Duration::from_millis(100);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(2);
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

/// Runtime policy for the current-network-namespace observer.
#[derive(Debug, Clone)]
pub struct ObserverConfig {
    pub startup_timeout: Duration,
    pub refresh_interval: Duration,
    pub netlink_timeout: Duration,
    pub initial_reconnect_delay: Duration,
    pub maximum_reconnect_delay: Duration,
}

impl Default for ObserverConfig {
    fn default() -> Self {
        Self {
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            netlink_timeout: DEFAULT_NETLINK_TIMEOUT,
            initial_reconnect_delay: DEFAULT_RECONNECT_DELAY,
            maximum_reconnect_delay: MAX_RECONNECT_DELAY,
        }
    }
}

impl ObserverConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.startup_timeout.is_zero()
            || self.refresh_interval.is_zero()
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
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl ObserverHandle {
    /// Starts udev and rtnetlink observation before installing the initial
    /// snapshot.
    pub fn start(config: ObserverConfig) -> Result<Self, Error> {
        config.validate()?;
        let shared =
            Arc::new(Shared::new(current_network_namespace()?, config.clone()));
        let (fresh_tx, fresh_rx) = tokio_mpsc::channel(FRESH_QUEUE_CAPACITY);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let worker_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("zyri-observer".to_owned())
            .spawn(move || {
                let runtime =
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            let error = Error::from_io(
                                "create observer runtime",
                                &error,
                            );
                            let _ = ready_tx.send(Err(error));
                            return;
                        }
                    };
                let result = runtime.block_on(run_coordinator(
                    Arc::clone(&worker_shared),
                    config,
                    fresh_rx,
                    ready_tx,
                ));
                if let Err(error) = result {
                    worker_shared.fail(error);
                }
            })
            .map_err(|error| Error::from_io("spawn observer thread", &error))?;

        match ready_rx.recv_timeout(shared.config.startup_timeout) {
            Ok(Ok(())) => Ok(Self {
                shared,
                fresh_tx,
                thread: Mutex::new(Some(thread)),
            }),
            Ok(Err(error)) => {
                shared.stop();
                let _ = thread.join();
                Err(error)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                shared.stop();
                let _ = thread.join();
                Err(Error::new(
                    ErrorCode::Timeout,
                    "timed out waiting for the initial observed snapshot",
                    Retryability::AfterDelay,
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                shared.stop();
                let _ = thread.join();
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state worker stopped during startup",
                    Retryability::AfterDelay,
                ))
            }
        }
    }

    /// Returns the latest cached snapshot.
    pub fn snapshot(&self) -> Result<ObservedSnapshot, Error> {
        let snapshot = self.shared.cache.read().map_or_else(
            |poisoned| poisoned.into_inner().clone(),
            |cache| cache.clone(),
        );
        snapshot.ok_or_else(|| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                "observed snapshot is not available",
                Retryability::AfterDelay,
            )
        })
    }

    /// Returns current observer health and coalescing counters.
    #[must_use]
    pub fn health(&self) -> ObservationHealth {
        self.shared.health()
    }

    /// Requests and waits for one direct kernel query.
    pub fn fresh(&self, deadline: Duration) -> Result<ObservedSnapshot, Error> {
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
            reply: reply_tx,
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
                    "fresh observed-state query exceeded its deadline",
                    Retryability::AfterDelay,
                ),
                mpsc::RecvTimeoutError::Disconnected => Error::new(
                    ErrorCode::DependencyUnavailable,
                    "observed-state worker stopped during fresh query",
                    Retryability::AfterDelay,
                ),
            })?
    }

    /// Waits until a snapshot newer than `generation` is published or the
    /// timeout expires.
    pub fn wait_for_change(
        &self,
        generation: u64,
        timeout: Duration,
    ) -> Result<ObservedSnapshot, Error> {
        let deadline = Instant::now() + timeout;
        let mut published = self
            .shared
            .published_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(snapshot) = self.shared.cached_snapshot()
                && snapshot.generation > generation
            {
                return Ok(snapshot);
            }
            let now = Instant::now();
            if now >= deadline || self.shared.stop_requested() {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    "no newer observed snapshot was published",
                    Retryability::AfterDelay,
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next, _) = self
                .shared
                .published
                .wait_timeout(published, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            published = next;
        }
    }

    #[cfg(test)]
    fn force_monitor_disconnect(&self) {
        self.shared.force_disconnect.notify_one();
    }
}

impl Drop for ObserverHandle {
    fn drop(&mut self) {
        self.shared.stop();
        let thread = self
            .thread
            .get_mut()
            .map_or_else(|poisoned| poisoned.into_inner().take(), Option::take);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

struct Shared {
    config: ObserverConfig,
    network_namespace: NetworkNamespaceId,
    cache: RwLock<Option<ObservedSnapshot>>,
    health: Mutex<ObservationHealth>,
    stop: AtomicBool,
    source_events: AtomicU64,
    refresh_count: AtomicU64,
    retired_ifindices: Mutex<VecDeque<u32>>,
    pending_facets: AtomicU8,
    dirty: Notify,
    published: Condvar,
    published_lock: Mutex<()>,
    shutdown: Notify,
    force_disconnect: Notify,
}

impl Shared {
    fn new(
        network_namespace: NetworkNamespaceId,
        config: ObserverConfig,
    ) -> Self {
        Self {
            config,
            network_namespace,
            cache: RwLock::new(None),
            health: Mutex::new(ObservationHealth::default()),
            stop: AtomicBool::new(false),
            source_events: AtomicU64::new(0),
            refresh_count: AtomicU64::new(0),
            retired_ifindices: Mutex::new(VecDeque::new()),
            pending_facets: AtomicU8::new(0),
            dirty: Notify::new(),
            published: Condvar::new(),
            published_lock: Mutex::new(()),
            shutdown: Notify::new(),
            force_disconnect: Notify::new(),
        }
    }

    fn observation(
        &self,
        source: ObservationSource,
        facets: &[ObservationFacet],
        retired_ifindex: Option<u32>,
    ) {
        let mut mask = facets.iter().fold(0_u8, |mask, facet| {
            mask | match facet {
                ObservationFacet::Links => FACET_LINKS,
                ObservationFacet::Addresses => FACET_ADDRESSES,
                ObservationFacet::Routes => FACET_ROUTES,
                ObservationFacet::Rules => FACET_RULES,
                ObservationFacet::WifiPhys => FACET_WIFI_PHYS,
            }
        });
        if mask == 0 {
            mask = ALL_FACETS;
        }
        self.pending_facets.fetch_or(mask, Ordering::AcqRel);
        if let Some(ifindex) = retired_ifindex {
            self.retired_ifindices
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push_back(ifindex);
        }
        self.source_events.fetch_add(1, Ordering::AcqRel);
        self.refresh_health();
        self.dirty.notify_one();
        if matches!(source, ObservationSource::Udev) {
            let mut health = self
                .health
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            health.udev_available = true;
        }
    }

    fn set_monitor_connected(&self, connected: bool, reconnected: bool) {
        let mut health = self
            .health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        health.monitor_connected = connected;
        if reconnected {
            health.reconnect_count = health.reconnect_count.saturating_add(1);
        }
        drop(health);
        self.dirty.notify_one();
    }

    fn set_udev_available(&self, available: bool) {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .udev_available = available;
    }

    fn fail(&self, error: Error) {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_error = Some(error);
    }

    fn publish(&self, snapshot: ObservedSnapshot) {
        *self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(snapshot);
        self.refresh_count.fetch_add(1, Ordering::AcqRel);
        self.refresh_health();
        let _published = self
            .published_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.published.notify_all();
    }

    fn cached_snapshot(&self) -> Option<ObservedSnapshot> {
        self.cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn take_retired_ifindices(&self) -> Vec<u32> {
        self.retired_ifindices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain(..)
            .collect()
    }

    fn take_pending_facets(&self) -> u8 {
        self.pending_facets.swap(0, Ordering::AcqRel)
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
        self.shutdown.notify_waiters();
        self.dirty.notify_one();
    }

    fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn next_snapshot_generation(&self) -> u64 {
        self.refresh_count.load(Ordering::Acquire).saturating_add(1)
    }
}

struct FreshRequest {
    expires_at: Instant,
    reply: SyncSender<Result<ObservedSnapshot, Error>>,
}

async fn run_coordinator(
    shared: Arc<Shared>,
    config: ObserverConfig,
    mut fresh_rx: tokio_mpsc::Receiver<FreshRequest>,
    ready: SyncSender<Result<(), Error>>,
) -> Result<(), Error> {
    let startup_deadline = Instant::now() + config.startup_timeout;
    let udev_monitor = udev::open_monitor();
    let udev_available = udev_monitor.is_some();
    shared.set_udev_available(udev_available);
    if let Some(monitor) = udev_monitor {
        udev::spawn_watcher(Arc::clone(&shared), monitor);
    }

    let session = monitor::connect_until(&shared, startup_deadline).await?;
    tokio::spawn(monitor::supervise(
        Arc::clone(&shared),
        config.clone(),
        session,
    ));

    let mut tracker = IncarnationTracker::new();
    let first_snapshot = match dump::read_snapshot(
        &shared,
        &mut tracker,
        udev_available,
        ALL_FACETS,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    shared.publish(first_snapshot);
    let _ = ready.send(Ok(()));

    let mut interval = tokio::time::interval(config.refresh_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if shared.stop_requested() {
            break;
        }
        let refresh = tokio::select! {
            _ = shared.shutdown.notified() => break,
            request = fresh_rx.recv() => request.map(RefreshCause::Fresh),
            _ = shared.dirty.notified() => Some(RefreshCause::Dirty),
            _ = interval.tick() => Some(RefreshCause::Periodic),
        };
        let Some(cause) = refresh else {
            break;
        };
        if matches!(cause, RefreshCause::Dirty) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        refresh_coalesced(
            &shared,
            &config,
            &mut tracker,
            udev_available,
            cause,
        )
        .await;
    }
    Ok(())
}

fn current_network_namespace() -> Result<NetworkNamespaceId, Error> {
    let metadata = fs::metadata("/proc/self/ns/net").map_err(|error| {
        Error::from_io("inspect current network namespace", &error)
    })?;
    Ok(NetworkNamespaceId::new(metadata.dev(), metadata.ino()))
}

enum RefreshCause {
    Dirty,
    Periodic,
    Fresh(FreshRequest),
}

async fn refresh_coalesced(
    shared: &Arc<Shared>,
    config: &ObserverConfig,
    tracker: &mut IncarnationTracker,
    udev_available: bool,
    cause: RefreshCause,
) {
    if let RefreshCause::Fresh(request) = cause {
        if Instant::now() >= request.expires_at {
            let _ = request.reply.send(Err(Error::new(
                ErrorCode::Timeout,
                "fresh observation request was queued past its deadline",
                Retryability::AfterDelay,
            )));
            return;
        }
        let remaining =
            request.expires_at.saturating_duration_since(Instant::now());
        let timeout = remaining.min(config.netlink_timeout);
        let result =
            refresh_once(shared, tracker, udev_available, timeout, None).await;
        let _ = request.reply.send(result);
        return;
    }

    let requested_facets = shared.take_pending_facets();
    let mut selection =
        if matches!(cause, RefreshCause::Periodic) || requested_facets == 0 {
            None
        } else {
            Some(requested_facets)
        };
    let mut attempts = 0;
    loop {
        let before = shared.source_events.load(Ordering::Acquire);
        if let Err(error) = refresh_once(
            shared,
            tracker,
            udev_available,
            config.netlink_timeout,
            selection,
        )
        .await
        {
            shared.fail(error);
            break;
        }
        attempts += 1;
        let after = shared.source_events.load(Ordering::Acquire);
        if after == before || attempts >= 4 || shared.stop_requested() {
            break;
        }
        let additional = shared.take_pending_facets();
        selection = match selection {
            Some(mask)
                if mask | additional != 0
                    && mask | additional != ALL_FACETS =>
            {
                Some(mask | additional)
            }
            _ => None,
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn refresh_once(
    shared: &Arc<Shared>,
    tracker: &mut IncarnationTracker,
    udev_available: bool,
    limit: Duration,
    facets: Option<u8>,
) -> Result<ObservedSnapshot, Error> {
    for ifindex in shared.take_retired_ifindices() {
        tracker.retire(ifindex);
    }
    let snapshot = tokio::time::timeout(
        limit,
        dump::read_snapshot(
            shared,
            tracker,
            udev_available,
            facets.unwrap_or(ALL_FACETS),
        ),
    )
    .await
    .map_err(|_| {
        Error::new(
            ErrorCode::Timeout,
            "kernel observation exceeded its deadline",
            Retryability::AfterDelay,
        )
    })??;
    shared.publish(snapshot.clone());
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use zyri_model::{
        ErrorCode, NetworkNamespaceId, ObservationFacet, ObservationSource,
    };

    use super::{ObserverConfig, ObserverHandle, Shared};

    #[test]
    fn invalid_observer_policy_is_rejected_without_starting_a_task() {
        let result = ObserverHandle::start(ObserverConfig {
            startup_timeout: Duration::ZERO,
            ..ObserverConfig::default()
        });
        let error = match result {
            Ok(_) => panic!("invalid observer policy was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
    }

    #[tokio::test]
    async fn burst_events_leave_one_coalesced_refresh_signal() {
        let shared = Arc::new(Shared::new(
            NetworkNamespaceId::new(1, 2),
            ObserverConfig::default(),
        ));
        for _ in 0..50 {
            shared.observation(
                ObservationSource::Rtnetlink,
                &[ObservationFacet::Links],
                None,
            );
        }
        assert_eq!(shared.health().source_events, 50);
        assert_eq!(shared.health().coalesced_events, 50);

        tokio::time::timeout(
            Duration::from_millis(50),
            shared.dirty.notified(),
        )
        .await
        .expect("one refresh signal");
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                shared.dirty.notified(),
            )
            .await
            .is_err(),
            "burst must not enqueue one refresh per source event"
        );
    }

    #[test]
    fn monitor_reconnects_after_disconnect() {
        let observer =
            ObserverHandle::start(ObserverConfig::default()).expect("start");
        assert!(observer.health().monitor_connected);
        observer.force_monitor_disconnect();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let health = observer.health();
            if health.monitor_connected && health.reconnect_count > 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "monitor did not reconnect"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
