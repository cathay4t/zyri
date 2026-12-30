// SPDX-License-Identifier: Apache-2.0

//! Foreground Unix-socket control server.

use std::{
    collections::HashMap,
    fs,
    io::ErrorKind,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream as StdUnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener as TokioUnixListener, UnixStream},
    sync::{
        Notify, Semaphore,
        mpsc::{UnboundedReceiver, unbounded_channel},
        oneshot,
    },
    task::JoinSet,
};
use zyri::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_ipc::{
    ClientHello, Command, ConnectionFailure, DEFAULT_SOCKET_PATH,
    FRAME_READ_POLL_INTERVAL_MS, HANDSHAKE_TIMEOUT_MS, MAX_REQUEST_DEADLINE_MS,
    Reply, ReplyPayload, ReplyResult, Request, RequestId, RestorePolicy,
    ServerFrame, ServerHello, read_frame_async_with_deadline,
    write_frame_async_with_deadline,
};

use crate::{
    access::peer_identity,
    configuration::ConfigurationService,
    control::DaemonPolicy,
    event::{EventBus, EventReceiver, EventSender},
    observation::{ObservationClient, ObservationService},
    operation::{
        CommanderState, PendingObservationQueries, PendingOperations,
        PendingQueries,
    },
    persistence::PersistenceStore,
    switch::{
        ApiEvent, Endpoint, Event, EventClass, EventPayload, TaskId, WifiEvent,
    },
};

const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 64;
const OBSERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn runtime_directory(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("/run/zyri"), Path::to_path_buf)
}

/// Lifecycle handle that wakes the asynchronous accept loop.
#[derive(Clone)]
pub struct StopHandle {
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl StopHandle {
    /// Requests daemon shutdown and wakes the accept loop.
    pub fn store(&self, value: bool, ordering: Ordering) {
        let was_stopped = self.stop.swap(value, ordering);
        if value && !was_stopped {
            self.notify.notify_one();
        }
    }

    /// Loads the shutdown flag.
    pub fn load(&self, ordering: Ordering) -> bool {
        self.stop.load(ordering)
    }
}

/// Readiness flag exposed to embedded lifecycle users and tests.
#[derive(Clone)]
pub struct ReadinessHandle {
    ready: Arc<AtomicBool>,
}

impl ReadinessHandle {
    /// Returns whether the daemon completed its API readiness self-check.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

/// Default directory for nipart-compatible applied configuration files.
pub const DEFAULT_CONFIG_DIRECTORY: &str = "/etc/zyri";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

impl SocketIdentity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    fn from_path(path: &Path) -> std::io::Result<Self> {
        fs::symlink_metadata(path)
            .map(|metadata| Self::from_metadata(&metadata))
    }
}

/// Daemon socket and bounded-channel policy.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    /// Private directory for DHCPv4 and DHCPv6 lease snapshots only.
    pub state_directory: PathBuf,
    /// When set, durable intent is published to `applied.yml` and
    /// `applied.secrets.yml` in this directory.
    pub config_directory: Option<PathBuf>,
    pub resolver_path: PathBuf,
    pub restore_policy: RestorePolicy,
    pub max_clients: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            state_directory: PathBuf::from("/var/lib/zyri"),
            config_directory: None,
            resolver_path: PathBuf::from("/etc/resolv.conf"),
            restore_policy: RestorePolicy::Degraded,
            max_clients: MAX_CLIENTS,
        }
    }
}

/// A bound daemon ready to enter its foreground accept loop.
pub struct Daemon {
    config: DaemonConfig,
    listener: Option<UnixListener>,
    events: Option<EventReceiver>,
    api_events: Option<EventReceiver>,
    apply_events: Option<EventReceiver>,
    dhcp4_events: Option<EventReceiver>,
    dhcp6_events: Option<EventReceiver>,
    wifi_events: Option<EventReceiver>,
    macsec_events: Option<EventReceiver>,
    ipsec_events: Option<EventReceiver>,
    event_bus: EventBus,
    observation: Option<Arc<ObservationService>>,
    configuration: Option<Arc<ConfigurationService>>,
    features: Arc<Vec<String>>,
    privileged: bool,
    stop: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    epoch: Instant,
    socket_identity: SocketIdentity,
    ready: Arc<AtomicBool>,
}

impl Daemon {
    /// Binds the Unix socket and prepares a foreground daemon.
    pub fn bind(
        config: DaemonConfig,
        features: Vec<String>,
    ) -> Result<Self, Error> {
        if config.max_clients == 0 {
            return Err(invalid_request(
                "daemon client limit must be greater than zero",
            ));
        }
        if !config.socket_path.is_absolute() {
            return Err(invalid_request(
                "control socket path must be absolute",
            ));
        }
        let mut event_bus = EventBus::new();
        let events = Some(event_bus.take_receiver(Endpoint::Commander));
        let api_events = Some(event_bus.take_receiver(Endpoint::Api));
        let apply_events = Some(event_bus.take_receiver(Endpoint::Apply));
        let dhcp4_events = Some(event_bus.take_receiver(Endpoint::Dhcp4));
        let dhcp6_events = Some(event_bus.take_receiver(Endpoint::Dhcp6));
        let wifi_events = Some(event_bus.take_receiver(Endpoint::Wifi));
        let macsec_events = Some(event_bus.take_receiver(Endpoint::Macsec));
        let ipsec_events = Some(event_bus.take_receiver(Endpoint::Ipsec));
        prepare_parent(&config.socket_path)?;
        remove_stale_socket(&config.socket_path)?;

        let listener =
            UnixListener::bind(&config.socket_path).map_err(|error| {
                Error::from_io(
                    format!(
                        "bind control socket {}",
                        config.socket_path.display()
                    ),
                    &error,
                )
            })?;
        let socket_identity =
            match SocketIdentity::from_path(&config.socket_path) {
                Ok(identity) => identity,
                Err(error) => {
                    drop(listener);
                    return Err(Error::from_io(
                        "inspect bound control socket",
                        &error,
                    ));
                }
            };
        if let Err(error) = set_socket_permissions(&config.socket_path) {
            cleanup_owned_socket(&config.socket_path, socket_identity);
            drop(listener);
            return Err(Error::from_io(
                "set control socket permissions",
                &error,
            ));
        }
        let path_identity = SocketIdentity::from_path(&config.socket_path)
            .map_err(|error| {
                Error::from_io("inspect bound control socket", &error)
            })?;
        if path_identity != socket_identity {
            drop(listener);
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                format!(
                    "control socket {} changed while binding",
                    config.socket_path.display()
                ),
                Retryability::AfterDelay,
            ));
        }
        if let Err(error) = listener.set_nonblocking(true) {
            cleanup_owned_socket(&config.socket_path, socket_identity);
            drop(listener);
            return Err(Error::from_io(
                "set control socket nonblocking mode",
                &error,
            ));
        }
        Ok(Self {
            config,
            listener: Some(listener),
            events,
            api_events,
            apply_events,
            dhcp4_events,
            dhcp6_events,
            wifi_events,
            macsec_events,
            ipsec_events,
            event_bus,
            observation: None,
            configuration: None,
            features: Arc::new(features),
            privileged: effective_uid() == 0,
            stop: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
            epoch: Instant::now(),
            socket_identity,
            ready: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a handle that observes API readiness.
    pub fn readiness_handle(&self) -> ReadinessHandle {
        ReadinessHandle {
            ready: Arc::clone(&self.ready),
        }
    }

    /// Returns a stop handle for tests or embedded lifecycle control.
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            stop: Arc::clone(&self.stop),
            notify: Arc::clone(&self.stop_notify),
        }
    }

    /// Runs the foreground lifecycle on a new Tokio runtime.
    pub fn run(self) -> Result<(), Error> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                Error::from_io("create daemon Tokio runtime", &error)
            })?;
        runtime.block_on(self.run_async())
    }

    /// Runs the asynchronous foreground lifecycle until shutdown.
    pub async fn run_async(mut self) -> Result<(), Error> {
        let switch = self.event_bus.take_switch();
        let switch_stop = Arc::clone(&self.stop);
        let switch_notify = Arc::clone(&self.stop_notify);
        let switch_handle = std::thread::Builder::new()
            .name("zyri-switch".to_owned())
            .spawn(move || switch.run(switch_stop, switch_notify))
            .map_err(|error| {
                Error::from_io("spawn event switch thread", &error)
            })?;
        let features = self.features.join(",");
        crate::logging::info(
            "daemon_start",
            &[
                ("socket", &self.config.socket_path.display().to_string()),
                ("features", &features),
                (
                    "state_directory",
                    &self.config.state_directory.display().to_string(),
                ),
            ],
        );
        let operations = Arc::new(PendingOperations::default());
        let protocol_queries = Arc::new(PendingQueries::default());
        let observation_queries =
            Arc::new(PendingObservationQueries::default());
        let observation_client = ObservationClient::new(
            self.event_bus.sender(Endpoint::Observe),
            Arc::clone(&observation_queries),
        );
        let observation_events =
            self.event_bus.take_receiver(Endpoint::Observe);
        let observation_handle = crate::observation::start_observation_endpoint(
            observation_events,
            self.event_bus.sender(Endpoint::Observe),
            Arc::clone(&observation_queries),
        );
        let observation = Arc::new(
            ObservationService::start_with_change(zyri::ChangeNotify::new({
                let monitor_tx = self.event_bus.sender(Endpoint::Monitor);
                let commander_tx = self.event_bus.sender(Endpoint::Commander);
                let stop = Arc::clone(&self.stop);
                move |generation| {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    monitor_tx.notify_monitor_observation(generation);
                    commander_tx.notify_observation(generation);
                }
            }))
            .await?,
        );
        self.observation = Some(Arc::clone(&observation));
        let monitor_events = self.event_bus.take_receiver(Endpoint::Monitor);
        let monitor_handle = crate::monitor::start_monitor(
            monitor_events,
            self.event_bus.sender(Endpoint::Monitor),
            observation_client.clone(),
        );
        let runtime_directory = runtime_directory(&self.config.socket_path);
        let (persistence, loaded) =
            PersistenceStore::open_with_config_directory(
                self.config.state_directory.clone(),
                self.config.config_directory.clone(),
                runtime_directory.clone(),
                self.config.restore_policy,
            )?;
        if let Some(error) = persistence.status().error.as_ref() {
            crate::logging::error(
                "restore_configuration_failed",
                &[("error", &error.to_string())],
            );
        }
        let configuration = Arc::new(ConfigurationService::new(
            observation_client.clone(),
            persistence,
            loaded,
            self.config.resolver_path.clone(),
            &runtime_directory,
        ));
        configuration.set_wifi_event_sink(Some(Arc::new({
            let event_tx = self.event_bus.sender(Endpoint::Wifi);
            let stop = Arc::clone(&self.stop);
            let previous =
                Arc::new(std::sync::Mutex::new(HashMap::<String, bool>::new()));
            move |change: zyri_netconf::WifiStateChange| {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let generation = change.revision.max(1);
                let events = {
                    let mut previous = previous
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    wifi_transition_events(&mut previous, &change)
                };
                for event in events {
                    event_tx.notify_wifi(
                        Endpoint::Commander,
                        TaskId::new(),
                        generation,
                        EventClass::Notification,
                        event,
                    );
                }
            }
        })));
        self.configuration = Some(Arc::clone(&configuration));
        configuration.set_macsec_client(
            self.event_bus.sender(Endpoint::Macsec),
            Arc::clone(&protocol_queries),
        );
        let macsec_events = self
            .macsec_events
            .take()
            .expect("MACsec event receiver is owned by the daemon");
        let macsec_handle = crate::macsec_endpoint::start_macsec_endpoint(
            macsec_events,
            self.event_bus.sender(Endpoint::Macsec),
        );
        configuration.set_ipsec_client(
            self.event_bus.sender(Endpoint::Ipsec),
            Arc::clone(&protocol_queries),
        );
        let ipsec_events = self
            .ipsec_events
            .take()
            .expect("IPsec event receiver is owned by the daemon");
        let ipsec_handle = crate::ipsec_endpoint::start_ipsec_endpoint(
            ipsec_events,
            self.event_bus.sender(Endpoint::Ipsec),
            self.config.state_directory.join("ipsec"),
        );
        let apply_events = self
            .apply_events
            .take()
            .expect("apply event receiver is owned by the daemon");
        let apply_handle = crate::apply_endpoint::start_apply_endpoint(
            apply_events,
            self.event_bus.sender(Endpoint::Apply),
            Arc::clone(&configuration),
        );
        let dhcp4_events = self
            .dhcp4_events
            .take()
            .expect("DHCPv4 event receiver is owned by the daemon");
        let dhcp4_handle = crate::dhcp4_endpoint::start_dhcp4_endpoint(
            dhcp4_events,
            self.event_bus.sender(Endpoint::Dhcp4),
        );
        let dhcp6_events = self
            .dhcp6_events
            .take()
            .expect("DHCPv6 event receiver is owned by the daemon");
        let dhcp6_handle = crate::dhcp6_endpoint::start_dhcp6_endpoint(
            dhcp6_events,
            self.event_bus.sender(Endpoint::Dhcp6),
        );
        let wifi_events = self
            .wifi_events
            .take()
            .expect("Wi-Fi event receiver is owned by the daemon");
        let wifi_handle = crate::wifi_endpoint::start_wifi_endpoint(
            wifi_events,
            self.event_bus.sender(Endpoint::Wifi),
            Arc::clone(&configuration),
        );
        let events = self
            .events
            .take()
            .expect("event ingress is owned by the daemon");
        let commander = CommanderState {
            operations,
            queries: protocol_queries,
            observations: observation_queries,
        };
        let reconciler = configuration.start_reconciler(
            events,
            self.event_bus.sender(Endpoint::Commander),
            commander,
            Arc::clone(&observation),
            Arc::clone(&self.ready),
            DaemonPolicy {
                features: Arc::clone(&self.features),
                privileged: self.privileged,
            },
            self.epoch,
            Arc::clone(&self.stop),
        );
        // The commander must already be answering state queries while startup
        // recovery and DNS initialization perform their own fresh reads.
        let startup_configuration = Arc::clone(&configuration);
        tokio::task::spawn_blocking(move || -> Result<(), Error> {
            startup_configuration.validate_capabilities()?;
            if startup_configuration.has_saved_configuration() {
                startup_configuration.recover_pending_transactions()?;
                startup_configuration.load_dhcp4_leases()?;
                startup_configuration.initialize_dns_cache()?;
            }
            Ok(())
        })
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("daemon startup task failed: {error}"),
                Retryability::Never,
            )
        })??;
        let listener = TokioUnixListener::from_std(
            self.listener
                .take()
                .expect("bound listener is owned by daemon"),
        )
        .map_err(|error| {
            Error::from_io("convert control listener to Tokio", &error)
        })?;
        let semaphore = Arc::new(Semaphore::new(self.config.max_clients));
        let readiness_semaphore = Arc::clone(&semaphore);
        let pending: PendingApiRequests = Arc::default();
        let handler = RequestHandler {
            to_switch: self.event_bus.sender(Endpoint::Api),
            pending: Arc::clone(&pending),
            stop: Arc::clone(&self.stop),
        };
        let api_events = self
            .api_events
            .take()
            .expect("API event receiver is owned by the daemon");
        let mut api_task = tokio::spawn(run_api_accept_loop(
            listener,
            semaphore,
            handler,
            pending,
            api_events,
            Arc::clone(&self.stop),
            Arc::clone(&self.stop_notify),
        ));
        let readiness = async {
            api_self_check(&self.config.socket_path).await?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while readiness_semaphore.available_permits()
                < self.config.max_clients
                && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            crate::notify_ready()
        };
        if let Err(error) = readiness.await {
            self.stop.store(true, Ordering::Release);
            self.stop_notify.notify_waiters();
            let _ = api_task.await;
            return Err(error);
        }
        self.ready.store(true, Ordering::Release);
        self.event_bus
            .sender(Endpoint::Commander)
            .notify_observation(0);
        let boot_task = if configuration.has_saved_configuration() {
            let boot_configuration = Arc::clone(&configuration);
            let boot_observation = observation_client.clone();
            let boot_switch = self.event_bus.sender(Endpoint::Commander);
            Some(tokio::task::spawn_blocking(move || {
                let run_boot = || {
                    let mut snapshot = match boot_observation
                        .fresh_for_reconcile(Duration::from_secs(2))
                    {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => {
                            log::warn!(
                                target: "zyrid",
                                "initial observation failed: {error}"
                            );
                            return;
                        }
                    };
                    let (revision, _) = boot_configuration.show();
                    boot_configuration.register_link_waits(
                        &snapshot,
                        revision,
                        &boot_switch,
                    );
                    if let Err(error) =
                        boot_configuration.apply_saved_radio_policy()
                    {
                        log::warn!(
                            target: "zyrid",
                            "initial radio policy apply failed: {error}"
                        );
                    }
                    if let Err(error) =
                        boot_configuration.reconcile_wifi(&snapshot, false)
                    {
                        log::warn!(
                            target: "zyrid",
                            "initial Wi-Fi reconciliation failed: {error}"
                        );
                    }
                    boot_configuration.overlay_wifi(&mut snapshot);
                    if let Err(error) = boot_configuration
                        .reconcile_initial_boot_activation(
                            &snapshot,
                            &boot_switch,
                        )
                    {
                        log::warn!(
                            target: "zyrid",
                            "initial boot activation failed: {error}"
                        );
                    }
                };
                run_boot();
                // Boot activation is the only phase where udev events are
                // useful. Later udev initialization is observed directly from
                // /run/udev/data and retried while a wait is pending.
                boot_observation.set_udev_monitor_active(false);
            }))
        } else {
            observation_client.set_udev_monitor_active(false);
            None
        };
        let api_result = tokio::select! {
            _ = self.stop_notify.notified() => {
                self.stop.store(true, Ordering::Release);
                self.stop_notify.notify_waiters();
                api_task.await.map_err(|error| {
                    Error::new(
                        ErrorCode::Internal,
                        format!("API accept loop panicked: {error}"),
                        Retryability::Never,
                    )
                })?
            }
            result = &mut api_task => {
                self.stop.store(true, Ordering::Release);
                self.stop_notify.notify_waiters();
                result.map_err(|error| {
                    Error::new(
                        ErrorCode::Internal,
                        format!("API accept loop panicked: {error}"),
                        Retryability::Never,
                    )
                })?
            }
        };
        api_result?;
        if let Some(boot_task) = boot_task {
            let timeout = Duration::from_secs(2);
            match tokio::time::timeout(timeout, boot_task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => log::warn!(
                    target: "zyrid",
                    "boot activation task failed during shutdown: {error}"
                ),
                Err(_) => log::warn!(
                    target: "zyrid",
                    "boot activation task did not finish within {timeout:?}"
                ),
            }
        }
        let switch_wake = self.event_bus.sender(Endpoint::Commander);
        switch_wake.shutdown().await;
        if reconciler.await.is_err() {
            log::warn!(
                target: "zyrid",
                "the configuration reconciler panicked"
            );
        }
        match tokio::time::timeout(
            OBSERVER_SHUTDOWN_TIMEOUT,
            tokio::task::spawn_blocking(move || dhcp4_handle.join()),
        )
        .await
        {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(_))) => log::warn!(
                target: "zyrid",
                "DHCPv4 endpoint thread panicked during shutdown"
            ),
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "DHCPv4 endpoint join task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "DHCPv4 endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}"
            ),
        }
        match tokio::time::timeout(
            OBSERVER_SHUTDOWN_TIMEOUT,
            tokio::task::spawn_blocking(move || dhcp6_handle.join()),
        )
        .await
        {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(_))) => log::warn!(
                target: "zyrid",
                "DHCPv6 endpoint thread panicked during shutdown"
            ),
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "DHCPv6 endpoint join task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "DHCPv6 endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}"
            ),
        }
        match tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, apply_handle)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "apply endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "apply endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        match tokio::time::timeout(
            OBSERVER_SHUTDOWN_TIMEOUT,
            observation_handle,
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "observation endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "observation endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        match tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, wifi_handle).await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "Wi-Fi endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "Wi-Fi endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        match tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, macsec_handle)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "MACsec endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "MACsec endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        match tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, ipsec_handle)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "IPsec endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "IPsec endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        match tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, monitor_handle)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                target: "zyrid",
                "monitor endpoint task failed during shutdown: {error}"
            ),
            Err(_) => log::warn!(
                target: "zyrid",
                "monitor endpoint did not stop within \
                 {OBSERVER_SHUTDOWN_TIMEOUT:?}; aborting"
            ),
        }
        observation.shutdown(OBSERVER_SHUTDOWN_TIMEOUT).await;
        configuration.shutdown_wifi();
        configuration.shutdown_dns();
        configuration.shutdown_resolver()?;
        switch_wake.stop_switch();
        self.event_bus.close();
        let switch_result = switch_handle.join().map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "event switch thread panicked",
                Retryability::Never,
            )
        })?;
        if let Err(error) = switch_result {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("event switch failed: {error}"),
                Retryability::Never,
            ));
        }
        crate::logging::info("daemon_stop", &[("features", &features)]);
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(configuration) = &self.configuration {
            configuration.shutdown_dns();
            if let Err(error) = configuration.shutdown_resolver() {
                log::warn!(
                    target: "zyrid",
                    "failed to restore the resolver file during shutdown: \
                     {error}"
                );
            }
        }
        cleanup_owned_socket(&self.config.socket_path, self.socket_identity);
    }
}

/// Verifies the real API endpoint end-to-end before announcing readiness.
///
/// The client connection is queued by the bound Unix socket and served by the
/// API accept loop that is already running when this check executes.
async fn api_self_check(socket_path: &Path) -> Result<(), Error> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream =
        UnixStream::connect(socket_path).await.map_err(|error| {
            Error::from_io("connect API readiness socket", &error)
        })?;
    write_frame_async_with_deadline(
        &mut stream,
        &ClientHello::current(),
        deadline,
    )
    .await
    .map_err(|error| error.into_error("write readiness handshake"))?;
    let hello: ServerHello =
        read_frame_async_with_deadline(&mut stream, deadline)
            .await
            .map_err(|error| error.into_error("read readiness handshake"))?;
    match hello {
        ServerHello::Accepted { .. } => {}
        ServerHello::Rejected { error, .. } => return Err(*error),
    }
    let request = Request {
        request_id: RequestId::new(1),
        deadline_ms: 2_000,
        command: Command::Ping,
    };
    write_frame_async_with_deadline(&mut stream, &request, deadline)
        .await
        .map_err(|error| error.into_error("write readiness ping"))?;
    let reply = loop {
        let frame: ServerFrame =
            read_frame_async_with_deadline(&mut stream, deadline)
                .await
                .map_err(|error| error.into_error("read readiness pong"))?;
        match frame {
            ServerFrame::Reply { reply } => break reply,
            ServerFrame::Log { .. } => continue,
        }
    };
    match reply.result {
        ReplyResult::Success { payload } => match *payload {
            ReplyPayload::Pong { .. } => {
                let _ = stream.shutdown().await;
                Ok(())
            }
            other => Err(Error::new(
                ErrorCode::Internal,
                format!(
                    "API readiness check received an unexpected reply: \
                     {other:?}"
                ),
                Retryability::Never,
            )),
        },
        ReplyResult::Error { error } => Err(error),
    }
}

async fn run_api_accept_loop(
    listener: TokioUnixListener,
    semaphore: Arc<Semaphore>,
    handler: RequestHandler,
    pending: PendingApiRequests,
    mut api_events: EventReceiver,
    stop: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
) -> Result<(), Error> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop_notify.notified() => break,
            event = api_events.recv_event() => {
                match event {
                    Some(event) => dispatch_api_event(&pending, event),
                    None => {
                        return Err(Error::new(
                            ErrorCode::Internal,
                            "API switch channel closed unexpectedly",
                            Retryability::Never,
                        ));
                    }
                }
            }
            accepted = listener.accept() => {
                let (stream, _address) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        return Err(Error::from_io(
                            "accept control connection",
                            &error,
                        ));
                    }
                };
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        reject_overloaded(stream).await;
                        continue;
                    }
                };
                let handler = handler.clone();
                clients.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(stream, handler).await {
                        log::warn!(
                            target: "zyri.ipc",
                            "control connection ended with an error: \
                             {error}"
                        );
                    }
                });
            }
            Some(result) = clients.join_next(), if !clients.is_empty() => {
                if let Err(error) = result {
                    log::warn!(
                        target: "zyri.ipc",
                        "control connection task failed: {error}"
                    );
                }
            }
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
    Ok(())
}

/// Converts one authoritative shuli state change into typed Wi-Fi events.
///
/// The caller allocates a new task ID for every returned event.
fn wifi_transition_events(
    previous: &mut HashMap<String, bool>,
    change: &zyri_netconf::WifiStateChange,
) -> Vec<WifiEvent> {
    let mut events = vec![WifiEvent::Configured];
    if change.interface.is_empty() {
        return events;
    }
    let was_connected =
        previous.insert(change.interface.clone(), change.connected);
    if change.connected {
        if let Some(ssid) = change.ssid.clone() {
            events.push(WifiEvent::LinkUp {
                phy: change.interface.clone(),
                profile: change.profile.clone().unwrap_or_default(),
                network_key: zyri::wifi_network_key(&ssid),
                ssid,
            });
        }
    } else if was_connected == Some(true) {
        events.push(WifiEvent::LinkDown {
            phy: change.interface.clone(),
            profile: change.profile.clone(),
            ssid: change.ssid.clone(),
        });
    }
    if let Some(error) = change.error.clone() {
        events.push(WifiEvent::Failed {
            phy: change.interface.clone(),
            profile: change.profile.clone(),
            error,
        });
    }
    events
}

/// One pending API task waiting for its terminal reply.
struct PendingApiRequest {
    sender: std::sync::Mutex<Option<oneshot::Sender<Reply>>>,
    logs: tokio::sync::mpsc::UnboundedSender<zyri_ipc::LogRecord>,
}

impl PendingApiRequest {
    fn new(
        sender: oneshot::Sender<Reply>,
    ) -> (Self, UnboundedReceiver<zyri_ipc::LogRecord>) {
        let (logs, receiver) = unbounded_channel();
        (
            Self {
                sender: std::sync::Mutex::new(Some(sender)),
                logs,
            },
            receiver,
        )
    }

    fn log(&self, record: zyri_ipc::LogRecord) {
        // A closed receiver means the connection stopped waiting. Late log
        // lines are dropped together with the pending task registration.
        let _ = self.logs.send(record);
    }

    fn complete(&self, reply: Reply) {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(sender) = sender {
            let _ = sender.send(reply);
        }
    }
}

type PendingApiRequests =
    Arc<std::sync::Mutex<HashMap<TaskId, Arc<PendingApiRequest>>>>;

/// Removes a pending API task when its connection stops waiting.
struct PendingRegistration {
    pending: PendingApiRequests,
    task_id: TaskId,
}

impl PendingRegistration {
    fn register(
        pending: &PendingApiRequests,
        task_id: TaskId,
        request: PendingApiRequest,
    ) -> Self {
        pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id, Arc::new(request));
        Self {
            pending: Arc::clone(pending),
            task_id,
        }
    }
}

impl Drop for PendingRegistration {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.task_id);
    }
}

fn dispatch_api_event(pending: &PendingApiRequests, event: Event) {
    if event.class == EventClass::Log {
        let EventPayload::Log(log_event) = event.payload else {
            return;
        };
        let entry = pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&event.task_id)
            .cloned();
        if let Some(entry) = entry {
            entry.log(zyri_ipc::LogRecord {
                event_id: event.event_id.to_string(),
                for_event_id: log_event.for_event_id.map(|id| id.to_string()),
                level: log_event.level.into(),
                target: log_event.target,
                message: log_event.message,
            });
        }
        return;
    }
    if event.class != EventClass::Reply {
        log::debug!(
            target: "zyri.ipc",
            "API endpoint ignored {} event {} from {}",
            event.class,
            event.event_id,
            event.src
        );
        return;
    }
    let EventPayload::Api(ApiEvent::Reply { reply }) = event.payload else {
        return;
    };
    let entry = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&event.task_id);
    if let Some(entry) = entry {
        entry.complete(reply);
    }
}

#[derive(Clone)]
struct RequestHandler {
    to_switch: EventSender,
    pending: PendingApiRequests,
    stop: Arc<AtomicBool>,
}

async fn handle_connection(
    mut stream: UnixStream,
    handler: RequestHandler,
) -> Result<(), Error> {
    let handshake_deadline =
        Instant::now() + Duration::from_millis(HANDSHAKE_TIMEOUT_MS);
    let peer = peer_identity(&stream)
        .map_err(|error| Error::from_io("read SO_PEERCRED", &error))?;
    let access = peer.access_info();
    log::debug!(
        target: "zyri.ipc",
        "accepted control connection from pid {} uid {} gid {}",
        access.pid,
        access.uid,
        access.gid
    );
    let hello: ClientHello =
        match read_frame_async_with_deadline(&mut stream, handshake_deadline)
            .await
        {
            Ok(hello) => hello,
            Err(error) => {
                let error = error.into_error("decode client handshake");
                log::warn!(
                    target: "zyri.ipc",
                    "rejected control connection from uid {}: {}",
                    access.uid,
                    error
                );
                send_connection_failure(&mut stream, error).await;
                return Ok(());
            }
        };

    if hello.network_state_version != zyri::NETWORK_STATE_VERSION {
        log::warn!(
            target: "zyri.ipc",
            "rejected incompatible client from uid {}: network state version \
             {}",
            access.uid,
            hello.network_state_version
        );
        let response = ServerHello::rejected(format!(
            "incompatible handshake: client network state version {}; daemon \
             network state version {}",
            hello.network_state_version,
            zyri::NETWORK_STATE_VERSION
        ));
        let _ = write_frame_async_with_deadline(
            &mut stream,
            &response,
            handshake_deadline,
        )
        .await;
        return Ok(());
    }
    write_frame_async_with_deadline(
        &mut stream,
        &ServerHello::accepted(),
        handshake_deadline,
    )
    .await
    .map_err(|error| error.into_error("write server handshake"))?;
    log::debug!(
        target: "zyri.ipc",
        "completed protocol handshake with uid {}",
        access.uid
    );

    loop {
        let frame_deadline = Instant::now() + IDLE_CONNECTION_TIMEOUT;
        let request: Request =
            match read_frame_async_with_deadline(&mut stream, frame_deadline)
                .await
            {
                Ok(request) => request,
                Err(zyri_ipc::FrameError::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                            | ErrorKind::TimedOut
                            | ErrorKind::WouldBlock
                    ) =>
                {
                    return Ok(());
                }
                Err(error) => {
                    let error = error.into_error("decode request frame");
                    log::warn!(
                        target: "zyri.ipc",
                        "rejected malformed request from uid {}: {}",
                        access.uid,
                        error
                    );
                    send_connection_failure(&mut stream, error).await;
                    return Ok(());
                }
            };
        let operation = request.command.operation_name();
        let request_id = request.request_id;
        zyri_ipc::trace_request(&request);
        log::debug!(
            target: "zyri.ipc",
            "dispatching {operation} request {} from uid {}",
            request_id.get(),
            access.uid
        );
        if request_id.get() == 0 {
            let reply = Reply::error(
                request_id,
                invalid_request("request ID zero is reserved"),
            );
            write_reply(&mut stream, &reply).await?;
            continue;
        }
        if request.deadline_ms == 0
            || request.deadline_ms > MAX_REQUEST_DEADLINE_MS
        {
            let reply = Reply::error(
                request_id,
                invalid_request(format!(
                    "request deadline must be between 1 and \
                     {MAX_REQUEST_DEADLINE_MS} ms"
                )),
            );
            write_reply(&mut stream, &reply).await?;
            continue;
        }

        let received_at = Instant::now();
        let deadline = Duration::from_millis(request.deadline_ms);
        let request_deadline = received_at + deadline;
        let task_id = TaskId::new();
        let (reply_tx, reply_rx) = oneshot::channel();
        let (pending_request, mut logs) = PendingApiRequest::new(reply_tx);
        let _registration = PendingRegistration::register(
            &handler.pending,
            task_id,
            pending_request,
        );
        handler
            .to_switch
            .send_api_request(task_id, deadline, request, peer);
        let mut reply_rx = reply_rx;
        let reply = loop {
            tokio::select! {
                result = &mut reply_rx => {
                    match result {
                        Ok(reply) => break reply,
                        Err(_) => {
                            log::warn!(
                                target: "zyri.ipc",
                                "{operation} request {} reply channel closed",
                                request_id.get()
                            );
                            return Ok(());
                        }
                    }
                }
                Some(record) = logs.recv() => {
                    if write_log_frame(
                        &mut stream,
                        request_id,
                        record,
                        request_deadline,
                    )
                    .await
                    .is_err()
                    {
                        log::warn!(
                            target: "zyri.ipc",
                            "failed to send a log frame for {operation} \
                             request {} to uid {}",
                            request_id.get(),
                            access.uid
                        );
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep_until(
                    tokio::time::Instant::from_std(request_deadline)
                ) => {
                    let reply = Reply::error(
                        request_id,
                        request_timeout(operation),
                    );
                    handler.to_switch.send_api_cancel(task_id, operation);
                    break reply;
                }
            }
        };
        // The switch preserves ingress order, so any log published before
        // the terminal reply is already queued here. Drain it before writing
        // the reply even when the reply branch won the select race.
        while let Ok(record) = logs.try_recv() {
            if write_log_frame(
                &mut stream,
                request_id,
                record,
                request_deadline,
            )
            .await
            .is_err()
            {
                return Ok(());
            }
        }
        let outcome = match &reply.result {
            zyri_ipc::ReplyResult::Success { .. } => "success",
            zyri_ipc::ReplyResult::Error { error } => error.code().as_str(),
        };
        log::debug!(
            target: "zyri.ipc",
            "completed {operation} request {} from uid {}: {outcome}",
            request_id.get(),
            access.uid
        );
        let reply_deadline = (received_at + deadline).max(Instant::now())
            + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
        zyri_ipc::trace_reply(&reply);
        let frame = ServerFrame::Reply { reply };
        if write_frame_async_with_deadline(&mut stream, &frame, reply_deadline)
            .await
            .is_err()
        {
            log::warn!(
                target: "zyri.ipc",
                "failed to send reply for {operation} request {} to uid {}",
                request_id.get(),
                access.uid
            );
            return Ok(());
        }
        if handler.stop.load(Ordering::Acquire) {
            return Ok(());
        }
    }
}

async fn write_reply(
    stream: &mut UnixStream,
    reply: &Reply,
) -> Result<(), Error> {
    let deadline =
        Instant::now() + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
    let frame = ServerFrame::Reply {
        reply: reply.clone(),
    };
    write_frame_async_with_deadline(stream, &frame, deadline)
        .await
        .map_err(|error| error.into_error("write reply frame"))
}

async fn write_log_frame(
    stream: &mut UnixStream,
    request_id: RequestId,
    log: zyri_ipc::LogRecord,
    request_deadline: Instant,
) -> Result<(), Error> {
    let deadline = request_deadline.max(Instant::now())
        + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
    write_frame_async_with_deadline(
        stream,
        &ServerFrame::Log { request_id, log },
        deadline,
    )
    .await
    .map_err(|error| error.into_error("write log frame"))
}

fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

async fn send_connection_failure(stream: &mut UnixStream, error: Error) {
    let deadline =
        Instant::now() + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
    let _ = write_frame_async_with_deadline(
        stream,
        &ConnectionFailure { error },
        deadline,
    )
    .await;
}

async fn reject_overloaded(mut stream: UnixStream) {
    log::warn!(
        target: "zyri.ipc",
        "rejecting control connection because the client limit was reached"
    );
    let deadline =
        Instant::now() + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
    let _ = write_frame_async_with_deadline(
        &mut stream,
        &ServerHello::rejected_with(Error::new(
            ErrorCode::TooManyConnection,
            "daemon client limit reached",
            Retryability::AfterDelay,
        )),
        deadline,
    )
    .await;
}

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn request_timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} request exceeded its deadline"),
        Retryability::AfterDelay,
    )
    .with_context(ErrorContext::default().with_operation(operation))
}

fn prepare_parent(path: &Path) -> Result<(), Error> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let existed = match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "control socket directory {} is not a directory",
                    parent.display()
                ),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect control directory {}", parent.display()),
                &error,
            ));
        }
    };
    match fs::create_dir_all(parent) {
        Ok(()) => {
            if !existed {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
                    .map_err(|error| {
                        Error::from_io(
                            "set control directory permissions",
                            &error,
                        )
                    })?;
            }
            validate_control_directory(parent)
        }
        Err(error) => Err(Error::from_io(
            format!("create control directory {}", parent.display()),
            &error,
        )),
    }
}

fn validate_control_directory(parent: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(parent).map_err(|error| {
        Error::from_io(
            format!("inspect control directory {}", parent.display()),
            &error,
        )
    })?;
    let mode = metadata.permissions().mode();
    let owner_uid = effective_uid();
    if !metadata.file_type().is_dir()
        || metadata.uid() != owner_uid
        || mode & 0o022 != 0
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "control socket directory {} must be a non-symlink directory \
                 owned by effective UID {owner_uid} without group or other \
                 write permission",
                parent.display()
            ),
            Retryability::Never,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("validate_control_socket_directory")
                .with_resource_id(parent.display().to_string()),
        ));
    }
    Ok(())
}

fn set_socket_permissions(path: &Path) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))
}

fn remove_stale_socket(path: &Path) -> Result<(), Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect control socket {}", path.display()),
                &error,
            ));
        }
    };
    if !metadata.file_type().is_socket() {
        return Err(Error::new(
            ErrorCode::AlreadyExists,
            format!(
                "control path {} exists and is not a Unix socket",
                path.display()
            ),
            Retryability::Never,
        ));
    }
    let identity = SocketIdentity::from_metadata(&metadata);
    match StdUnixStream::connect(path) {
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                format!("another daemon is listening on {}", path.display()),
                Retryability::Never,
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::NotFound
                    | ErrorKind::ConnectionReset
            ) =>
        {
            if !remove_owned_socket(path, identity) {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!(
                        "control socket {} changed during startup",
                        path.display()
                    ),
                    Retryability::AfterDelay,
                ));
            }
        }
        Err(error) => {
            return Err(Error::from_io(
                format!("probe existing control socket {}", path.display()),
                &error,
            ));
        }
    }
    Ok(())
}

fn cleanup_owned_socket(path: &Path, identity: SocketIdentity) {
    let _ = remove_owned_socket(path, identity);
}

fn remove_owned_socket(path: &Path, identity: SocketIdentity) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.file_type().is_socket()
        || SocketIdentity::from_metadata(&metadata) != identity
    {
        return false;
    }
    fs::remove_file(path).is_ok()
}

#[cfg(test)]
#[path = "unit_tests/server.rs"]
mod tests;
