// SPDX-License-Identifier: Apache-2.0

//! Foreground Unix-socket control server.

use std::{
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
    net::{UnixListener as TokioUnixListener, UnixStream},
    sync::{Notify, Semaphore},
    task::JoinSet,
};
use zyri::{
    DnsResolver, Error, ErrorCode, ErrorContext, NetworkState, Retryability,
};
use zyri_ipc::{
    ClientHello, Command, ConnectionFailure, DEFAULT_SOCKET_PATH,
    FRAME_READ_POLL_INTERVAL_MS, HANDSHAKE_TIMEOUT_MS, MAX_REQUEST_DEADLINE_MS,
    Reply, ReplyPayload, Request, RestorePolicy, ServerHello, Status,
    read_frame_async_with_deadline, write_frame_async_with_deadline,
};

use crate::{
    access::{PeerIdentity, authorize, peer_identity},
    configuration::ConfigurationService,
    event::{EventBus, EventReceiver, EventSender},
    jobs::{JobManager, JobManagerConfig},
    observation::ObservationService,
    persistence::PersistenceStore,
    switch::Endpoint,
};

const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 64;
const JOB_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const OBSERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn runtime_directory(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("/run/zyri"), Path::to_path_buf)
}

/// Verifies the control-plane communication path with a one-time Unix socket
/// ping/pong before announcing daemon readiness.
fn api_ping_pong_check(directory: &Path) -> Result<(), Error> {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };

    fs::create_dir_all(directory).map_err(|error| {
        Error::from_io("create readiness runtime directory", &error)
    })?;
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path =
        directory.join(format!(".ready-{}-{unique}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).map_err(|error| {
        Error::from_io("bind readiness ping/pong socket", &error)
    })?;

    // Connect before spawning the server so a connect failure cannot leave
    // the server thread blocked forever in accept().
    let mut stream = match UnixStream::connect(&path) {
        Ok(stream) => stream,
        Err(error) => {
            let _ = fs::remove_file(&path);
            return Err(Error::from_io(
                "connect readiness ping/pong socket",
                &error,
            ));
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|error| {
            let _ = fs::remove_file(&path);
            Error::from_io("configure readiness read timeout", &error)
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|error| {
            let _ = fs::remove_file(&path);
            Error::from_io("configure readiness write timeout", &error)
        })?;

    let server = std::thread::Builder::new()
        .name("zyri-ready-check".to_owned())
        .spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut request = [0_u8; 4];
            stream.read_exact(&mut request)?;
            if &request != b"ping" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "readiness request was not ping",
                ));
            }
            stream.write_all(b"pong")?;
            stream.flush()?;
            Ok(())
        })
        .map_err(|error| {
            let _ = fs::remove_file(&path);
            Error::from_io("spawn readiness ping/pong thread", &error)
        })?;

    let result = (|| -> std::io::Result<()> {
        stream.write_all(b"ping")?;
        stream.flush()?;
        let mut reply = [0_u8; 4];
        stream.read_exact(&mut reply)?;
        if &reply != b"pong" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "readiness reply was not pong",
            ));
        }
        Ok(())
    })();

    let server_result = server.join();
    let _ = fs::remove_file(&path);
    result
        .map_err(|error| Error::from_io("readiness ping/pong check", &error))?;
    server_result
        .map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "readiness ping/pong thread panicked",
                Retryability::Never,
            )
        })?
        .map_err(|error| {
            Error::from_io("readiness ping/pong server", &error)
        })?;
    Ok(())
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
    pub job_workers: usize,
    pub job_queue_capacity: usize,
    pub event_capacity: usize,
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
            job_workers: JobManagerConfig::default().worker_count,
            job_queue_capacity: JobManagerConfig::default().queue_capacity,
            event_capacity: JobManagerConfig::default().event_capacity,
            max_clients: MAX_CLIENTS,
        }
    }
}

/// A bound daemon ready to enter its foreground accept loop.
pub struct Daemon {
    config: DaemonConfig,
    listener: Option<UnixListener>,
    manager: Arc<JobManager>,
    events: Option<EventReceiver>,
    event_bus: EventBus,
    observation: Option<Arc<ObservationService>>,
    configuration: Option<Arc<ConfigurationService>>,
    features: Arc<Vec<String>>,
    privileged: bool,
    stop: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    epoch: Instant,
    socket_identity: SocketIdentity,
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
        let manager = Arc::new(JobManager::try_new(JobManagerConfig {
            worker_count: config.job_workers,
            queue_capacity: config.job_queue_capacity,
            event_capacity: config.event_capacity,
        })?);
        manager.set_event_sink({
            let event_tx = event_bus.sender(Endpoint::Apply);
            move |event: &crate::jobs::RuntimeEvent, generation| {
                if event.state.is_terminal() {
                    event_tx.notify_operation_result(generation);
                } else {
                    event_tx.notify_job_activity(generation);
                }
            }
        });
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
            manager,
            events,
            event_bus,
            observation: None,
            configuration: None,
            features: Arc::new(features),
            privileged: effective_uid() == 0,
            stop: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
            epoch: Instant::now(),
            socket_identity,
        })
    }

    /// Returns a stop handle for tests or embedded lifecycle control.
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            stop: Arc::clone(&self.stop),
            notify: Arc::clone(&self.stop_notify),
        }
    }

    /// Returns the daemon job manager for lifecycle integration tests.
    pub fn jobs(&self) -> &Arc<JobManager> {
        &self.manager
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
        self.manager.start_workers()?;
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
        let observation = Arc::new(
            ObservationService::start_with_change(zyri::ChangeNotify::new({
                let event_tx = self.event_bus.sender(Endpoint::Monitor);
                move |generation| {
                    event_tx.notify_observation(generation);
                }
            }))
            .await?,
        );
        self.observation = Some(Arc::clone(&observation));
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
            Arc::clone(&observation),
            persistence,
            loaded,
            self.config.resolver_path.clone(),
            &runtime_directory,
        ));
        configuration.set_wifi_event_sink(Some(Arc::new({
            let event_tx = self.event_bus.sender(Endpoint::Wifi);
            move |generation: u64| {
                event_tx.notify_observation(generation.max(1));
            }
        })));
        self.configuration = Some(Arc::clone(&configuration));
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
        api_ping_pong_check(&runtime_directory)?;
        crate::notify_ready()?;
        if configuration.has_saved_configuration()
            && let Some((mut snapshot, _)) = observation.cached_for_reconcile()
        {
            if let Err(error) = configuration.reconcile_wifi(&snapshot, false) {
                log::warn!(
                    target: "zyrid",
                    "initial Wi-Fi reconciliation failed: {error}"
                );
            }
            configuration.overlay_wifi(&mut snapshot);
            let boot_configuration = Arc::clone(&configuration);
            let boot_manager = Arc::clone(&self.manager);
            match tokio::task::spawn_blocking(move || {
                boot_configuration
                    .reconcile_initial_boot_activation(&boot_manager, &snapshot)
            })
            .await
            {
                Ok(Err(error)) => {
                    log::warn!(
                        target: "zyrid",
                        "initial boot activation failed: {error}"
                    );
                }
                Err(error) => {
                    log::warn!(
                        target: "zyrid",
                        "initial boot activation task failed: {error}"
                    );
                }
                Ok(Ok(())) => {}
            }
        }
        let events = self
            .events
            .take()
            .expect("event ingress is owned by the daemon");
        let reconciler = configuration.start_reconciler(
            Arc::clone(&self.manager),
            events,
            Arc::clone(&self.stop),
        );
        let listener = TokioUnixListener::from_std(
            self.listener
                .take()
                .expect("bound listener is owned by daemon"),
        )
        .map_err(|error| {
            Error::from_io("convert control listener to Tokio", &error)
        })?;
        let semaphore = Arc::new(Semaphore::new(self.config.max_clients));
        let handler = RequestHandler {
            manager: Arc::clone(&self.manager),
            observation: Arc::clone(&observation),
            configuration: Arc::clone(&configuration),
            event_tx: self.event_bus.sender(Endpoint::Commander),
            policy: DaemonPolicy {
                features: Arc::clone(&self.features),
                privileged: self.privileged,
            },
            epoch: self.epoch,
            stop: Arc::clone(&self.stop),
        };
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = self.stop_notify.notified() => break,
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
            if self.stop.load(Ordering::Acquire) {
                break;
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
        let switch_wake = self.event_bus.sender(Endpoint::Commander);
        switch_wake.shutdown().await;
        if reconciler.await.is_err() {
            log::warn!(
                target: "zyrid",
                "the configuration reconciler panicked"
            );
        }
        // Finish every detached job before protocol shutdown walks the
        // kernel state. Otherwise a still-running apply can hold a link
        // lease while DHCP/IPv6 cleanup tries to acquire the same resource.
        self.manager.cancel_all_and_wait(JOB_SHUTDOWN_TIMEOUT);
        self.manager.shutdown(JOB_SHUTDOWN_TIMEOUT).await;
        let shutdown_configuration = Arc::clone(&configuration);
        let shutdown_manager = Arc::clone(&self.manager);
        tokio::task::spawn_blocking(move || {
            shutdown_configuration.shutdown_dhcp4(&shutdown_manager)?;
            shutdown_configuration.shutdown_ipv6(&shutdown_manager)
        })
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("DHCP shutdown task failed: {error}"),
                Retryability::Never,
            )
        })??;
        observation.shutdown(OBSERVER_SHUTDOWN_TIMEOUT).await;
        configuration.shutdown_wifi();
        configuration.shutdown_macsec();
        configuration.shutdown_dns();
        configuration.shutdown_resolver()?;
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
            configuration.shutdown_macsec();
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

#[derive(Clone)]
struct DaemonPolicy {
    features: Arc<Vec<String>>,
    privileged: bool,
}

#[derive(Clone)]
struct RequestHandler {
    manager: Arc<JobManager>,
    observation: Arc<ObservationService>,
    configuration: Arc<ConfigurationService>,
    event_tx: EventSender,
    policy: DaemonPolicy,
    epoch: Instant,
    stop: Arc<AtomicBool>,
}

impl RequestHandler {
    fn request_context(
        &self,
        peer: PeerIdentity,
        received_at: Instant,
    ) -> RequestContext {
        RequestContext {
            peer,
            manager: Arc::clone(&self.manager),
            observation: Arc::clone(&self.observation),
            configuration: Arc::clone(&self.configuration),
            event_tx: self.event_tx.clone(),
            policy: self.policy.clone(),
            epoch: self.epoch,
            received_at,
            stop: Arc::clone(&self.stop),
        }
    }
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
            "processing {operation} request {} from uid {}",
            request_id.get(),
            access.uid
        );
        let received_at = Instant::now();
        let requested_deadline = Duration::from_millis(
            request.deadline_ms.min(MAX_REQUEST_DEADLINE_MS),
        );
        let context = handler.request_context(peer, received_at);
        let reply = match tokio::task::spawn_blocking(move || {
            process_request(context, request)
        })
        .await
        {
            Ok(reply) => reply,
            Err(error) => {
                log::warn!(
                    target: "zyri.ipc",
                    "control request worker failed: {error}"
                );
                return Ok(());
            }
        };
        zyri_ipc::trace_reply(&reply);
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
        let reply_deadline = (received_at + requested_deadline)
            .max(Instant::now())
            + Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
        if write_frame_async_with_deadline(&mut stream, &reply, reply_deadline)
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

struct RequestContext {
    peer: PeerIdentity,
    manager: Arc<JobManager>,
    observation: Arc<ObservationService>,
    configuration: Arc<ConfigurationService>,
    event_tx: EventSender,
    policy: DaemonPolicy,
    epoch: Instant,
    received_at: Instant,
    stop: Arc<AtomicBool>,
}

fn process_request(context: RequestContext, request: Request) -> Reply {
    let RequestContext {
        peer,
        manager,
        observation,
        configuration,
        event_tx,
        policy,
        epoch,
        received_at,
        stop,
    } = context;
    let request_id = request.request_id;
    if request_id.get() == 0 {
        return Reply::error(
            request_id,
            invalid_request("request ID zero is reserved"),
        );
    }
    if request.deadline_ms == 0 || request.deadline_ms > MAX_REQUEST_DEADLINE_MS
    {
        return Reply::error(
            request_id,
            invalid_request(format!(
                "request deadline must be between 1 and \
                 {MAX_REQUEST_DEADLINE_MS} ms"
            )),
        );
    }
    if let Err(error) = authorize(peer, &request.command) {
        log::warn!(
            target: "zyrid",
            "denied {} request {} from uid {}: {}",
            request.command.operation_name(),
            request_id.get(),
            peer.uid(),
            error
        );
        return Reply::error(request_id, error);
    }

    let request_deadline =
        received_at + Duration::from_millis(request.deadline_ms);
    let operation = request.command.operation_name();
    let result = match request.command {
        Command::Ping => Ok(ReplyPayload::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            network_state_version: zyri::NETWORK_STATE_VERSION,
        }),
        Command::Status {
            include_secrets,
            fresh,
        } => {
            let (job_count, running_job_count, dropped_events) =
                manager.counters();
            let config = manager.config();
            let secret = match configuration.secret_material() {
                Ok(secret) => secret,
                Err(error) => return Reply::error(request_id, error),
            };
            let secret_material = if include_secrets && peer.is_root() {
                zyri_ipc::SecretValue::revealed(secret)
            } else {
                zyri_ipc::SecretValue::redacted(secret)
            };
            let persistence = configuration.persistence_status();
            let observation = if fresh {
                let remaining =
                    request_deadline.saturating_duration_since(Instant::now());
                observation
                    .fresh(remaining)
                    .map(|(snapshot, health)| (Some(snapshot), Some(health)))
            } else {
                Ok(observation
                    .cached()
                    .map_or((None, None), |(snapshot, health)| {
                        (Some(snapshot), Some(health))
                    }))
            };
            let (mut observed, observation_health) = match observation {
                Ok(observation) => observation,
                Err(error) => return Reply::error(request_id, error),
            };
            if let Some(snapshot) = observed.as_mut() {
                configuration.overlay_wifi(snapshot);
            }
            let wifi = configuration.wifi_status(observed.as_ref());
            Ok(ReplyPayload::Status {
                status: Box::new(Status {
                    daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                    network_state_version: zyri::NETWORK_STATE_VERSION,
                    uptime_ms: duration_ms(received_at - epoch),
                    access: peer.access_info(),
                    configuration: configuration.summary(),
                    configuration_revision: configuration.show().0,
                    queue_capacity: config.queue_capacity,
                    event_capacity: config.event_capacity,
                    dropped_events,
                    event_ingress: event_tx.status(),
                    activation_monitors: configuration
                        .activation_monitor_status(),
                    job_count,
                    running_job_count,
                    secret_material,
                    persistence,
                    dhcp: configuration.dhcp_status(),
                    ipv6: configuration.ipv6_status(),
                    wifi,
                    ovs: configuration.ovs_status(),
                    macsec: configuration.macsec_status(),
                    resolver: configuration.resolver_facts(),
                    resolver_file: configuration.resolver_status(),
                    dns_cache: configuration.dns_status(),
                    observed,
                    observation: observation_health,
                }),
            })
        }
        Command::Capabilities => Ok(ReplyPayload::Capabilities {
            capabilities: zyri_ipc::Capabilities {
                network_state_version: zyri::NETWORK_STATE_VERSION,
                features: policy.features.to_vec(),
                interface_types: crate::capabilities::interface_capabilities(
                    policy.features.as_slice(),
                )
                .into_iter()
                .map(|capability| capability.name.to_owned())
                .collect(),
                commands: crate::capabilities::command_capabilities(
                    policy.features.as_slice(),
                    policy.privileged,
                ),
            },
        }),
        Command::Jobs => Ok(ReplyPayload::Jobs {
            jobs: manager.list(),
        }),
        Command::JobStatus { job_id } => {
            manager.status(job_id).map(|job| ReplyPayload::Job { job })
        }
        Command::WaitForJob { job_id } => loop {
            if stop.load(Ordering::Acquire) {
                break Err(Error::new(
                    ErrorCode::Cancelled,
                    "daemon is shutting down",
                    Retryability::AfterExternalChange,
                ));
            }
            let now = Instant::now();
            if now >= request_deadline {
                break Err(request_timeout("wait_for_job"));
            }
            let remaining = request_deadline - now;
            let slice = remaining.min(Duration::from_millis(100));
            match manager.wait(job_id, slice) {
                Ok(job) => break Ok(ReplyPayload::Job { job }),
                Err(error)
                    if error.code() == ErrorCode::Timeout
                        && remaining > slice => {}
                Err(error) => break Err(error),
            }
        },
        Command::Cancel { job_id } => {
            manager.cancel(job_id).map(|job| ReplyPayload::Job { job })
        }
        Command::StartControlJob {
            stage_delay_ms,
            job_deadline_ms,
        } => manager
            .start_control_job(stage_delay_ms, job_deadline_ms)
            .map(|job| ReplyPayload::Job { job }),
        Command::Apply {
            configuration_yaml,
            job_deadline_ms,
            options,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to apply network \
                     configuration",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("apply")))
            } else {
                let network_state: NetworkState = match NetworkState::from_yaml(
                    configuration_yaml.as_bytes(),
                ) {
                    Ok(configuration) => configuration,
                    Err(error) => {
                        return Reply::error(
                            request_id,
                            invalid_request(format!(
                                "invalid YAML configuration: {error}"
                            )),
                        );
                    }
                };
                let mut observed = match observation.cached() {
                    Some((snapshot, _)) => snapshot,
                    None => {
                        let remaining = request_deadline
                            .saturating_duration_since(Instant::now());
                        match observation.fresh(remaining) {
                            Ok((snapshot, _)) => snapshot,
                            Err(error) => {
                                return Reply::error(request_id, error);
                            }
                        }
                    }
                };
                configuration.overlay_wifi(&mut observed);
                configuration
                    .start_apply(
                        &manager,
                        network_state,
                        job_deadline_ms,
                        options,
                    )
                    .map(|job| ReplyPayload::Job { job })
            }
        }
        Command::Up {
            name,
            job_deadline_ms,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to activate network \
                     profiles",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("up")))
            } else {
                let mut observed = match observation.cached() {
                    Some((snapshot, _)) => snapshot,
                    None => {
                        let remaining = request_deadline
                            .saturating_duration_since(Instant::now());
                        match observation.fresh(remaining) {
                            Ok((snapshot, _)) => snapshot,
                            Err(error) => {
                                return Reply::error(request_id, error);
                            }
                        }
                    }
                };
                configuration.overlay_wifi(&mut observed);
                configuration
                    .start_up(&manager, &name, job_deadline_ms, &observed)
                    .map(|job| ReplyPayload::Job { job })
            }
        }
        Command::Down {
            name,
            job_deadline_ms,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to deactivate \
                     network profiles",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("down")))
            } else {
                let mut observed = match observation.cached() {
                    Some((snapshot, _)) => snapshot,
                    None => {
                        let remaining = request_deadline
                            .saturating_duration_since(Instant::now());
                        match observation.fresh(remaining) {
                            Ok((snapshot, _)) => snapshot,
                            Err(error) => {
                                return Reply::error(request_id, error);
                            }
                        }
                    }
                };
                configuration.overlay_wifi(&mut observed);
                configuration
                    .start_down(&manager, &name, job_deadline_ms, &observed)
                    .map(|job| ReplyPayload::Job { job })
            }
        }
        Command::ShowConfig { include_secrets } => {
            let (revision, configuration) = configuration.show_saved();
            visible_configuration(
                include_secrets && peer.is_root(),
                configuration,
            )
            .map(|configuration_yaml| {
                ReplyPayload::DesiredConfiguration {
                    revision,
                    configuration_yaml,
                }
            })
        }
        Command::ShowRunning => {
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let (mut observed, _) = match observation.fresh(remaining) {
                Ok(observation) => observation,
                Err(error) => return Reply::error(request_id, error),
            };
            configuration.overlay_wifi(&mut observed);
            let mut state = observed;
            state.dns_resolver =
                configuration.running_dns_resolver().map(|running| {
                    DnsResolver {
                        running: Some(running),
                        config: None,
                        cache: None,
                    }
                });
            state
                .to_yaml()
                .map(|state_yaml| ReplyPayload::RunningState { state_yaml })
        }
        Command::WifiScan {
            interface,
            hidden_ssids,
            dump,
        } => {
            if !dump && !configuration.wifi_enabled() {
                return Reply::error(
                    request_id,
                    Error::new(
                        ErrorCode::Conflict,
                        "WIFI is off",
                        Retryability::AfterExternalChange,
                    ),
                );
            }
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => {
                            return Reply::error(request_id, error);
                        }
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            let wifi = configuration.wifi_status(Some(&observed));
            let available = observed
                .interfaces
                .iter()
                .filter(|interface| {
                    interface.iface_type() == zyri::InterfaceType::WifiPhy
                })
                .map(|interface| interface.name().to_owned())
                .collect::<Vec<_>>();
            if let Some(interface) = interface.as_deref()
                && !available.iter().any(|name| name == interface)
            {
                return Reply::error(
                    request_id,
                    invalid_request(format!(
                        "Wi-Fi interface {interface:?} is not present"
                    )),
                );
            }
            let interfaces = interface
                .as_ref()
                .map_or_else(|| available.clone(), |name| vec![name.clone()]);
            let mut hidden = hidden_ssids;
            if !dump {
                for link in &wifi.links {
                    if let Some(observed) = &link.observed
                        && !hidden.contains(&observed.ssid)
                    {
                        hidden.push(observed.ssid.clone());
                    }
                }
            }
            let results = match zyri_netconf::scan(&interfaces, &hidden, dump) {
                Ok(results) => results,
                Err(error) => return Reply::error(request_id, error),
            };
            let mut active_ssids = wifi
                .links
                .iter()
                .filter_map(|link| {
                    link.observed.as_ref().map(|observed| observed.ssid.clone())
                })
                .collect::<Vec<_>>();
            active_ssids.sort();
            active_ssids.dedup();
            Ok(ReplyPayload::WifiScan {
                results,
                active_ssids,
            })
        }
        Command::WifiControl { enabled } => {
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => return Reply::error(request_id, error),
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            match configuration.wifi_control(enabled, &observed) {
                Ok(()) => Ok(ReplyPayload::WifiControl { enabled }),
                Err(error) => Err(error),
            }
        }
        Command::WifiConnect {
            ssid,
            password,
            hidden,
            job_deadline_ms,
        } => {
            if !configuration.wifi_enabled() {
                return Reply::error(
                    request_id,
                    Error::new(
                        ErrorCode::Conflict,
                        "WIFI is off",
                        Retryability::AfterExternalChange,
                    ),
                );
            }
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => return Reply::error(request_id, error),
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            configuration
                .start_wifi_connect(
                    &manager,
                    ssid,
                    password,
                    hidden,
                    job_deadline_ms,
                    &observed,
                )
                .map(|job| ReplyPayload::Job { job })
        }
    };

    if Instant::now() >= request_deadline
        && !matches!(&result, Err(error) if error.code() == ErrorCode::Timeout)
    {
        return Reply::error(request_id, request_timeout(operation));
    }
    match result {
        Ok(payload) => Reply::success(request_id, payload),
        Err(error) => Reply::error(request_id, error),
    }
}

fn visible_configuration(
    include_secrets: bool,
    configuration: Option<NetworkState>,
) -> Result<Option<String>, Error> {
    let Some(configuration) = configuration else {
        return Ok(None);
    };
    let configuration = if include_secrets {
        configuration
    } else {
        configuration.redacted()
    };
    configuration.to_yaml().map(Some)
}

fn request_timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} request exceeded its deadline"),
        Retryability::AfterDelay,
    )
    .with_context(ErrorContext::default().with_operation(operation))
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

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "unit_tests/server.rs"]
mod tests;
