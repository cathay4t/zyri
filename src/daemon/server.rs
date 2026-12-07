// SPDX-License-Identifier: Apache-2.0

//! Foreground Unix-socket control server.

use std::{
    fs,
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};
use zyri::{Error, ErrorCode, ErrorContext, NetworkState, Retryability};
use zyri_ipc::{
    ClientHello, Command, ConnectionFailure, DEFAULT_SOCKET_PATH,
    FRAME_READ_POLL_INTERVAL_MS, HANDSHAKE_TIMEOUT_MS, MAX_REQUEST_DEADLINE_MS,
    Reply, ReplyPayload, Request, RestorePolicy, ServerHello, Status,
    read_frame_with_deadline_and_cancel, write_frame_with_deadline_and_cancel,
};
use zyri_schema::{NetworkDnsResolver, from_yaml, network_state_to_yaml};

use crate::{
    access::{PeerIdentity, authorize, peer_identity},
    configuration::ConfigurationService,
    event::{EventReceiver, EventSender, channel},
    jobs::{JobManager, JobManagerConfig},
    observation::ObservationService,
    persistence::PersistenceStore,
};

const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_READ_POLL_INTERVAL: Duration =
    Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
const MAX_CLIENTS: usize = 64;

/// Lifecycle handle that wakes the daemon's blocking accept wait.
#[derive(Clone)]
pub struct StopHandle {
    stop: Arc<AtomicBool>,
    wakeup: Arc<Mutex<UnixStream>>,
}

impl StopHandle {
    /// Requests daemon shutdown and wakes the foreground accept loop.
    ///
    /// This mirrors `AtomicBool::store` so existing lifecycle callers can use
    /// the same call shape while the daemon blocks in `poll(2)`.
    pub fn store(&self, value: bool, ordering: Ordering) {
        let was_stopped = self.stop.swap(value, ordering);
        if value && !was_stopped {
            let mut wakeup = self
                .wakeup
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = wakeup.write_all(&[1]);
        }
    }

    /// Loads the shutdown flag.
    #[must_use]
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
    pub state_directory: PathBuf,
    /// When set, durable intent is mirrored to `applied.yml` and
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
    listener: UnixListener,
    manager: Arc<JobManager>,
    events: Option<EventReceiver>,
    event_tx: EventSender,
    observation: Arc<ObservationService>,
    configuration: Arc<ConfigurationService>,
    features: Vec<String>,
    privileged: bool,
    stop: Arc<AtomicBool>,
    stop_wakeup: Arc<Mutex<UnixStream>>,
    wakeup_reader: UnixStream,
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
        let (event_tx, event_rx) = channel();
        let manager = Arc::new(JobManager::try_new(JobManagerConfig {
            worker_count: config.job_workers,
            queue_capacity: config.job_queue_capacity,
            event_capacity: config.event_capacity,
        })?);
        manager.set_event_sink({
            let event_tx = event_tx.clone();
            move |event: &crate::jobs::RuntimeEvent, generation| {
                if event.state.is_terminal() {
                    event_tx.notify_operation_result(generation);
                } else {
                    event_tx.notify_job_activity(generation);
                }
            }
        });
        let (persistence, loaded) =
            PersistenceStore::open_with_config_directory(
                config.state_directory.clone(),
                config.config_directory.clone(),
                config.restore_policy,
            )?;
        let observation = Arc::new(ObservationService::start_with_change(
            zyri::ChangeNotify::new({
                let event_tx = event_tx.clone();
                move |generation| {
                    event_tx.notify_observation(generation);
                }
            }),
        )?);
        let configuration = Arc::new(ConfigurationService::new(
            Arc::clone(&observation),
            persistence,
            loaded,
            config.resolver_path.clone(),
            &config.state_directory,
        ));
        configuration.validate_capabilities()?;
        configuration.recover_pending_transactions()?;
        configuration.load_dhcp4_leases()?;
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
        let (wakeup_reader, wakeup_writer) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => {
                cleanup_owned_socket(&config.socket_path, socket_identity);
                drop(listener);
                return Err(Error::from_io(
                    "create daemon wakeup socket",
                    &error,
                ));
            }
        };
        if let Err(error) = configuration.initialize_dns_cache() {
            cleanup_owned_socket(&config.socket_path, socket_identity);
            drop(listener);
            return Err(error);
        }
        Ok(Self {
            config,
            listener,
            manager,
            events: Some(event_rx),
            event_tx,
            observation,
            configuration,
            features,
            privileged: effective_uid() == 0,
            stop: Arc::new(AtomicBool::new(false)),
            stop_wakeup: Arc::new(Mutex::new(wakeup_writer)),
            wakeup_reader,
            epoch: Instant::now(),
            socket_identity,
        })
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    /// Returns a stop handle for tests or embedded lifecycle control.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            stop: Arc::clone(&self.stop),
            wakeup: Arc::clone(&self.stop_wakeup),
        }
    }

    /// Returns the daemon job manager for lifecycle integration tests.
    #[must_use]
    pub fn jobs(&self) -> &Arc<JobManager> {
        &self.manager
    }

    /// Runs the blocking foreground lifecycle until the stop flag is set.
    pub fn run(mut self) -> Result<(), Error> {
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
        if let Some((mut snapshot, _)) = self.observation.cached_for_reconcile()
        {
            if let Err(error) =
                self.configuration.reconcile_wifi(&snapshot, false)
            {
                log::warn!(
                    target: "zyrid",
                    "initial Wi-Fi reconciliation failed: {error}"
                );
            }
            self.configuration.overlay_wifi(&mut snapshot);
            if let Err(error) = self
                .configuration
                .reconcile_boot_activation(&self.manager, &snapshot)
            {
                log::warn!(
                    target: "zyrid",
                    "initial boot activation failed: {error}"
                );
            }
        }
        let events = self
            .events
            .take()
            .expect("event ingress is owned by the daemon");
        let reconciler = self.configuration.start_reconciler(
            Arc::clone(&self.manager),
            events,
            Arc::clone(&self.stop),
        )?;
        let active_clients = Arc::new(AtomicUsize::new(0));
        let mut clients: Vec<JoinHandle<()>> = Vec::new();
        while !self.stop.load(Ordering::Acquire) {
            if !wait_for_activity(&self.listener, &self.wakeup_reader)? {
                continue;
            }
            match self.listener.accept() {
                Ok((stream, _address)) => {
                    if !try_acquire_client(
                        &active_clients,
                        self.config.max_clients,
                    ) {
                        reject_overloaded(stream, &self.stop);
                        continue;
                    }
                    clients.retain(|thread| !thread.is_finished());
                    let manager = Arc::clone(&self.manager);
                    let observation = Arc::clone(&self.observation);
                    let configuration = Arc::clone(&self.configuration);
                    let features = self.features.clone();
                    let privileged = self.privileged;
                    let epoch = self.epoch;
                    let stop = Arc::clone(&self.stop);
                    let event_tx = self.event_tx.clone();
                    let active_clients = Arc::clone(&active_clients);
                    let worker_active_clients = Arc::clone(&active_clients);
                    let client = thread::Builder::new()
                        .name("zyrid-client".to_owned())
                        .spawn(move || {
                            let _guard = ClientGuard {
                                active: &worker_active_clients,
                            };
                            if !stop.load(Ordering::Acquire)
                                && let Err(error) = handle_connection(
                                    stream,
                                    &ConnectionContext {
                                        manager: &manager,
                                        observation: &observation,
                                        configuration: &configuration,
                                        event_tx: &event_tx,
                                        policy: DaemonPolicy {
                                            features: &features,
                                            privileged,
                                        },
                                        epoch,
                                        stop: &stop,
                                    },
                                )
                            {
                                log::warn!(
                                    target: "zyri.ipc",
                                    "control connection ended with an error: \
                                     {error}"
                                );
                            }
                        })
                        .map_err(|error| {
                            active_clients.fetch_sub(1, Ordering::AcqRel);
                            Error::from_io("spawn client thread", &error)
                        })?;
                    clients.push(client);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(Error::from_io(
                        "accept control connection",
                        &error,
                    ));
                }
            }
        }
        for client in clients {
            if client.join().is_err() {
                log::warn!(
                    target: "zyri.ipc",
                    "a control-plane client worker panicked"
                );
            }
        }
        self.event_tx.shutdown();
        if reconciler.join().is_err() {
            log::warn!(
                target: "zyrid",
                "the configuration reconciler panicked"
            );
        }
        self.configuration.shutdown_dhcp4(&self.manager)?;
        self.configuration.shutdown_ipv6(&self.manager)?;
        self.configuration.shutdown_wifi();
        self.configuration.shutdown_macsec();
        self.configuration.shutdown_dns();
        self.configuration.shutdown_resolver()?;
        crate::logging::info("daemon_stop", &[("features", &features)]);
        Ok(())
    }
}

fn wait_for_activity(
    listener: &UnixListener,
    wakeup: &UnixStream,
) -> Result<bool, Error> {
    let mut descriptors = [
        PollFd::new(listener.as_fd(), PollFlags::POLLIN),
        PollFd::new(wakeup.as_fd(), PollFlags::POLLIN),
    ];
    loop {
        match poll(&mut descriptors, PollTimeout::NONE) {
            Ok(_) => {
                if descriptors[1]
                    .revents()
                    .is_some_and(|events| !events.is_empty())
                {
                    let mut byte = [0_u8; 1];
                    let mut reader = wakeup;
                    let _ = reader.read(&mut byte);
                    return Ok(false);
                }
                if descriptors[0]
                    .revents()
                    .is_some_and(|events| !events.is_empty())
                {
                    return Ok(true);
                }
            }
            Err(Errno::EINTR) => return Ok(false),
            Err(error) => {
                let error = std::io::Error::from_raw_os_error(error as i32);
                return Err(Error::from_io(
                    "wait for control socket activity",
                    &error,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("wait_for_control_connection"),
                ));
            }
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.configuration.shutdown_macsec();
        self.configuration.shutdown_dns();
        if let Err(error) = self.configuration.shutdown_resolver() {
            log::warn!(
                target: "zyrid",
                "failed to restore the resolver file during shutdown: {error}"
            );
        }
        cleanup_owned_socket(&self.config.socket_path, self.socket_identity);
    }
}

struct ConnectionContext<'a> {
    manager: &'a Arc<JobManager>,
    observation: &'a ObservationService,
    configuration: &'a Arc<ConfigurationService>,
    event_tx: &'a EventSender,
    policy: DaemonPolicy<'a>,
    epoch: Instant,
    stop: &'a AtomicBool,
}

fn handle_connection(
    mut stream: UnixStream,
    context: &ConnectionContext<'_>,
) -> Result<(), Error> {
    handle_connection_inner(&mut stream, context)
}

fn handle_connection_inner(
    stream: &mut UnixStream,
    context: &ConnectionContext<'_>,
) -> Result<(), Error> {
    let stop = context.stop;
    stream
        .set_read_timeout(Some(FRAME_READ_POLL_INTERVAL))
        .map_err(|error| {
            Error::from_io("set handshake read timeout", &error)
        })?;
    stream
        .set_write_timeout(Some(FRAME_READ_POLL_INTERVAL))
        .map_err(|error| {
            Error::from_io("set handshake write timeout", &error)
        })?;

    let handshake_deadline =
        Instant::now() + Duration::from_millis(HANDSHAKE_TIMEOUT_MS);
    let peer = peer_identity(stream)
        .map_err(|error| Error::from_io("read SO_PEERCRED", &error))?;
    let access = peer.access_info();
    log::debug!(
        target: "zyri.ipc",
        "accepted control connection from pid {} uid {} gid {}",
        access.pid,
        access.uid,
        access.gid
    );
    let hello: ClientHello = match read_frame_with_deadline_and_cancel(
        stream,
        handshake_deadline,
        || stop.load(Ordering::Acquire),
    ) {
        Ok(hello) => hello,
        Err(error) => {
            let error = error.into_error("decode client handshake");
            log::warn!(
                target: "zyri.ipc",
                "rejected control connection from uid {}: {}",
                access.uid,
                error
            );
            send_connection_failure(stream, error, stop);
            return Ok(());
        }
    };

    if hello.protocol_version != zyri_ipc::PROTOCOL_VERSION
        || hello.model_version != zyri_ipc::model_contract_version()
    {
        log::warn!(
            target: "zyri.ipc",
            "rejected incompatible client from uid {}: protocol {}, model {}",
            access.uid,
            hello.protocol_version,
            hello.model_version
        );
        let response = ServerHello::rejected(format!(
            "incompatible handshake: client protocol {}, model {}; daemon \
             protocol {}, model {}",
            hello.protocol_version,
            hello.model_version,
            zyri_ipc::PROTOCOL_VERSION,
            zyri_ipc::model_contract_version()
        ));
        let _ = write_frame_with_deadline_and_cancel(
            stream,
            &response,
            handshake_deadline,
            || stop.load(Ordering::Acquire),
        );
        return Ok(());
    }
    write_frame_with_deadline_and_cancel(
        stream,
        &ServerHello::accepted(),
        handshake_deadline,
        || stop.load(Ordering::Acquire),
    )
    .map_err(|error| error.into_error("write server handshake"))?;
    log::debug!(
        target: "zyri.ipc",
        "completed protocol handshake with uid {}",
        access.uid
    );

    stream
        .set_read_timeout(Some(FRAME_READ_POLL_INTERVAL))
        .map_err(|error| {
            Error::from_io("set connection read timeout", &error)
        })?;
    loop {
        let frame_deadline = Instant::now() + IDLE_CONNECTION_TIMEOUT;
        let request: Request = match read_frame_with_deadline_and_cancel(
            stream,
            frame_deadline,
            || stop.load(Ordering::Acquire),
        ) {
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
                send_connection_failure(stream, error, stop);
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
        let reply = process_request(
            RequestContext {
                peer: &peer,
                manager: context.manager,
                observation: context.observation,
                configuration: context.configuration,
                event_tx: context.event_tx,
                policy: context.policy,
                epoch: context.epoch,
                received_at,
                stop,
            },
            request,
        );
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
        if stream
            .set_write_timeout(Some(FRAME_READ_POLL_INTERVAL))
            .is_err()
        {
            log::warn!(
                target: "zyri.ipc",
                "could not configure reply write timeout for uid {}",
                access.uid
            );
            return Ok(());
        }
        let reply_deadline = (received_at + requested_deadline)
            .max(Instant::now())
            + FRAME_READ_POLL_INTERVAL;
        if write_frame_with_deadline_and_cancel(
            stream,
            &reply,
            reply_deadline,
            || stop.load(Ordering::Acquire),
        )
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
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
    }
}

struct RequestContext<'a> {
    peer: &'a PeerIdentity,
    manager: &'a Arc<JobManager>,
    observation: &'a ObservationService,
    configuration: &'a Arc<ConfigurationService>,
    event_tx: &'a EventSender,
    policy: DaemonPolicy<'a>,
    epoch: Instant,
    received_at: Instant,
    stop: &'a AtomicBool,
}

#[derive(Clone, Copy)]
struct DaemonPolicy<'a> {
    features: &'a [String],
    privileged: bool,
}

fn process_request(context: RequestContext<'_>, request: Request) -> Reply {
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
    if let Err(error) = authorize(*peer, &request.command) {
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
            protocol_version: zyri_ipc::PROTOCOL_VERSION,
            model_version: zyri_ipc::model_contract_version(),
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
                    protocol_version: zyri_ipc::PROTOCOL_VERSION,
                    model_version: zyri_ipc::model_contract_version(),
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
                protocol_version: zyri_ipc::PROTOCOL_VERSION,
                model_version: zyri_ipc::model_contract_version(),
                features: policy.features.to_vec(),
                interface_types: crate::capabilities::interface_capabilities(
                    policy.features,
                )
                .into_iter()
                .map(|capability| capability.name.to_owned())
                .collect(),
                commands: crate::capabilities::command_capabilities(
                    policy.features,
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
                let mut network_state: NetworkState =
                    match from_yaml(configuration_yaml.as_bytes()) {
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
                network_state.materialize_wifi_profiles(Some(&observed));
                configuration
                    .start_apply(
                        manager,
                        network_state,
                        job_deadline_ms,
                        options,
                    )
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
                    NetworkDnsResolver {
                        running: Some(running),
                        config: None,
                        cache: None,
                    }
                });
            network_state_to_yaml(&state)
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
            let results =
                match zyri_netconf::wifi::scan(&interfaces, &hidden, dump) {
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
                    manager,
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
    network_state_to_yaml(&configuration).map(Some)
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

fn send_connection_failure(
    stream: &mut UnixStream,
    error: Error,
    stop: &AtomicBool,
) {
    let _ = stream.set_write_timeout(Some(FRAME_READ_POLL_INTERVAL));
    let deadline = Instant::now() + FRAME_READ_POLL_INTERVAL;
    let _ = write_frame_with_deadline_and_cancel(
        stream,
        &ConnectionFailure { error },
        deadline,
        || stop.load(Ordering::Acquire),
    );
}

fn reject_overloaded(mut stream: UnixStream, stop: &AtomicBool) {
    log::warn!(
        target: "zyri.ipc",
        "rejecting control connection because the client limit was reached"
    );
    let _ = stream.set_write_timeout(Some(FRAME_READ_POLL_INTERVAL));
    let deadline = Instant::now() + FRAME_READ_POLL_INTERVAL;
    let _ = write_frame_with_deadline_and_cancel(
        &mut stream,
        &ServerHello::rejected_with(Error::new(
            ErrorCode::TooManyConnection,
            "daemon client limit reached",
            Retryability::AfterDelay,
        )),
        deadline,
        || stop.load(Ordering::Acquire),
    );
}

// The non-deprecated `try_update` spelling is newer than the project MSRV.
#[allow(deprecated)]
fn try_acquire_client(active: &AtomicUsize, maximum: usize) -> bool {
    active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            (current < maximum).then_some(current + 1)
        })
        .is_ok()
}

struct ClientGuard<'a> {
    active: &'a AtomicUsize,
}

impl Drop for ClientGuard<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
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
    match UnixStream::connect(path) {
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
