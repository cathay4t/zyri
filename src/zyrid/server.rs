// SPDX-License-Identifier: Apache-2.0

//! Foreground Unix-socket control server.

use std::{
    fs,
    io::ErrorKind,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use zyri_model::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_proto::{
    ClientHello, Command, ConnectionFailure, DEFAULT_SOCKET_PATH,
    FRAME_READ_POLL_INTERVAL_MS, HANDSHAKE_TIMEOUT_MS, MAX_REQUEST_DEADLINE_MS,
    Reply, ReplyPayload, Request, RestorePolicy, ServerHello, Status,
    read_frame_with_deadline_and_cancel, write_frame_with_deadline_and_cancel,
};

use crate::{
    access::{PeerIdentity, authorize, peer_identity},
    configuration::ConfigurationService,
    jobs::{JobManager, JobManagerConfig},
    observation::ObservationService,
    persistence::PersistenceStore,
};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_READ_POLL_INTERVAL: Duration =
    Duration::from_millis(FRAME_READ_POLL_INTERVAL_MS);
const MAX_CLIENTS: usize = 64;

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
    observation: Arc<ObservationService>,
    configuration: Arc<ConfigurationService>,
    features: Vec<String>,
    privileged: bool,
    stop: Arc<AtomicBool>,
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
        let manager = Arc::new(JobManager::try_new(JobManagerConfig {
            worker_count: config.job_workers,
            queue_capacity: config.job_queue_capacity,
            event_capacity: config.event_capacity,
        })?);
        let (persistence, loaded) = PersistenceStore::open(
            config.state_directory.clone(),
            config.restore_policy,
        )?;
        let observation = Arc::new(ObservationService::start()?);
        let configuration = Arc::new(ConfigurationService::new(
            Arc::clone(&observation),
            persistence,
            loaded,
            config.resolver_path.clone(),
            &config.state_directory,
        ));
        #[cfg(feature = "core-network")]
        configuration.recover_pending_transactions()?;
        #[cfg(feature = "core-network")]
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
        if let Err(error) = configuration.initialize_dns_cache() {
            cleanup_owned_socket(&config.socket_path, socket_identity);
            drop(listener);
            return Err(error);
        }
        Ok(Self {
            config,
            listener,
            manager,
            observation,
            configuration,
            features,
            privileged: effective_uid() == 0,
            stop: Arc::new(AtomicBool::new(false)),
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
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Returns the daemon job manager for lifecycle integration tests.
    #[must_use]
    pub fn jobs(&self) -> &Arc<JobManager> {
        &self.manager
    }

    /// Runs the blocking foreground lifecycle until the stop flag is set.
    pub fn run(self) -> Result<(), Error> {
        #[cfg(feature = "core-network")]
        if let Some((mut snapshot, _)) = self.observation.cached() {
            let _ = self.configuration.reconcile_wifi(&snapshot);
            self.configuration.overlay_wifi(&mut snapshot);
            let _ = self
                .configuration
                .reconcile_boot_activation(&self.manager, &snapshot);
        }
        #[cfg(feature = "core-network")]
        let reconciler = self.configuration.start_reconciler(
            Arc::clone(&self.manager),
            Arc::clone(&self.stop),
        )?;
        let active_clients = Arc::new(AtomicUsize::new(0));
        let mut clients: Vec<JoinHandle<()>> = Vec::new();
        while !self.stop.load(Ordering::Acquire) {
            if crate::signal_requested() {
                self.stop.store(true, Ordering::Release);
                break;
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
                    let active_clients = Arc::clone(&active_clients);
                    let worker_active_clients = Arc::clone(&active_clients);
                    let client = thread::Builder::new()
                        .name("zyrid-client".to_owned())
                        .spawn(move || {
                            let _guard = ClientGuard {
                                active: &worker_active_clients,
                            };
                            if !stop.load(Ordering::Acquire) {
                                let _ = handle_connection(
                                    stream,
                                    &manager,
                                    &observation,
                                    &configuration,
                                    DaemonPolicy {
                                        features: &features,
                                        privileged,
                                    },
                                    epoch,
                                    &stop,
                                );
                            }
                        })
                        .map_err(|error| {
                            active_clients.fetch_sub(1, Ordering::AcqRel);
                            Error::from_io("spawn client thread", &error)
                        })?;
                    clients.push(client);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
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
            let _ = client.join();
        }
        #[cfg(feature = "core-network")]
        let _ = reconciler.join();
        #[cfg(feature = "core-network")]
        self.configuration.shutdown_dhcp4(&self.manager)?;
        #[cfg(feature = "core-network")]
        self.configuration.shutdown_ipv6(&self.manager)?;
        self.configuration.shutdown_wifi();
        self.configuration.shutdown_dns();
        self.configuration.shutdown_resolver()?;
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.configuration.shutdown_dns();
        let _ = self.configuration.shutdown_resolver();
        cleanup_owned_socket(&self.config.socket_path, self.socket_identity);
    }
}

fn handle_connection(
    mut stream: UnixStream,
    manager: &Arc<JobManager>,
    observation: &ObservationService,
    configuration: &Arc<ConfigurationService>,
    policy: DaemonPolicy<'_>,
    epoch: Instant,
    stop: &AtomicBool,
) -> Result<(), Error> {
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
    let peer = peer_identity(&stream)
        .map_err(|error| Error::from_io("read SO_PEERCRED", &error))?;
    let hello: ClientHello = match read_frame_with_deadline_and_cancel(
        &mut stream,
        handshake_deadline,
        || stop.load(Ordering::Acquire),
    ) {
        Ok(hello) => hello,
        Err(error) => {
            send_connection_failure(
                &mut stream,
                error.into_error("decode client handshake"),
                stop,
            );
            return Ok(());
        }
    };

    if hello.protocol_version != zyri_proto::PROTOCOL_VERSION
        || hello.model_version != zyri_proto::model_contract_version()
    {
        let response = ServerHello::rejected(format!(
            "incompatible handshake: client protocol {}, model {}; daemon \
             protocol {}, model {}",
            hello.protocol_version,
            hello.model_version,
            zyri_proto::PROTOCOL_VERSION,
            zyri_proto::model_contract_version()
        ));
        let _ = write_frame_with_deadline_and_cancel(
            &mut stream,
            &response,
            handshake_deadline,
            || stop.load(Ordering::Acquire),
        );
        return Ok(());
    }
    write_frame_with_deadline_and_cancel(
        &mut stream,
        &ServerHello::accepted(),
        handshake_deadline,
        || stop.load(Ordering::Acquire),
    )
    .map_err(|error| error.into_error("write server handshake"))?;

    stream
        .set_read_timeout(Some(FRAME_READ_POLL_INTERVAL))
        .map_err(|error| {
            Error::from_io("set connection read timeout", &error)
        })?;
    loop {
        let frame_deadline = Instant::now() + IDLE_CONNECTION_TIMEOUT;
        let request: Request = match read_frame_with_deadline_and_cancel(
            &mut stream,
            frame_deadline,
            || stop.load(Ordering::Acquire),
        ) {
            Ok(request) => request,
            Err(zyri_proto::FrameError::Io(error))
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
                send_connection_failure(
                    &mut stream,
                    error.into_error("decode request frame"),
                    stop,
                );
                return Ok(());
            }
        };
        let received_at = Instant::now();
        let requested_deadline = Duration::from_millis(
            request.deadline_ms.min(MAX_REQUEST_DEADLINE_MS),
        );
        let reply = process_request(
            RequestContext {
                peer: &peer,
                manager,
                observation,
                configuration,
                policy,
                epoch,
                received_at,
                stop,
            },
            request,
        );
        if stream
            .set_write_timeout(Some(FRAME_READ_POLL_INTERVAL))
            .is_err()
        {
            return Ok(());
        }
        let reply_deadline = (received_at + requested_deadline)
            .max(Instant::now())
            + FRAME_READ_POLL_INTERVAL;
        if write_frame_with_deadline_and_cancel(
            &mut stream,
            &reply,
            reply_deadline,
            || stop.load(Ordering::Acquire),
        )
        .is_err()
        {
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
        return Reply::error(request_id, error);
    }

    let request_deadline =
        received_at + Duration::from_millis(request.deadline_ms);
    let operation = request.command.operation_name();
    let result = match request.command {
        Command::Ping => Ok(ReplyPayload::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: zyri_proto::PROTOCOL_VERSION,
            model_version: zyri_proto::model_contract_version(),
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
                zyri_proto::SecretValue::revealed(secret)
            } else {
                zyri_proto::SecretValue::redacted(secret)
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
                    protocol_version: zyri_proto::PROTOCOL_VERSION,
                    model_version: zyri_proto::model_contract_version(),
                    uptime_ms: duration_ms(received_at - epoch),
                    access: peer.access_info(),
                    configuration: configuration.summary(),
                    configuration_revision: configuration.show().0,
                    queue_capacity: config.queue_capacity,
                    event_capacity: config.event_capacity,
                    dropped_events,
                    job_count,
                    running_job_count,
                    secret_material,
                    persistence,
                    dhcp: configuration.dhcp_status(),
                    ipv6: configuration.ipv6_status(),
                    wifi,
                    resolver: configuration.resolver_facts(),
                    resolver_file: configuration.resolver_status(),
                    dns_cache: configuration.dns_status(),
                    observed,
                    observation: observation_health,
                }),
            })
        }
        Command::Capabilities => {
            let mut commands = vec![
                "ping".to_owned(),
                "status".to_owned(),
                "capabilities".to_owned(),
                "jobs".to_owned(),
                "job_status".to_owned(),
                "wait_for_job".to_owned(),
                "cancel".to_owned(),
                "start_control_job".to_owned(),
                "show_config".to_owned(),
                "show_running".to_owned(),
                "wifi_scan".to_owned(),
                "wifi_control".to_owned(),
                "wifi_connect".to_owned(),
                "status_fresh".to_owned(),
            ];
            if policy.privileged
                && policy
                    .features
                    .iter()
                    .any(|feature| feature == "core-network")
            {
                commands.push("apply".to_owned());
            }
            Ok(ReplyPayload::Capabilities {
                capabilities: zyri_proto::Capabilities {
                    protocol_version: zyri_proto::PROTOCOL_VERSION,
                    model_version: zyri_proto::model_contract_version(),
                    features: policy.features.to_vec(),
                    commands,
                },
            })
        }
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
            configuration: configuration_yaml,
            job_deadline_ms,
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
                let network_state: zyri_proto::NetworkState =
                    match zyri_proto::from_yaml(configuration_yaml.as_bytes()) {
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
                match network_state.to_desired(Some(&observed)) {
                    Ok(desired) => configuration
                        .start_apply(manager, desired, job_deadline_ms)
                        .map(|job| ReplyPayload::Job { job }),
                    Err(error) => Err(error),
                }
            }
        }
        Command::ShowConfig => {
            let (revision, configuration) = configuration.show();
            Ok(ReplyPayload::DesiredConfiguration {
                revision,
                configuration: visible_configuration(
                    peer.is_root(),
                    configuration,
                )
                .map(Box::new),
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
            let wifi = configuration.wifi_status(Some(&observed));
            let mut state =
                zyri_proto::NetworkState::from_observed(&observed, &wifi);
            state.dns_resolver =
                configuration.running_dns_resolver().map(|running| {
                    zyri_proto::NetworkDnsResolver {
                        running: Some(running),
                        config: None,
                        cache: None,
                    }
                });
            Ok(ReplyPayload::RunningState {
                state: Box::new(state),
            })
        }
        Command::WifiScan {
            interface,
            hidden_ssids,
            dump,
        } => {
            #[cfg(feature = "wifi")]
            {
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
                    .links
                    .iter()
                    .filter(|link| link.wifi_phy.is_some())
                    .map(|link| link.name.clone())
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
                let interfaces = interface.as_ref().map_or_else(
                    || available.clone(),
                    |name| vec![name.clone()],
                );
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
                let results = match zyri_wifi::scan(&interfaces, &hidden, dump)
                {
                    Ok(results) => results,
                    Err(error) => return Reply::error(request_id, error),
                };
                let mut active_ssids = wifi
                    .links
                    .iter()
                    .filter_map(|link| {
                        link.observed
                            .as_ref()
                            .map(|observed| observed.ssid.clone())
                    })
                    .collect::<Vec<_>>();
                active_ssids.sort();
                active_ssids.dedup();
                Ok(ReplyPayload::WifiScan {
                    results,
                    active_ssids,
                })
            }
            #[cfg(not(feature = "wifi"))]
            {
                let _ = (interface, hidden_ssids, dump);
                Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    "Wi-Fi scan requires the wifi feature",
                    Retryability::Never,
                ))
            }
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
    root: bool,
    configuration: Option<zyri_model::DesiredState>,
) -> Option<zyri_proto::NetworkState> {
    configuration.map(|configuration| {
        let configuration = if root {
            configuration
        } else {
            configuration.redacted()
        };
        zyri_proto::NetworkState::from_desired(&configuration)
    })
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
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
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
    let _ = stream.set_write_timeout(Some(FRAME_READ_POLL_INTERVAL));
    let deadline = Instant::now() + FRAME_READ_POLL_INTERVAL;
    let _ = write_frame_with_deadline_and_cancel(
        &mut stream,
        &ServerHello::rejected_with(Error::new(
            ErrorCode::DependencyUnavailable,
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
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    use zyri_model::{
        DESIRED_STATE_VERSION, DesiredState, ErrorCode, InterfaceKind,
        InterfaceProfile, LinkSelector, WifiDesired, WifiProfile, WifiSecurity,
    };

    use super::{
        Daemon, DaemonConfig, SocketIdentity, UnixListener,
        cleanup_owned_socket, validate_control_directory,
        visible_configuration,
    };

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn non_root_show_config_redacts_wifi_passphrases() {
        let desired = DesiredState {
            version: DESIRED_STATE_VERSION,
            profiles: vec![InterfaceProfile {
                id: "wlan".to_owned(),
                selector: LinkSelector::Name("wlan0".to_owned()),
                kind: InterfaceKind::Wifi,
                up: true,
                auto_connect: true,
                mtu: None,
                mac_address: None,
                addresses: Vec::new(),
                dhcp4: None,
                ipv6: None,
            }],
            wifi: vec![WifiDesired {
                profile: "wlan".to_owned(),
                enabled: true,
                networks: vec![WifiProfile {
                    ssid: "Home".to_owned(),
                    security: WifiSecurity::Wpa2Psk,
                    password: Some("correct horse".to_owned()),
                    priority: 0,
                    bssid: None,
                    hidden: false,
                    roaming: true,
                    roaming_threshold_dbm: -70,
                }],
            }],
            routes: Vec::new(),
            rules: Vec::new(),
            resolver: None,
            cache: None,
        };
        let root = visible_configuration(true, Some(desired.clone()))
            .expect("root configuration");
        let root_wifi = root
            .interfaces
            .iter()
            .find_map(|interface| interface.wifi.as_ref())
            .expect("root Wi-Fi configuration");
        assert_eq!(root_wifi.password.as_deref(), Some("correct horse"));
        let unprivileged = visible_configuration(false, Some(desired))
            .expect("non-root configuration");
        let unprivileged_wifi = unprivileged
            .interfaces
            .iter()
            .find_map(|interface| interface.wifi.as_ref())
            .expect("non-root Wi-Fi configuration");
        assert_eq!(
            unprivileged_wifi.password.as_deref(),
            Some(zyri_model::REDACTED_WIFI_SECRET)
        );
    }

    #[test]
    fn cleanup_never_removes_a_replacement_socket() {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "zyri-socket-identity-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).expect("create test directory");
        let path = directory.join("control.sock");

        let first = UnixListener::bind(&path).expect("bind first socket");
        let first_identity =
            SocketIdentity::from_path(&path).expect("first identity");
        fs::remove_file(&path).expect("unlink first socket");
        let second = UnixListener::bind(&path).expect("bind second socket");
        let second_identity =
            SocketIdentity::from_path(&path).expect("second identity");

        cleanup_owned_socket(&path, first_identity);
        assert!(path.exists(), "replacement socket was unlinked");
        cleanup_owned_socket(&path, second_identity);
        assert!(!path.exists(), "owned socket was not unlinked");

        drop(first);
        drop(second);
        fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn writable_control_directory_is_rejected() {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "zyri-socket-permissions-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).expect("create test directory");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o777))
            .expect("make directory writable");

        let error = validate_control_directory(&directory)
            .expect_err("shared-writable directory must be rejected");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("restore directory permissions");
        fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn relative_control_socket_path_is_rejected() {
        let result = Daemon::bind(
            DaemonConfig {
                socket_path: "relative.sock".into(),
                ..DaemonConfig::default()
            },
            Vec::new(),
        );
        let error = match result {
            Ok(_) => panic!("relative socket path was accepted"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::InvalidRequest);
    }
}
