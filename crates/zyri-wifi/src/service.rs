use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{
        Arc, RwLock,
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use shuli_wifi::{
    ErrorKind, SecurityType, WifiClient, WifiConfig, WifiError, WifiIfaceState,
    WifiState,
};
use zyri_model::{
    Error, ErrorCode, ErrorContext, ObservedSnapshot, Retryability,
    WifiLinkState, WifiObserved, WifiRfkillState, WifiSecurity,
    format_mac_address,
};

use crate::{
    WifiInterfaceConfig, WifiRuntimeLink, apply_wifi_overlay,
    config::shuli_config,
};

const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(250);
const RUN_TIMEOUT: Duration = Duration::from_millis(500);
const RESUME_GAP_THRESHOLD_MS: u64 = 2_000;

/// Snapshot of all Wi-Fi worker state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiRuntimeSnapshot {
    pub revision: u64,
    pub links: BTreeMap<String, WifiRuntimeLink>,
}

impl WifiRuntimeSnapshot {
    /// Applies the current Wi-Fi association overlay to an observed snapshot.
    pub fn overlay(&self, snapshot: &mut ObservedSnapshot) {
        apply_wifi_overlay(snapshot, &self.links);
    }
}

enum WifiCommand {
    Configure(Vec<WifiInterfaceConfig>),
    Stop,
}

/// Blocking owner handle for the dedicated in-process shuli worker.
pub struct WifiService {
    shared: Arc<RwLock<WifiRuntimeSnapshot>>,
    commands: Sender<WifiCommand>,
    worker: Option<JoinHandle<()>>,
}

impl WifiService {
    /// Starts the Wi-Fi worker with an initial interface policy.
    pub fn start(configs: Vec<WifiInterfaceConfig>) -> Result<Self, Error> {
        let shared = Arc::new(RwLock::new(WifiRuntimeSnapshot::default()));
        let (commands, receiver) = mpsc::channel();
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("zyrid-wifi".to_owned())
            .spawn(move || run_worker(receiver, worker_shared, configs))
            .map_err(|error| {
                Error::from_io("spawn Wi-Fi worker", &error).with_context(
                    ErrorContext::default().with_operation("wifi_start"),
                )
            })?;
        Ok(Self {
            shared,
            commands,
            worker: Some(worker),
        })
    }

    /// Replaces the desired Wi-Fi policy without disturbing unchanged PHYs.
    pub fn configure(
        &self,
        configs: Vec<WifiInterfaceConfig>,
    ) -> Result<(), Error> {
        self.commands
            .send(WifiCommand::Configure(configs))
            .map_err(|_| {
                Error::new(
                    ErrorCode::Cancelled,
                    "Wi-Fi worker is no longer running",
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default().with_operation("wifi_configure"),
                )
            })
    }

    /// Returns a cloned non-secret runtime snapshot.
    #[must_use]
    pub fn runtime(&self) -> WifiRuntimeSnapshot {
        self.shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Stops the worker and waits for shuli to disconnect managed interfaces.
    pub fn shutdown(&mut self) {
        let _ = self.commands.send(WifiCommand::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for WifiService {
    fn drop(&mut self) {
        let _ = self.commands.send(WifiCommand::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run_worker(
    receiver: Receiver<WifiCommand>,
    shared: Arc<RwLock<WifiRuntimeSnapshot>>,
    initial: Vec<WifiInterfaceConfig>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = Error::from_io("create Wi-Fi runtime", &error);
            let mut state = shared
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.links = initial
                .into_iter()
                .map(|config| {
                    let mut link = WifiRuntimeLink::new(&config);
                    link.failed(error.clone(), true);
                    (config.interface, link)
                })
                .collect();
            state.revision = state.revision.wrapping_add(1).max(1);
            return;
        }
    };
    runtime.block_on(worker_loop(receiver, shared, initial));
}

async fn worker_loop(
    receiver: Receiver<WifiCommand>,
    shared: Arc<RwLock<WifiRuntimeSnapshot>>,
    mut desired: Vec<WifiInterfaceConfig>,
) {
    let mut desired_by_interface = index_configs(desired.clone());
    publish(&shared, &desired_by_interface);
    let mut client: Option<WifiClient> = None;
    let mut managed: BTreeMap<String, WifiConfig> = BTreeMap::new();
    let mut previous_reported = BTreeMap::new();
    let mut last_instant = Instant::now();
    let mut last_wall = unix_time_ms();

    loop {
        let mut stop = false;
        while let Ok(command) = receiver.try_recv() {
            match command {
                WifiCommand::Configure(configs) => {
                    desired = configs;
                    desired_by_interface = index_configs(desired.clone());
                    publish(&shared, &desired_by_interface);
                }
                WifiCommand::Stop => {
                    stop = true;
                    break;
                }
            }
        }
        if stop {
            break;
        }

        let now_instant = Instant::now();
        let now_wall = unix_time_ms();
        let resumed = resume_detected(
            duration_ms(last_instant, now_instant),
            now_wall.saturating_sub(last_wall),
        );
        last_instant = now_instant;
        last_wall = now_wall;

        let rfkill = desired_by_interface
            .keys()
            .map(|interface| (interface.clone(), read_rfkill(interface)))
            .collect::<BTreeMap<_, _>>();
        update_rfkill(&shared, &rfkill);

        let active = desired_by_interface
            .iter()
            .filter(|(interface, config)| {
                let blocked = matches!(
                    rfkill.get(*interface),
                    Some(
                        WifiRfkillState::SoftBlocked
                            | WifiRfkillState::HardBlocked
                    )
                );
                let exists = interface_exists(interface);
                if config.active() && !blocked && !exists {
                    set_interface_error(
                        &shared,
                        interface,
                        Error::new(
                            ErrorCode::NotFound,
                            format!(
                                "Wi-Fi interface {interface:?} is not present"
                            ),
                            Retryability::AfterDelay,
                        )
                        .with_context(
                            ErrorContext::default()
                                .with_operation("wifi_prepare")
                                .with_interface(interface.as_str())
                                .with_profile(&config.profile),
                        ),
                        false,
                    );
                }
                config.active()
                    && exists
                    && !blocked
                    && shuli_config(config).is_some()
            })
            .map(|(interface, config)| {
                (
                    interface.clone(),
                    shuli_config(config).expect("active shuli config"),
                )
            })
            .collect::<BTreeMap<_, _>>();

        if active.is_empty() {
            if let Some(mut active_client) = client.take() {
                active_client.shutdown().await;
            }
            managed.clear();
            previous_reported.clear();
            tokio::time::sleep(WORKER_POLL_INTERVAL).await;
            continue;
        }

        if client.is_none()
            && let Some((initialized, initialized_interfaces)) =
                initialize_client(&shared, &active).await
        {
            client = Some(initialized);
            managed = initialized_interfaces;
        }

        let Some(active_client) = client.as_mut() else {
            tokio::time::sleep(WORKER_POLL_INTERVAL).await;
            continue;
        };

        sync_client(&shared, active_client, &active, &mut managed).await;
        if resumed && !managed.is_empty() {
            active_client.notify_resume();
        }
        if managed.is_empty() {
            tokio::time::sleep(WORKER_POLL_INTERVAL).await;
            continue;
        }

        match tokio::time::timeout(RUN_TIMEOUT, active_client.run()).await {
            Ok(Ok(result)) => {
                apply_shuli_state(
                    active_client,
                    &shared,
                    &result,
                    &mut previous_reported,
                );
            }
            Ok(Err(error)) => {
                apply_shuli_error(&shared, &mut previous_reported, error);
            }
            Err(_) => {}
        }
        update_signal(&shared);
        tokio::time::sleep(WORKER_POLL_INTERVAL).await;
    }

    if let Some(mut client) = client {
        client.shutdown().await;
    }
}

async fn initialize_client(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    active: &BTreeMap<String, WifiConfig>,
) -> Option<(WifiClient, BTreeMap<String, WifiConfig>)> {
    let mut client = None;
    let mut initialized_interfaces = BTreeMap::new();
    for (interface, config) in active {
        match WifiClient::init(vec![config.clone()]).await {
            Ok(initialized) => {
                client = Some(initialized);
                initialized_interfaces
                    .insert(interface.clone(), config.clone());
                break;
            }
            Err(error) => {
                set_interface_error(
                    shared,
                    interface,
                    map_shuli_error(interface, error),
                    false,
                );
            }
        }
    }
    let mut client = client?;
    for (interface, config) in active {
        if initialized_interfaces.contains_key(interface) {
            continue;
        }
        match client.add_iface(config.clone()).await {
            Ok(()) => {
                initialized_interfaces
                    .insert(interface.clone(), config.clone());
            }
            Err(error) => {
                set_interface_error(
                    shared,
                    interface,
                    map_shuli_error(interface, error),
                    false,
                );
            }
        }
    }
    Some((client, initialized_interfaces))
}

async fn sync_client(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    client: &mut WifiClient,
    active: &BTreeMap<String, WifiConfig>,
    managed: &mut BTreeMap<String, WifiConfig>,
) {
    let removed = managed
        .keys()
        .filter(|interface| !active.contains_key(*interface))
        .cloned()
        .collect::<Vec<_>>();
    for interface in removed {
        let _ = client.remove_iface(&interface).await;
        managed.remove(&interface);
        mark_disabled(shared, &interface);
    }

    for (interface, config) in active {
        match managed.get(interface) {
            None => match client.add_iface(config.clone()).await {
                Ok(()) => {
                    managed.insert(interface.clone(), config.clone());
                    clear_interface_error(shared, interface);
                }
                Err(error) => {
                    set_interface_error(
                        shared,
                        interface,
                        map_shuli_error(interface, error),
                        false,
                    );
                }
            },
            Some(current) if current.networks != config.networks => {
                match client
                    .update_networks(interface, config.networks.clone())
                    .await
                {
                    Ok(()) => {
                        managed.insert(interface.clone(), config.clone());
                        clear_interface_error(shared, interface);
                    }
                    Err(error) => {
                        set_interface_error(
                            shared,
                            interface,
                            map_shuli_error(interface, error),
                            false,
                        );
                    }
                }
            }
            Some(_) => {}
        }
    }
}

fn apply_shuli_state(
    client: &WifiClient,
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    result: &WifiIfaceState,
    previous_reported: &mut BTreeMap<String, WifiState>,
) {
    let interface = result.iface_name.as_str();
    let state = result.state;
    let previous = previous_reported.insert(interface.to_owned(), state);
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(link) = runtime.links.get_mut(interface) else {
        return;
    };
    match state {
        WifiState::Init | WifiState::Scanning | WifiState::SchedScanWait => {
            if !matches!(
                previous,
                Some(
                    WifiState::Scanning
                        | WifiState::SchedScanWait
                        | WifiState::Failed
                        | WifiState::FailedAuthentication
                )
            ) && link.observed.is_some()
            {
                link.offline();
            } else {
                link.scanning();
            }
        }
        WifiState::Authenticating => link.authenticating(),
        WifiState::ConnectedWithoutOffloadRekey
        | WifiState::ConnectedWithOffloadRekey => {
            if let Some(observed) = current_observed(client, interface) {
                link.associated(observed, unix_time_ms());
                link.rfkill = WifiRfkillState::Unblocked;
            }
        }
        WifiState::Failed | WifiState::FailedAuthentication => {
            let fatal = state == WifiState::FailedAuthentication;
            link.failed(
                Error::new(
                    if fatal {
                        ErrorCode::AuthenticationFailed
                    } else {
                        ErrorCode::DependencyUnavailable
                    },
                    format!(
                        "Wi-Fi interface {interface} entered state {state:?}"
                    ),
                    if fatal {
                        Retryability::AfterExternalChange
                    } else {
                        Retryability::AfterDelay
                    },
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("wifi_state")
                        .with_interface(interface)
                        .with_profile(&link.profile),
                ),
                fatal,
            );
        }
        _ => {}
    }
    runtime.revision = runtime.revision.wrapping_add(1).max(1);
}

fn apply_shuli_error(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    previous_reported: &mut BTreeMap<String, WifiState>,
    error: WifiError,
) {
    let Some(interface) = error.iface_name.clone() else {
        return;
    };
    previous_reported.remove(&interface);
    let fatal = matches!(
        error.kind,
        ErrorKind::WrongPassword
            | ErrorKind::AuthFailed
            | ErrorKind::SaeFailed
            | ErrorKind::HandshakeFailed
            | ErrorKind::KeyInstallFailed
            | ErrorKind::NoSupport
    );
    set_interface_error(
        shared,
        &interface,
        map_shuli_error(&interface, error),
        fatal,
    );
}

fn current_observed(
    client: &WifiClient,
    interface: &str,
) -> Option<WifiObserved> {
    let ssid = client.current_ssid(interface)?;
    if ssid.is_empty() {
        return None;
    }
    let bssid = client
        .current_bssid(interface)
        .filter(|bssid| *bssid != [0; 6])
        .map(format_mac_address)
        .unwrap_or_default();
    let hints = client.export_hints(interface);
    Some(WifiObserved {
        ssid: ssid.to_owned(),
        bssid,
        security: hints
            .as_ref()
            .and_then(|hints| hints.security)
            .map(map_security)
            .unwrap_or(WifiSecurity::Open),
        signal_dbm: read_signal_dbm(interface),
        frequency_mhz: hints.as_ref().and_then(|hints| hints.frequency_mhz),
        beacon_interval: None,
        dtim_period: None,
        supported_rates_100kbps: Vec::new(),
    })
}

fn map_security(security: SecurityType) -> WifiSecurity {
    match security {
        SecurityType::Open => WifiSecurity::Open,
        SecurityType::Wpa2Psk
        | SecurityType::Wpa2PskSha256
        | SecurityType::FtPsk => WifiSecurity::Wpa2Psk,
        SecurityType::Sae
        | SecurityType::SaeExtKey
        | SecurityType::FtSae
        | SecurityType::FtSaeExtKey
        | SecurityType::Owe => WifiSecurity::Wpa3Psk,
        _ => WifiSecurity::Open,
    }
}

/// Maps a shuli error into a stable Zyri error without secret material.
#[must_use]
pub fn map_shuli_error(interface: &str, error: WifiError) -> Error {
    let (code, retryability, message) = match error.kind {
        ErrorKind::WrongPassword => (
            ErrorCode::AuthenticationFailed,
            Retryability::AfterExternalChange,
            "Wi-Fi authentication rejected the configured credentials"
                .to_owned(),
        ),
        ErrorKind::AuthFailed
        | ErrorKind::SaeFailed
        | ErrorKind::HandshakeFailed
        | ErrorKind::KeyInstallFailed => (
            ErrorCode::AuthenticationFailed,
            Retryability::AfterExternalChange,
            error.msg,
        ),
        ErrorKind::NoSupport => (
            ErrorCode::UnsupportedCapability,
            Retryability::Never,
            error.msg,
        ),
        ErrorKind::InterfaceNotFound => {
            (ErrorCode::NotFound, Retryability::AfterDelay, error.msg)
        }
        ErrorKind::InvalidConfig | ErrorKind::Config => {
            (ErrorCode::InvalidRequest, Retryability::Never, error.msg)
        }
        ErrorKind::Nl80211 => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            error.msg,
        ),
        ErrorKind::ScanFailed
        | ErrorKind::ConnectFailed
        | ErrorKind::SsidNotFound
        | ErrorKind::ConfigNotFound => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            error.msg,
        ),
        ErrorKind::NetlinkDecode => {
            (ErrorCode::Protocol, Retryability::AfterDelay, error.msg)
        }
        ErrorKind::Roaming => {
            (ErrorCode::Conflict, Retryability::AfterDelay, error.msg)
        }
        ErrorKind::Deprecated => (
            ErrorCode::UnsupportedCapability,
            Retryability::Never,
            error.msg,
        ),
        ErrorKind::Io => (ErrorCode::Io, Retryability::AfterDelay, error.msg),
        _ => (ErrorCode::Io, Retryability::AfterDelay, error.msg),
    };
    Error::new(code, message, retryability).with_context(
        ErrorContext::default()
            .with_operation("wifi")
            .with_interface(interface),
    )
}

fn clear_interface_error(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    interface: &str,
) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(link) = runtime.links.get_mut(interface) {
        link.error = None;
        link.attempts = 0;
        if link.observed.is_none()
            && matches!(
                link.state,
                WifiLinkState::Degraded | WifiLinkState::Reconnecting
            )
        {
            link.state = WifiLinkState::Reconnecting;
        }
    }
    runtime.revision = runtime.revision.wrapping_add(1).max(1);
}

fn set_interface_error(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    interface: &str,
    error: Error,
    fatal: bool,
) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(link) = runtime.links.get_mut(interface) {
        link.failed(error, fatal);
    }
    runtime.revision = runtime.revision.wrapping_add(1).max(1);
}

fn mark_disabled(shared: &Arc<RwLock<WifiRuntimeSnapshot>>, interface: &str) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(link) = runtime.links.get_mut(interface)
        && !matches!(
            link.rfkill,
            WifiRfkillState::SoftBlocked | WifiRfkillState::HardBlocked
        )
    {
        link.disabled();
    }
    runtime.revision = runtime.revision.wrapping_add(1).max(1);
}

fn update_rfkill(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    rfkill: &BTreeMap<String, WifiRfkillState>,
) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut changed = false;
    for (interface, state) in rfkill {
        if let Some(link) = runtime.links.get_mut(interface)
            && link.rfkill != *state
        {
            link.rfkill_changed(*state);
            changed = true;
        }
    }
    if changed {
        runtime.revision = runtime.revision.wrapping_add(1).max(1);
    }
}

fn update_signal(shared: &Arc<RwLock<WifiRuntimeSnapshot>>) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut changed = false;
    for link in runtime.links.values_mut() {
        if let Some(observed) = link.observed.as_mut() {
            let signal = read_signal_dbm(&link.interface);
            if observed.signal_dbm != signal {
                observed.signal_dbm = signal;
                changed = true;
            }
        }
    }
    if changed {
        runtime.revision = runtime.revision.wrapping_add(1).max(1);
    }
}

fn publish(
    shared: &Arc<RwLock<WifiRuntimeSnapshot>>,
    configs: &BTreeMap<String, WifiInterfaceConfig>,
) {
    let mut runtime = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime
        .links
        .retain(|interface, _| configs.contains_key(interface));
    for (interface, config) in configs {
        let link = runtime
            .links
            .entry(interface.clone())
            .or_insert_with(|| WifiRuntimeLink::new(config));
        link.profile = config.profile.clone();
        link.interface = config.interface.clone();
        link.enabled = config.enabled;
        if !config.active() {
            link.disabled();
        } else if link.state == WifiLinkState::Disabled {
            link.state = WifiLinkState::Reconnecting;
        }
    }
    runtime.revision = runtime.revision.wrapping_add(1).max(1);
}

fn index_configs(
    configs: Vec<WifiInterfaceConfig>,
) -> BTreeMap<String, WifiInterfaceConfig> {
    configs
        .into_iter()
        .map(|config| (config.interface.clone(), config))
        .collect()
}

fn interface_exists(interface: &str) -> bool {
    Path::new("/sys/class/net").join(interface).exists()
}

fn read_signal_dbm(interface: &str) -> Option<i32> {
    let contents = fs::read_to_string("/proc/net/wireless").ok()?;
    parse_signal_dbm(&contents, interface)
}

fn parse_signal_dbm(contents: &str, interface: &str) -> Option<i32> {
    let line = contents.lines().find(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim() == interface)
    })?;
    let (_, values) = line.split_once(':')?;
    let signal = values.split_whitespace().nth(2)?;
    signal.trim_end_matches('.').parse().ok()
}

fn read_rfkill(interface: &str) -> WifiRfkillState {
    let phy = fs::read_link(format!("/sys/class/net/{interface}/phy80211"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
    let Ok(entries) = fs::read_dir("/sys/class/rfkill") else {
        return WifiRfkillState::Unknown;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = read_trimmed(&path.join("name"));
        if name.as_deref() != Some(interface)
            && phy.as_deref() != name.as_deref()
        {
            continue;
        }
        let hard = read_trimmed(&path.join("hard")).as_deref() == Some("1");
        let soft = read_trimmed(&path.join("soft")).as_deref() == Some("1");
        return if hard {
            WifiRfkillState::HardBlocked
        } else if soft {
            WifiRfkillState::SoftBlocked
        } else {
            WifiRfkillState::Unblocked
        };
    }
    WifiRfkillState::Unknown
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
}

/// Returns whether wall time advanced materially faster than monotonic time,
/// which identifies a host suspend/resume interval.
#[must_use]
pub fn resume_detected(monotonic_delta_ms: u64, wall_delta_ms: u64) -> bool {
    wall_delta_ms.saturating_sub(monotonic_delta_ms) >= RESUME_GAP_THRESHOLD_MS
}

fn duration_ms(start: Instant, end: Instant) -> u64 {
    u64::try_from(end.saturating_duration_since(start).as_millis())
        .unwrap_or(u64::MAX)
}

/// Returns the current wall-clock time in milliseconds.
#[must_use]
pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use shuli_wifi::{ErrorKind, WifiError};
    use zyri_model::ErrorCode;

    use super::{map_shuli_error, parse_signal_dbm, resume_detected};

    #[test]
    fn credential_failures_are_typed_and_do_not_repeat_secret_material() {
        let error = map_shuli_error(
            "wlan0",
            WifiError::new(ErrorKind::WrongPassword, "wrong password"),
        );
        assert_eq!(error.code(), ErrorCode::AuthenticationFailed);
        assert_eq!(error.context().interface(), Some("wlan0"));
        assert!(!error.message().contains("correct horse"));

        let scan = map_shuli_error(
            "wlan0",
            WifiError::new(ErrorKind::SsidNotFound, "missing SSID"),
        );
        assert_eq!(scan.code(), ErrorCode::DependencyUnavailable);

        let unsupported = map_shuli_error(
            "wlan0",
            WifiError::new(ErrorKind::NoSupport, "enterprise-only BSS"),
        );
        assert_eq!(unsupported.code(), ErrorCode::UnsupportedCapability);
    }

    #[test]
    fn proc_wireless_signal_parser_ignores_other_interfaces() {
        let values = "\
Inter-| sta-|   Quality        |   Discarded packets
 face | tus | link level noise |  nwid  crypt   frag  retry
 wlan0: 0000   67.  -43.  -256        0      0      0      0
";
        assert_eq!(parse_signal_dbm(values, "wlan0"), Some(-43));
        assert_eq!(parse_signal_dbm(values, "wlan1"), None);
    }

    #[test]
    fn resume_detection_requires_a_monotonic_clock_gap() {
        assert!(!resume_detected(250, 250));
        assert!(!resume_detected(250, 1_000));
        assert!(resume_detected(250, 10_000));
        assert!(resume_detected(0, 5_000));
    }
}
