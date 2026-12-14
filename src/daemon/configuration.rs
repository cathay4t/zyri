// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::{DefaultHasher, Hash, Hasher},
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use zyri::{
    AddressId, BaseInterface, Dhcp6Mode, DhcpLease4, DhcpLease6,
    DnsCacheDesired, DnsCacheStatus, DnsResolverClient, Error, ErrorCause,
    ErrorCode, ErrorContext, EthernetInterface, Interface,
    InterfaceAutoConnect, InterfaceIdentifier, InterfaceIpv4, InterfaceIpv6,
    InterfaceKind, InterfaceState, InterfaceType, IpFamily, IpPrefix, LinkId,
    LinkSelector, MAIN_ROUTE_TABLE, ManagedRoute, ManagedRouteProtocol,
    MergedNetworkState, NetworkOperation, NetworkState, NipartInterface, Plan,
    PlannedOperation, ResolverFacts, ResolverStatus, ResourceLeaseKey,
    ResourcePlan, Retryability, RouteRuleState, RouteRules, RouteState,
    RouterAdvertisementFacts, WifiAuthType, WifiCfgInterface, WifiConfig,
    WifiState, classify_profile, plan_apply, plan_boot_rules,
    plan_carrier_activation, plan_dhcp4_lease, plan_link_renames,
    plan_profile_restore, resolve_profile,
};
use zyri_ipc::{
    ApplyOptions, BootActivationState, BootActivationStatus, Dhcp4SessionState,
    Dhcp6SessionState, Ipv6Status, JobDetails, JobId, PersistenceStatus,
    RaSessionState,
};
use zyri_netconf::{
    DnsServer, MacsecInterfaceConfig, MacsecService, ResolverFile,
    ResolverSnapshot,
};

use crate::{
    activation::{ActivationMonitorKey, ActivationMonitorRegistry},
    boot::{
        BootNonNicSelection, boot_desired_state, physical_admin_up_profiles,
        select_boot_non_nic_state,
    },
    carrier_activation::ActivationTracker,
    control::{DaemonPolicy, RequestContext, process_request},
    dhcp::{Dhcp4JobKind, Dhcp4JobRequest, Dhcp4Runtime, retry_delay_ms},
    dhcp_session::{
        Dhcp4SessionIdentity, dhcp4_network_key, dhcp4_session_identity,
    },
    event::{EventReceiver, EventRecvError, EventSender, ReconcileKind},
    ipv6::{
        Ipv6JobKind, Ipv6JobRequest, Ipv6Runtime, ManagedDhcp6Session,
        ipv6_retry_delay_ms,
    },
    ipv6_plan::{
        Ipv6KernelState, Ipv6SessionIdentity, dhcp6_iaid, dhcp6_kernel_state,
        dhcp6_onlink_prefixes, dhcp6_session_identity, plan_ipv6_kernel_state,
        ra_kernel_state, ra_session_identity,
    },
    jobs::{
        APPLY_JOB_STAGES, DHCP4_JOB_STAGES, JobContext, JobManager,
        UP_JOB_STAGES, WIFI_CONNECT_JOB_STAGES,
    },
    leases::ResourceLeaseManager,
    observation::ObservationService,
    operation::{OperationContext, PendingOperations},
    persistence::{LoadedConfiguration, PendingTransaction, PersistenceStore},
    resume::ResumeMonitor,
    switch::{
        ApiEvent, Event, EventPayload, LinkEvent, LogEvent, OperationEvent,
        TaskId,
    },
    transaction::{
        SimpleHooks, TransactionAdapter, TransactionHooks, execute_plan,
        execute_plan_without_verify,
    },
    virtual_links::{
        plan_boot_virtual_link_phase, plan_controller_phase,
        plan_virtual_link_phase, plan_wireguard_phase,
    },
    wifi::WifiManager,
};

const RECOVERY_AUDIT_INTERVAL: Duration = Duration::from_secs(64);
const MIN_RECONCILE_DELAY: Duration = Duration::from_millis(10);
const WIFI_DISCONNECT_PURGE_GRACE: Duration = Duration::from_secs(3);
const LARGE_CONFIGURATION_INTERFACE_WARNING: usize = 1000;
const BOOT_JOB_DEADLINE_MS: u64 = 30_000;
const BOOT_NON_NIC_RESOURCE: &str = "boot non-NIC state";
const DHCP4_JOB_DEADLINE_MS: u64 = 20_000;
const IPV6_RA_JOB_DEADLINE_MS: u64 = 20_000;
const DHCP6_JOB_DEADLINE_MS: u64 = 20_000;
// Match nipart: the kernel owns RA/SLAAC. Keep the userspace RA workers
// compiled until rollback ownership handling is implemented, but do not
// schedule them.
const KERNEL_HANDLES_RA: bool = true;
const IPV6_RA_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "solicit", "execute", "verify", "dad", "persist",
    "finalize", "complete",
];
const DHCP6_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "discover", "request", "restore", "execute", "verify",
    "dad", "persist", "finalize", "complete",
];

#[derive(Debug, Clone, Default)]
struct CommittedState {
    revision: u64,
    desired: Option<NetworkState>,
    saved_revision: u64,
    saved: Option<NetworkState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WifiL3Attempt {
    ssid: String,
    signature: u64,
}

#[derive(Debug, Clone, Default)]
struct WifiLinkRuntime {
    last_ssid: Option<String>,
    needs_purge: bool,
    needs_l3_reapply: bool,
    purge_deadline: Option<Instant>,
    purge_in_flight: bool,
    l3_retry_deadline: Option<Instant>,
}

#[derive(Debug, Default)]
struct WifiPurgeDecision {
    purge_links: BTreeSet<LinkId>,
    disconnected_links: BTreeSet<LinkId>,
    l3_blocked_links: BTreeSet<LinkId>,
}

#[derive(Debug, Clone)]
struct ManagedWifiPhy {
    link: LinkId,
    interface: Interface,
    observed_name: String,
    ssid: Option<String>,
    wifi_state: Option<WifiState>,
    has_l3: bool,
}

/// Backoff for one failed boot resource attempt.
///
/// The attempt stays in `BootRuntime::attempted` while this delay is active,
/// so the terminal-job reconciliation event cannot immediately spawn the same
/// failing job again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootRetry {
    attempts: u32,
    retry_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct BootRuntime {
    statuses: Vec<BootActivationStatus>,
    active: BTreeSet<ResourceLeaseKey>,
    attempted: BTreeSet<(ResourceLeaseKey, u64, u64)>,
    retries: BTreeMap<(ResourceLeaseKey, u64, u64), BootRetry>,
    jobs: BTreeMap<ResourceLeaseKey, JobId>,
    completed_states: BTreeMap<ResourceLeaseKey, BootActivationState>,
    errors: BTreeMap<String, Error>,
    pending_virtuals: BTreeMap<String, BTreeSet<String>>,
    explicitly_applied_revision: Option<u64>,
    link_waits: BTreeMap<String, (u64, TaskId)>,
}

#[derive(Debug, Clone)]
struct BootResourceMetadata {
    lease: ResourceLeaseKey,
    resource_name: String,
    generation: u64,
    active_after_success: bool,
    carrier_ready: bool,
}

struct BootActivationView<'a> {
    snapshot: &'a NetworkState,
    revision: u64,
    desired: &'a NetworkState,
    boot_desired: &'a NetworkState,
    selection: Option<&'a BootNonNicSelection>,
    explicitly_applied: bool,
}

#[derive(Default)]
struct DnsRuntime {
    server: Option<DnsServer>,
    config: Option<DnsCacheDesired>,
    error: Option<Error>,
}

struct DnsRollback {
    changed: bool,
    old_config: Option<DnsCacheDesired>,
    old_profiles: BTreeMap<String, LinkSelector>,
}

struct CacheEnvironment {
    profiles: RwLock<BTreeMap<String, LinkSelector>>,
}

impl CacheEnvironment {
    fn new(desired: Option<&NetworkState>) -> Self {
        let environment = Self {
            profiles: RwLock::new(BTreeMap::new()),
        };
        if let Some(desired) = desired {
            environment.set_profiles(desired);
        }
        environment
    }

    fn set_profiles(&self, desired: &NetworkState) -> bool {
        let profiles = desired
            .profiles()
            .filter_map(|profile| {
                profile
                    .selector()
                    .ok()
                    .map(|selector| (profile.profile_id().to_owned(), selector))
            })
            .collect::<BTreeMap<_, _>>();
        let mut current = self
            .profiles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current == profiles {
            false
        } else {
            *current = profiles;
            true
        }
    }

    fn profiles_snapshot(&self) -> BTreeMap<String, LinkSelector> {
        self.profiles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn restore_profiles(&self, profiles: BTreeMap<String, LinkSelector>) {
        *self
            .profiles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = profiles;
    }
}

impl zyri_netconf::DnsEnvironment for CacheEnvironment {
    fn resolve_interface(
        &self,
        profile: &str,
        observed: Option<&NetworkState>,
    ) -> Option<String> {
        let selector = self
            .profiles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(profile)
            .cloned()?;
        let observed = observed?;
        observed
            .interfaces
            .iter()
            .find(|interface| selector.matches(interface))
            .map(|interface| interface.name().to_owned())
    }

    fn route_path(
        &self,
        address: std::net::IpAddr,
        interface: Option<&str>,
        mark: Option<u32>,
        observed: Option<&NetworkState>,
    ) -> Result<zyri_netconf::RoutePath, Error> {
        {
            let mut links = HashMap::new();
            let mut ifindex = None;
            if let Some(observed) = observed {
                for item in &observed.interfaces {
                    let id = item.link_id();
                    links.insert(item.base().ifindex, id);
                    if interface == Some(item.name()) {
                        ifindex = Some(item.base().ifindex);
                    }
                }
            }
            if interface.is_some() && ifindex.is_none() {
                return Ok(zyri_netconf::RoutePath::Unreachable {
                    family: zyri::IpFamily::of(address),
                    reason: format!(
                        "interface {interface:?} is not present in the \
                         observed snapshot"
                    ),
                });
            }
            zyri_netconf::lookup_route_path(address, ifindex, mark, &links)
        }
    }
}

/// Durable committed desired state and network transaction coordinator.
pub(crate) struct ConfigurationService {
    state: RwLock<CommittedState>,
    commit_lock: Mutex<()>,
    /// Prevents the reconciler from observing the old committed state while
    /// an apply is still building the new one. MACsec workers must survive
    /// the whole transaction.
    apply_gate: Mutex<()>,
    observation: Arc<ObservationService>,
    persistence: Arc<PersistenceStore>,
    leases: ResourceLeaseManager,
    activation: Mutex<ActivationTracker>,
    activation_monitors: Mutex<ActivationMonitorRegistry>,
    executor: zyri_netconf::NetworkExecutor,
    boot: Mutex<BootRuntime>,
    dhcp: Mutex<Dhcp4Runtime>,
    ipv6: Mutex<Ipv6Runtime>,
    wifi: Mutex<WifiManager>,
    wifi_l3: Mutex<BTreeMap<LinkId, WifiL3Attempt>>,
    wifi_links: Mutex<BTreeMap<LinkId, WifiLinkRuntime>>,
    macsec: Mutex<MacsecService>,
    resolver: ResolverFile,
    resolver_lock: Mutex<()>,
    resolver_error: Mutex<Option<Error>>,
    dns_environment: Arc<CacheEnvironment>,
    dns: Mutex<DnsRuntime>,
}

impl ConfigurationService {
    /// Creates the coordinator around the daemon observation service.
    pub(crate) fn new(
        observation: Arc<ObservationService>,
        persistence: Arc<PersistenceStore>,
        loaded: Option<LoadedConfiguration>,
        resolver_path: PathBuf,
        runtime_directory: &Path,
    ) -> Self {
        let initial_desired =
            loaded.as_ref().map(|loaded| loaded.desired.clone());
        observation.set_link_interest(initial_desired.as_ref());
        let state = loaded.map_or_else(CommittedState::default, |loaded| {
            CommittedState {
                revision: loaded.revision,
                desired: Some(loaded.desired.clone()),
                saved_revision: loaded.revision,
                saved: Some(loaded.desired),
            }
        });
        Self {
            state: RwLock::new(state),
            commit_lock: Mutex::new(()),
            apply_gate: Mutex::new(()),
            observation,
            persistence,
            leases: ResourceLeaseManager::new(),
            activation: Mutex::new(ActivationTracker::new()),
            activation_monitors: Mutex::new(
                ActivationMonitorRegistry::default(),
            ),
            executor: zyri_netconf::NetworkExecutor::new(),
            boot: Mutex::new(BootRuntime::default()),
            dhcp: Mutex::new(Dhcp4Runtime::default()),
            ipv6: Mutex::new(Ipv6Runtime::default()),
            wifi: Mutex::new(WifiManager::new()),
            wifi_l3: Mutex::new(BTreeMap::new()),
            wifi_links: Mutex::new(BTreeMap::new()),
            macsec: Mutex::new(
                MacsecService::start(Vec::new())
                    .expect("empty MACsec service starts without workers"),
            ),
            resolver: ResolverFile::new(resolver_path, runtime_directory),
            resolver_lock: Mutex::new(()),
            resolver_error: Mutex::new(None),
            dns_environment: Arc::new(CacheEnvironment::new(
                initial_desired.as_ref(),
            )),
            dns: Mutex::new(DnsRuntime::default()),
        }
    }

    /// Validates that restored durable state is supported by this build.
    pub(crate) fn validate_capabilities(&self) -> Result<(), Error> {
        let (_, desired) = self.show();
        if let Some(desired) = desired {
            crate::capabilities::validate_configuration(
                &desired,
                &crate::enabled_features(),
            )?;
        }
        Ok(())
    }

    /// Returns the current non-secret desired state.
    pub(crate) fn show(&self) -> (u64, Option<NetworkState>) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.revision, state.desired.clone())
    }

    /// Returns the desired configuration with userspace Wi-Fi layer-3
    /// settings projected onto the PHY that will own them.
    ///
    /// `wifi-cfg` profiles are userspace-only and are not returned by
    /// [`NetworkState::profiles`]. Their IP configuration must therefore be
    /// materialized for runtime DHCP, IPv6, and link-up reconciliation.
    /// Boot activation deliberately skips a bare `wifi-phy`; the matching
    /// `wifi-cfg` is handed to shuli and owns the PHY layer-3 state only
    /// after a matching association event.
    fn reconciler_desired(
        &self,
        snapshot: &NetworkState,
    ) -> (u64, Option<NetworkState>) {
        let (revision, mut desired) = self.show();
        let (_, saved) = self.show_saved();
        if let Some(desired) = desired.as_mut() {
            if let Some(saved) = saved.as_ref() {
                desired.retain_saved_wifi_phys(saved);
            }
            desired.bind_wifi_profiles(Some(snapshot));
            desired.project_connected_wifi_profiles(snapshot);
        }
        (revision, desired)
    }

    /// Returns the durable saved configuration.
    ///
    /// Memory-only applies change the runtime desired state without updating
    /// this snapshot.
    pub(crate) fn show_saved(&self) -> (u64, Option<NetworkState>) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.saved_revision, state.saved.clone())
    }

    /// Returns whether a committed configuration is available for startup
    /// restoration.
    pub(crate) fn has_saved_configuration(&self) -> bool {
        self.show_saved().1.is_some()
    }

    /// Returns a stable status summary without secret material.
    pub(crate) fn summary(&self) -> String {
        let (revision, desired) = self.show();
        let summary = match desired {
            None => "no desired configuration loaded".to_owned(),
            Some(desired) => format!(
                "revision {revision}: {} interfaces, {} routes, {} rules",
                desired.profiles().count(),
                desired.configured_routes().map_or(0, |routes| routes.len()),
                desired.configured_rules().map_or(0, |rules| rules.len())
            ),
        };
        if self.persistence.status().state
            == zyri_ipc::PersistenceState::Degraded
        {
            format!("{summary} (degraded restore)")
        } else {
            summary
        }
    }

    /// Returns non-secret durable-state health and latest boot status.
    pub(crate) fn persistence_status(&self) -> PersistenceStatus {
        let status = self.persistence.status();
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
                status.state = zyri_ipc::PersistenceState::Degraded;
                if status.error.is_none() {
                    status.error = boot.errors.values().next().cloned();
                }
            }
            status
        }
    }

    /// Returns the persisted root-only secret sentinel.
    pub(crate) fn secret_material(&self) -> Result<String, Error> {
        self.persistence.secret_material()
    }

    /// Starts the configured DNS cache and writes the initial resolver file.
    pub(crate) fn initialize_dns_cache(&self) -> Result<(), Error> {
        let (_, desired) = self.show();
        let observed = self.cached_observation();
        let _rollback =
            self.prepare_dns(desired.as_ref(), observed.as_ref())?;
        self.reconcile_resolver()
    }

    /// Returns the current non-secret resolver-file status.
    pub(crate) fn resolver_status(&self) -> ResolverStatus {
        ResolverStatus {
            managed: self.resolver.is_managed(),
            path: self.resolver.path().display().to_string(),
            error: self
                .resolver_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
    }

    /// Returns current Open vSwitch bridge and port status.
    pub(crate) fn ovs_status(&self) -> zyri_ipc::OvsStatus {
        match zyri_netconf::OvsClient::connect(std::path::Path::new(
            zyri_netconf::DEFAULT_OVSDB_SOCKET,
        )) {
            Ok(mut client) => match client.bridges() {
                Ok(bridges) => zyri_ipc::OvsStatus {
                    bridges: bridges
                        .into_iter()
                        .map(|bridge| zyri_ipc::OvsBridgeStatus {
                            name: bridge.name,
                            ports: bridge
                                .ports
                                .into_iter()
                                .map(|port| zyri_ipc::OvsPortStatus {
                                    name: port.name,
                                    interfaces: port.interfaces,
                                    external_ids: port.external_ids,
                                })
                                .collect(),
                            external_ids: bridge.external_ids,
                        })
                        .collect(),
                    error: None,
                },
                Err(error) => zyri_ipc::OvsStatus {
                    bridges: Vec::new(),
                    error: Some(error),
                },
            },
            Err(error) => zyri_ipc::OvsStatus {
                bridges: Vec::new(),
                error: Some(error),
            },
        }
    }

    /// Returns the current non-secret DNS cache status.
    pub(crate) fn dns_status(&self) -> DnsCacheStatus {
        let (_, desired) = self.show();
        let configured = desired
            .as_ref()
            .and_then(|desired| desired.cache().ok().flatten());
        let configured_max =
            configured.as_ref().map_or(0, |cache| cache.max_entries);
        let dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = &dns.server {
            server.status()
        } else {
            DnsCacheStatus {
                max_entries: configured_max,
                error: dns.error.clone(),
                ..DnsCacheStatus::default()
            }
        }
    }

    /// Reads the effective resolver file for the running-state query.
    pub(crate) fn running_dns_resolver(&self) -> Option<DnsResolverClient> {
        let content = std::fs::read_to_string(self.resolver.path()).ok()?;
        parse_running_dns_resolver(&content)
    }

    fn cached_observation(&self) -> Option<NetworkState> {
        self.observation
            .cached_for_reconcile()
            .map(|(snapshot, _)| snapshot)
    }

    /// Returns the cached observation with the authoritative Wi-Fi
    /// association overlay applied.
    ///
    /// Detached DHCP and IPv6 jobs compare their intent against this
    /// snapshot. The raw kernel observation has no Wi-Fi
    /// address-network key, so using it directly would reject every
    /// result produced on a Wi-Fi link as stale intent.
    fn cached_observation_with_wifi(&self) -> Option<NetworkState> {
        self.cached_observation().map(|mut snapshot| {
            self.overlay_wifi(&mut snapshot);
            snapshot
        })
    }

    fn prepare_dns(
        &self,
        desired: Option<&NetworkState>,
        observed: Option<&NetworkState>,
    ) -> Result<DnsRollback, Error> {
        let new_config =
            desired.and_then(|desired| desired.cache().ok().flatten());
        let old_profiles = self.dns_environment.profiles_snapshot();
        let profiles_changed = match desired {
            Some(desired) => self.dns_environment.set_profiles(desired),
            None => self.dns_environment.set_profiles(&NetworkState::empty()),
        };
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_config = dns.config.clone();
        let restart = dns.config != new_config
            || dns.server.is_some() != new_config.is_some()
            || dns.error.is_some();
        if !restart {
            return Ok(DnsRollback {
                changed: profiles_changed,
                old_config: None,
                old_profiles,
            });
        }
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        if let Some(config) = &new_config {
            match DnsServer::start(
                config,
                Arc::clone(&self.dns_environment)
                    as Arc<dyn zyri_netconf::DnsEnvironment>,
                observed.cloned(),
            ) {
                Ok(server) => {
                    dns.server = Some(server);
                    dns.config = Some(config.clone());
                    dns.error = None;
                }
                Err(error) => {
                    dns.error = Some(error.clone());
                    self.dns_environment.restore_profiles(old_profiles.clone());
                    if let Some(old_config) = &old_config {
                        match DnsServer::start(
                            old_config,
                            Arc::clone(&self.dns_environment)
                                as Arc<dyn zyri_netconf::DnsEnvironment>,
                            observed.cloned(),
                        ) {
                            Ok(server) => {
                                dns.server = Some(server);
                                dns.config = Some(old_config.clone());
                            }
                            Err(restore_error) => {
                                dns.error = Some(restore_error);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        } else {
            dns.config = None;
            dns.error = None;
        }
        Ok(DnsRollback {
            changed: true,
            old_config,
            old_profiles,
        })
    }

    fn rollback_dns(&self, rollback: DnsRollback) {
        if !rollback.changed {
            return;
        }
        let observed = self.cached_observation();
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        dns.server = None;
        dns.config = None;
        self.dns_environment.restore_profiles(rollback.old_profiles);
        if let Some(old_config) = rollback.old_config {
            match DnsServer::start(
                &old_config,
                Arc::clone(&self.dns_environment)
                    as Arc<dyn zyri_netconf::DnsEnvironment>,
                observed,
            ) {
                Ok(server) => {
                    dns.server = Some(server);
                    dns.config = Some(old_config);
                }
                Err(error) => {
                    dns.error = Some(error);
                }
            }
        }
    }

    /// Reconciles DNS group paths against a new observed snapshot.
    pub(crate) fn reconcile_dns(&self, snapshot: &NetworkState) {
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.as_mut() {
            server.reconcile(Some(snapshot));
        }
    }

    /// Rewrites or restores the resolver file from current facts.
    pub(crate) fn reconcile_resolver(&self) -> Result<(), Error> {
        let result = self.reconcile_resolver_inner();
        let mut error = self
            .resolver_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &result {
            Ok(()) => *error = None,
            Err(failure) => *error = Some(failure.clone()),
        }
        result
    }

    fn reconcile_resolver_inner(&self) -> Result<(), Error> {
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, desired) = self.show();
        let Some(desired) = desired else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                return self.resolver.restore();
            }
            return Ok(());
        };
        let resolver = desired.resolver();
        let Some(resolver) = resolver.as_ref() else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                return self.resolver.restore();
            }
            return Ok(());
        };
        let facts = self.resolver_facts();
        let cache = desired.cache().ok().flatten();
        let cache_bind =
            if cache.as_ref().is_some_and(|cache| cache.bind_resolver) {
                self.dns_resolver_bind_addresses()
            } else {
                Vec::new()
            };
        let snapshot = ResolverSnapshot::build(resolver, &facts, &cache_bind);
        self.resolver.apply(&snapshot)?;
        Ok(())
    }

    fn write_resolver_file(&self, desired: &NetworkState) -> Result<(), Error> {
        let resolver = desired.resolver();
        let Some(resolver) = resolver.as_ref() else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                self.resolver.restore()?;
            }
            return Ok(());
        };
        let facts = self.resolver_facts();
        let cache = desired.cache().ok().flatten();
        let cache_bind =
            if cache.as_ref().is_some_and(|cache| cache.bind_resolver) {
                self.dns_resolver_bind_addresses()
            } else {
                Vec::new()
            };
        let snapshot = ResolverSnapshot::build(resolver, &facts, &cache_bind);
        self.resolver.apply(&snapshot)?;
        Ok(())
    }

    fn dns_resolver_bind_addresses(&self) -> Vec<std::net::IpAddr> {
        self.dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .server
            .as_ref()
            .map(DnsServer::resolver_bind_addresses)
            .unwrap_or_default()
    }

    /// Stops the DNS cache during daemon shutdown.
    pub(crate) fn shutdown_dns(&self) {
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        dns.config = None;
    }

    /// Restores the pre-takeover resolver file during daemon shutdown.
    pub(crate) fn shutdown_resolver(&self) -> Result<(), Error> {
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.resolver.is_managed() || self.resolver.has_saved_original() {
            self.resolver.restore()?;
        }
        Ok(())
    }

    /// Validates and applies a configuration on the caller's operation
    /// context.
    pub(crate) fn apply_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        configuration: NetworkState,
        options: ApplyOptions,
    ) -> Result<(), Error> {
        configuration.validate()?;
        if configuration.profiles().count()
            > LARGE_CONFIGURATION_INTERFACE_WARNING
        {
            let interface_count = configuration.profiles().count().to_string();
            crate::logging::warn(
                "apply_large_configuration",
                &[("interfaces", &interface_count)],
            );
        }
        crate::capabilities::validate_configuration(
            &configuration,
            &crate::enabled_features(),
        )?;
        log::debug!(
            target: "zyrid",
            "accepted apply request with {} profile(s), memory_only={}",
            configuration.profiles().count(),
            options.memory_only
        );
        self.apply(context, &configuration, options)
    }

    /// Validates and enqueues an asynchronous apply transaction.
    pub(crate) fn start_apply(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        configuration: NetworkState,
        job_deadline_ms: u64,
        options: ApplyOptions,
    ) -> Result<JobDetails, Error> {
        configuration.validate()?;
        if configuration.profiles().count()
            > LARGE_CONFIGURATION_INTERFACE_WARNING
        {
            let interface_count = configuration.profiles().count().to_string();
            crate::logging::warn(
                "apply_large_configuration",
                &[("interfaces", &interface_count)],
            );
        }
        crate::capabilities::validate_configuration(
            &configuration,
            &crate::enabled_features(),
        )?;
        log::debug!(
            target: "zyrid",
            "accepted apply request with {} profile(s), memory_only={}",
            configuration.profiles().count(),
            options.memory_only
        );
        let service = Arc::clone(self);
        manager.start_job(job_deadline_ms, APPLY_JOB_STAGES, move |context| {
            service.apply_direct(context, configuration, options)
        })
    }

    /// Activates one saved profile on the caller's operation context.
    pub(crate) fn up_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        name: &str,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(up_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            up_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = up_state_for_profile(&saved, profile);
        let wifi_wait = wifi_activation_target(&saved, profile);
        if wifi_wait.is_some() && !self.wifi_enabled() {
            return Err(up_error(ErrorCode::Conflict, "WIFI is off", name));
        }
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        self.apply(
            context,
            &desired,
            ApplyOptions {
                memory_only: true,
                ..ApplyOptions::default()
            },
        )?;
        if let Some((profile, ssid)) = wifi_wait {
            context.stage("connect")?;
            self.reconnect_wifi_if_not_associated(&profile, &ssid)?;
            self.wait_wifi_connected(context, &profile, &ssid)?;
        }
        Ok(())
    }

    /// Validates and enqueues a one-time activation of one saved profile.
    ///
    /// This mirrors nipart's `up` action: the saved profile is marked up and
    /// its routes and route rules are included, then the partial state is
    /// applied memory-only so the durable configuration is untouched.
    pub(crate) fn start_up(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        name: &str,
        job_deadline_ms: u64,
        snapshot: &NetworkState,
    ) -> Result<JobDetails, Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(up_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        // Saved Wi-Fi documents may only carry a `wifi-cfg` profile. Resolve
        // it against the current PHY inventory so the partial apply can
        // validate instead of referencing a missing physical profile. The
        // layer-3 intent is projected after association by the event path.
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            up_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = up_state_for_profile(&saved, profile);
        let wifi_wait = wifi_activation_target(&saved, profile);
        if wifi_wait.is_some() && !self.wifi_enabled() {
            return Err(up_error(ErrorCode::Conflict, "WIFI is off", name));
        }
        log::debug!(
            target: "zyrid",
            "accepted up request for profile {:?}",
            profile.profile_id()
        );
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        let service = Arc::clone(self);
        manager.start_job(job_deadline_ms, UP_JOB_STAGES, move |context| {
            service.apply(
                context,
                &desired,
                ApplyOptions {
                    memory_only: true,
                    ..ApplyOptions::default()
                },
            )?;
            if let Some((profile, ssid)) = wifi_wait {
                context.stage("connect")?;
                service.reconnect_wifi_if_not_associated(&profile, &ssid)?;
                service.wait_wifi_connected(context, &profile, &ssid)?;
            }
            Ok(())
        })
    }

    /// Deactivates one saved profile on the caller's operation context.
    pub(crate) fn down_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        name: &str,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(down_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            down_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = down_state_for_profile(&saved, profile);
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        self.apply(
            context,
            &desired,
            ApplyOptions {
                memory_only: true,
                ..ApplyOptions::default()
            },
        )
    }

    /// Validates and enqueues a one-time deactivation of one saved profile.
    ///
    /// This mirrors nipart's `down` action: physical profiles are set down
    /// with their L3 state purged, virtual profiles are removed from the
    /// runtime state, and `wifi-cfg` profiles are removed from the active PHY
    /// policy. The partial state is applied memory-only so the durable
    /// configuration is untouched.
    pub(crate) fn start_down(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        name: &str,
        job_deadline_ms: u64,
        snapshot: &NetworkState,
    ) -> Result<JobDetails, Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(down_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            down_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = down_state_for_profile(&saved, profile);
        log::debug!(
            target: "zyrid",
            "accepted down request for profile {:?}",
            profile.profile_id()
        );
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        let service = Arc::clone(self);
        manager.start_job(job_deadline_ms, APPLY_JOB_STAGES, move |context| {
            service.apply(
                context,
                &desired,
                ApplyOptions {
                    memory_only: true,
                    ..ApplyOptions::default()
                },
            )
        })
    }

    /// Starts the asynchronous daemon reconciliation task.
    pub(crate) fn start_reconciler(
        self: &Arc<Self>,
        manager: Arc<JobManager>,
        mut events: EventReceiver,
        to_switch: EventSender,
        operations: Arc<PendingOperations>,
        policy: DaemonPolicy,
        epoch: Instant,
        stop: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let mut next_wifi_recovery =
                Instant::now() + RECOVERY_AUDIT_INTERVAL;
            let mut resume_monitor = ResumeMonitor::new();
            while !stop.load(Ordering::Acquire) {
                let now = Instant::now();
                let service_timeout = service.next_reconcile_timeout();
                let service_deadline = now + service_timeout;
                let wifi_deadline = next_wifi_recovery;
                let resume_deadline =
                    resume_monitor.next_poll_in().max(MIN_RECONCILE_DELAY);
                let timeout = service_timeout
                    .min(
                        wifi_deadline
                            .saturating_duration_since(now)
                            .max(MIN_RECONCILE_DELAY),
                    )
                    .min(resume_deadline);
                let first = match events.recv_event_until(timeout).await {
                    Ok(event) => Some(event),
                    Err(EventRecvError::Timeout) => None,
                    Err(EventRecvError::Disconnected) => break,
                };
                let mut shutdown =
                    first.as_ref().is_some_and(commander_event_is_shutdown);
                let mut observed = first
                    .as_ref()
                    .is_some_and(commander_event_requests_reconcile);
                let mut batch = Vec::new();
                if let Some(event) = first {
                    batch.push(event);
                }
                let drained = events.drain_events();
                for event in drained {
                    shutdown |= commander_event_is_shutdown(&event);
                    observed |= commander_event_requests_reconcile(&event);
                    batch.push(event);
                }
                if shutdown {
                    break;
                }
                for event in batch {
                    dispatch_commander_event(
                        &service,
                        &manager,
                        &to_switch,
                        &operations,
                        &policy,
                        epoch,
                        &stop,
                        event,
                    );
                }
                let now = Instant::now();
                let wifi_recovery = now >= wifi_deadline;
                if wifi_recovery {
                    next_wifi_recovery = now + RECOVERY_AUDIT_INTERVAL;
                }
                let resumed = resume_monitor.poll();
                if let Some(suspended) = resumed {
                    log::info!(
                        target: "zyrid",
                        "system resumed after {} seconds of suspend",
                        suspended.as_secs()
                    );
                    service.notify_system_resume();
                }
                // Preserve the carrier transitions for the protocol
                // reconcilers. A short Wi-Fi reconnect can be entirely
                // hidden by event coalescing, but the queued transition
                // still tells DHCP/RA that the old session was fenced.
                let (transitions, transition_overflow) =
                    service.observation.take_link_transitions();
                let mut fence_links = transitions
                    .iter()
                    .filter(|transition| {
                        matches!(transition.previous_carrier, Some(true))
                            && transition.carrier != Some(true)
                    })
                    .map(|transition| transition.link)
                    .collect::<BTreeSet<_>>();
                let due_activation = service.take_due_activation_monitors(now);
                if !due_activation.is_empty() {
                    let observation = Arc::clone(&service.observation);
                    tokio::spawn(async move {
                        if let Err(error) = observation
                            .fresh_async(Duration::from_secs(2))
                            .await
                        {
                            log::warn!(
                                target: "zyrid",
                                "activation monitor query failed: {error}"
                            );
                        }
                    });
                }
                let service_due = now >= service_deadline;
                let should_reconcile = observed
                    || service_due
                    || wifi_recovery
                    || resumed.is_some()
                    || transition_overflow
                    || !due_activation.is_empty();
                if !should_reconcile {
                    continue;
                }
                let mut snapshot = if resumed.is_some() {
                    match service
                        .observation
                        .fresh_async(Duration::from_secs(2))
                        .await
                    {
                        Ok((snapshot, _)) => Some(snapshot),
                        Err(error) => {
                            log::warn!(
                                target: "zyrid",
                                "post-resume observation failed: {error}"
                            );
                            service
                                .observation
                                .cached_for_reconcile()
                                .map(|(snapshot, _)| snapshot)
                        }
                    }
                } else {
                    service
                        .observation
                        .cached_for_reconcile()
                        .map(|(snapshot, _)| snapshot)
                };
                if let Some(snapshot) = snapshot.as_mut() {
                    if transition_overflow {
                        // The monitor lost events, so it cannot name the
                        // links that flapped. Re-acquire DHCP on every
                        // present link rather than keeping a lease whose
                        // network path may have changed.
                        for interface in &snapshot.interfaces {
                            fence_links.insert(interface.link_id());
                        }
                    }
                    if resumed.is_some() {
                        // A suspended Wi-Fi link may re-associate to the
                        // same SSID on a different network path. Force a
                        // fresh DHCP exchange even when netlink did not
                        // report an intermediate carrier transition.
                        for interface in &snapshot.interfaces {
                            if interface.iface_type() == InterfaceType::WifiPhy
                            {
                                fence_links.insert(interface.link_id());
                            }
                        }
                    }
                    if let Err(error) =
                        service.reconcile_wifi(snapshot, wifi_recovery)
                    {
                        log::warn!(
                            target: "zyrid",
                            "Wi-Fi reconciliation failed: {error}"
                        );
                    }
                    if let Err(error) = service.reconcile_macsec(snapshot) {
                        log::warn!(
                            target: "zyrid",
                            "MACsec reconciliation failed: {error}"
                        );
                    }
                    service.overlay_wifi(snapshot);
                    if let Err(error) =
                        service.reconcile_wifi_l3(&manager, snapshot)
                    {
                        log::warn!(
                            target: "zyrid",
                            "Wi-Fi layer-3 event reconciliation failed: \
                             {error}"
                        );
                    }
                    if let Err(error) =
                        service.reconcile_boot_activation(&manager, snapshot)
                    {
                        log::warn!(
                            target: "zyrid",
                            "boot activation reconciliation failed: \
                             {error}"
                        );
                    }
                    if let Err(error) =
                        service.reconcile_auto_connect(&manager, snapshot)
                    {
                        log::warn!(
                            target: "zyrid",
                            "auto-connect reconciliation failed: {error}"
                        );
                    }
                    let revision = service.show().0;
                    if let Err(error) = service.sync_dhcp4_sessions(
                        snapshot,
                        revision,
                        &to_switch,
                    ) {
                        log::warn!(
                            target: "zyrid",
                            "DHCPv4 endpoint sync failed: {error}"
                        );
                    }
                    if let Err(error) = service.sync_dhcp6_sessions(
                        snapshot,
                        revision,
                        &to_switch,
                    ) {
                        log::warn!(
                            target: "zyrid",
                            "DHCPv6 endpoint sync failed: {error}"
                        );
                    }
                    service.reconcile_dns(snapshot);
                }
                if let Err(error) = service.reconcile_resolver() {
                    log::warn!(
                        target: "zyrid",
                        "resolver reconciliation failed: {error}"
                    );
                }
            }
        })
    }

    fn next_reconcile_timeout(&self) -> Duration {
        let now = Instant::now();
        let now_unix_ms = unix_time_ms();
        let mut next = now + RECOVERY_AUDIT_INTERVAL;

        {
            let runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (profile, session) in &runtime.sessions {
                if runtime.active_for_profile(profile).is_some() {
                    continue;
                }
                consider_unix_deadline(
                    &mut next,
                    now,
                    now_unix_ms,
                    session.next_retry_at_unix_ms,
                );
                if let Some(lease) = session.lease.as_ref() {
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.renew_at_unix_ms),
                    );
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.rebind_at_unix_ms),
                    );
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.expires_at_unix_ms),
                    );
                }
            }
            for lease in runtime.persisted.values() {
                consider_unix_deadline(
                    &mut next,
                    now,
                    now_unix_ms,
                    Some(lease.expires_at_unix_ms),
                );
            }
        }

        {
            let runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (profile, session) in &runtime.ra_sessions {
                if runtime.active_for_profile(profile).is_some() {
                    continue;
                }
                consider_unix_deadline(
                    &mut next,
                    now,
                    now_unix_ms,
                    session.next_solicit_at_unix_ms,
                );
            }
            for (profile, session) in &runtime.dhcp6_sessions {
                if runtime.active_for_profile(profile).is_some() {
                    continue;
                }
                consider_unix_deadline(
                    &mut next,
                    now,
                    now_unix_ms,
                    session.next_retry_at_unix_ms,
                );
                if let Some(lease) = session.lease.as_ref() {
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.renew_at_unix_ms),
                    );
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.rebind_at_unix_ms),
                    );
                    consider_unix_deadline(
                        &mut next,
                        now,
                        now_unix_ms,
                        Some(lease.expires_at_unix_ms),
                    );
                }
            }
            for lease in runtime.persisted.values() {
                consider_unix_deadline(
                    &mut next,
                    now,
                    now_unix_ms,
                    Some(lease.expires_at_unix_ms),
                );
            }
        }

        {
            let runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for state in runtime.values() {
                if !state.purge_in_flight
                    && let Some(deadline) = state.purge_deadline
                {
                    next = next.min(deadline);
                }
                if let Some(deadline) = state.l3_retry_deadline {
                    next = next.min(deadline);
                }
            }
        }

        if let Some(deadline) = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retries
            .values()
            .filter_map(|retry| retry.retry_at)
            .min()
        {
            next = next.min(deadline);
        }

        if let Some(deadline) = self
            .activation_monitors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_deadline()
        {
            next = next.min(deadline);
        }
        next.saturating_duration_since(now).max(MIN_RECONCILE_DELAY)
    }

    /// Applies nipart's kernel-owned IPv6 autoconf policy.
    ///
    /// When `ipv6.autoconf` is true, enable IPv6 and set `accept_ra=2` before
    /// the address plan runs. The kernel then performs router discovery,
    /// SLAAC, and RA route installation. Deliberately do nothing when
    /// autoconf is false, matching nipart; the address plan handles the mode
    /// transition.
    fn apply_kernel_autoconf_policy(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
    ) -> Result<(), Error> {
        for profile in desired.profiles() {
            if !profile.up() {
                continue;
            }
            let Some(config) = profile.ipv6_config() else {
                continue;
            };
            if !config.ra {
                continue;
            }
            let link_name = profile
                .wifi()
                .and_then(|wifi| wifi.base_iface.as_deref())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| {
                    let name = profile.base().kernel_iface_name.as_str();
                    if name.is_empty() {
                        profile.name()
                    } else {
                        name
                    }
                });
            let Some(link) = observed.interface_by_name(link_name) else {
                log::debug!(
                    target: "zyrid",
                    "deferring kernel IPv6 autoconf on {link_name}: \
                     link is absent"
                );
                continue;
            };
            let host = zyri_netconf::Ipv6Host::new();
            host.enable_ipv6(link)?;
            host.enable_autoconf(link)?;
            log::debug!(
                target: "zyrid",
                "enabled kernel IPv6 autoconf on {link_name}"
            );
        }
        Ok(())
    }

    fn apply(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        options: ApplyOptions,
    ) -> Result<(), Error> {
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let mut observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        let (base_revision, previous) = self.show();
        let (_, saved_previous) = self.show_saved();
        let mut resolved_desired = desired.clone();
        resolved_desired.clear_wireguard_query_values();
        if let Some(previous) = saved_previous.as_ref().or(previous.as_ref()) {
            resolved_desired.inherit_wireguard_saved_values(previous);
        }
        // Keep the durable desired state exactly as the user expressed it.
        // Wi-Fi `wifi-cfg` layer-3 intent is projected onto the associated PHY
        // by the event path instead of being written back into the saved
        // document.
        let preliminary_merged = match MergedNetworkState::from_observed(
            resolved_desired.clone(),
            saved_previous.clone(),
            observed.clone(),
        ) {
            Ok(merged) => merged,
            Err(error) => {
                return Err(with_operation(error, context.id()));
            }
        };
        let committed_desired = preliminary_merged
            .gen_state_for_save()
            .without_absent_profiles();
        let mut runtime_desired = resolved_desired.clone();
        runtime_desired.bind_wifi_profiles(Some(&observed));
        self.apply_kernel_autoconf_policy(&runtime_desired, &observed)
            .map_err(|error| with_operation(error, context.id()))?;
        let aux_state = preliminary_merged.gen_aux_state();
        let desired = &aux_state.desired;
        let aux_apply = &aux_state.apply;
        let aux_previous = aux_state.previous.as_ref();
        let committed_desired = &committed_desired;
        let operation_id = context.id().to_string();
        let base_revision_text = base_revision.to_string();
        crate::logging::info(
            "apply_start",
            &[("operation_id", &operation_id), ("revision", &base_revision_text)],
        );
        let transaction_id = context.id();
        let journal_transaction = saved_previous.as_ref()
            != Some(committed_desired)
            && !options.memory_only;
        if journal_transaction {
            self.persistence
                .begin_transaction(
                    transaction_id,
                    base_revision,
                    committed_desired,
                )
                .map_err(|error| with_operation(error, context.id()))?;
        }
        let mut compensation = Vec::new();
        let rename_plan = match plan_link_renames(&resolved_desired, &observed)
        {
            Ok(plan) => plan,
            Err(error) => {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !rename_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &rename_plan) {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(rename_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let link_plan =
            match plan_virtual_link_phase(desired, aux_previous, &observed) {
                Ok(plan) => plan,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        if !link_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &link_plan) {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(link_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let controller_plan = match plan_controller_phase(desired, &observed) {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !controller_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &controller_plan)
            {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(controller_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let wireguard_plan = match plan_wireguard_phase(
            desired,
            aux_apply,
            aux_previous,
            &observed,
        ) {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !wireguard_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &wireguard_plan)
            {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(wireguard_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        if preliminary_merged.aux_touches_macsec() {
            let synced = self
                .sync_macsec(committed_desired, &observed)
                .map_err(|error| with_operation(error, context.id()))
                .and_then(|()| {
                    self.fresh_macsec(context, committed_desired)
                        .map_err(|error| with_operation(error, context.id()))
                });
            match synced {
                Ok(snapshot) => observed = snapshot,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(error);
                }
            }
        }
        let merged = match MergedNetworkState::from_observed(
            runtime_desired,
            previous.clone(),
            observed.clone(),
        ) {
            Ok(merged) => merged,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        let plan = match merged.plan() {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        let dns_rollback =
            match self.prepare_dns(Some(committed_desired), Some(&observed)) {
                Ok(rollback) => rollback,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let mut result = if options.no_verify {
            execute_plan_without_verify(
                &plan,
                &adapter,
                &self.leases,
                &hooks,
                || {
                    self.commit_apply(
                        base_revision,
                        committed_desired,
                        journal_transaction.then_some(transaction_id),
                        !options.memory_only,
                    )
                },
            )
        } else {
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                self.commit_apply(
                    base_revision,
                    committed_desired,
                    journal_transaction.then_some(transaction_id),
                    !options.memory_only,
                )
            })
        }
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()));
        if result.is_err()
            && let Err(error) = self.compensate_plans(context, &compensation)
        {
            result = Err(error);
        }
        if result.is_err() {
            self.rollback_dns(dns_rollback);
        }
        if journal_transaction
            && result
                .as_ref()
                .is_err_and(|error| error.code() != ErrorCode::StateCorrupt)
        {
            warn_on_error(
                "finish apply transaction",
                self.persistence.finish_transaction(transaction_id),
            );
        }
        match &result {
            Ok(()) => {
                let committed_revision = self.show().0.to_string();
                crate::logging::info(
                    "apply_commit",
                    &[("operation_id", &operation_id), ("revision", &committed_revision)],
                );
            }
            Err(error) => crate::logging::error(
                "apply_failed",
                &[
                    ("operation_id", &operation_id),
                    ("revision", &base_revision_text),
                    ("error_code", error.code().as_str()),
                    ("error", &error.to_string()),
                ],
            ),
        }
        if result.is_ok() {
            let mut wifi_desired = committed_desired.clone();
            wifi_desired.bind_wifi_profiles(Some(&observed));
            wifi_desired.project_connected_wifi_profiles(&observed);
            warn_on_error(
                "reconcile Wi-Fi after apply",
                self.reconcile_wifi_desired(&wifi_desired, &observed),
            );
        }
        result
    }

    fn execute_aux_plan(
        &self,
        context: &dyn OperationContext,
        plan: &Plan,
    ) -> Result<(), Error> {
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        execute_plan(
            plan,
            &adapter,
            &self.leases,
            &OperationHooks { context },
            || Ok(()),
        )
        .map(|_| ())
    }

    fn fresh_macsec(
        &self,
        context: &dyn OperationContext,
        desired: &NetworkState,
    ) -> Result<NetworkState, Error> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            context.check_active("verify")?;
            let snapshot = self.fresh(context.deadline())?;
            let ready = desired.virtual_links().iter().all(|link| {
                let Interface::Macsec(iface) = link else {
                    return true;
                };
                let Some(config) = iface.macsec.as_ref() else {
                    return false;
                };
                let expected = config.macsec_iface.clone().or_else(|| {
                    desired
                        .profile(link.profile_id())
                        .and_then(|profile| profile.selector().ok())
                        .and_then(|selector| selector_name(&selector))
                });
                expected.is_some_and(|name| {
                    snapshot.interface_by_name(&name).is_some_and(|item| {
                        item.iface_type() == InterfaceType::Macsec
                    })
                })
            });
            if ready {
                return Ok(snapshot);
            }
            if Instant::now() >= deadline {
                let status = self.macsec_status();
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "MACsec interfaces did not appear before the verify \
                         deadline: {status:?}"
                    ),
                    Retryability::AfterDelay,
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn reobserve_after_link_change(
        &self,
        context: &dyn OperationContext,
    ) -> Result<NetworkState, Error> {
        context.check_active("verify")?;
        let mut snapshot = self.fresh(context.deadline())?;
        self.overlay_wifi(&mut snapshot);
        Ok(snapshot)
    }

    fn compensate_plans(
        &self,
        context: &dyn OperationContext,
        plans: &[Plan],
    ) -> Result<(), Error> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut failures = Vec::new();
        for plan in plans.iter().rev() {
            for operation in plan.inverse() {
                if let Err(error) = self.executor.execute(&operation, deadline)
                {
                    failures.push(error);
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::StateCorrupt,
                "apply failed and virtual-link compensation also failed",
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("rollback")
                    .with_profile("virtual-links")
                    .with_transaction_id(context.id().to_string()),
            )
            .with_cause(ErrorCause::new(
                failures
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )))
        }
    }

    fn commit_apply(
        &self,
        base_revision: u64,
        desired: &NetworkState,
        transaction_id: Option<u64>,
        persist: bool,
    ) -> Result<(), Error> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.revision != base_revision {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "configuration changed from revision {base_revision} \
                         to {} while apply was running",
                        state.revision
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
            if state.desired.as_ref() == Some(desired)
                && (!persist || state.saved.as_ref() == Some(desired))
            {
                return Ok(());
            }
        }
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.write_resolver_file(desired)?;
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
        if state.desired.as_ref() == Some(desired)
            && (!persist || state.saved.as_ref() == Some(desired))
        {
            return Ok(());
        }
        let revision = state.revision.checked_add(1).ok_or_else(|| {
            Error::new(
                ErrorCode::StateCorrupt,
                "configuration revision space is exhausted",
                Retryability::Never,
            )
        })?;
        if persist {
            let current = LoadedConfiguration::new(revision, desired.clone());
            self.persistence.commit(&current)?;
            state.saved_revision = revision;
            state.saved = Some(desired.clone());
        }
        state.revision = revision;
        state.desired = Some(desired.clone());
        drop(state);
        self.observation.set_link_interest(Some(desired));
        self.dns_environment.set_profiles(desired);
        if let Some(transaction_id) = transaction_id {
            warn_on_error(
                "finish apply transaction",
                self.persistence.finish_transaction(transaction_id),
            );
        }
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.statuses.clear();
        boot.attempted.retain(|(_, attempted_revision, _)| {
            *attempted_revision == revision
        });
        boot.retries.retain(|(_, attempted_revision, _), _| {
            *attempted_revision == revision
        });
        boot.jobs.clear();
        boot.completed_states.clear();
        boot.errors.clear();
        boot.pending_virtuals.clear();
        boot.explicitly_applied_revision = Some(revision);
        Ok(())
    }

    fn fresh(&self, deadline: Instant) -> Result<NetworkState, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "apply transaction has no remaining observation deadline",
                Retryability::AfterDelay,
            ));
        }
        let (mut snapshot, _) = self.observation.fresh(remaining)?;
        self.overlay_wifi(&mut snapshot);
        Ok(snapshot)
    }

    /// Reconciles MACsec workers with the committed desired state.
    pub(crate) fn reconcile_macsec(
        &self,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, desired) = self.show();
        let Some(desired) = desired.as_ref() else {
            return self
                .macsec
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .configure(Vec::new());
        };
        self.sync_macsec(desired, snapshot)
    }

    /// Reconciles MACsec workers with an explicit desired state.
    fn sync_macsec(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let configs = macsec_configs(desired, snapshot)?;
        self.macsec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .configure(configs)
    }

    /// Returns non-secret MACsec worker status.
    pub(crate) fn macsec_status(&self) -> zyri_ipc::MacsecStatus {
        let mut links = self
            .macsec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status()
            .into_iter()
            .map(|status| zyri_ipc::MacsecLinkStatus {
                profile: status.profile,
                interface: status.interface,
                state: status.state,
                error: status.error,
            })
            .collect::<Vec<_>>();
        links.sort_by(|left, right| left.profile.cmp(&right.profile));
        zyri_ipc::MacsecStatus { links }
    }

    /// Stops all MACsec workers.
    pub(crate) fn shutdown_macsec(&self) {
        self.macsec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shutdown();
    }

    pub(crate) fn reconcile_wifi(
        &self,
        snapshot: &NetworkState,
        recovery_audit: bool,
    ) -> Result<(), Error> {
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            let mut wifi = self
                .wifi
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            wifi.shutdown();
            return Ok(());
        };
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconcile(&desired, snapshot, recovery_audit)
    }

    /// Installs the shuli state-change sink used to wake the reconciler.
    pub(crate) fn set_wifi_event_sink(
        &self,
        event_sink: Option<zyri_netconf::WifiEventSink>,
    ) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_event_sink(event_sink);
    }

    /// Notifies resume-sensitive components that the host resumed.
    ///
    /// Wi-Fi is the only component with an internal retry backoff that
    /// must be cancelled promptly after wake. DHCP and RA work is driven
    /// by the observation of the link transitions in the reconciler.
    pub(crate) fn notify_system_resume(&self) {
        if let Err(error) = self
            .wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .notify_resume()
        {
            log::warn!(
                target: "zyrid",
                "failed to notify Wi-Fi about system resume: {error}"
            );
        }
    }

    pub(crate) fn overlay_wifi(&self, snapshot: &mut NetworkState) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .overlay(snapshot);
    }

    pub(crate) fn wifi_status(
        &self,
        snapshot: Option<&NetworkState>,
    ) -> zyri_ipc::WifiStatus {
        let Some(snapshot) = snapshot else {
            return zyri_ipc::WifiStatus::default();
        };
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return zyri_ipc::WifiStatus::default();
        };
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status(&desired, snapshot, |profile, link| {
                self.wifi_l3_status(profile, link, snapshot)
            })
    }

    /// Enables or disables all Wi-Fi activity without changing saved state.
    pub(crate) fn wifi_control(
        &self,
        enabled: bool,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, desired) = self.reconciler_desired(snapshot);
        let desired = desired.unwrap_or_default();
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .control(enabled, &desired, snapshot)
    }

    /// Returns whether global Wi-Fi activity is enabled.
    pub(crate) fn wifi_enabled(&self) -> bool {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_enabled()
    }

    /// Starts a fresh association for an explicit Wi-Fi profile activation
    /// when the PHY is currently linked to a different SSID.
    fn reconnect_wifi_if_not_associated(
        &self,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconnect_if_not_associated(profile, ssid)
    }

    /// Runs one explicit Wi-Fi connect on the caller's operation context.
    pub(crate) fn wifi_connect_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        ssid: String,
        password: Option<String>,
        hidden: bool,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, previous) = self.show();
        let mut desired = previous.clone().unwrap_or_default();
        let profile = prepare_wifi_connect(
            &mut desired,
            snapshot,
            &ssid,
            password,
            hidden,
        )?;
        desired.validate()?;
        let probe = wifi_connect_probe(&desired, &profile, &ssid);
        let probe_options = ApplyOptions {
            memory_only: true,
            ..ApplyOptions::default()
        };
        self.apply(context, &probe, probe_options)?;
        context.stage("connect")?;
        if let Err(error) = self.wait_wifi_connected(context, &profile, &ssid)
        {
            let rollback =
                wifi_connect_rollback_state(previous.as_ref(), &probe);
            let _ = self.apply(context, &rollback, ApplyOptions::default());
            return Err(error);
        }
        if let Err(error) =
            self.apply(context, &desired, ApplyOptions::default())
        {
            let rollback =
                wifi_connect_rollback_state(previous.as_ref(), &desired);
            let _ = self.apply(context, &rollback, ApplyOptions::default());
            return Err(error);
        }
        self.wait_wifi_connected(context, &profile, &ssid)
    }

    /// Starts one Wi-Fi connect transaction that persists the network on
    /// success and rolls back the previous configuration on failure.
    pub(crate) fn start_wifi_connect(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        ssid: String,
        password: Option<String>,
        hidden: bool,
        job_deadline_ms: u64,
        snapshot: &NetworkState,
    ) -> Result<JobDetails, Error> {
        let (_, previous) = self.show();
        let mut desired = previous.clone().unwrap_or_default();
        let profile = prepare_wifi_connect(
            &mut desired,
            snapshot,
            &ssid,
            password,
            hidden,
        )?;
        desired.validate()?;
        let probe = wifi_connect_probe(&desired, &profile, &ssid);
        let service = Arc::clone(self);
        manager.start_job(
            job_deadline_ms,
            WIFI_CONNECT_JOB_STAGES,
            move |context| {
                // Keep the requested SSID as the only candidate during the
                // connection probe. Otherwise shuli may silently fall back
                // to a previously saved network and hide an authentication
                // failure of the requested one.
                let probe_options = ApplyOptions {
                    memory_only: true,
                    ..ApplyOptions::default()
                };
                service.apply(context, &probe, probe_options)?;
                context.stage("connect")?;
                if let Err(error) =
                    service.wait_wifi_connected(context, &profile, &ssid)
                {
                    let rollback =
                        wifi_connect_rollback_state(previous.as_ref(), &probe);
                    let _ = service.apply(
                        context,
                        &rollback,
                        ApplyOptions::default(),
                    );
                    return Err(error);
                }
                // Persist the full policy, including the previously saved
                // networks, now that the requested network is associated.
                if let Err(error) =
                    service.apply(context, &desired, ApplyOptions::default())
                {
                    let rollback = wifi_connect_rollback_state(
                        previous.as_ref(),
                        &desired,
                    );
                    let _ = service.apply(
                        context,
                        &rollback,
                        ApplyOptions::default(),
                    );
                    return Err(error);
                }
                service.wait_wifi_connected(context, &profile, &ssid)
            },
        )
    }

    fn wait_wifi_connected(
        &self,
        context: &dyn OperationContext,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        let mut settled_other: Option<(Instant, String)> = None;
        loop {
            context.check_active("wifi_connect")?;
            let (associated, error, linked) = {
                let wifi = self
                    .wifi
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    wifi.associated_ssid(profile, ssid),
                    wifi.connection_error(profile),
                    wifi.linked_ssid(profile),
                )
            };
            if associated {
                return Ok(());
            }
            if let Some(error) = error {
                return Err(error);
            }
            // A profile can fall back to another saved network while the
            // requested SSID is unreachable. Failing after a short grace
            // period keeps `up <unavailable SSID>` from burning the whole
            // job deadline when the phy settled on a different network.
            match linked {
                Some(other) => {
                    let first_seen = match &settled_other {
                        Some((since, previous)) if *previous == other => *since,
                        _ => {
                            let now = Instant::now();
                            settled_other = Some((now, other.clone()));
                            now
                        }
                    };
                    if first_seen.elapsed() >= Duration::from_secs(3) {
                        return Err(Self::wifi_associated_elsewhere_error(
                            profile, &other, ssid,
                        ));
                    }
                }
                None => settled_other = None,
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Builds the error returned when an explicit Wi-Fi activation settled
    /// on another configured SSID.
    fn wifi_associated_elsewhere_error(
        profile: &str,
        other: &str,
        ssid: &str,
    ) -> Error {
        Error::new(
            ErrorCode::Conflict,
            format!(
                "Wi-Fi profile {profile:?} is associated with {other:?} while \
                 waiting for {ssid:?}"
            ),
            Retryability::AfterExternalChange,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("wifi_connect")
                .with_profile(profile),
        )
    }

    /// Applies the saved `wifi-cfg` layer-3 intent after the Wi-Fi link
    /// associates.
    ///
    /// The saved document keeps the address on the userspace profile. The
    /// event path finds the saved profile matching the connected SSID and
    /// applies a memory-only state carrying that intent on the observed
    /// `wifi-phy`. This is the counterpart of nipart's link-up event flow.
    fn reconcile_wifi_l3(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (revision, runtime_desired) = self.show();
        let (_, saved) = self.show_saved();
        let Some(saved) = saved else {
            self.wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            self.wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            return Ok(());
        };

        let mut source = saved.clone();
        for cfg in saved.interfaces.wifi_profiles() {
            if !cfg.up() {
                continue;
            }
            if runtime_desired
                .as_ref()
                .and_then(|desired| {
                    desired.interfaces.wifi_cfg(cfg.profile_id())
                })
                .is_some_and(|runtime| !runtime.up())
            {
                continue;
            }
            let Some(link) = connected_wifi_link(cfg, snapshot) else {
                continue;
            };
            let Some(source_cfg) =
                source.interfaces.wifi_cfg(cfg.profile_id()).cloned()
            else {
                continue;
            };
            let mut source_cfg = source_cfg;
            if let Interface::WifiCfg(cfg) = &mut source_cfg
                && let Some(wifi) = cfg.wifi.as_mut()
            {
                wifi.base_iface = Some(link.profile_id().to_owned());
            }
            let index = source
                .interfaces
                .iter()
                .position(|interface| {
                    interface.iface_type() == InterfaceType::WifiCfg
                        && interface.profile_id() == cfg.profile_id()
                })
                .expect("saved wifi-cfg profile");
            source.interfaces.as_mut_slice()[index] = source_cfg;
        }
        source.bind_wifi_profiles(Some(snapshot));

        let now = Instant::now();
        let managed =
            managed_wifi_phys(&source, runtime_desired.as_ref(), snapshot);
        let decision = {
            let mut runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            update_wifi_link_runtime(&managed, &mut runtime, now)
        };
        let purge_links = decision.purge_links;
        let disconnected_purge_links = decision.disconnected_links;
        let l3_blocked_links = decision.l3_blocked_links;
        let l3_backoff_links = {
            let runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            managed
                .iter()
                .filter_map(|phy| {
                    runtime.get(&phy.link).and_then(|state| {
                        state
                            .l3_retry_deadline
                            .filter(|deadline| now < *deadline)
                            .map(|_| phy.link)
                    })
                })
                .collect::<BTreeSet<_>>()
        };
        let purge_state = (!purge_links.is_empty()).then(|| {
            wifi_phy_purge_state(
                &managed,
                &purge_links,
                snapshot,
                source.version,
            )
        });
        source.project_connected_wifi_profiles(snapshot);

        let mut state = NetworkState::empty();
        state.version = source.version;
        state.description.clone_from(&source.description);
        let mut selected_profiles = BTreeSet::new();
        let mut current = Vec::new();
        for cfg in source.interfaces.wifi_profiles() {
            if !cfg.up() {
                continue;
            }
            let Some(wifi) = cfg.wifi() else {
                continue;
            };
            let Some(link) = connected_wifi_link(cfg, snapshot) else {
                continue;
            };
            if l3_blocked_links.contains(&link.link_id())
                || l3_backoff_links.contains(&link.link_id())
            {
                continue;
            }
            let Some(base) = wifi.base_iface.as_deref() else {
                continue;
            };
            let Some(phy) = source.profile(base) else {
                continue;
            };
            let routes = source
                .routes
                .config
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|route| route_targets_wifi_cfg(route, cfg))
                .cloned()
                .collect::<Vec<_>>();
            let rules = source
                .route_rules
                .as_ref()
                .and_then(|rules| rules.config.as_deref())
                .unwrap_or_default()
                .iter()
                .filter(|rule| rule_targets_wifi_cfg(rule, cfg))
                .cloned()
                .collect::<Vec<_>>();
            if cfg.base().ipv4.is_none()
                && cfg.base().ipv6.is_none()
                && routes.is_empty()
                && rules.is_empty()
            {
                continue;
            }
            current.push((
                link.link_id(),
                wifi.ssid.clone(),
                wifi_l3_signature(cfg, &routes, &rules),
            ));
            if selected_profiles.insert(cfg.profile_id().to_owned()) {
                state.interfaces.push(cfg.clone());
            }
            if selected_profiles.insert(phy.profile_id().to_owned()) {
                state.interfaces.push(phy.clone());
            }
            if !routes.is_empty() {
                state.routes.config.get_or_insert_default().extend(routes);
            }
            if !rules.is_empty() {
                let section = state.route_rules.get_or_insert(RouteRules {
                    running: None,
                    config: None,
                });
                section.config.get_or_insert_default().extend(rules);
            }
        }

        if !purge_links.is_empty() {
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in &purge_links {
                attempts.remove(link);
            }
        }
        let pending = {
            let attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            current
                .iter()
                .filter(|(link, ssid, signature)| {
                    !attempts.get(link).is_some_and(|attempt| {
                        attempt.ssid == *ssid && attempt.signature == *signature
                    })
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        let reapply_after_purge = {
            let runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.iter().any(|(link, _, _)| {
                runtime
                    .get(link)
                    .is_some_and(|state| state.needs_l3_reapply)
            })
        };
        let apply_l3 =
            !pending.is_empty() && (explicitly_applied || reapply_after_purge);
        if purge_links.is_empty() && !apply_l3 {
            return Ok(());
        }
        if apply_l3 {
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (link, ssid, signature) in &current {
                attempts.insert(
                    *link,
                    WifiL3Attempt {
                        ssid: ssid.clone(),
                        signature: *signature,
                    },
                );
            }
        }

        let service = Arc::clone(self);
        let keys = if apply_l3 { current } else { Vec::new() };
        let keys_for_cleanup = keys.clone();
        let keys_for_purge_failure = keys.clone();
        let managed_for_job = managed.clone();
        let purge_links_for_job = purge_links.clone();
        let purge_links_for_cleanup = purge_links.clone();
        let disconnected_for_job = disconnected_purge_links;
        let l3_state = apply_l3.then_some(state);
        let started =
            manager.start_job(30_000, APPLY_JOB_STAGES, move |context| {
                if let Some(purge_state) = purge_state {
                    if let Err(error) = service.apply(
                        context,
                        &purge_state,
                        ApplyOptions {
                            memory_only: true,
                            ..ApplyOptions::default()
                        },
                    ) {
                        cleanup_wifi_purge_failure(
                            &service,
                            &purge_links_for_job,
                            &keys_for_purge_failure,
                        );
                        return Err(error);
                    }
                    let snapshot = match service.fresh(context.deadline()) {
                        Ok(snapshot) => snapshot,
                        Err(error) => {
                            cleanup_wifi_purge_failure(
                                &service,
                                &purge_links_for_job,
                                &keys_for_purge_failure,
                            );
                            return Err(error);
                        }
                    };
                    let address_plan = wifi_phy_address_purge_plan(
                        &managed_for_job,
                        &purge_links_for_job,
                        &snapshot,
                    );
                    if !address_plan.is_empty() {
                        let adapter = HostAdapter {
                            observation: &service.observation,
                            executor: &service.executor,
                        };
                        let hooks = OperationHooks { context };
                        if let Err(error) = execute_plan_without_verify(
                            &address_plan,
                            &adapter,
                            &service.leases,
                            &hooks,
                            || Ok(()),
                        ) {
                            cleanup_wifi_purge_failure(
                                &service,
                                &purge_links_for_job,
                                &keys_for_purge_failure,
                            );
                            return Err(error);
                        }
                    }
                }

                let result = if let Some(l3_state) = l3_state {
                    service.apply(
                        context,
                        &l3_state,
                        ApplyOptions {
                            memory_only: true,
                            ..ApplyOptions::default()
                        },
                    )
                } else {
                    Ok(())
                };

                {
                    let mut runtime = service
                        .wifi_links
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for link in &purge_links_for_job {
                        if let Some(state) = runtime.get_mut(link) {
                            state.purge_in_flight = false;
                            if result.is_ok() {
                                state.needs_purge = false;
                                state.needs_l3_reapply = true;
                                state.purge_deadline = None;
                                if disconnected_for_job.contains(link) {
                                    state.last_ssid = None;
                                }
                            } else {
                                state.purge_deadline = Some(
                                    Instant::now()
                                        + WIFI_DISCONNECT_PURGE_GRACE,
                                );
                            }
                        }
                    }
                }

                let mut attempts = service
                    .wifi_l3
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let retry_after_delay =
                    result.as_ref().err().is_some_and(|error| {
                        error.retryability() == Retryability::AfterDelay
                    });
                let mut reapply = result.is_ok().then(|| {
                    service
                        .wifi_links
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                });
                for (link, ssid, signature) in keys {
                    if result.is_ok() {
                        attempts
                            .insert(link, WifiL3Attempt { ssid, signature });
                        if let Some(runtime) = reapply.as_mut()
                            && let Some(state) = runtime.get_mut(&link)
                        {
                            state.needs_l3_reapply = false;
                            state.l3_retry_deadline = None;
                        }
                    } else {
                        if attempts.get(&link).is_some_and(|attempt| {
                            attempt.ssid == ssid
                                && attempt.signature == signature
                        }) {
                            attempts.remove(&link);
                        }
                        let mut runtime = service
                            .wifi_links
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(state) = runtime.get_mut(&link) {
                            state.l3_retry_deadline =
                                retry_after_delay.then(|| {
                                    Instant::now() + WIFI_DISCONNECT_PURGE_GRACE
                                });
                        }
                    }
                }
                result
            });
        if started.is_err() {
            let mut runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in &purge_links_for_cleanup {
                if let Some(state) = runtime.get_mut(link) {
                    state.purge_in_flight = false;
                }
            }
            drop(runtime);
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (link, ssid, signature) in keys_for_cleanup {
                if attempts.get(&link).is_some_and(|attempt| {
                    attempt.ssid == ssid && attempt.signature == signature
                }) {
                    attempts.remove(&link);
                }
            }
        }
        started.map(|_| ())
    }

    fn reconcile_wifi_desired(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconcile(desired, snapshot, false)
    }

    fn wifi_l3_status(
        &self,
        profile: &Interface,
        link: &Interface,
        snapshot: &NetworkState,
    ) -> (bool, Option<Error>) {
        let link_id = link.link_id();
        let static_ready = profile.addresses().iter().all(|expected| {
            snapshot.interface_has_address(
                link_id,
                expected.address,
                expected.prefix_len,
            )
        });
        if !static_ready {
            return (false, None);
        }
        if profile.dhcp4().is_none() {
            return (true, None);
        }
        let runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(session) = runtime.sessions.get(profile.profile_id()) else {
            return (false, None);
        };
        if matches!(
            session.state,
            zyri_ipc::Dhcp4SessionState::Failed
                | zyri_ipc::Dhcp4SessionState::RetryWait
        ) && let Some(error) = session.error.clone()
        {
            return (false, Some(error));
        }
        let Some(lease) = session.lease.as_ref() else {
            return (false, None);
        };
        let address_present = snapshot.interface_has_address(
            link_id,
            lease.address.address,
            lease.address.prefix_len,
        );
        (address_present, None)
    }

    pub(crate) fn shutdown_wifi(&self) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shutdown();
    }

    /// Reconciles kernel state left behind by an interrupted apply.
    pub(crate) fn recover_pending_transactions(&self) -> Result<(), Error> {
        let pending = self.persistence.pending_transactions()?;
        if pending.is_empty() {
            return Ok(());
        }
        let (revision, desired) = self.show();
        let current = desired.clone().unwrap_or_else(NetworkState::empty);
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
                        == zyri_ipc::RestorePolicy::FailClosed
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
                    == zyri_ipc::RestorePolicy::FailClosed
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

    fn finish_pending_transaction(
        &self,
        transaction: &PendingTransaction,
    ) -> Result<(), Error> {
        match self.persistence.finish_recovered_transaction(transaction) {
            Ok(()) => Ok(()),
            Err(error)
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::Degraded =>
            {
                self.persistence.mark_recovery_error(error);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn synchronize_activation_monitors(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
        revision: u64,
    ) {
        self.activation_monitors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .synchronize(desired, snapshot, revision, Instant::now());
    }

    fn take_due_activation_monitors(
        &self,
        now: Instant,
    ) -> Vec<ActivationMonitorKey> {
        self.activation_monitors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_due(now)
    }

    /// Returns the finite per-interface activation monitor registry.
    pub(crate) fn activation_monitor_status(
        &self,
    ) -> Vec<zyri_ipc::ActivationMonitorStatus> {
        self.activation_monitors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status(Instant::now())
    }

    pub(crate) fn reconcile_boot_activation(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            self.activation_monitors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            self.boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_virtuals
                .clear();
            return Ok(());
        };
        let boot_desired = boot_desired_state(&desired);
        self.synchronize_activation_monitors(&boot_desired, snapshot, revision);
        let selection = match select_boot_non_nic_state(&desired, snapshot) {
            Ok(selection) => Some(selection),
            Err(error) => {
                self.record_boot_error(BOOT_NON_NIC_RESOURCE.to_owned(), error);
                None
            }
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        if !explicitly_applied
            && let Some(selection) = selection.as_ref()
            && let Err(error) = self.reconcile_pending_boot_virtuals(
                manager, revision, selection, snapshot,
            )
        {
            self.record_boot_error(BOOT_NON_NIC_RESOURCE.to_owned(), error);
        }
        self.reconcile_boot_activation_for(
            manager,
            BootActivationView {
                snapshot,
                revision,
                desired: &desired,
                boot_desired: &boot_desired,
                selection: selection.as_ref(),
                explicitly_applied,
            },
        )
    }

    /// Sends the boot admin-up request for eligible physical profiles.
    ///
    /// Eligibility is exactly the saved profile's `state: up` plus
    /// `auto-connect: true` (including the omitted default). Manual, down,
    /// ignore and unmanaged links are not touched here.
    fn boot_admin_up_physical(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
        deadline: Instant,
    ) {
        for profile in physical_admin_up_profiles(desired) {
            let Ok(link) = resolve_profile(profile, observed) else {
                continue;
            };
            let operation = NetworkOperation::SetAdminState {
                link: link.id,
                up: true,
            };
            if let Err(error) = self.executor.execute(&operation, deadline) {
                self.record_boot_error(profile.profile_id().to_owned(), error);
            }
        }
    }

    /// Registers one-shot link-up waits for eligible physical profiles.
    ///
    /// This is boot step 3. The monitor checks the current link predicate
    /// immediately, so an already-up link completes without waiting for a
    /// later carrier transition.
    pub(crate) fn register_boot_link_waits(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) {
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return;
        };
        let boot_desired = boot_desired_state(&desired);
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.link_waits.retain(|_, (registered_revision, _)| {
            *registered_revision == revision
        });
        for profile in physical_admin_up_profiles(&boot_desired) {
            let profile_id = profile.profile_id().to_owned();
            if boot.link_waits.contains_key(&profile_id) {
                continue;
            }
            let Ok(selector) = profile.selector() else {
                continue;
            };
            let task_id = TaskId::new();
            to_switch.wait_link_up(task_id, revision, selector, None);
            boot.link_waits.insert(profile_id, (revision, task_id));
        }
    }

    /// Performs the one startup non-NIC apply that creates saved virtual
    /// profiles before physical link activation begins.
    pub(crate) fn reconcile_initial_boot_activation(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            self.activation_monitors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            return Ok(());
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        let mut observed = snapshot.clone();
        if !explicitly_applied {
            let deadline =
                Instant::now() + Duration::from_millis(BOOT_JOB_DEADLINE_MS);
            self.boot_admin_up_physical(&desired, &observed, deadline);
            if let Ok(fresh) = self.fresh(deadline) {
                observed = fresh;
            }
            match select_boot_non_nic_state(&desired, &observed) {
                Ok(selection) => {
                    self.set_pending_boot_virtuals(&selection);
                    if !selection.state.is_empty() {
                        let hooks = SimpleHooks::new(
                            Instant::now()
                                + Duration::from_millis(BOOT_JOB_DEADLINE_MS),
                        );
                        match self.apply_boot_non_nic_state(
                            &hooks,
                            revision,
                            &selection,
                            observed.clone(),
                        ) {
                            Ok(fresh) => {
                                observed = fresh;
                                self.mark_boot_virtuals_handled(
                                    revision, &selection, &observed,
                                );
                                self.boot
                                    .lock()
                                    .unwrap_or_else(
                                        std::sync::PoisonError::into_inner,
                                    )
                                    .errors
                                    .remove(BOOT_NON_NIC_RESOURCE);
                            }
                            Err(error) => {
                                self.record_boot_error(
                                    BOOT_NON_NIC_RESOURCE.to_owned(),
                                    error,
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    self.record_boot_error(
                        BOOT_NON_NIC_RESOURCE.to_owned(),
                        error,
                    );
                }
            }
        }
        self.reconcile_boot_activation(manager, &observed)
    }

    fn reconcile_boot_activation_for(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        view: BootActivationView<'_>,
    ) -> Result<(), Error> {
        let BootActivationView {
            snapshot,
            revision,
            desired,
            boot_desired,
            selection,
            explicitly_applied,
        } = view;
        let mut statuses = Vec::with_capacity(desired.profiles().count());
        let mut active_rule_profiles = BTreeSet::new();
        for profile in desired.profiles() {
            let readiness = classify_profile(profile, snapshot);
            if profile.is_bare_wifi_phy() {
                if let Some(link) = readiness.link {
                    self.clear_boot_retries(
                        ResourceLeaseKey::Link(link),
                        revision,
                    );
                }
                self.boot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .errors
                    .remove(profile.profile_id());
                continue;
            }
            if readiness.state == zyri::ProfileBootState::Ready {
                let carrier = readiness
                    .link
                    .and_then(|link| snapshot.interface_carrier(link))
                    .unwrap_or(false);
                let l3_authorized = readiness.link.is_none_or(|link| {
                    snapshot.interface_by_id(link).is_none_or(|link| {
                        link.iface_type() != InterfaceType::WifiPhy
                            || link.wifi().and_then(|wifi| wifi.state)
                                == Some(zyri::WifiState::Completed)
                    })
                });
                // Wi-Fi layer-3 work is only authorized after shuli reports
                // a completed association. Starting the link-only restore
                // before that point marks the link as attempted and can leave
                // a saved static profile waiting forever without an address.
                let waiting_wifi = profile.iface_type()
                    == InterfaceType::WifiPhy
                    && profile.auto_connect()
                    && (!carrier || !l3_authorized);
                let auto_active = profile.up()
                    && boot_desired.profile(profile.profile_id()).is_some()
                    && profile.auto_connect()
                    && carrier
                    && l3_authorized;
                if auto_active {
                    active_rule_profiles
                        .insert(profile.profile_id().to_owned());
                }
                let active_after_success = auto_active;
                // Link-level boot work (including MAC-address renames) must
                // still run before association. Use a distinct generation for
                // the later layer-3 phase so a completed link-only attempt
                // cannot suppress the address and route restore.
                let generation = u64::from(!waiting_wifi);
                if !explicitly_applied
                    && boot_desired.profile(profile.profile_id()).is_some()
                    && profile.up()
                    && profile.auto_connect()
                {
                    match plan_profile_restore(
                        boot_desired,
                        snapshot,
                        profile.profile_id(),
                    ) {
                        Ok(plan) => {
                            if plan.resources.is_empty() {
                                if let Some(link) = readiness.link {
                                    self.clear_boot_retries(
                                        ResourceLeaseKey::Link(link),
                                        revision,
                                    );
                                }
                                self.boot
                                    .lock()
                                    .unwrap_or_else(
                                        std::sync::PoisonError::into_inner,
                                    )
                                    .errors
                                    .remove(profile.profile_id());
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
                                        resource_name: profile
                                            .profile_id()
                                            .to_owned(),
                                        generation,
                                        active_after_success,
                                        carrier_ready: carrier && l3_authorized,
                                    },
                                ) {
                                    self.record_boot_error(
                                        profile.profile_id().to_owned(),
                                        error,
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            if let Some(link) = readiness.link {
                                self.clear_boot_retries(
                                    ResourceLeaseKey::Link(link),
                                    revision,
                                );
                            }
                            self.record_boot_error(
                                profile.profile_id().to_owned(),
                                error,
                            );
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

        if !explicitly_applied && let Some(selection) = selection {
            match plan_boot_rules(
                &selection.state,
                snapshot,
                &active_rule_profiles,
            ) {
                Ok(plan) => {
                    if plan.resources.is_empty() {
                        self.clear_boot_retries(
                            ResourceLeaseKey::GlobalRules,
                            revision,
                        );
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
                    self.clear_boot_retries(
                        ResourceLeaseKey::GlobalRules,
                        revision,
                    );
                    self.record_boot_error("routing rules".to_owned(), error);
                }
            }
        }

        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut explicitly_applied_links = BTreeSet::new();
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
                    let l3_ready =
                        snapshot.interface_by_id(link).is_some_and(|link| {
                            desired.profile(&status.profile).is_some_and(
                                |profile| {
                                    profile.kind().ok()
                                        != Some(InterfaceKind::Wifi)
                                        || link
                                            .wifi()
                                            .and_then(|wifi| wifi.state)
                                            == Some(zyri::WifiState::Completed)
                                },
                            )
                        });
                    if snapshot.interface_carrier(link).unwrap_or(false)
                        && l3_ready
                        && desired.profile(&status.profile).is_some_and(
                            |profile| profile.up() && profile.auto_connect(),
                        )
                    {
                        explicitly_applied_links.insert(link);
                    }
                }
            }
            boot.attempted.insert((
                ResourceLeaseKey::GlobalRules,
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
                && boot_desired.profile(&status.profile).is_some()
                && desired
                    .profile(&status.profile)
                    .is_some_and(|profile| profile.up())
                && desired
                    .profile(&status.profile)
                    .is_some_and(|profile| profile.auto_connect())
                && status.link.is_none_or(|link| {
                    !snapshot.interface_carrier(link).unwrap_or(false)
                        || (desired.profile(&status.profile).is_some_and(
                            |profile| {
                                profile.iface_type() == InterfaceType::WifiPhy
                            },
                        ) && !snapshot.interface_by_id(link).is_some_and(
                            |link| {
                                link.wifi().and_then(|wifi| wifi.state)
                                    == Some(zyri::WifiState::Completed)
                            },
                        ))
                })
            {
                status.state = BootActivationState::WaitingCarrier;
            } else if key.is_some_and(|key| boot.jobs.contains_key(&key)) {
                status.state = BootActivationState::Active;
            }
            status.job_id = key.and_then(|key| boot.jobs.get(&key).copied());
        }
        boot.statuses = statuses;
        drop(boot);
        if !explicitly_applied_links.is_empty() {
            let mut activation = self
                .activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in explicitly_applied_links {
                activation.mark_attempted(link, revision);
            }
        }
        Ok(())
    }

    fn set_pending_boot_virtuals(&self, selection: &BootNonNicSelection) {
        self.boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending_virtuals = selection.pending_virtuals.clone();
    }

    fn apply_boot_non_nic_state<H>(
        &self,
        hooks: &H,
        revision: u64,
        selection: &BootNonNicSelection,
        mut observed: NetworkState,
    ) -> Result<NetworkState, Error>
    where
        H: TransactionHooks + ?Sized,
    {
        let link_plan =
            plan_boot_virtual_link_phase(&selection.state, &observed)?;
        if !link_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &link_plan)?;
            observed = self.fresh(hooks.deadline())?;
        }

        let controller_plan =
            plan_controller_phase(&selection.state, &observed)?;
        if !controller_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &controller_plan)?;
            observed = self.fresh(hooks.deadline())?;
        }

        let mut resources = Vec::new();
        for profile_id in &selection.virtual_profiles {
            let plan =
                plan_profile_restore(&selection.state, &observed, profile_id)?;
            resources.extend(plan.resources);
        }
        let profile_plan = Plan { resources };
        if !profile_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &profile_plan)?;
            observed = self.fresh(hooks.deadline())?;
        }

        let active_profiles = selection
            .virtual_profiles
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let rules_plan =
            plan_boot_rules(&selection.state, &observed, &active_profiles)?;
        if !rules_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &rules_plan)?;
            observed = self.fresh(hooks.deadline())?;
        }
        Ok(observed)
    }

    fn execute_boot_plan<H>(
        &self,
        hooks: &H,
        revision: u64,
        plan: &Plan,
    ) -> Result<(), Error>
    where
        H: TransactionHooks + ?Sized,
    {
        execute_plan(
            plan,
            &HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            },
            &self.leases,
            hooks,
            || self.commit_activation(revision),
        )
        .map(|_| ())
    }

    fn mark_boot_virtuals_handled(
        &self,
        revision: u64,
        selection: &BootNonNicSelection,
        observed: &NetworkState,
    ) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for profile_id in &selection.virtual_profiles {
            let Some(profile) = selection.state.profile(profile_id) else {
                continue;
            };
            if let Ok(link) = resolve_profile(profile, observed) {
                boot.attempted.insert((
                    ResourceLeaseKey::Link(link.id),
                    revision,
                    0,
                ));
            }
        }
    }

    fn reconcile_pending_boot_virtuals(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        revision: u64,
        selection: &BootNonNicSelection,
        observed: &NetworkState,
    ) -> Result<(), Error> {
        let pending = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending_virtuals
            .clone();
        let ready = selection
            .virtual_profiles
            .iter()
            .filter(|profile_id| {
                let Some(profile) = selection.state.profile(profile_id) else {
                    return false;
                };
                let missing = resolve_profile(profile, observed).is_err();
                let has_dependencies =
                    selection.state.virtual_link(profile_id).is_some_and(
                        |interface| !interface.dependencies().is_empty(),
                    );
                pending.contains_key(*profile_id)
                    || (missing && has_dependencies)
            })
            .cloned()
            .collect::<Vec<_>>();
        if ready.is_empty() {
            return Ok(());
        }
        self.start_boot_virtual_job(manager, revision, selection.clone(), ready)
    }

    fn start_boot_virtual_job(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        revision: u64,
        selection: BootNonNicSelection,
        ready_profiles: Vec<String>,
    ) -> Result<(), Error> {
        let lease = ResourceLeaseKey::VirtualLinks;
        {
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if boot.active.contains(&lease) {
                return Ok(());
            }
            boot.active.insert(lease);
        }
        let service = Arc::clone(self);
        let result = manager.start_job(
            BOOT_JOB_DEADLINE_MS,
            APPLY_JOB_STAGES,
            move |context| {
                let result = service
                    .restore_boot_virtuals(context, revision, &selection);
                service.finish_boot_virtual_job(
                    revision,
                    &ready_profiles,
                    result.as_ref().err().cloned(),
                );
                result
            },
        );
        match result {
            Ok(_) => Ok(()),
            Err(error) => {
                self.boot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active
                    .remove(&lease);
                Err(error)
            }
        }
    }

    fn restore_boot_virtuals(
        &self,
        context: &dyn OperationContext,
        revision: u64,
        selection: &BootNonNicSelection,
    ) -> Result<(), Error> {
        let observed = self.fresh(context.deadline())?;
        let observed = self.apply_boot_non_nic_state(
            &OperationHooks { context },
            revision,
            selection,
            observed,
        )?;
        self.mark_boot_virtuals_handled(revision, selection, &observed);
        Ok(())
    }

    fn finish_boot_virtual_job(
        &self,
        revision: u64,
        ready_profiles: &[String],
        error: Option<Error>,
    ) {
        let current_revision = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision;
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.active.remove(&ResourceLeaseKey::VirtualLinks);
        if current_revision != revision {
            return;
        }
        if let Some(error) = error {
            boot.errors.insert(BOOT_NON_NIC_RESOURCE.to_owned(), error);
            return;
        }
        boot.errors.remove(BOOT_NON_NIC_RESOURCE);
        for profile_id in ready_profiles {
            boot.pending_virtuals.remove(profile_id);
        }
    }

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
        let attempt = (lease, revision, metadata.generation);
        {
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !boot_attempt_allowed(&boot, lease, &attempt, Instant::now()) {
                return Ok(());
            }
            boot.active.insert(lease);
            boot.attempted.insert(attempt);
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
                boot.attempted.remove(&attempt);
                boot.retries.remove(&attempt);
                Err(error)
            }
        }
    }

    fn restore_boot_resource(
        &self,
        context: &dyn OperationContext,
        plan: &Plan,
        revision: u64,
    ) -> Result<(), Error> {
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        execute_plan(plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()))
    }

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
        let attempt = (metadata.lease, revision, metadata.generation);
        if current_revision != revision {
            boot.attempted.remove(&attempt);
            boot.retries.remove(&attempt);
            return;
        }
        let succeeded = error.is_none();
        if let Some(error) = error {
            let attempts = boot
                .retries
                .get(&attempt)
                .map_or(1, |retry| retry.attempts.saturating_add(1));
            boot.retries.insert(
                attempt,
                boot_retry_after(
                    error.retryability(),
                    attempts,
                    Instant::now(),
                ),
            );
            boot.errors.insert(metadata.resource_name.clone(), error);
        } else {
            boot.retries.remove(&attempt);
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

    fn record_boot_error(&self, resource_name: String, error: Error) {
        self.boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .errors
            .insert(resource_name, error);
    }

    /// Clears retry state for one boot resource after it becomes
    /// unactionable for the current configuration revision.
    ///
    /// A retry deadline is only useful while a later observation or timer
    /// can still start real work. When planning fails or a profile is no
    /// longer eligible, keeping the old deadline makes the reconciler wake
    /// at `MIN_RECONCILE_DELAY` forever.
    fn clear_boot_retries(&self, lease: ResourceLeaseKey, revision: u64) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.retries
            .retain(|(attempt_lease, attempt_revision, _), _| {
                *attempt_lease != lease || *attempt_revision != revision
            });
        boot.attempted
            .retain(|(attempt_lease, attempt_revision, _)| {
                *attempt_lease != lease || *attempt_revision != revision
            });
    }

    fn reconcile_auto_connect(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return Ok(());
        };
        let (explicitly_applied, active_boot) = {
            let boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                boot.explicitly_applied_revision == Some(revision),
                boot.active.clone(),
            )
        };
        if explicitly_applied {
            return Ok(());
        }
        let mut activation = self
            .activation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

    fn start_activation(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        desired: NetworkState,
        revision: u64,
        link: LinkId,
    ) -> Result<JobDetails, Error> {
        let service = Arc::clone(self);
        manager.start_job(30_000, APPLY_JOB_STAGES, move |context| {
            service.activate_carrier(context, &desired, revision, link)
        })
    }

    fn activate_carrier(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        revision: u64,
        link: LinkId,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        let plan =
            plan_carrier_activation(desired, Some(desired), &observed, link)
                .map_err(|error| with_operation(error, context.id()))?;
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
        let hooks = OperationHooks { context };
        execute_plan(&plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()))
    }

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

    /// Returns the current DHCPv4 session state.
    pub(crate) fn dhcp_status(&self) -> zyri_ipc::Dhcp4Status {
        self.dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status()
    }

    pub(crate) fn load_dhcp4_leases(&self) -> Result<(), Error> {
        let loaded = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded;
        if loaded {
            return Ok(());
        }
        if let Some(error) = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .load_error
            .clone()
        {
            return Err(error);
        }
        let leases = match self.persistence.load_dhcp4_leases() {
            Ok(leases) => leases,
            Err(error) => {
                let mut runtime = self
                    .dhcp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::FailClosed
                {
                    runtime.load_error = Some(error.clone());
                } else {
                    runtime.loaded = true;
                    runtime.persisted.clear();
                }
                return Err(error);
            }
        };
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime.loaded {
            runtime.persisted = leases
                .into_iter()
                .map(|lease| (lease.profile.clone(), lease))
                .collect();
            runtime.loaded = true;
        }
        Ok(())
    }

    /// Returns the current IPv6 autoconfiguration state.
    pub(crate) fn ipv6_status(&self) -> Ipv6Status {
        self.ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status()
    }

    /// Returns provider-neutral resolver facts from every dynamic source.
    pub(crate) fn resolver_facts(&self) -> ResolverFacts {
        let now = unix_time_ms();
        let observed = self.cached_observation_with_wifi();
        let (_, desired) = match observed.as_ref() {
            Some(observed) => self.reconciler_desired(observed),
            None => self.show(),
        };
        let dhcp4 = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status()
            .sessions
            .into_iter()
            .filter_map(|session| session.lease)
            .filter(|lease| {
                desired.as_ref().is_none_or(|desired| {
                    desired
                        .profile(&lease.profile)
                        .is_some_and(|profile| profile.dhcp4().is_some())
                })
            })
            .collect::<Vec<_>>();
        let ipv6 = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dhcp6 = ipv6
            .dhcp6_leases()
            .into_iter()
            .filter(|lease| {
                desired.as_ref().is_none_or(|desired| {
                    desired.profile(&lease.profile).is_some_and(|profile| {
                        profile.ipv6_config().as_ref().is_some_and(|config| {
                            config.dhcp6 != Dhcp6Mode::Off
                        })
                    })
                })
            })
            .collect::<Vec<_>>();
        let ra = ipv6
            .ra_facts()
            .into_iter()
            .filter(|facts| {
                desired.as_ref().is_none_or(|desired| {
                    desired.profile(&facts.profile).is_some_and(|profile| {
                        profile
                            .ipv6_config()
                            .as_ref()
                            .is_some_and(|config| config.ra)
                    })
                })
            })
            .collect::<Vec<_>>();
        ResolverFacts::aggregate(&dhcp4, &dhcp6, &ra, now)
    }

    pub(crate) fn load_dhcp6_leases(&self) -> Result<(), Error> {
        let loaded = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded;
        if loaded {
            return Ok(());
        }
        if let Some(error) = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .load_error
            .clone()
        {
            return Err(error);
        }
        let leases = match self.persistence.load_dhcp6_leases() {
            Ok(leases) => leases,
            Err(error) => {
                let mut runtime = self
                    .ipv6
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::FailClosed
                {
                    runtime.load_error = Some(error.clone());
                } else {
                    runtime.loaded = true;
                    runtime.persisted.clear();
                }
                return Err(error);
            }
        };
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime.loaded {
            runtime.persisted = leases
                .into_iter()
                .map(|lease| (lease.profile.clone(), lease))
                .collect();
            runtime.loaded = true;
        }
        Ok(())
    }

    /// Records that the DHCPv4 endpoint started a session.
    pub(crate) fn note_dhcp4_session_started(
        &self,
        profile: &str,
        link: LinkId,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            if session.identity.link != link {
                session.identity.link = link;
            }
            session.state = Dhcp4SessionState::Discovering;
            session.error = None;
        }
    }

    /// Records one DHCPv4 endpoint failure for status reporting.
    pub(crate) fn note_dhcp4_failure(
        &self,
        profile: &str,
        error: Error,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp4SessionState::Failed;
            session.error = Some(error);
            session.attempts = session.attempts.saturating_add(1);
        }
    }

    /// Records that a DHCPv4 endpoint session stopped.
    pub(crate) fn note_dhcp4_session_stopped(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp4SessionState::Stopped;
        }
    }

    /// Replaces the DHCPv6 endpoint session set with the current intent.
    pub(crate) fn sync_dhcp6_sessions(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        self.load_dhcp6_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            to_switch.sync_dhcp6(
                crate::switch::Endpoint::Dhcp6,
                revision,
                crate::switch::EventClass::Notification,
                TaskId::new(),
                Vec::new(),
            );
            return Ok(());
        };
        let mut specs = Vec::new();
        {
            let mut runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for profile in desired.profiles() {
                let Some(config) = profile.ipv6_config() else {
                    continue;
                };
                if config.dhcp6 != Dhcp6Mode::Stateful {
                    continue;
                }
                let Ok(link) = resolve_profile(profile, snapshot) else {
                    continue;
                };
                let Ok(identity) =
                    dhcp6_session_identity(profile, link.interface)
                else {
                    continue;
                };
                let selection = runtime.select_dhcp6(identity.clone());
                let previous = runtime
                    .dhcp6_sessions
                    .get(profile.profile_id())
                    .and_then(|session| session.lease.clone())
                    .or_else(|| {
                        runtime.persisted.get(profile.profile_id()).cloned()
                    })
                    .filter(|lease| {
                        lease.profile == identity.profile
                            && lease.network_key == identity.network_key
                            && lease.profile_generation
                                == identity.profile_generation
                    });
                let iaid = previous.as_ref().map_or_else(
                    || {
                        dhcp6_iaid(
                            profile.profile_id(),
                            &identity.network_key,
                            0,
                        )
                    },
                    |lease| lease.iaid,
                );
                specs.push(crate::switch::Dhcp6SessionSpec {
                    profile: profile.profile_id().to_owned(),
                    link: link.interface.clone(),
                    network_key: identity.network_key,
                    profile_generation: identity.profile_generation,
                    generation: selection.generation,
                    iaid,
                    request_prefix_delegation: config
                        .request_prefix_delegation,
                    previous_lease: previous,
                });
            }
        }
        to_switch.sync_dhcp6(
            crate::switch::Endpoint::Dhcp6,
            revision,
            crate::switch::EventClass::Notification,
            TaskId::new(),
            specs,
        );
        Ok(())
    }

    /// Applies one lease reported by the DHCPv6 endpoint.
    pub(crate) fn apply_dhcp6_lease(
        self: &Arc<Self>,
        lease: DhcpLease6,
        previous: Option<DhcpLease6>,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let identity = Ipv6SessionIdentity {
            profile: lease.profile.clone(),
            link: lease.link,
            network_key: lease.network_key.clone(),
            profile_generation: lease.profile_generation,
        };
        let previous_kernel = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dhcp6_sessions
            .get(&identity.profile)
            .and_then(|session| session.kernel.clone());
        let request = Ipv6JobRequest {
            token: 0,
            identity,
            generation,
            kind: Ipv6JobKind::Dhcp6Restore,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp6-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            facts: None,
            previous_kernel,
            previous_lease: previous,
            cleanup_lease: None,
            restore_lease: Some(lease),
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp6_job(context, &request)
    }

    /// Withdraws one expired DHCPv6 lease reported by the endpoint.
    pub(crate) fn withdraw_dhcp6_lease(
        self: &Arc<Self>,
        lease: DhcpLease6,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let identity = Ipv6SessionIdentity {
            profile: lease.profile.clone(),
            link: lease.link,
            network_key: lease.network_key.clone(),
            profile_generation: lease.profile_generation,
        };
        let previous_kernel = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dhcp6_sessions
            .get(&identity.profile)
            .and_then(|session| session.kernel.clone());
        let request = Ipv6JobRequest {
            token: 0,
            identity,
            generation,
            kind: Ipv6JobKind::Dhcp6Expire,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp6-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            facts: None,
            previous_kernel,
            previous_lease: None,
            cleanup_lease: Some(lease),
            restore_lease: None,
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp6_job(context, &request)
    }

    /// Records that the DHCPv6 endpoint started a session.
    pub(crate) fn note_dhcp6_session_started(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Soliciting;
            session.error = None;
        }
    }

    /// Records one DHCPv6 endpoint failure for status reporting.
    pub(crate) fn note_dhcp6_failure(
        &self,
        profile: &str,
        error: Error,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Failed;
            session.error = Some(error);
            session.attempts = session.attempts.saturating_add(1);
        }
    }

    /// Records that a DHCPv6 endpoint session stopped.
    pub(crate) fn note_dhcp6_session_stopped(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Released;
        }
    }

    /// Replaces the DHCPv4 endpoint session set with the current intent.
    pub(crate) fn sync_dhcp4_sessions(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        self.load_dhcp4_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            to_switch.sync_dhcp4(
                crate::switch::Endpoint::Dhcp4,
                revision,
                crate::switch::EventClass::Notification,
                TaskId::new(),
                Vec::new(),
            );
            return Ok(());
        };
        let mut specs = Vec::new();
        {
            let mut runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for profile in desired.profiles() {
                let Some(config) = profile.dhcp4() else {
                    continue;
                };
                let Ok(link) = resolve_profile(profile, snapshot) else {
                    continue;
                };
                let Ok(identity) =
                    dhcp4_session_identity(profile, link.interface)
                else {
                    continue;
                };
                let selection = runtime.select(identity.clone());
                let previous = runtime
                    .sessions
                    .get(profile.profile_id())
                    .and_then(|session| session.lease.clone())
                    .or_else(|| {
                        runtime.persisted.get(profile.profile_id()).cloned()
                    })
                    .filter(|lease| {
                        lease.profile == identity.profile
                            && lease.network_key == identity.network_key
                            && lease.profile_generation
                                == identity.profile_generation
                    });
                specs.push(crate::switch::Dhcp4SessionSpec {
                    profile: profile.profile_id().to_owned(),
                    link: link.interface.clone(),
                    config: config.clone(),
                    network_key: identity.network_key,
                    profile_generation: identity.profile_generation,
                    generation: selection.generation,
                    previous_lease: previous,
                });
            }
        }
        to_switch.sync_dhcp4(
            crate::switch::Endpoint::Dhcp4,
            revision,
            crate::switch::EventClass::Notification,
            TaskId::new(),
            specs,
        );
        Ok(())
    }

    /// Applies one lease reported by the DHCPv4 endpoint.
    pub(crate) fn apply_dhcp4_lease(
        self: &Arc<Self>,
        lease: DhcpLease4,
        previous: Option<DhcpLease4>,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let request = Dhcp4JobRequest {
            identity: Dhcp4SessionIdentity {
                profile: lease.profile.clone(),
                link: lease.link,
                network_key: lease.network_key.clone(),
                profile_generation: lease.profile_generation,
            },
            generation,
            kind: Dhcp4JobKind::Restore,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            previous: None,
            cleanup: previous,
            restore: Some(lease),
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp4_job(context, &request)
    }

    /// Withdraws one expired DHCPv4 lease reported by the endpoint.
    pub(crate) fn withdraw_dhcp4_lease(
        self: &Arc<Self>,
        lease: DhcpLease4,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let request = Dhcp4JobRequest {
            identity: Dhcp4SessionIdentity {
                profile: lease.profile.clone(),
                link: lease.link,
                network_key: lease.network_key.clone(),
                profile_generation: lease.profile_generation,
            },
            generation,
            kind: Dhcp4JobKind::Expire,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            previous: None,
            cleanup: Some(lease),
            restore: None,
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp4_job(context, &request)
    }

    fn reconcile_dhcp(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
        fence_links: &BTreeSet<LinkId>,
    ) -> Result<(), Error> {
        self.load_dhcp4_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let now = unix_time_ms();
        let profiles = desired
            .as_ref()
            .map(|desired| {
                desired
                    .profiles()
                    .filter(|profile| profile.dhcp4().is_some())
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let enabled = profiles
            .iter()
            .map(|profile| profile.profile_id().to_owned())
            .collect::<BTreeSet<_>>();
        let mut actions = Vec::new();
        let mut cancel_jobs = Vec::new();
        let mut persist_cleanup = false;

        {
            let mut runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if runtime.shutting_down {
                return Ok(());
            }

            for fence in runtime.fence_link(fence_links) {
                if let Some(job_id) = fence.active_job_id {
                    cancel_jobs.push(job_id);
                }
                if fence.active_job {
                    continue;
                }
                let Some(lease) = fence.lease else {
                    continue;
                };
                log::info!(
                    target: "zyrid",
                    "link {} went down; withdrawing DHCPv4 lease for \
                     profile {:?}",
                    fence.identity.link,
                    fence.identity.profile
                );
                let link = snapshot
                    .interface_by_id(fence.identity.link)
                    .cloned()
                    .unwrap_or_else(|| {
                        link_placeholder_for(
                            fence.identity.link,
                            &fence.identity.network_key,
                        )
                    });
                let token = runtime.begin_job(&fence.identity.profile);
                actions.push(Dhcp4Action {
                    token,
                    request: Dhcp4JobRequest {
                        identity: fence.identity,
                        generation: fence.generation,
                        kind: Dhcp4JobKind::Cleanup,
                        link,
                        previous: None,
                        cleanup: Some(lease),
                        restore: None,
                    },
                });
            }

            for profile in &profiles {
                if let Some(session) =
                    runtime.sessions.get(profile.profile_id()).cloned()
                    && session.state == Dhcp4SessionState::Releasing
                    && runtime
                        .active_for_profile(profile.profile_id())
                        .is_none()
                    && let Some(lease) = session
                        .lease
                        .clone()
                        .or_else(|| session.obsolete_lease.clone())
                {
                    // A fenced session whose previous job was cancelled
                    // reaches this path once the job has finished. The
                    // lease must be withdrawn before a new acquisition.
                    let link = snapshot
                        .interface_by_id(session.identity.link)
                        .cloned()
                        .unwrap_or_else(|| {
                            link_placeholder_for(
                                session.identity.link,
                                &session.identity.network_key,
                            )
                        });
                    let token = runtime.begin_job(profile.profile_id());
                    actions.push(Dhcp4Action {
                        token,
                        request: Dhcp4JobRequest {
                            identity: session.identity,
                            generation: session.generation,
                            kind: Dhcp4JobKind::Cleanup,
                            link,
                            previous: None,
                            cleanup: Some(lease),
                            restore: None,
                        },
                    });
                    continue;
                }
                let link = match resolve_profile(profile, snapshot) {
                    Ok(link) => link,
                    Err(error) => {
                        if error.code() == ErrorCode::DependencyUnavailable
                            && let Some(job_id) = runtime
                                .active_for_profile(profile.profile_id())
                                .and_then(|active| active.job_id)
                        {
                            cancel_jobs.push(job_id);
                        }
                        if let Some(session) =
                            runtime.sessions.get_mut(profile.profile_id())
                        {
                            session.error = Some(error);
                            if session.lease.is_none() {
                                session.state = Dhcp4SessionState::RetryWait;
                            }
                        }
                        continue;
                    }
                };
                let identity =
                    match dhcp4_session_identity(profile, link.interface) {
                        Ok(identity) => identity,
                        Err(error) => {
                            let session = runtime
                                .sessions
                                .get(profile.profile_id())
                                .cloned();
                            if let Some(session) =
                                runtime.sessions.get_mut(profile.profile_id())
                            {
                                session.error = Some(error);
                                if session.lease.is_none() {
                                    session.state =
                                        Dhcp4SessionState::RetryWait;
                                }
                            }
                            if let Some(session) = session {
                                let lease = session
                                    .lease
                                    .clone()
                                    .or_else(|| session.obsolete_lease.clone());
                                if session.state != Dhcp4SessionState::Releasing
                                {
                                    runtime.invalidate_profile(
                                        profile.profile_id(),
                                    );
                                }
                                if let Some(lease) = lease {
                                    if runtime
                                        .active_for_profile(
                                            profile.profile_id(),
                                        )
                                        .is_none()
                                    {
                                        let session = runtime
                                            .sessions
                                            .get(profile.profile_id())
                                            .expect(
                                                "DHCP cleanup session exists",
                                            )
                                            .clone();
                                        let token = runtime
                                            .begin_job(profile.profile_id());
                                        actions.push(Dhcp4Action {
                                            token,
                                            request: Dhcp4JobRequest {
                                                identity: session.identity,
                                                generation: session.generation,
                                                kind: Dhcp4JobKind::Cleanup,
                                                link: link.interface.clone(),
                                                previous: None,
                                                cleanup: Some(lease),
                                                restore: None,
                                            },
                                        });
                                    }
                                } else if let Some(session) = runtime
                                    .sessions
                                    .get_mut(profile.profile_id())
                                {
                                    session.state =
                                        Dhcp4SessionState::RetryWait;
                                }
                            }
                            continue;
                        }
                    };
                if !link.carrier {
                    if let Some(session) =
                        runtime.sessions.get_mut(profile.profile_id())
                        && session.lease.is_none()
                    {
                        session.state = Dhcp4SessionState::RetryWait;
                    }
                    runtime.select(identity);
                    continue;
                }

                let selection = runtime.select(identity.clone());
                if runtime.active_for_profile(profile.profile_id()).is_some() {
                    continue;
                }
                let saved = restored_saved_dhcp4_lease(
                    &runtime, &identity, link.id, now,
                );
                let expired_saved = expired_saved_dhcp4_lease(
                    &runtime, &identity, link.id, now,
                );

                let action = {
                    let session = runtime
                        .sessions
                        .get_mut(profile.profile_id())
                        .expect("selected DHCPv4 session exists");
                    let inherited = session.lease.clone();
                    let cleanup_inherited = inherited
                        .clone()
                        .or_else(|| session.obsolete_lease.clone());
                    let terminal_failure = session.state
                        == Dhcp4SessionState::Failed
                        && session.next_retry_at_unix_ms.is_none()
                        && cleanup_inherited
                            .as_ref()
                            .is_none_or(|lease| !lease.is_expired_at(now));
                    if selection.changed {
                        if let Some(lease) = expired_saved {
                            session.state = Dhcp4SessionState::Releasing;
                            Some((
                                Dhcp4JobKind::Cleanup,
                                None,
                                Some(lease),
                                None,
                            ))
                        } else if let Some(lease) = cleanup_inherited
                            .as_ref()
                            .filter(|lease| lease.link != identity.link)
                            .cloned()
                        {
                            session.state = Dhcp4SessionState::Releasing;
                            Some((
                                Dhcp4JobKind::Cleanup,
                                None,
                                Some(lease),
                                None,
                            ))
                        } else if saved.is_some() && inherited.is_none() {
                            session.state = Dhcp4SessionState::Restoring;
                            session.restore_attempted = true;
                            Some((
                                Dhcp4JobKind::Restore,
                                None,
                                cleanup_inherited,
                                saved,
                            ))
                        } else {
                            session.state = Dhcp4SessionState::Discovering;
                            Some((
                                Dhcp4JobKind::Acquire,
                                None,
                                cleanup_inherited,
                                None,
                            ))
                        }
                    } else if terminal_failure {
                        None
                    } else if let Some(lease) = inherited {
                        if lease.is_expired_at(now) {
                            session.state = Dhcp4SessionState::Expiring;
                            Some((
                                Dhcp4JobKind::Expire,
                                None,
                                Some(lease),
                                None,
                            ))
                        } else if session
                            .next_retry_at_unix_ms
                            .is_some_and(|retry| now < retry)
                        {
                            None
                        } else if dhcp4_lease_needs_replan(
                            profile, &lease, snapshot,
                        ) {
                            session.state = Dhcp4SessionState::Renewing;
                            Some((
                                Dhcp4JobKind::Replan,
                                Some(lease.clone()),
                                Some(lease),
                                None,
                            ))
                        } else if now >= lease.rebind_at_unix_ms {
                            session.state = Dhcp4SessionState::Rebinding;
                            Some((
                                Dhcp4JobKind::Rebind,
                                Some(lease.clone()),
                                Some(lease),
                                None,
                            ))
                        } else if now >= lease.renew_at_unix_ms {
                            session.state = Dhcp4SessionState::Renewing;
                            Some((
                                Dhcp4JobKind::Renew,
                                Some(lease.clone()),
                                Some(lease),
                                None,
                            ))
                        } else {
                            None
                        }
                    } else if session.restore_attempted {
                        if session
                            .next_retry_at_unix_ms
                            .is_some_and(|retry| now < retry)
                        {
                            None
                        } else {
                            session.state = Dhcp4SessionState::Discovering;
                            Some((
                                Dhcp4JobKind::Acquire,
                                None,
                                session.obsolete_lease.clone(),
                                None,
                            ))
                        }
                    } else if let Some(saved) = saved {
                        session.state = Dhcp4SessionState::Restoring;
                        session.restore_attempted = true;
                        Some((
                            Dhcp4JobKind::Restore,
                            None,
                            session.obsolete_lease.clone(),
                            Some(saved),
                        ))
                    } else if session
                        .next_retry_at_unix_ms
                        .is_none_or(|retry| now >= retry)
                    {
                        session.state = Dhcp4SessionState::Discovering;
                        Some((
                            Dhcp4JobKind::Acquire,
                            None,
                            session.obsolete_lease.clone(),
                            None,
                        ))
                    } else {
                        None
                    }
                };
                if let Some((kind, previous, cleanup, restore)) = action {
                    let token = runtime.begin_job(profile.profile_id());
                    actions.push(Dhcp4Action {
                        token,
                        request: Dhcp4JobRequest {
                            identity: identity.clone(),
                            generation: selection.generation,
                            kind,
                            link: link.interface.clone(),
                            previous,
                            cleanup,
                            restore,
                        },
                    });
                }
            }

            let retired = runtime
                .sessions
                .keys()
                .filter(|profile| !enabled.contains(*profile))
                .cloned()
                .collect::<Vec<_>>();
            for profile in retired {
                if runtime.active_for_profile(&profile).is_some() {
                    continue;
                }
                let Some(session) = runtime.sessions.get(&profile).cloned()
                else {
                    continue;
                };
                if let Some(lease) = session
                    .lease
                    .clone()
                    .or_else(|| session.obsolete_lease.clone())
                {
                    let identity = session.identity.clone();
                    let link = snapshot
                        .interface_by_id(session.identity.link)
                        .cloned()
                        .unwrap_or_else(|| session_link_placeholder(&session));
                    let release = dhcp4_network_key(&link)
                        .is_ok_and(|key| key == session.identity.network_key);
                    let token = runtime.begin_job(&profile);
                    actions.push(Dhcp4Action {
                        token,
                        request: Dhcp4JobRequest {
                            identity,
                            generation: session.generation,
                            kind: if release {
                                Dhcp4JobKind::Release
                            } else {
                                Dhcp4JobKind::Cleanup
                            },
                            link,
                            previous: None,
                            cleanup: Some(lease),
                            restore: None,
                        },
                    });
                } else {
                    runtime.retire_profile(&profile);
                    persist_cleanup = true;
                }
            }

            let orphaned = runtime
                .persisted
                .keys()
                .filter(|profile| {
                    !enabled.contains(*profile)
                        && !runtime.sessions.contains_key(*profile)
                })
                .cloned()
                .collect::<Vec<_>>();
            for profile in orphaned {
                let Some(lease) = runtime.persisted.get(&profile).cloned()
                else {
                    continue;
                };
                let current_link = snapshot.interfaces.iter().find(|link| {
                    dhcp4_network_key(link)
                        .is_ok_and(|key| key == lease.network_key)
                });
                let link = current_link
                    .cloned()
                    .unwrap_or_else(|| link_placeholder(&lease));
                let identity = Dhcp4SessionIdentity {
                    profile: profile.clone(),
                    link: link.link_id(),
                    network_key: lease.network_key.clone(),
                    profile_generation: lease.profile_generation,
                };
                let generation = runtime.select(identity.clone()).generation;
                if let Some(session) = runtime.sessions.get_mut(&profile) {
                    session.obsolete_lease = Some(lease.clone());
                    session.state = Dhcp4SessionState::Releasing;
                }
                let token = runtime.begin_job(&profile);
                actions.push(Dhcp4Action {
                    token,
                    request: Dhcp4JobRequest {
                        identity,
                        generation,
                        kind: if current_link.is_some() {
                            Dhcp4JobKind::Release
                        } else {
                            Dhcp4JobKind::Cleanup
                        },
                        link,
                        previous: None,
                        cleanup: Some(lease),
                        restore: None,
                    },
                });
            }
        }

        for job_id in cancel_jobs {
            let _ = manager.cancel(job_id);
        }
        for action in actions {
            if let Err(error) = self.start_dhcp4_job(manager, action.clone()) {
                self.finish_dhcp4_job(
                    action.token,
                    &action.request,
                    Some(error),
                );
            }
        }
        if persist_cleanup {
            let leases = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .persisted
                .values()
                .cloned()
                .collect::<Vec<_>>();
            self.persistence.commit_dhcp4_leases(&leases)?;
        }
        Ok(())
    }

    fn find_dad_failed(
        &self,
        context: &dyn OperationContext,
        link: LinkId,
        addresses: &[zyri::AddressId],
    ) -> Option<zyri::AddressId> {
        let deadline = context
            .deadline()
            .min(Instant::now() + Duration::from_secs(2));
        let observed = self.fresh(deadline).ok()?;
        addresses.iter().find_map(|id| {
            observed
                .interface_has_address(link, id.address, id.prefix_len)
                .then(|| id.clone())
        })
    }

    fn reconcile_ipv6(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        self.load_dhcp6_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let profiles = desired
            .as_ref()
            .map(|desired| desired.profiles().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let now = unix_time_ms();
        let mut actions = Vec::new();
        let mut cancel_jobs = Vec::new();
        let mut persist_cleanup = false;
        let mut enabled_ra = BTreeSet::new();
        let mut enabled_dhcp6 = BTreeSet::new();

        {
            let mut runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if runtime.shutting_down {
                return Ok(());
            }
            for profile in &profiles {
                let ipv6_config = profile.ipv6_config();
                let Some(config) = ipv6_config.as_ref() else {
                    continue;
                };
                if config.ra {
                    enabled_ra.insert(profile.profile_id().to_owned());
                }
                if config.dhcp6 != Dhcp6Mode::Off {
                    enabled_dhcp6.insert(profile.profile_id().to_owned());
                }
                let link = match resolve_profile(profile, snapshot) {
                    Ok(link) => link,
                    Err(error) => {
                        if error.code() == ErrorCode::DependencyUnavailable
                            && let Some(job_id) = runtime
                                .active_for_profile(profile.profile_id())
                                .and_then(|active| active.job_id)
                        {
                            cancel_jobs.push(job_id);
                        }
                        if config.ra
                            && let Some(session) = runtime
                                .ra_sessions
                                .get_mut(profile.profile_id())
                        {
                            session.error = Some(error.clone());
                            if session.facts.is_none() {
                                session.state = RaSessionState::RetryWait;
                            }
                        }
                        if config.dhcp6 != Dhcp6Mode::Off
                            && let Some(session) = runtime
                                .dhcp6_sessions
                                .get_mut(profile.profile_id())
                        {
                            session.error = Some(error.clone());
                            if session.lease.is_none() {
                                session.state = Dhcp6SessionState::RetryWait;
                            }
                        }
                        continue;
                    }
                };
                if config.ra && !KERNEL_HANDLES_RA {
                    reconcile_ra_session(
                        &mut runtime,
                        profile,
                        link.interface,
                        now,
                        &mut actions,
                    );
                }
                if config.dhcp6 != Dhcp6Mode::Off {
                    reconcile_dhcp6_session(
                        &mut runtime,
                        profile,
                        link.interface,
                        now,
                        &mut actions,
                    );
                }
            }

            let retired_ra = runtime
                .ra_sessions
                .keys()
                .filter(|profile| !enabled_ra.contains(*profile))
                .cloned()
                .collect::<Vec<_>>();
            for profile in retired_ra {
                if runtime.active_for_profile(&profile).is_some() {
                    continue;
                }
                let Some(session) = runtime.ra_sessions.get(&profile).cloned()
                else {
                    continue;
                };
                let previous = session
                    .kernel
                    .clone()
                    .or_else(|| session.obsolete_kernel.clone());
                let Some(previous) = previous else {
                    runtime.retire_ra_profile(&profile);
                    continue;
                };
                let link = snapshot
                    .interface_by_id(previous.link)
                    .cloned()
                    .unwrap_or_else(|| {
                        link_placeholder_for(
                            previous.link,
                            &session.identity.network_key,
                        )
                    });
                let token = runtime.begin_job(&profile);
                actions.push(Ipv6JobRequest {
                    token,
                    identity: session.identity.clone(),
                    generation: session.generation,
                    kind: Ipv6JobKind::RaCleanup,
                    link,
                    facts: None,
                    previous_kernel: Some(previous),
                    previous_lease: None,
                    cleanup_lease: None,
                    restore_lease: None,
                });
            }

            let retired_dhcp6 = runtime
                .dhcp6_sessions
                .keys()
                .filter(|profile| !enabled_dhcp6.contains(*profile))
                .cloned()
                .collect::<Vec<_>>();
            for profile in retired_dhcp6 {
                if runtime.active_for_profile(&profile).is_some() {
                    continue;
                }
                let Some(session) =
                    runtime.dhcp6_sessions.get(&profile).cloned()
                else {
                    continue;
                };
                let lease = session
                    .lease
                    .clone()
                    .or_else(|| session.obsolete_lease.clone());
                let previous_kernel = session
                    .kernel
                    .clone()
                    .or_else(|| session.obsolete_kernel.clone());
                if lease.is_none() && previous_kernel.is_none() {
                    runtime.retire_dhcp6_profile(&profile);
                    persist_cleanup = true;
                    continue;
                }
                let link = snapshot
                    .interface_by_id(session.identity.link)
                    .cloned()
                    .unwrap_or_else(|| session_link_placeholder6(&session));
                let release = dhcp4_network_key(&link)
                    .is_ok_and(|key| key == session.identity.network_key);
                let token = runtime.begin_job(&profile);
                actions.push(Ipv6JobRequest {
                    token,
                    identity: session.identity.clone(),
                    generation: session.generation,
                    kind: if release && lease.is_some() {
                        Ipv6JobKind::Dhcp6Release
                    } else {
                        Ipv6JobKind::Dhcp6Cleanup
                    },
                    link,
                    facts: None,
                    previous_kernel,
                    previous_lease: None,
                    cleanup_lease: lease,
                    restore_lease: None,
                });
            }

            let orphaned = runtime
                .persisted
                .keys()
                .filter(|profile| {
                    !enabled_dhcp6.contains(*profile)
                        && !runtime.dhcp6_sessions.contains_key(*profile)
                })
                .cloned()
                .collect::<Vec<_>>();
            for profile in orphaned {
                let Some(lease) = runtime.persisted.get(&profile).cloned()
                else {
                    continue;
                };
                let current_link = snapshot.interfaces.iter().find(|link| {
                    dhcp4_network_key(link)
                        .is_ok_and(|key| key == lease.network_key)
                });
                let link = current_link
                    .cloned()
                    .unwrap_or_else(|| link_placeholder6(&lease));
                let identity = Ipv6SessionIdentity {
                    profile: profile.clone(),
                    link: link.link_id(),
                    network_key: lease.network_key.clone(),
                    profile_generation: lease.profile_generation,
                };
                let generation =
                    runtime.select_dhcp6(identity.clone()).generation;
                if let Some(session) = runtime.dhcp6_sessions.get_mut(&profile)
                {
                    session.obsolete_lease = Some(lease.clone());
                    session.state = Dhcp6SessionState::Releasing;
                }
                let token = runtime.begin_job(&profile);
                actions.push(Ipv6JobRequest {
                    token,
                    identity,
                    generation,
                    kind: if current_link.is_some() {
                        Ipv6JobKind::Dhcp6Release
                    } else {
                        Ipv6JobKind::Dhcp6Cleanup
                    },
                    link,
                    facts: None,
                    previous_kernel: None,
                    previous_lease: None,
                    cleanup_lease: Some(lease),
                    restore_lease: None,
                });
            }
        }

        for job_id in cancel_jobs {
            let _ = manager.cancel(job_id);
        }
        for action in actions {
            if let Err(error) = self.start_ipv6_job(manager, action.clone()) {
                self.finish_ipv6_job(action.token, &action, Some(error));
            }
        }
        if persist_cleanup {
            let leases = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .persisted
                .values()
                .cloned()
                .collect::<Vec<_>>();
            self.persistence.commit_dhcp6_leases(&leases)?;
        }
        Ok(())
    }

    fn start_ipv6_job(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        request: Ipv6JobRequest,
    ) -> Result<(), Error> {
        let service = Arc::clone(self);
        let token = request.token;
        let finish_request = request.clone();
        let deadline = if request.kind.is_ra() {
            IPV6_RA_JOB_DEADLINE_MS
        } else {
            DHCP6_JOB_DEADLINE_MS
        };
        let stages = if request.kind.is_ra() {
            IPV6_RA_JOB_STAGES
        } else {
            DHCP6_JOB_STAGES
        };
        let job = manager.start_job(deadline, stages, move |context| {
            let result = service.run_ipv6_job(context, &request);
            service.finish_ipv6_job(
                token,
                &finish_request,
                result.as_ref().err().cloned(),
            );
            result
        })?;
        self.ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attach_job_id(token, job.id);
        Ok(())
    }

    fn run_ipv6_job(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Ipv6JobRequest,
    ) -> Result<(), Error> {
        match request.kind {
            Ipv6JobKind::RaSolicit
            | Ipv6JobKind::RaApply
            | Ipv6JobKind::RaCleanup => self.run_ra_job(context, request),
            _ => self.run_dhcp6_job(context, request),
        }
    }

    fn run_ra_job(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Ipv6JobRequest,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.ipv6_request_is_current(request)
            || (!request.kind.is_ra()
                || !self.ipv6_request_matches_current(request, &observed))
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "router-discovery session {} generation {} was retired",
                    request.identity.profile, request.generation
                ),
                Retryability::Never,
            ));
        }
        if request.kind == Ipv6JobKind::RaCleanup {
            let (_, desired) = self.reconciler_desired(&observed);
            let profile = desired
                .as_ref()
                .and_then(|desired| desired.profile(&request.identity.profile))
                .cloned()
                .unwrap_or_else(|| cleanup_profile(&request.identity.profile));
            let previous = request.previous_kernel.as_ref();
            let plan =
                plan_ipv6_kernel_state(&profile, previous, None, &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let adapter = HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            };
            let hooks = OperationHooks { context };
            return execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                self.commit_ra_state(request, None, None, None)
            })
            .map(|_| ())
            .map_err(|error| with_operation(error, context.id()));
        }
        let (_, desired) = self.reconciler_desired(&observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Cancelled,
                    "router-discovery profile was removed",
                    Retryability::Never,
                )
            })?;
        let live_link = observed
            .interface_by_id(request.identity.link)
            .cloned()
            .or_else(|| {
                (request.kind == Ipv6JobKind::RaCleanup)
                    .then(|| request.link.clone())
            })
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    "router-discovery link disappeared",
                    Retryability::AfterDelay,
                )
            })?;
        let previous_facts = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ra_sessions
            .get(&request.identity.profile)
            .and_then(|session| session.facts.clone());
        let dad_retry = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ra_sessions
            .get(&request.identity.profile)
            .map_or(0, |session| session.dad_retry);
        let mut merged = if request.kind == Ipv6JobKind::RaApply {
            request.facts.clone()
        } else {
            previous_facts
        }
        .unwrap_or_else(|| {
            RouterAdvertisementFacts::empty(
                &request.identity.profile,
                request.identity.link,
                &request.identity.network_key,
                request.identity.profile_generation,
                unix_time_ms(),
            )
        });
        let mut received_advertisement = request.kind == Ipv6JobKind::RaApply;
        if request.kind == Ipv6JobKind::RaSolicit {
            let source = link_local_address(&observed, live_link.link_id())
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::DependencyUnavailable,
                        "link has no usable IPv6 link-local address",
                        Retryability::AfterDelay,
                    )
                })?;
            context.stage("solicit")?;
            let advertisements = zyri_netconf::RaClient::new()
                .solicit(
                    zyri_netconf::RaSolicitRequest {
                        profile: profile.profile_id(),
                        link: &live_link,
                        network_key: &request.identity.network_key,
                        profile_generation: request.identity.profile_generation,
                        source: Some(source),
                    },
                    context.deadline(),
                    || context.is_cancelled(),
                )
                .map_err(|error| with_operation(error, context.id()))?;
            let now = unix_time_ms();
            let mut changed = false;
            for advertisement in advertisements {
                received_advertisement = true;
                changed |= merged
                    .merge(advertisement, now)
                    .map_err(|error| with_operation(error, context.id()))?;
            }
            changed |= merged.prune(now);
            if !changed
                && merged.routers.is_empty()
                && merged.prefixes.is_empty()
            {
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "no router advertisements were received",
                    Retryability::AfterDelay,
                ));
            }
        } else {
            merged.prune(unix_time_ms());
        }
        let now = unix_time_ms();
        let next_kernel = ra_kernel_state(
            &profile,
            &live_link,
            Some(&merged),
            dad_retry,
            now,
        );
        let previous_kernel = request.previous_kernel.clone().or_else(|| {
            self.ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .ra_sessions
                .get(&request.identity.profile)
                .and_then(|session| session.kernel.clone())
        });
        let plan = plan_ipv6_kernel_state(
            &profile,
            previous_kernel.as_ref(),
            Some(&next_kernel),
            &observed,
        )
        .map_err(|error| with_operation(error, context.id()))?;
        let next_solicit = if request.kind == Ipv6JobKind::RaSolicit
            && !received_advertisement
        {
            now.saturating_add(5_000)
        } else {
            ra_next_solicit(&merged, now)
        };
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let merged_for_commit = merged.clone();
        let kernel_for_commit = next_kernel.clone();
        execute_plan(&plan, &adapter, &self.leases, &hooks, || {
            self.commit_ra_state(
                request,
                Some(merged_for_commit),
                Some(kernel_for_commit),
                Some(next_solicit),
            )
        })
        .map_err(|error| with_operation(error, context.id()))?;
        let addresses = next_kernel
            .addresses
            .iter()
            .map(|address| address.id.clone())
            .collect::<Vec<_>>();
        self.wait_dad(context, live_link.link_id(), &addresses)?;
        Ok(())
    }

    fn run_dhcp6_job(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Ipv6JobRequest,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.ipv6_request_is_current(request)
            || !self.ipv6_request_matches_current(request, &observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "DHCPv6 session {} generation {} was retired",
                    request.identity.profile, request.generation
                ),
                Retryability::Never,
            ));
        }
        let (_, desired) = self.reconciler_desired(&observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .cloned()
            .unwrap_or_else(|| cleanup_profile(&request.identity.profile));
        let live_link =
            observed.interface_by_id(request.identity.link).cloned();
        if request.restore_lease.is_none()
            && matches!(
                request.kind,
                Ipv6JobKind::Dhcp6Acquire
                    | Ipv6JobKind::Dhcp6Renew
                    | Ipv6JobKind::Dhcp6Rebind
            )
            && live_link.is_none()
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "DHCPv6 link disappeared before its worker ran",
                Retryability::AfterDelay,
            ));
        }
        let next_lease = match request.kind {
            Ipv6JobKind::Dhcp6Restore => {
                context.stage("restore")?;
                request.restore_lease.clone()
            }
            Ipv6JobKind::Dhcp6Acquire
            | Ipv6JobKind::Dhcp6Renew
            | Ipv6JobKind::Dhcp6Rebind => {
                context.stage(
                    if request.kind == Ipv6JobKind::Dhcp6Acquire {
                        "discover"
                    } else {
                        "request"
                    },
                )?;
                let link = live_link.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::DependencyUnavailable,
                        "DHCPv6 link disappeared before exchange",
                        Retryability::AfterDelay,
                    )
                })?;
                let ipv6_config = profile.ipv6_config();
                let config = ipv6_config.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Cancelled,
                        "DHCPv6 was disabled before exchange",
                        Retryability::Never,
                    )
                })?;
                let ra_facts = self
                    .ipv6
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .ra_sessions
                    .get(profile.profile_id())
                    .and_then(|session| session.facts.clone());
                let onlink =
                    dhcp6_onlink_prefixes(ra_facts.as_ref(), unix_time_ms());
                let previous = request.previous_lease.as_ref();
                let dad_retry = self
                    .ipv6
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .dhcp6_sessions
                    .get(profile.profile_id())
                    .map_or(0, |session| session.dad_retry);
                Some(
                    zyri_netconf::Dhcp6Client::new()
                        .exchange(
                            zyri_netconf::Dhcp6ExchangeRequest {
                                profile: profile.profile_id(),
                                link,
                                network_key: &request.identity.network_key,
                                profile_generation: request
                                    .identity
                                    .profile_generation,
                                iaid: previous.map_or_else(
                                    || {
                                        dhcp6_iaid(
                                            profile.profile_id(),
                                            &request.identity.network_key,
                                            dad_retry,
                                        )
                                    },
                                    |lease| lease.iaid,
                                ),
                                stateless: config.dhcp6 == Dhcp6Mode::Stateless,
                                request_prefix_delegation: config
                                    .request_prefix_delegation,
                                onlink_prefixes: &onlink,
                                previous,
                            },
                            context.deadline(),
                            || context.is_cancelled(),
                        )
                        .map_err(|error| with_operation(error, context.id()))?,
                )
            }
            Ipv6JobKind::Dhcp6Replan => {
                request.previous_lease.clone().map(|mut lease| {
                    let now = unix_time_ms();
                    lease
                        .addresses
                        .retain(|address| address.valid_until_unix_ms > now);
                    lease
                })
            }
            Ipv6JobKind::Dhcp6Expire
            | Ipv6JobKind::Dhcp6Release
            | Ipv6JobKind::Dhcp6Cleanup => {
                if request.kind == Ipv6JobKind::Dhcp6Release {
                    context.stage("request")?;
                    if let Some(link) = live_link.as_ref()
                        && let Some(lease) = request.cleanup_lease.as_ref()
                        && dhcp4_network_key(link)
                            .is_ok_and(|key| key == lease.network_key)
                    {
                        let _ = zyri_netconf::Dhcp6Client::new().release(
                            link,
                            lease,
                            context.deadline(),
                            || context.is_cancelled(),
                        );
                    }
                }
                None
            }
            Ipv6JobKind::RaSolicit
            | Ipv6JobKind::RaApply
            | Ipv6JobKind::RaCleanup => unreachable!(),
        };
        let next_lease = next_lease.map(|lease| {
            if lease.link == request.identity.link {
                lease
            } else {
                lease.with_link(request.identity.link)
            }
        });
        if !self.ipv6_request_is_current(request) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv6 worker result belongs to an obsolete session",
                Retryability::Never,
            ));
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.ipv6_request_matches_current(request, &observed) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv6 worker result no longer matches current intent",
                Retryability::Never,
            ));
        }
        let next_kernel = next_lease
            .as_ref()
            .map(|lease| dhcp6_kernel_state(&profile, lease, unix_time_ms()));
        let operation_link = next_lease
            .as_ref()
            .map(|lease| lease.link)
            .or_else(|| request.cleanup_lease.as_ref().map(|lease| lease.link))
            .unwrap_or(request.identity.link);
        let operation_live = observed.interface_by_id(operation_link).is_some();
        if !operation_live && next_lease.is_none() {
            context.stage("persist")?;
            return self.commit_dhcp6_state(request, None, None);
        }
        let plan = plan_ipv6_kernel_state(
            &profile,
            request.previous_kernel.as_ref(),
            next_kernel.as_ref(),
            &observed,
        )
        .map_err(|error| with_operation(error, context.id()))?;
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let previous_persisted =
            self.persist_pending_dhcp6_lease(request, next_lease.as_ref())?;
        let lease_for_commit = next_lease.clone();
        let kernel_for_commit = next_kernel.clone();
        let result =
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp6_state(
                    request,
                    lease_for_commit.clone(),
                    kernel_for_commit.clone(),
                )
            });
        if let Err(error) = result {
            if let Err(restore_error) = self.restore_persisted_dhcp6_lease(
                &request.identity.profile,
                previous_persisted,
            ) {
                return Err(Error::new(
                    ErrorCode::StateCorrupt,
                    "DHCPv6 transaction failed and its pending lease snapshot \
                     could not be restored",
                    Retryability::AfterExternalChange,
                )
                .with_cause(zyri::ErrorCause::new(format!(
                    "transaction error: {error}; persistence restore error: \
                     {restore_error}"
                ))));
            }
            return Err(with_operation(error, context.id()));
        }
        let addresses = next_kernel
            .as_ref()
            .map(|state| {
                state
                    .addresses
                    .iter()
                    .map(|address| address.id.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if let Err(error) = self.wait_dad(context, operation_link, &addresses) {
            if let (Some(link), Some(lease)) =
                (live_link.as_ref(), next_lease.as_ref())
                && let Some(address) =
                    self.find_dad_failed(context, operation_link, &addresses)
                && let std::net::IpAddr::V6(address) = address.address
            {
                let _ = zyri_netconf::Dhcp6Client::new().decline(
                    link,
                    lease,
                    address,
                    context.deadline(),
                    || context.is_cancelled(),
                );
            }
            return Err(error);
        }
        Ok(())
    }

    fn ipv6_request_is_current(&self, request: &Ipv6JobRequest) -> bool {
        let runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if request.kind.is_ra() {
            runtime
                .ra_tracker
                .accepts(&request.identity, request.generation)
        } else {
            runtime
                .dhcp6_tracker
                .accepts(&request.identity, request.generation)
        }
    }

    fn ipv6_request_matches_current(
        &self,
        request: &Ipv6JobRequest,
        observed: &NetworkState,
    ) -> bool {
        if matches!(
            request.kind,
            Ipv6JobKind::Dhcp6Expire
                | Ipv6JobKind::Dhcp6Release
                | Ipv6JobKind::Dhcp6Cleanup
                | Ipv6JobKind::RaCleanup
        ) {
            return true;
        }
        let (_, desired) = self.reconciler_desired(observed);
        let Some(profile) = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
        else {
            return false;
        };
        let Some(link) = observed.interface_by_id(request.identity.link) else {
            return false;
        };
        if request.kind.is_ra() {
            ra_session_identity(profile, link)
                .is_ok_and(|identity| identity == request.identity)
        } else {
            dhcp6_session_identity(profile, link)
                .is_ok_and(|identity| identity == request.identity)
        }
    }

    fn commit_ra_state(
        &self,
        request: &Ipv6JobRequest,
        facts: Option<RouterAdvertisementFacts>,
        kernel: Option<Ipv6KernelState>,
        next_solicit_at_unix_ms: Option<u64>,
    ) -> Result<(), Error> {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .ra_tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit an obsolete router-discovery result",
                Retryability::Never,
            ));
        }
        let Some(session) =
            runtime.ra_sessions.get_mut(&request.identity.profile)
        else {
            return Ok(());
        };
        if session.generation != request.generation {
            return Ok(());
        }
        session.facts = facts;
        session.kernel = kernel;
        session.obsolete_kernel = None;
        session.error = None;
        session.next_solicit_at_unix_ms = next_solicit_at_unix_ms;
        session.state = if session.facts.is_none() {
            RaSessionState::Released
        } else if session
            .facts
            .as_ref()
            .is_some_and(|facts| facts.has_active_router(unix_time_ms()))
        {
            RaSessionState::Bound
        } else {
            RaSessionState::RetryWait
        };
        Ok(())
    }

    fn commit_dhcp6_state(
        &self,
        request: &Ipv6JobRequest,
        lease: Option<DhcpLease6>,
        kernel: Option<Ipv6KernelState>,
    ) -> Result<(), Error> {
        let current_observed = self.cached_observation_with_wifi();
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .dhcp6_tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit an obsolete DHCPv6 result",
                Retryability::Never,
            ));
        }
        if let Some(observed) = &current_observed
            && !self.ipv6_request_matches_current(request, observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit a DHCPv6 result for stale intent",
                Retryability::Never,
            ));
        }
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease.as_ref() {
            leases.insert(lease.profile.clone(), lease.clone());
        } else {
            leases.remove(&request.identity.profile);
        }
        let lease_values = leases.values().cloned().collect::<Vec<_>>();
        self.persistence.commit_dhcp6_leases(&lease_values)?;
        runtime.persisted = leases;
        if let Some(session) =
            runtime.dhcp6_sessions.get_mut(&request.identity.profile)
            && session.generation == request.generation
        {
            session.lease = lease;
            session.kernel = kernel;
            session.obsolete_lease = None;
            session.obsolete_kernel = None;
            session.state = if session.lease.is_some() {
                Dhcp6SessionState::Bound
            } else {
                Dhcp6SessionState::Released
            };
            session.error = None;
        }
        Ok(())
    }

    fn persist_pending_dhcp6_lease(
        &self,
        request: &Ipv6JobRequest,
        lease: Option<&DhcpLease6>,
    ) -> Result<Option<DhcpLease6>, Error> {
        let Some(lease) = lease else {
            return Ok(None);
        };
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .dhcp6_tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to persist an obsolete DHCPv6 result",
                Retryability::Never,
            ));
        }
        let previous = runtime.persisted.get(&lease.profile).cloned();
        let mut leases = runtime.persisted.clone();
        leases.insert(lease.profile.clone(), lease.clone());
        self.persistence.commit_dhcp6_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(previous)
    }

    fn restore_persisted_dhcp6_lease(
        &self,
        profile: &str,
        lease: Option<DhcpLease6>,
    ) -> Result<(), Error> {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(profile.to_owned(), lease);
        } else {
            leases.remove(profile);
        }
        self.persistence.commit_dhcp6_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(())
    }

    fn finish_ipv6_job(
        &self,
        token: u64,
        request: &Ipv6JobRequest,
        error: Option<Error>,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.finish_job(token);
        let now = unix_time_ms();
        if request.kind.is_ra() {
            let Some(session) =
                runtime.ra_sessions.get_mut(&request.identity.profile)
            else {
                return;
            };
            if session.generation != request.generation {
                return;
            }
            if let Some(error) = error {
                if error.cause().and_then(zyri::ErrorCause::code)
                    == Some("ipv6.dad_failed")
                {
                    session.dad_retry = session.dad_retry.saturating_add(1);
                }
                let retryability = error.retryability();
                session.attempts = session.attempts.saturating_add(1);
                session.state = if retryability == Retryability::Never {
                    RaSessionState::Failed
                } else {
                    RaSessionState::RetryWait
                };
                session.next_solicit_at_unix_ms =
                    (retryability != Retryability::Never).then(|| {
                        now.saturating_add(ipv6_retry_delay_ms(
                            session.attempts,
                        ))
                    });
                session.error = Some(error);
                return;
            }
            session.attempts = 0;
            session.error = None;
            session.state = if session
                .facts
                .as_ref()
                .is_some_and(|facts| facts.has_active_router(now))
            {
                RaSessionState::Bound
            } else if session.facts.is_some() {
                RaSessionState::RetryWait
            } else {
                RaSessionState::Released
            };
            return;
        }
        let Some(session) =
            runtime.dhcp6_sessions.get_mut(&request.identity.profile)
        else {
            return;
        };
        if session.generation != request.generation {
            return;
        }
        if let Some(error) = error {
            if error.cause().and_then(zyri::ErrorCause::code)
                == Some("ipv6.dad_failed")
            {
                session.dad_retry = session.dad_retry.saturating_add(1);
                session.obsolete_lease = session.lease.take();
                session.restore_attempted = true;
            }
            let retryability = error.retryability();
            session.attempts = session.attempts.saturating_add(1);
            session.state = if retryability == Retryability::Never {
                Dhcp6SessionState::Failed
            } else {
                Dhcp6SessionState::RetryWait
            };
            session.next_retry_at_unix_ms =
                (retryability != Retryability::Never).then(|| {
                    now.saturating_add(ipv6_retry_delay_ms(session.attempts))
                });
            session.error = Some(error);
            if request.kind == Ipv6JobKind::Dhcp6Restore {
                session.restore_attempted = true;
            }
            return;
        }
        session.attempts = 0;
        session.next_retry_at_unix_ms = None;
        session.error = None;
        session.state = match request.kind {
            Ipv6JobKind::Dhcp6Restore
            | Ipv6JobKind::Dhcp6Acquire
            | Ipv6JobKind::Dhcp6Renew
            | Ipv6JobKind::Dhcp6Rebind => Dhcp6SessionState::Bound,
            Ipv6JobKind::Dhcp6Expire
            | Ipv6JobKind::Dhcp6Release
            | Ipv6JobKind::Dhcp6Cleanup => Dhcp6SessionState::Released,
            Ipv6JobKind::Dhcp6Replan => Dhcp6SessionState::Bound,
            _ => session.state,
        };
    }

    fn wait_dad(
        &self,
        context: &dyn OperationContext,
        link: LinkId,
        addresses: &[zyri::AddressId],
    ) -> Result<(), Error> {
        if addresses.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        loop {
            context.check_active("dad")?;
            let deadline = context
                .deadline()
                .min(Instant::now() + Duration::from_secs(5));
            let observed = self
                .fresh(deadline)
                .map_err(|error| with_operation(error, context.id()))?;
            let mut pending = false;
            for id in addresses {
                if !observed.interface_has_address(
                    link,
                    id.address,
                    id.prefix_len,
                ) {
                    pending = true;
                }
            }
            if !pending {
                return Ok(());
            }
            if started.elapsed() > Duration::from_millis(5_000) {
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "IPv6 addresses on link {link} did not become usable"
                    ),
                    Retryability::AfterDelay,
                )
                .with_cause(
                    zyri::ErrorCause::new(
                        "duplicate address detection timed out",
                    )
                    .with_code("ipv6.dad_timeout"),
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn start_dhcp4_job(
        self: &Arc<Self>,
        manager: &Arc<JobManager>,
        action: Dhcp4Action,
    ) -> Result<(), Error> {
        let service = Arc::clone(self);
        let request = action.request.clone();
        let token = action.token;
        let job = manager.start_job(
            DHCP4_JOB_DEADLINE_MS,
            DHCP4_JOB_STAGES,
            move |context| {
                let result = service.run_dhcp4_job(context, &request);
                service.finish_dhcp4_job(
                    token,
                    &request,
                    result.as_ref().err().cloned(),
                );
                result
            },
        )?;
        self.dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attach_job_id(token, job.id);
        Ok(())
    }

    fn run_dhcp4_job(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Dhcp4JobRequest,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.dhcp_generation_is_current(request)
            || !self.dhcp_request_matches_current(request, &observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "DHCPv4 session {} generation {} was retired",
                    request.identity.profile, request.generation
                ),
                Retryability::Never,
            ));
        }
        let (_, desired) = self.reconciler_desired(&observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .cloned()
            .unwrap_or_else(|| cleanup_profile(&request.identity.profile));
        let live_link =
            observed.interface_by_id(request.identity.link).cloned();
        if request.restore.is_none()
            && matches!(
                request.kind,
                Dhcp4JobKind::Acquire
                    | Dhcp4JobKind::Renew
                    | Dhcp4JobKind::Rebind
                    | Dhcp4JobKind::Replan
            )
            && live_link.is_none()
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "DHCPv4 link {} disappeared before its worker ran",
                    request.identity.link
                ),
                Retryability::AfterDelay,
            ));
        }
        if request.kind == Dhcp4JobKind::Acquire
            && let Some(lease) = request.cleanup.as_ref()
            && lease.link == request.identity.link
            && lease.network_key != request.identity.network_key
        {
            let cleanup =
                plan_dhcp4_lease(&profile, Some(lease), None, &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let adapter = HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            };
            let hooks = OperationHooks { context };
            execute_plan(&cleanup, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(request, None)
            })
            .map_err(|error| with_operation(error, context.id()))?;
        }
        if matches!(request.kind, Dhcp4JobKind::Renew | Dhcp4JobKind::Rebind)
            && let Some(lease) = request.cleanup.as_ref()
        {
            let repair =
                plan_dhcp4_lease(&profile, Some(lease), Some(lease), &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let adapter = HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            };
            let hooks = OperationHooks { context };
            execute_plan(&repair, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(request, Some(lease))
            })
            .map_err(|error| with_operation(error, context.id()))?;
        }

        let next = match request.kind {
            Dhcp4JobKind::Restore => {
                context.stage("restore")?;
                request.restore.clone()
            }
            Dhcp4JobKind::Acquire => {
                context.stage("discover")?;
                Some(self.exchange_dhcp4(context, request, &observed)?)
            }
            Dhcp4JobKind::Renew | Dhcp4JobKind::Rebind => {
                context.stage(if request.kind == Dhcp4JobKind::Renew {
                    "discover"
                } else {
                    "request"
                })?;
                Some(self.exchange_dhcp4(context, request, &observed)?)
            }
            Dhcp4JobKind::Replan => {
                context.stage("replan")?;
                request.previous.clone()
            }
            Dhcp4JobKind::Expire
            | Dhcp4JobKind::Release
            | Dhcp4JobKind::Cleanup => {
                if request.kind == Dhcp4JobKind::Release {
                    context.stage("request")?;
                    let link = live_link.as_ref().ok_or_else(|| {
                        Error::new(
                            ErrorCode::DependencyUnavailable,
                            "cannot release a DHCPv4 lease on an absent link",
                            Retryability::AfterDelay,
                        )
                    })?;
                    if let Some(lease) = request.cleanup.as_ref()
                        && dhcp4_network_key(link)
                            .is_ok_and(|key| key == lease.network_key)
                    {
                        let _ = zyri_netconf::Dhcp4Client::new().release(
                            link,
                            lease,
                            context.deadline(),
                            || context.is_cancelled(),
                        );
                    }
                }
                None
            }
        };
        let next = next.map(|lease| {
            if lease.link == request.identity.link {
                lease
            } else {
                lease.with_link(request.identity.link)
            }
        });
        if !self.dhcp_generation_is_current(request) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 worker result belongs to an obsolete session",
                Retryability::Never,
            ));
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.dhcp_request_matches_current(request, &observed) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 worker result no longer matches current intent",
                Retryability::Never,
            ));
        }
        let operation_link = next
            .as_ref()
            .map(|lease| lease.link)
            .or_else(|| request.cleanup.as_ref().map(|lease| lease.link))
            .unwrap_or(request.identity.link);
        let operation_live = observed.interface_by_id(operation_link).is_some();
        if !operation_live && next.is_none() {
            context.stage("persist")?;
            return self.commit_dhcp4_state(request, None);
        }
        let previous = request
            .cleanup
            .as_ref()
            .filter(|lease| lease.link == operation_link)
            .cloned();
        let plan = plan_dhcp4_lease(
            &profile,
            previous.as_ref(),
            next.as_ref(),
            &observed,
        )
        .map_err(|error| with_operation(error, context.id()))?;
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let previous_persisted =
            self.persist_pending_dhcp_lease(request, next.as_ref())?;
        let result =
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(request, next.as_ref())
            });
        match result {
            Ok(_) => Ok(()),
            Err(error) => {
                if let Err(restore_error) = self.restore_persisted_dhcp_lease(
                    &request.identity.profile,
                    previous_persisted,
                ) {
                    return Err(Error::new(
                        ErrorCode::StateCorrupt,
                        "DHCPv4 transaction failed and its pending lease \
                         snapshot could not be restored",
                        Retryability::AfterExternalChange,
                    )
                    .with_cause(zyri::ErrorCause::new(format!(
                        "transaction error: {error}; persistence restore \
                         error: {restore_error}"
                    ))));
                }
                Err(with_operation(error, context.id()))
            }
        }
    }

    fn exchange_dhcp4(
        &self,
        context: &dyn OperationContext,
        request: &Dhcp4JobRequest,
        observed: &NetworkState,
    ) -> Result<DhcpLease4, Error> {
        let (_, desired) = self.reconciler_desired(observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Cancelled,
                    "DHCPv4 profile was removed before exchange",
                    Retryability::Never,
                )
            })?;
        let dhcp4 = profile.dhcp4();
        let config = dhcp4.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 was disabled before exchange",
                Retryability::Never,
            )
        })?;
        zyri_netconf::Dhcp4Client::new().exchange(
            zyri_netconf::Dhcp4ExchangeRequest {
                profile: profile.profile_id(),
                link: &request.link,
                config,
                network_key: &request.identity.network_key,
                profile_generation: request.identity.profile_generation,
                previous: request.previous.as_ref(),
            },
            context.deadline(),
            || context.is_cancelled(),
        )
    }

    fn dhcp_generation_is_current(&self, request: &Dhcp4JobRequest) -> bool {
        self.dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tracker
            .accepts(&request.identity, request.generation)
    }

    fn dhcp_request_matches_current(
        &self,
        request: &Dhcp4JobRequest,
        observed: &NetworkState,
    ) -> bool {
        if matches!(
            request.kind,
            Dhcp4JobKind::Expire
                | Dhcp4JobKind::Release
                | Dhcp4JobKind::Cleanup
        ) {
            return true;
        }
        let (_, desired) = self.reconciler_desired(observed);
        let Some(profile) = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
        else {
            return false;
        };
        let Some(link) = observed.interface_by_id(request.identity.link) else {
            return false;
        };
        dhcp4_session_identity(profile, link)
            .is_ok_and(|identity| identity == request.identity)
    }

    fn commit_dhcp4_state(
        &self,
        request: &Dhcp4JobRequest,
        lease: Option<&DhcpLease4>,
    ) -> Result<(), Error> {
        let current_observed = self.cached_observation_with_wifi();
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit an obsolete DHCPv4 result",
                Retryability::Never,
            ));
        }
        if let Some(observed) = &current_observed
            && !self.dhcp_request_matches_current(request, observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit a DHCPv4 result for stale intent",
                Retryability::Never,
            ));
        }
        if current_observed.is_none()
            && !matches!(
                request.kind,
                Dhcp4JobKind::Expire
                    | Dhcp4JobKind::Release
                    | Dhcp4JobKind::Cleanup
            )
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "cannot confirm current DHCPv4 intent without observation",
                Retryability::AfterDelay,
            ));
        }
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(lease.profile.clone(), lease.clone());
        } else {
            leases.remove(&request.identity.profile);
        }
        let lease_values = leases.values().cloned().collect::<Vec<_>>();
        self.persistence.commit_dhcp4_leases(&lease_values)?;
        runtime.persisted = leases;
        if let Some(session) =
            runtime.sessions.get_mut(&request.identity.profile)
            && session.generation == request.generation
        {
            session.lease = lease.cloned();
            session.obsolete_lease = None;
            session.state = if lease.is_some() {
                Dhcp4SessionState::Bound
            } else {
                Dhcp4SessionState::Released
            };
            session.error = None;
        }
        Ok(())
    }

    fn persist_pending_dhcp_lease(
        &self,
        request: &Dhcp4JobRequest,
        lease: Option<&DhcpLease4>,
    ) -> Result<Option<DhcpLease4>, Error> {
        let Some(lease) = lease else {
            return Ok(None);
        };
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to persist an obsolete DHCPv4 result",
                Retryability::Never,
            ));
        }
        let previous = runtime.persisted.get(&lease.profile).cloned();
        let mut leases = runtime.persisted.clone();
        leases.insert(lease.profile.clone(), lease.clone());
        self.persistence.commit_dhcp4_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(previous)
    }

    fn restore_persisted_dhcp_lease(
        &self,
        profile: &str,
        lease: Option<DhcpLease4>,
    ) -> Result<(), Error> {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(profile.to_owned(), lease);
        } else {
            leases.remove(profile);
        }
        self.persistence.commit_dhcp4_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(())
    }

    fn finish_dhcp4_job(
        &self,
        token: u64,
        request: &Dhcp4JobRequest,
        error: Option<Error>,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.finish_job(token);
        let Some(session) = runtime.sessions.get_mut(&request.identity.profile)
        else {
            return;
        };
        if session.generation != request.generation {
            return;
        }
        if let Some(error) = error {
            let retryability = error.retryability();
            session.attempts = session.attempts.saturating_add(1);
            session.state = if retryability == Retryability::Never {
                Dhcp4SessionState::Failed
            } else {
                Dhcp4SessionState::RetryWait
            };
            session.next_retry_at_unix_ms =
                (retryability != Retryability::Never).then(|| {
                    unix_time_ms()
                        .saturating_add(retry_delay_ms(session.attempts))
                });
            session.error = Some(error);
            if request.kind == Dhcp4JobKind::Restore {
                session.restore_attempted = true;
            }
            return;
        }
        session.attempts = 0;
        session.next_retry_at_unix_ms = None;
        session.error = None;
        session.state = match request.kind {
            Dhcp4JobKind::Acquire
            | Dhcp4JobKind::Restore
            | Dhcp4JobKind::Renew
            | Dhcp4JobKind::Rebind
            | Dhcp4JobKind::Replan => Dhcp4SessionState::Bound,
            Dhcp4JobKind::Expire
            | Dhcp4JobKind::Release
            | Dhcp4JobKind::Cleanup => Dhcp4SessionState::Released,
        };
    }

    /// Releases active DHCPv4 leases and withdraws their kernel state before
    /// daemon shutdown.
    pub(crate) fn shutdown_dhcp4(
        &self,
        manager: &JobManager,
    ) -> Result<(), Error> {
        let (leases, jobs) = {
            let mut runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            runtime.shutting_down = true;
            for session in runtime.sessions.values_mut() {
                if session.lease.is_some() {
                    session.state = Dhcp4SessionState::Releasing;
                }
            }
            let leases = runtime
                .sessions
                .values()
                .filter_map(|session| {
                    session
                        .lease
                        .clone()
                        .or_else(|| session.obsolete_lease.clone())
                })
                .collect::<Vec<_>>();
            let jobs = runtime
                .active
                .values()
                .filter_map(|job| job.job_id)
                .collect::<Vec<_>>();
            (leases, jobs)
        };
        for job in jobs {
            let _ = manager.cancel(job);
            if let Err(error) = manager.wait_worker(job, Duration::from_secs(2))
                && error.code() != ErrorCode::NotFound
            {
                return Err(error);
            }
        }

        let mut first_error = None;
        for lease in leases {
            let observed =
                match self.fresh(Instant::now() + Duration::from_secs(5)) {
                    Ok(observed) => observed,
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                };
            let current_link = observed.interface_by_id(lease.link);
            if let Some(link) = current_link
                && dhcp4_network_key(link)
                    .is_ok_and(|key| key == lease.network_key)
            {
                let _ = zyri_netconf::Dhcp4Client::new().release(
                    link,
                    &lease,
                    Instant::now() + Duration::from_secs(2),
                    || false,
                );
            }
            if current_link.is_none() {
                if let Err(error) =
                    self.commit_shutdown_dhcp_cleanup(&lease.profile)
                {
                    first_error.get_or_insert(error);
                }
                continue;
            }
            let (_, desired) = self.reconciler_desired(&observed);
            let profile = desired
                .as_ref()
                .and_then(|desired| desired.profile(&lease.profile))
                .cloned()
                .unwrap_or_else(|| cleanup_profile(&lease.profile));
            let plan =
                match plan_dhcp4_lease(&profile, Some(&lease), None, &observed)
                {
                    Ok(plan) => plan,
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                };
            let hooks =
                SimpleHooks::new(Instant::now() + Duration::from_secs(5));
            if let Err(error) = execute_plan(
                &plan,
                &HostAdapter {
                    observation: &self.observation,
                    executor: &self.executor,
                },
                &self.leases,
                &hooks,
                || self.commit_shutdown_dhcp_cleanup(&lease.profile),
            ) {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }

    /// Releases IPv6 leases and withdraws dynamic IPv6 state before daemon
    /// shutdown.
    pub(crate) fn shutdown_ipv6(
        &self,
        manager: &JobManager,
    ) -> Result<(), Error> {
        let (leases, kernels, jobs) = {
            let mut runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            runtime.shutting_down = true;
            for session in runtime.ra_sessions.values_mut() {
                session.state = RaSessionState::Released;
                session.facts = None;
            }
            for session in runtime.dhcp6_sessions.values_mut() {
                if session.lease.is_some() {
                    session.state = Dhcp6SessionState::Releasing;
                }
            }
            let leases = runtime
                .dhcp6_sessions
                .values()
                .filter_map(|session| {
                    session
                        .lease
                        .clone()
                        .or_else(|| session.obsolete_lease.clone())
                })
                .collect::<Vec<_>>();
            let kernels = runtime
                .ra_sessions
                .values()
                .filter_map(|session| {
                    session
                        .kernel
                        .clone()
                        .or_else(|| session.obsolete_kernel.clone())
                })
                .chain(runtime.dhcp6_sessions.values().filter_map(|session| {
                    session
                        .kernel
                        .clone()
                        .or_else(|| session.obsolete_kernel.clone())
                }))
                .collect::<Vec<_>>();
            let jobs = runtime
                .active
                .values()
                .filter_map(|job| job.job_id)
                .collect::<Vec<_>>();
            (leases, kernels, jobs)
        };
        for job in jobs {
            let _ = manager.cancel(job);
            if let Err(error) = manager.wait_worker(job, Duration::from_secs(2))
                && error.code() != ErrorCode::NotFound
            {
                return Err(error);
            }
        }
        let mut first_error = None;
        for lease in leases {
            let observed =
                match self.fresh(Instant::now() + Duration::from_secs(5)) {
                    Ok(observed) => observed,
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                };
            let current_link = observed.interface_by_id(lease.link);
            if let Some(link) = current_link
                && dhcp4_network_key(link)
                    .is_ok_and(|key| key == lease.network_key)
            {
                let _ = zyri_netconf::Dhcp6Client::new().release(
                    link,
                    &lease,
                    Instant::now() + Duration::from_secs(2),
                    || false,
                );
            }
        }
        for kernel in kernels {
            let observed =
                match self.fresh(Instant::now() + Duration::from_secs(5)) {
                    Ok(observed) => observed,
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                };
            if observed.interface_by_id(kernel.link).is_none() {
                continue;
            }
            let (_, desired) = self.reconciler_desired(&observed);
            let profile = desired
                .as_ref()
                .and_then(|desired| desired.profile(&kernel.profile))
                .cloned()
                .unwrap_or_else(|| cleanup_profile(&kernel.profile));
            let plan = match plan_ipv6_kernel_state(
                &profile,
                Some(&kernel),
                None,
                &observed,
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            let hooks =
                SimpleHooks::new(Instant::now() + Duration::from_secs(5));
            if let Err(error) = execute_plan(
                &plan,
                &HostAdapter {
                    observation: &self.observation,
                    executor: &self.executor,
                },
                &self.leases,
                &hooks,
                || self.commit_shutdown_ipv6_cleanup(&kernel.profile),
            ) {
                first_error.get_or_insert(error);
            }
        }
        if let Err(error) = self.commit_shutdown_ipv6_cleanup("") {
            first_error.get_or_insert(error);
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn commit_shutdown_ipv6_cleanup(&self, profile: &str) -> Result<(), Error> {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !profile.is_empty() {
            if let Some(session) = runtime.ra_sessions.get_mut(profile) {
                session.kernel = None;
                session.obsolete_kernel = None;
                session.facts = None;
                session.state = RaSessionState::Released;
            }
            if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
                session.kernel = None;
                session.obsolete_kernel = None;
                session.lease = None;
                session.obsolete_lease = None;
                session.state = Dhcp6SessionState::Released;
            }
        }
        runtime.persisted.clear();
        self.persistence.commit_dhcp6_leases(&[])
    }

    fn commit_shutdown_dhcp_cleanup(&self, profile: &str) -> Result<(), Error> {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut leases = runtime.persisted.clone();
        leases.remove(profile);
        let values = leases.values().cloned().collect::<Vec<_>>();
        self.persistence.commit_dhcp4_leases(&values)?;
        runtime.persisted = leases;
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.lease = None;
            session.obsolete_lease = None;
            session.state = Dhcp4SessionState::Released;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct Dhcp4Action {
    token: u64,
    request: Dhcp4JobRequest,
}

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

fn reconcile_ra_session(
    runtime: &mut Ipv6Runtime,
    profile: &Interface,
    link: &Interface,
    now_unix_ms: u64,
    actions: &mut Vec<Ipv6JobRequest>,
) {
    let identity = match ra_session_identity(profile, link) {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(session) =
                runtime.ra_sessions.get_mut(profile.profile_id())
            {
                session.error = Some(error);
                if session.facts.is_none() {
                    session.state = RaSessionState::RetryWait;
                }
            }
            return;
        }
    };
    runtime.select_ra(identity.clone());
    if runtime.active_for_profile(profile.profile_id()).is_some() {
        return;
    }
    let Some(session) = runtime.ra_sessions.get(profile.profile_id()).cloned()
    else {
        return;
    };
    let obsolete = session.obsolete_kernel.clone();
    let previous_kernel = session.kernel.clone();
    if let Some(obsolete) = obsolete {
        let cleanup_link = if link.link_id() == obsolete.link {
            link.clone()
        } else {
            link_placeholder_for(obsolete.link, &identity.network_key)
        };
        let token = runtime.begin_job(profile.profile_id());
        actions.push(Ipv6JobRequest {
            token,
            identity,
            generation: session.generation,
            kind: Ipv6JobKind::RaCleanup,
            link: cleanup_link,
            facts: None,
            previous_kernel: Some(obsolete),
            previous_lease: None,
            cleanup_lease: None,
            restore_lease: None,
        });
        return;
    }
    let mut facts = session.facts.clone();
    let mut pruned = false;
    if let Some(facts) = facts.as_mut() {
        pruned = facts.prune(now_unix_ms);
    }
    if let Some(current) = runtime.ra_sessions.get_mut(profile.profile_id()) {
        current.facts = facts.clone();
        if pruned && current.state == RaSessionState::Bound {
            current.state = RaSessionState::Applying;
        }
    }
    if pruned {
        let token = runtime.begin_job(profile.profile_id());
        actions.push(Ipv6JobRequest {
            token,
            identity,
            generation: session.generation,
            kind: Ipv6JobKind::RaApply,
            link: link.clone(),
            facts,
            previous_kernel,
            previous_lease: None,
            cleanup_lease: None,
            restore_lease: None,
        });
        return;
    }
    if session.state == RaSessionState::Failed
        && session.next_solicit_at_unix_ms.is_none()
    {
        // A non-retryable router-discovery failure must not be turned into a
        // hot loop by the next reconciliation pass. A changed identity or
        // profile generation selects a fresh session.
        return;
    }
    if !link.base().carrier {
        if let Some(current) = runtime.ra_sessions.get_mut(profile.profile_id())
            && current.facts.is_none()
        {
            current.state = RaSessionState::RetryWait;
        }
        return;
    }
    let due = session
        .next_solicit_at_unix_ms
        .is_none_or(|next| now_unix_ms >= next);
    if !due {
        return;
    }
    let token = runtime.begin_job(profile.profile_id());
    if let Some(current) = runtime.ra_sessions.get_mut(profile.profile_id()) {
        current.state = RaSessionState::Soliciting;
    }
    actions.push(Ipv6JobRequest {
        token,
        identity,
        generation: session.generation,
        kind: Ipv6JobKind::RaSolicit,
        link: link.clone(),
        facts: None,
        previous_kernel,
        previous_lease: None,
        cleanup_lease: None,
        restore_lease: None,
    });
}

fn reconcile_dhcp6_session(
    runtime: &mut Ipv6Runtime,
    profile: &Interface,
    link: &Interface,
    now_unix_ms: u64,
    actions: &mut Vec<Ipv6JobRequest>,
) {
    let identity = match dhcp6_session_identity(profile, link) {
        Ok(identity) => identity,
        Err(error) => {
            let session =
                runtime.dhcp6_sessions.get(profile.profile_id()).cloned();
            if let Some(current) =
                runtime.dhcp6_sessions.get_mut(profile.profile_id())
            {
                current.error = Some(error);
                if current.lease.is_none() {
                    current.state = Dhcp6SessionState::RetryWait;
                }
            }
            if let Some(session) = session
                && session.state != Dhcp6SessionState::Releasing
            {
                runtime.invalidate_dhcp6(profile.profile_id());
            }
            return;
        }
    };
    let selection = runtime.select_dhcp6(identity.clone());
    if runtime.active_for_profile(profile.profile_id()).is_some() {
        return;
    }
    let Some(session) =
        runtime.dhcp6_sessions.get(profile.profile_id()).cloned()
    else {
        return;
    };
    let saved = restored_saved_dhcp6_lease(
        runtime,
        &identity,
        link.link_id(),
        now_unix_ms,
    );
    let expired_saved = expired_saved_dhcp6_lease(
        runtime,
        &identity,
        link.link_id(),
        now_unix_ms,
    );
    let cleanup_kernel = session
        .obsolete_kernel
        .clone()
        .or_else(|| session.kernel.clone());
    let cleanup_lease = session
        .obsolete_lease
        .clone()
        .or_else(|| session.lease.clone());
    if let Some(kernel) = session.obsolete_kernel.clone()
        && kernel.link != identity.link
    {
        let cleanup_link =
            link_placeholder_for(kernel.link, &identity.network_key);
        let token = runtime.begin_job(profile.profile_id());
        actions.push(Ipv6JobRequest {
            token,
            identity,
            generation: session.generation,
            kind: Ipv6JobKind::Dhcp6Cleanup,
            link: cleanup_link,
            facts: None,
            previous_kernel: Some(kernel),
            previous_lease: None,
            cleanup_lease,
            restore_lease: None,
        });
        return;
    }
    if !link.base().carrier {
        if let Some(current) =
            runtime.dhcp6_sessions.get_mut(profile.profile_id())
            && current.lease.is_none()
        {
            current.state = Dhcp6SessionState::RetryWait;
        }
        return;
    }
    let dhcp6_authorized = dhcp6_ra_authorized(profile, link);
    let terminal_failure = session.state == Dhcp6SessionState::Failed
        && session.next_retry_at_unix_ms.is_none()
        && cleanup_lease
            .as_ref()
            .is_none_or(|lease| !lease.is_expired_at(now_unix_ms));
    let mut action = None;
    if selection.changed {
        if let Some(lease) = expired_saved {
            action = Some((Ipv6JobKind::Dhcp6Cleanup, None, Some(lease)));
        } else if saved.is_some() && session.lease.is_none() {
            if !dhcp6_authorized {
                wait_for_dhcp6_ra(runtime, profile.profile_id());
                return;
            }
            action = Some((Ipv6JobKind::Dhcp6Restore, None, saved.clone()));
        } else {
            if !dhcp6_authorized {
                wait_for_dhcp6_ra(runtime, profile.profile_id());
                return;
            }
            action = Some((Ipv6JobKind::Dhcp6Acquire, None, None));
        }
    } else if terminal_failure {
        return;
    } else if let Some(lease) = session.lease.clone() {
        if lease.is_expired_at(now_unix_ms) {
            action = Some((Ipv6JobKind::Dhcp6Expire, None, Some(lease)));
        } else if lease
            .addresses
            .iter()
            .any(|address| address.valid_until_unix_ms <= now_unix_ms)
        {
            action = Some((
                Ipv6JobKind::Dhcp6Replan,
                Some(lease.clone()),
                Some(lease),
            ));
        } else if session
            .next_retry_at_unix_ms
            .is_some_and(|retry| now_unix_ms < retry)
        {
            return;
        } else if now_unix_ms >= lease.rebind_at_unix_ms {
            action = Some((
                Ipv6JobKind::Dhcp6Rebind,
                Some(lease.clone()),
                Some(lease),
            ));
        } else if now_unix_ms >= lease.renew_at_unix_ms {
            action = Some((
                Ipv6JobKind::Dhcp6Renew,
                Some(lease.clone()),
                Some(lease),
            ));
        }
    } else if session.restore_attempted {
        if !dhcp6_authorized {
            wait_for_dhcp6_ra(runtime, profile.profile_id());
            return;
        }
        if session
            .next_retry_at_unix_ms
            .is_some_and(|retry| now_unix_ms < retry)
        {
            return;
        }
        action = Some((Ipv6JobKind::Dhcp6Acquire, None, None));
    } else if let Some(saved) = saved {
        if !dhcp6_authorized {
            wait_for_dhcp6_ra(runtime, profile.profile_id());
            return;
        }
        action = Some((Ipv6JobKind::Dhcp6Restore, None, Some(saved)));
    } else if session
        .next_retry_at_unix_ms
        .is_none_or(|retry| now_unix_ms >= retry)
    {
        if !dhcp6_authorized {
            wait_for_dhcp6_ra(runtime, profile.profile_id());
            return;
        }
        action = Some((Ipv6JobKind::Dhcp6Acquire, None, None));
    }
    let Some((kind, previous_lease, restore_lease)) = action else {
        return;
    };
    let token = runtime.begin_job(profile.profile_id());
    if let Some(current) = runtime.dhcp6_sessions.get_mut(profile.profile_id())
    {
        current.state = match kind {
            Ipv6JobKind::Dhcp6Restore => Dhcp6SessionState::Restoring,
            Ipv6JobKind::Dhcp6Acquire => Dhcp6SessionState::Soliciting,
            Ipv6JobKind::Dhcp6Renew => Dhcp6SessionState::Renewing,
            Ipv6JobKind::Dhcp6Rebind => Dhcp6SessionState::Rebinding,
            Ipv6JobKind::Dhcp6Expire | Ipv6JobKind::Dhcp6Replan => {
                Dhcp6SessionState::Expiring
            }
            _ => Dhcp6SessionState::Releasing,
        };
        if kind == Ipv6JobKind::Dhcp6Restore {
            current.restore_attempted = true;
        }
    }
    actions.push(Ipv6JobRequest {
        token,
        identity,
        generation: session.generation,
        kind,
        link: link.clone(),
        facts: None,
        previous_kernel: cleanup_kernel,
        previous_lease,
        cleanup_lease,
        restore_lease,
    });
}

fn dhcp6_ra_authorized(profile: &Interface, link: &Interface) -> bool {
    let Some(config) = profile.ipv6_config() else {
        return false;
    };
    if !config.ra {
        return false;
    }
    match config.dhcp6 {
        Dhcp6Mode::Off => false,
        Dhcp6Mode::Stateful => link.base().ipv6_ra_managed,
        Dhcp6Mode::Stateless => link.base().ipv6_ra_otherconf,
    }
}

fn wait_for_dhcp6_ra(runtime: &mut Ipv6Runtime, profile: &str) {
    if let Some(current) = runtime.dhcp6_sessions.get_mut(profile)
        && current.lease.is_none()
    {
        current.state = Dhcp6SessionState::RetryWait;
    }
}

fn restored_saved_dhcp6_lease(
    runtime: &Ipv6Runtime,
    identity: &Ipv6SessionIdentity,
    link: LinkId,
    now_unix_ms: u64,
) -> Option<DhcpLease6> {
    runtime
        .persisted
        .get(&identity.profile)
        .filter(|lease| {
            lease.profile_generation == identity.profile_generation
                && lease.network_key == identity.network_key
                && !lease.is_expired_at(now_unix_ms)
        })
        .cloned()
        .map(|lease| lease.with_link(link))
}

fn expired_saved_dhcp6_lease(
    runtime: &Ipv6Runtime,
    identity: &Ipv6SessionIdentity,
    link: LinkId,
    now_unix_ms: u64,
) -> Option<DhcpLease6> {
    runtime
        .persisted
        .get(&identity.profile)
        .filter(|lease| {
            lease.profile_generation == identity.profile_generation
                && lease.network_key == identity.network_key
                && lease.is_expired_at(now_unix_ms)
        })
        .cloned()
        .map(|lease| lease.with_link(link))
}

fn session_link_placeholder6(session: &ManagedDhcp6Session) -> Interface {
    link_placeholder_for(session.identity.link, &session.identity.network_key)
}

fn link_placeholder6(lease: &DhcpLease6) -> Interface {
    link_placeholder_for(lease.link, &lease.network_key)
}

fn link_local_address(
    observed: &NetworkState,
    link: LinkId,
) -> Option<Ipv6Addr> {
    let interface = observed.interface_by_id(link)?;
    let mut addresses = interface
        .base()
        .ipv6
        .as_ref()
        .and_then(|ipv6| ipv6.addresses.as_deref())
        .into_iter()
        .flatten()
        .filter_map(|address| match address.ip {
            IpAddr::V6(address) if address.segments()[0] & 0xffc0 == 0xfe80 => {
                Some(address)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.into_iter().next()
}

fn ra_next_solicit(facts: &RouterAdvertisementFacts, now_unix_ms: u64) -> u64 {
    let deadline = facts
        .routers
        .iter()
        .map(|router| router.expires_at_unix_ms)
        .chain(
            facts
                .prefixes
                .iter()
                .filter(|prefix| prefix.autonomous)
                .map(|prefix| prefix.valid_until_unix_ms),
        )
        .chain(
            facts
                .dns_servers
                .iter()
                .map(|server| server.expires_at_unix_ms),
        )
        .chain(
            facts
                .search_domains
                .iter()
                .map(|domain| domain.expires_at_unix_ms),
        )
        .chain(facts.mtu.as_ref().map(|mtu| mtu.expires_at_unix_ms))
        .filter(|deadline| *deadline > now_unix_ms)
        .min();
    let delay = deadline
        .map(|deadline| (deadline - now_unix_ms) / 2)
        .unwrap_or(5_000)
        .clamp(1_000, 60_000);
    now_unix_ms.saturating_add(delay)
}

fn dhcp4_lease_needs_replan(
    profile: &Interface,
    lease: &DhcpLease4,
    observed: &NetworkState,
) -> bool {
    let Some(link) = observed.interface_by_id(lease.link) else {
        return true;
    };
    let address_present = observed.interface_has_address(
        lease.link,
        lease.address.address,
        lease.address.prefix_len,
    );
    if !address_present {
        return true;
    }
    if profile.mtu().ok().flatten().is_none()
        && let Some(mtu) = lease.mtu
        && link.mtu().ok().flatten() != Some(mtu)
    {
        return true;
    }
    let link_name = link.name();
    lease.routes.iter().any(|route| {
        !observed
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|observed| {
                observed.next_hop_interface.as_deref() == Some(link_name)
                    && observed.destination.as_deref()
                        == Some(
                            route
                                .destination
                                .map_or_else(
                                    || "0.0.0.0/0".to_owned(),
                                    |value| value.to_string(),
                                )
                                .as_str(),
                        )
                    && observed.table_id == Some(MAIN_ROUTE_TABLE)
                    && observed.metric == Some(i64::from(lease.route_metric))
            })
    })
}

fn restored_saved_dhcp4_lease(
    runtime: &Dhcp4Runtime,
    identity: &Dhcp4SessionIdentity,
    link: LinkId,
    now_unix_ms: u64,
) -> Option<DhcpLease4> {
    runtime
        .persisted
        .get(&identity.profile)
        .filter(|lease| {
            lease.profile_generation == identity.profile_generation
                && lease.network_key == identity.network_key
                && !lease.is_expired_at(now_unix_ms)
        })
        .cloned()
        .map(|lease| lease.with_link(link))
}

fn expired_saved_dhcp4_lease(
    runtime: &Dhcp4Runtime,
    identity: &Dhcp4SessionIdentity,
    link: LinkId,
    now_unix_ms: u64,
) -> Option<DhcpLease4> {
    runtime
        .persisted
        .get(&identity.profile)
        .filter(|lease| {
            lease.profile_generation == identity.profile_generation
                && lease.network_key == identity.network_key
                && lease.is_expired_at(now_unix_ms)
        })
        .cloned()
        .map(|lease| lease.with_link(link))
}

fn cleanup_profile(profile: &str) -> Interface {
    let name: String = profile.chars().take(15).collect();
    let base = BaseInterface {
        name: name.clone(),
        kernel_iface_name: name,
        profile_name: Some(profile.to_owned()),
        state: InterfaceState::Up,
        ipv4: Some(InterfaceIpv4 {
            enabled: Some(false),
            ..InterfaceIpv4::default()
        }),
        ipv6: Some(zyri::InterfaceIpv6 {
            enabled: Some(false),
            ..zyri::InterfaceIpv6::default()
        }),
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn session_link_placeholder(
    session: &crate::dhcp::ManagedDhcp4Session,
) -> Interface {
    link_placeholder_for(session.identity.link, &session.identity.network_key)
}

fn link_placeholder(lease: &DhcpLease4) -> Interface {
    link_placeholder_for(lease.link, &lease.network_key)
}

fn link_placeholder_for(link: LinkId, _network_key: &str) -> Interface {
    let base = BaseInterface {
        name: format!("if{}", link.ifindex),
        ifindex: link.ifindex,
        carrier: false,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn consider_unix_deadline(
    next: &mut Instant,
    now: Instant,
    now_unix_ms: u64,
    deadline_unix_ms: Option<u64>,
) {
    let Some(deadline_unix_ms) = deadline_unix_ms else {
        return;
    };
    let delay =
        Duration::from_millis(deadline_unix_ms.saturating_sub(now_unix_ms));
    let Some(candidate) = now.checked_add(delay) else {
        return;
    };
    let candidate = candidate.max(now + MIN_RECONCILE_DELAY);
    if candidate < *next {
        *next = candidate;
    }
}

fn boot_status(
    profile: &zyri::Interface,
    state: zyri::ProfileBootState,
    link: Option<LinkId>,
    link_name: Option<String>,
) -> BootActivationStatus {
    let state = match state {
        zyri::ProfileBootState::Absent => BootActivationState::Absent,
        zyri::ProfileBootState::UdevPending => BootActivationState::UdevPending,
        zyri::ProfileBootState::Ambiguous => BootActivationState::Ambiguous,
        zyri::ProfileBootState::Ready => BootActivationState::Ready,
    };
    BootActivationStatus {
        profile: profile.profile_id().to_owned(),
        state,
        link,
        link_name,
        job_id: None,
        error: None,
    }
}

struct HostAdapter<'a> {
    observation: &'a ObservationService,
    executor: &'a zyri_netconf::NetworkExecutor,
}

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
            if snapshot.interface_by_id(expected).is_none() {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "target link incarnation {expected} disappeared \
                         before mutation"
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

    fn observe(&self, deadline: Instant) -> Result<NetworkState, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "verification has no remaining deadline",
                Retryability::AfterDelay,
            ));
        }
        let (snapshot, _) = self.observation.fresh(remaining)?;
        Ok(snapshot)
    }
}

struct OperationHooks<'a> {
    context: &'a dyn OperationContext,
}

impl TransactionHooks for OperationHooks<'_> {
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
        self.context.id()
    }
}

fn boot_attempt_allowed(
    boot: &BootRuntime,
    lease: ResourceLeaseKey,
    attempt: &(ResourceLeaseKey, u64, u64),
    now: Instant,
) -> bool {
    if boot.active.contains(&lease) {
        return false;
    }
    if boot.attempted.contains(attempt) {
        return boot
            .retries
            .get(attempt)
            .is_some_and(|retry| boot_retry_due(retry, now));
    }
    true
}

fn boot_retry_after(
    retryability: Retryability,
    attempts: u32,
    now: Instant,
) -> BootRetry {
    BootRetry {
        attempts,
        retry_at: (retryability != Retryability::Never)
            .then(|| now + Duration::from_millis(retry_delay_ms(attempts))),
    }
}

fn boot_retry_due(retry: &BootRetry, now: Instant) -> bool {
    retry.retry_at.is_some_and(|deadline| now >= deadline)
}

fn macsec_configs(
    desired: &NetworkState,
    snapshot: &NetworkState,
) -> Result<Vec<MacsecInterfaceConfig>, Error> {
    let mut configs = Vec::new();
    for link in &desired.virtual_links() {
        let Interface::Macsec(iface) = link else {
            continue;
        };
        let config = iface.macsec.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} has no macsec section",
                    link.profile_id()
                ),
                Retryability::Never,
            )
        })?;
        let parent = config.base_iface.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} has no base-iface",
                    link.profile_id()
                ),
                Retryability::Never,
            )
        })?;
        let profile = desired.profile(link.profile_id()).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("unknown MACsec profile {:?}", link.profile_id()),
                Retryability::Never,
            )
        })?;
        let parent_profile = desired.profile(parent).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("unknown MACsec parent profile {parent:?}"),
                Retryability::Never,
            )
        })?;
        let profile_selector = profile.selector()?;
        let Some(interface) = selector_name(&profile_selector) else {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} must use a name selector",
                    profile.profile_id()
                ),
                Retryability::Never,
            ));
        };
        let parent_selector = parent_profile.selector()?;
        let Some(parent_name) = selector_name(&parent_selector) else {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec parent profile {parent:?} must use a name selector"
                ),
                Retryability::Never,
            ));
        };
        if snapshot.interface_by_name(&parent_name).is_none() {
            continue;
        }
        configs.push(MacsecInterfaceConfig {
            profile: profile.profile_id().to_owned(),
            interface: config.macsec_iface.clone().unwrap_or(interface),
            parent: parent_name,
            cak: decode_hex(&config.cak)?,
            ckn: decode_hex(&config.ckn)?,
            key_server_priority: config.key_server_priority.unwrap_or(0xff),
            can_be_key_server: config.can_be_key_server,
            replay_window: config.replay_window,
            encrypt: config.encrypt,
        });
    }
    Ok(configs)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, Error> {
    let value = value
        .chars()
        .filter(|character| {
            !character.is_ascii_whitespace() && *character != ':'
        })
        .collect::<String>();
    if value.len() % 2 != 0 {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "MACsec CAK has an odd number of hexadecimal characters",
            Retryability::Never,
        ));
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|chunk| {
            std::str::from_utf8(chunk)
                .ok()
                .and_then(|part| u8::from_str_radix(part, 16).ok())
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidRequest,
                        "MACsec CAK is not hexadecimal",
                        Retryability::Never,
                    )
                })
        })
        .collect()
}

fn selector_name(selector: &zyri::LinkSelector) -> Option<String> {
    match selector {
        zyri::LinkSelector::Name(name) => Some(name.clone()),
        _ => None,
    }
}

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

fn up_error(code: ErrorCode, message: impl Into<String>, name: &str) -> Error {
    Error::new(code, message, Retryability::Never).with_context(
        ErrorContext::default()
            .with_operation("up")
            .with_resource_id(name),
    )
}

fn down_error(
    code: ErrorCode,
    message: impl Into<String>,
    name: &str,
) -> Error {
    Error::new(code, message, Retryability::Never).with_context(
        ErrorContext::default()
            .with_operation("down")
            .with_resource_id(name),
    )
}

fn wifi_phy_matches_saved_base(phy: &Interface, base: &str) -> bool {
    phy.name() == base
        || phy.profile_id() == base
        || phy.base().kernel_iface_name == base
        || phy.base().profile_name.as_deref() == Some(base)
        || phy
            .base()
            .permanent_mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
        || phy
            .base()
            .mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
}

fn connected_wifi_link<'a>(
    cfg: &Interface,
    snapshot: &'a NetworkState,
) -> Option<&'a Interface> {
    let wifi = cfg.wifi()?;
    if wifi.ssid.is_empty() {
        return None;
    }
    snapshot.interfaces.iter().find(|link| {
        link.iface_type() == InterfaceType::WifiPhy
            && link.wifi().is_some_and(|observed| {
                observed.ssid == wifi.ssid
                    && observed.state == Some(zyri::WifiState::Completed)
            })
            && wifi
                .base_iface
                .as_deref()
                .filter(|base| !base.is_empty())
                .is_none_or(|base| wifi_phy_matches_saved_base(link, base))
    })
}

fn wifi_cfg_matches_route_name(cfg: &Interface, name: &str) -> bool {
    cfg.name() == name
        || cfg.profile_id() == name
        || cfg.base().profile_name.as_deref() == Some(name)
        || cfg.wifi().is_some_and(|wifi| wifi.ssid == name)
}

fn route_targets_wifi_cfg(route: &zyri::RouteEntry, cfg: &Interface) -> bool {
    route
        .next_hop_interface
        .as_deref()
        .is_some_and(|target| wifi_cfg_matches_route_name(cfg, target))
}

fn rule_targets_wifi_cfg(rule: &zyri::RouteRuleEntry, cfg: &Interface) -> bool {
    rule.iif
        .as_deref()
        .is_some_and(|target| wifi_cfg_matches_route_name(cfg, target))
}

fn wifi_phy_address_purge_plan(
    managed: &[ManagedWifiPhy],
    purge_links: &BTreeSet<LinkId>,
    snapshot: &NetworkState,
) -> Plan {
    let mut resources = Vec::new();
    for phy in managed.iter().filter(|phy| purge_links.contains(&phy.link)) {
        let Some(observed) = snapshot.interface_by_id(phy.link) else {
            continue;
        };
        let mut resource = ResourcePlan::new(
            zyri::ResourceLeaseKey::Link(phy.link),
            Some(phy.interface.profile_id().to_owned()),
        );
        let base = observed.base();
        for route in snapshot
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|route| {
                route.next_hop_interface.as_deref()
                    == Some(phy.observed_name.as_str())
            })
        {
            let Some(family) = observed_route_family(route) else {
                continue;
            };
            let managed_route = ManagedRoute {
                link: phy.link,
                link_name: phy.observed_name.clone(),
                family,
                destination: route
                    .destination
                    .as_deref()
                    .and_then(parse_route_prefix),
                gateway: route
                    .next_hop_address
                    .as_deref()
                    .and_then(parse_route_gateway),
                preferred_source: route
                    .source
                    .as_deref()
                    .and_then(|value| value.parse().ok()),
                table: route.table_id.unwrap_or(MAIN_ROUTE_TABLE),
                metric: route
                    .metric
                    .and_then(|metric| u32::try_from(metric).ok()),
                protocol: ManagedRouteProtocol::Static,
                lifetime_seconds: None,
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed_route.clone()),
                NetworkOperation::AddRoute(managed_route),
            ));
        }
        for address in base
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_ref())
            .into_iter()
            .flatten()
        {
            let id = AddressId {
                link: phy.link,
                address: address.ip,
                prefix_len: address.prefix_length,
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id),
            ));
        }
        for address in base
            .ipv6
            .as_ref()
            .and_then(|ipv6| ipv6.addresses.as_ref())
            .into_iter()
            .flatten()
            .filter(|address| {
                !matches!(address.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
            })
        {
            let id = AddressId {
                link: phy.link,
                address: address.ip,
                prefix_len: address.prefix_length,
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id),
            ));
        }
        if !resource.operations.is_empty() {
            resources.push(resource);
        }
    }
    Plan { resources }
}

fn observed_route_family(route: &zyri::RouteEntry) -> Option<IpFamily> {
    route
        .destination
        .as_deref()
        .and_then(parse_route_prefix)
        .map(IpPrefix::family)
        .or_else(|| {
            route
                .next_hop_address
                .as_deref()
                .and_then(parse_route_gateway)
                .map(IpFamily::of)
        })
        .or_else(|| {
            route
                .source
                .as_deref()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .map(IpFamily::of)
        })
}

fn parse_route_prefix(value: &str) -> Option<IpPrefix> {
    let (address, prefix_len) = value.split_once('/')?;
    IpPrefix::new(address.parse().ok()?, prefix_len.parse().ok()?).ok()
}

fn parse_route_gateway(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .filter(|address| !address.is_unspecified())
}

fn cleanup_wifi_purge_failure(
    service: &ConfigurationService,
    links: &BTreeSet<LinkId>,
    keys: &[(LinkId, String, u64)],
) {
    let mut runtime = service
        .wifi_links
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for link in links {
        if let Some(state) = runtime.get_mut(link) {
            state.purge_in_flight = false;
            state.purge_deadline =
                Some(Instant::now() + WIFI_DISCONNECT_PURGE_GRACE);
        }
    }
    drop(runtime);
    let mut attempts = service
        .wifi_l3
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (link, ssid, signature) in keys {
        if attempts.get(link).is_some_and(|attempt| {
            attempt.ssid == *ssid && attempt.signature == *signature
        }) {
            attempts.remove(link);
        }
    }
}

fn update_wifi_link_runtime(
    managed: &[ManagedWifiPhy],
    runtime: &mut BTreeMap<LinkId, WifiLinkRuntime>,
    now: Instant,
) -> WifiPurgeDecision {
    let present = managed.iter().map(|phy| phy.link).collect::<BTreeSet<_>>();
    runtime
        .retain(|link, state| present.contains(link) || state.purge_in_flight);

    let mut decision = WifiPurgeDecision::default();
    for phy in managed {
        let state = runtime.entry(phy.link).or_default();
        if let Some(ssid) = phy.ssid.as_deref() {
            let previous = state.last_ssid.as_deref();
            let changed = previous.is_some_and(|previous| previous != ssid);
            if previous.is_none() || changed {
                // First association after boot (or SSID change) must apply
                // the matching wifi-cfg layer-3 state. There is no boot
                // activation for a bare wifi-phy anymore.
                state.needs_l3_reapply = true;
            }
            if changed {
                state.needs_purge = true;
            }
            if !state.needs_purge {
                state.purge_deadline = None;
            }
            state.last_ssid = Some(ssid.to_owned());
        } else if phy.wifi_state == Some(WifiState::Disconnected)
            && (state.last_ssid.is_some() || phy.has_l3)
            && !state.needs_purge
            && state.purge_deadline.is_none()
        {
            state.purge_deadline = Some(now + WIFI_DISCONNECT_PURGE_GRACE);
        }

        if state.purge_deadline.is_some_and(|deadline| now >= deadline) {
            state.needs_purge = true;
            state.purge_deadline = None;
        }
        if state.needs_purge
            && !state.purge_in_flight
            && state.purge_deadline.is_none_or(|deadline| now >= deadline)
        {
            state.purge_deadline = None;
            state.purge_in_flight = true;
            decision.purge_links.insert(phy.link);
            if phy.ssid.is_none() {
                decision.disconnected_links.insert(phy.link);
            }
        }
    }
    for phy in managed {
        if runtime.get(&phy.link).is_some_and(|state| {
            state.needs_purge && !decision.purge_links.contains(&phy.link)
                || state.purge_in_flight
                    && !decision.purge_links.contains(&phy.link)
        }) {
            decision.l3_blocked_links.insert(phy.link);
        }
    }
    decision
}

fn managed_wifi_phys(
    source: &NetworkState,
    runtime_desired: Option<&NetworkState>,
    snapshot: &NetworkState,
) -> Vec<ManagedWifiPhy> {
    let mut profile_ids = BTreeSet::new();
    for cfg in source.interfaces.wifi_profiles() {
        if !cfg.up() {
            continue;
        }
        if runtime_desired.is_some_and(|desired| {
            desired
                .interfaces
                .wifi_cfg(cfg.profile_id())
                .is_some_and(|runtime| !runtime.up())
        }) {
            continue;
        }
        let Some(base) = cfg.wifi().and_then(|wifi| wifi.base_iface.as_deref())
        else {
            continue;
        };
        if let Some(phy) = source.profile(base)
            && phy.iface_type() == InterfaceType::WifiPhy
        {
            profile_ids.insert(phy.profile_id().to_owned());
        }
    }
    for profile in source.profiles() {
        if profile.iface_type() == InterfaceType::WifiPhy
            && profile.up()
            && profile.wifi().is_some()
        {
            profile_ids.insert(profile.profile_id().to_owned());
        }
    }

    let mut managed = Vec::new();
    for profile_id in profile_ids {
        let Some(profile) = source.profile(&profile_id) else {
            continue;
        };
        let Some(observed) = observed_wifi_phy(profile, snapshot) else {
            continue;
        };
        let wifi_state = observed.wifi().and_then(|wifi| wifi.state);
        let ssid = observed
            .wifi()
            .filter(|wifi| {
                wifi.state == Some(zyri::WifiState::Completed)
                    && !wifi.ssid.is_empty()
            })
            .map(|wifi| wifi.ssid.clone());
        managed.push(ManagedWifiPhy {
            link: observed.link_id(),
            interface: profile.clone(),
            observed_name: observed.name().to_owned(),
            ssid,
            wifi_state,
            has_l3: wifi_phy_has_l3(observed, snapshot),
        });
    }
    managed
}

fn observed_wifi_phy<'a>(
    profile: &Interface,
    snapshot: &'a NetworkState,
) -> Option<&'a Interface> {
    let selector = profile.selector().ok()?;
    snapshot.interfaces.iter().find(|interface| {
        interface.iface_type() == InterfaceType::WifiPhy
            && selector.matches(interface)
    })
}

fn wifi_phy_has_l3(observed: &Interface, snapshot: &NetworkState) -> bool {
    let base = observed.base();
    let has_ipv4 = base
        .ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.addresses.as_ref())
        .is_some_and(|addresses| !addresses.is_empty());
    let has_ipv6 = base
        .ipv6
        .as_ref()
        .and_then(|ipv6| ipv6.addresses.as_ref())
        .is_some_and(|addresses| {
            addresses.iter().any(|address| {
                !matches!(address.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
            })
        });
    let has_routes = snapshot
        .routes
        .running
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|route| {
            route.next_hop_interface.as_deref() == Some(observed.name())
        });
    has_ipv4 || has_ipv6 || has_routes
}

fn wifi_phy_purge_state(
    managed: &[ManagedWifiPhy],
    purge_links: &BTreeSet<LinkId>,
    snapshot: &NetworkState,
    version: u32,
) -> NetworkState {
    let mut state = NetworkState::empty();
    state.version = version;
    let mut routes = Vec::new();
    for phy in managed.iter().filter(|phy| purge_links.contains(&phy.link)) {
        let mut interface = phy.interface.clone();
        interface.base_mut().state = InterfaceState::Up;
        interface.base_mut().ipv4 = Some(InterfaceIpv4 {
            enabled: Some(false),
            dhcp: Some(false),
            addresses: Some(Vec::new()),
            ..InterfaceIpv4::default()
        });
        interface.base_mut().ipv6 = Some(InterfaceIpv6 {
            enabled: Some(true),
            dhcp: Some(false),
            autoconf: Some(false),
            addresses: Some(Vec::new()),
            ..InterfaceIpv6::default()
        });
        state.interfaces.push(interface);
        for route in snapshot
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|route| {
                route.next_hop_interface.as_deref()
                    == Some(phy.observed_name.as_str())
            })
        {
            let mut route = route.clone();
            route.state = Some(RouteState::Absent);
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
    }
    state.routes.config = (!routes.is_empty()).then_some(routes);
    state
}

fn wifi_l3_signature(
    cfg: &Interface,
    routes: &[zyri::RouteEntry],
    rules: &[zyri::RouteRuleEntry],
) -> u64 {
    let mut hasher = DefaultHasher::new();
    format!(
        "{:?}{:?}{routes:?}{rules:?}",
        cfg.base().ipv4,
        cfg.base().ipv6
    )
    .hash(&mut hasher);
    hasher.finish()
}

/// Finds a saved profile by profile ID, interface name, kernel name, or SSID.
fn find_saved_profile<'a>(
    saved: &'a NetworkState,
    name: &str,
) -> Option<&'a Interface> {
    saved.interfaces.iter().find(|profile| {
        profile_matches_name(profile, name)
            || profile.wifi().is_some_and(|wifi| wifi.ssid == name)
    })
}

fn profile_matches_name(profile: &Interface, name: &str) -> bool {
    profile.profile_id() == name
        || profile.name() == name
        || profile.base().kernel_iface_name == name
        || profile.base().profile_name.as_deref() == Some(name)
}

/// Builds the partial state used by an explicit `up` action.
///
/// The target profile and its routes and route rules are taken from the saved
/// document. A `wifi-cfg` profile also carries its bound PHY so the partial
/// state passes validation and the Wi-Fi worker can activate it.
fn up_state_for_profile(
    saved: &NetworkState,
    profile: &Interface,
) -> NetworkState {
    let mut aliases = profile_name_aliases(profile);
    let mut interfaces = Vec::new();
    if profile.iface_type() == InterfaceType::WifiCfg
        && let Some(base) =
            profile.wifi().and_then(|wifi| wifi.base_iface.as_deref())
        && let Some(phy) = saved.profile(base)
    {
        let mut phy = phy.clone();
        // A Wi-Fi profile cannot be activated without its PHY.
        phy.base_mut().state = InterfaceState::Up;
        let phy_id = phy.profile_id().to_owned();
        let phy_name = phy.name().to_owned();
        let phy_kernel = phy.base().kernel_iface_name.clone();
        let phy_mac = phy
            .base()
            .permanent_mac_address
            .as_deref()
            .or(phy.base().mac_address.as_deref())
            .map(str::to_owned);
        aliases.extend(profile_name_aliases(&phy));
        interfaces.push(phy);
        // Keep the other saved networks bound to this PHY as fallback, with
        // the requested profile pushed last so it gets the highest priority.
        for fallback in saved.interfaces.wifi_profiles() {
            if fallback.profile_id() == profile.profile_id() || !fallback.up() {
                continue;
            }
            let Some(fallback_wifi) = fallback.wifi() else {
                continue;
            };
            let targets_phy = match fallback_wifi.base_iface.as_deref() {
                Some(base) if !base.is_empty() => {
                    base == phy_id
                        || base == phy_name
                        || base == phy_kernel
                        || phy_mac
                            .as_deref()
                            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
                }
                _ => true,
            };
            if !targets_phy {
                continue;
            }
            let mut fallback = fallback.clone();
            fallback.base_mut().state = InterfaceState::Up;
            aliases.extend(profile_name_aliases(&fallback));
            interfaces.push(fallback);
        }
    }
    let mut target = profile.clone();
    target.base_mut().state = InterfaceState::Up;
    interfaces.push(target);
    let mut state = NetworkState::from_interfaces(interfaces);

    let routes = saved
        .routes
        .config
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| route.state.is_none())
        .filter(|route| {
            route
                .next_hop_interface
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .collect::<Vec<_>>();
    state.routes.config = (!routes.is_empty()).then_some(routes);

    let rules = saved
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|rule| rule.state.is_none())
        .filter(|rule| {
            rule.iif
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .collect::<Vec<_>>();
    if !rules.is_empty() {
        state.route_rules = Some(RouteRules {
            running: None,
            config: Some(rules),
        });
    }
    state
}

/// Builds the partial state used by an explicit `down` action.
///
/// Virtual profiles are removed from the runtime state, physical profiles are
/// administratively downed with their configured L3 state purged, and a
/// `wifi-cfg` profile is kept in the document as down so the Wi-Fi worker
/// drops its network from the PHY policy.
fn down_state_for_profile(
    saved: &NetworkState,
    profile: &Interface,
) -> NetworkState {
    let mut target = profile.clone();
    target.base_mut().state = InterfaceState::Down;
    if profile.iface_type() == InterfaceType::WifiCfg {
        return NetworkState::from_interfaces(vec![target]);
    }

    let aliases = profile_name_aliases(profile);
    if is_virtual_profile(profile) {
        target.base_mut().state = InterfaceState::Absent;
    }
    // Explicit values are required: a partial merge would otherwise keep the
    // saved DHCP and address properties.
    target.base_mut().ipv4 = Some(InterfaceIpv4 {
        enabled: Some(false),
        dhcp: Some(false),
        addresses: Some(Vec::new()),
        ..InterfaceIpv4::default()
    });
    target.base_mut().ipv6 = Some(InterfaceIpv6 {
        enabled: Some(true),
        dhcp: Some(false),
        autoconf: Some(false),
        addresses: Some(Vec::new()),
        ..InterfaceIpv6::default()
    });
    let mut state = NetworkState::from_interfaces(vec![target]);

    let routes = saved
        .routes
        .config
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| {
            route
                .next_hop_interface
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .map(|mut route| {
            route.state = Some(RouteState::Absent);
            route
        })
        .collect::<Vec<_>>();
    state.routes.config = (!routes.is_empty()).then_some(routes);

    let rules = saved
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|rule| {
            rule.iif
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .map(|mut rule| {
            rule.state = Some(RouteRuleState::Absent);
            rule
        })
        .collect::<Vec<_>>();
    if !rules.is_empty() {
        state.route_rules = Some(RouteRules {
            running: None,
            config: Some(rules),
        });
    }
    state
}

fn is_virtual_profile(profile: &Interface) -> bool {
    matches!(
        profile.iface_type(),
        InterfaceType::Dummy
            | InterfaceType::Veth
            | InterfaceType::LinuxBridge
            | InterfaceType::Bond
            | InterfaceType::Vlan
            | InterfaceType::IpVlan
            | InterfaceType::Vrf
            | InterfaceType::Vxlan
            | InterfaceType::Wireguard
            | InterfaceType::Macsec
            | InterfaceType::OvsBridge
    )
}

fn profile_name_aliases(profile: &Interface) -> BTreeSet<String> {
    let kernel_name = profile.base().kernel_iface_name.as_str();
    let mut aliases = BTreeSet::new();
    for name in [
        Some(profile.name()),
        Some(profile.profile_id()),
        profile.base().profile_name.as_deref(),
        (!kernel_name.is_empty()).then_some(kernel_name),
        profile.wifi().map(|wifi| wifi.ssid.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        aliases.insert(name.to_owned());
    }
    aliases
}

/// Returns the Wi-Fi worker profile and SSID that an explicit `up` must wait
/// for, matching nipart's Wi-Fi activation wait.
fn wifi_activation_target(
    saved: &NetworkState,
    profile: &Interface,
) -> Option<(String, String)> {
    match profile {
        Interface::WifiCfg(cfg) => {
            let wifi = cfg.wifi.as_ref()?;
            let base = saved.profile(wifi.base_iface.as_deref()?)?;
            Some((base.profile_id().to_owned(), wifi.ssid.clone()))
        }
        Interface::WifiPhy(phy) => {
            let wifi = phy.wifi.as_ref()?;
            Some((phy.base.profile_id().to_owned(), wifi.ssid.clone()))
        }
        _ => None,
    }
}

/// Removes fallback Wi-Fi networks from the target PHY while probing one
/// requested SSID.
///
/// The probe keeps every unrelated interface and every network on other
/// Wi-Fi PHYs. A `wifi-cfg` without `base-iface` is treated as targeting the
/// probe PHY because it is eligible for any PHY.
fn wifi_connect_probe(
    desired: &NetworkState,
    target_profile: &str,
    ssid: &str,
) -> NetworkState {
    let mut probe = desired.clone();
    let target_wifi = desired
        .interfaces
        .wifi_profiles()
        .filter_map(Interface::wifi)
        .find(|wifi| wifi.ssid == ssid)
        .cloned();
    for interface in probe.interfaces.iter_mut() {
        match interface {
            Interface::WifiCfg(cfg) => {
                let Some(wifi) = cfg.wifi.as_ref() else {
                    continue;
                };
                if wifi.ssid == ssid {
                    continue;
                }
                let targets_profile =
                    wifi.base_iface.as_deref().is_none_or(|base| {
                        base == target_profile
                            || desired.profile(base).is_some_and(|profile| {
                                profile.profile_id() == target_profile
                            })
                    });
                if targets_profile {
                    // Partial apply preserves omitted profiles. Mark the
                    // competing profiles absent so the merged probe state does
                    // not reintroduce saved networks and hide a requested
                    // network's authentication failure behind a fallback.
                    cfg.base.state = InterfaceState::Absent;
                }
            }
            Interface::WifiPhy(phy)
                if phy.base.profile_id() == target_profile
                    && phy
                        .wifi
                        .as_ref()
                        .is_some_and(|wifi| wifi.ssid != ssid) =>
            {
                // An omitted `wifi` section inherits the saved one during
                // partial merge, so clear the old SSID by replacing it with
                // the requested network rather than dropping the section.
                phy.wifi.clone_from(&target_wifi);
            }
            _ => {}
        }
    }
    probe
}

fn wifi_connect_rollback_state(
    previous: Option<&NetworkState>,
    attempted: &NetworkState,
) -> NetworkState {
    let mut rollback = previous.cloned().unwrap_or_default();
    let previous_networks = previous
        .map(|state| {
            state
                .interfaces
                .wifi_profiles()
                .filter_map(|interface| interface.wifi())
                .map(|wifi| wifi.ssid.clone())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    for interface in attempted.interfaces.wifi_profiles() {
        let Some(wifi) = interface.wifi() else {
            continue;
        };
        if previous_networks.contains(&wifi.ssid) {
            continue;
        }
        let mut absent = interface.clone();
        absent.base_mut().state = InterfaceState::Absent;
        rollback.interfaces.push(absent);
    }
    rollback
}

fn prepare_wifi_connect(
    desired: &mut NetworkState,
    snapshot: &NetworkState,
    ssid: &str,
    password: Option<String>,
    hidden: bool,
) -> Result<String, Error> {
    let target_link = snapshot
        .interfaces
        .iter()
        .find(|interface| interface.iface_type() == InterfaceType::WifiPhy)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "no Wi-Fi interface is present",
                Retryability::AfterExternalChange,
            )
        })?;
    let existing_profile = desired
        .profiles()
        .find(|profile| {
            profile.iface_type() == InterfaceType::WifiPhy
                && profile.selector().is_ok_and(|selector| {
                    snapshot.interfaces.iter().any(|interface| {
                        interface.iface_type() == InterfaceType::WifiPhy
                            && selector.matches(interface)
                    })
                })
        })
        .or_else(|| {
            desired.profiles().find(|profile| {
                profile.iface_type() == InterfaceType::WifiPhy
                    && (profile.profile_id() == ssid
                        || profile.name() == target_link.name()
                        || profile.base().kernel_iface_name
                            == target_link.name())
            })
        })
        .map(|profile| profile.profile_id().to_owned());

    let profile_id = if let Some(profile_id) = existing_profile {
        let profile = desired
            .interfaces
            .get_mut(&profile_id)
            .expect("existing Wi-Fi profile");
        profile.base_mut().state = InterfaceState::Up;
        profile.base_mut().auto_connect =
            Some(InterfaceAutoConnect::Bool(true));
        if profile.base().dhcp4().is_none() && profile.addresses().is_empty() {
            profile.base_mut().ipv4 = Some(InterfaceIpv4 {
                enabled: Some(true),
                dhcp: Some(true),
                ..InterfaceIpv4::default()
            });
        }
        profile_id
    } else {
        let mut suffix = 1_u32;
        let mut profile_id = ssid.to_owned();
        while desired.profile(&profile_id).is_some() {
            profile_id = format!("wifi-{ssid}-{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let mac = target_link
            .base()
            .permanent_mac_address
            .as_deref()
            .or(target_link.base().mac_address.as_deref())
            .filter(|value| !value.is_empty());
        let base = BaseInterface {
            name: target_link.name().to_owned(),
            kernel_iface_name: target_link.name().to_owned(),
            profile_name: Some(profile_id.clone()),
            identifier: mac.map(|_| InterfaceIdentifier::MacAddress),
            state: InterfaceState::Up,
            auto_connect: Some(InterfaceAutoConnect::Bool(true)),
            mac_address: mac.map(str::to_owned),
            ipv4: Some(InterfaceIpv4 {
                enabled: Some(true),
                dhcp: Some(true),
                ..InterfaceIpv4::default()
            }),
            ..BaseInterface::default()
        };
        desired
            .interfaces
            .push(Interface::WifiPhy(zyri::WifiPhyInterface {
                base,
                wifi: None,
            }));
        profile_id
    };

    desired.interfaces.retain(|interface| {
        !(interface.iface_type() == InterfaceType::WifiCfg
            && interface.wifi().is_some_and(|wifi| wifi.ssid == ssid))
    });
    let base = BaseInterface {
        name: ssid.to_owned(),
        profile_name: Some(ssid.to_owned()),
        state: InterfaceState::Up,
        auto_connect: Some(InterfaceAutoConnect::Bool(true)),
        ..BaseInterface::default()
    };
    desired
        .interfaces
        .push(Interface::WifiCfg(WifiCfgInterface {
            base,
            wifi: Some(WifiConfig {
                ssid: ssid.to_owned(),
                state: None,
                auth_type: Some(if password.is_some() {
                    WifiAuthType::Wpa2Psk
                } else {
                    WifiAuthType::Open
                }),
                bssid: None,
                password,
                hidden,
                base_iface: Some(profile_id.clone()),
                generation: None,
                frequency_mhz: None,
                rx_bitrate_mb: None,
                tx_bitrate_mb: None,
                signal_dbm: None,
                signal_percent: None,
            }),
        }));
    let mut seen_profiles = std::collections::HashSet::new();
    let mut deduplicated = Vec::with_capacity(desired.interfaces.len());
    for interface in desired.interfaces.iter().cloned() {
        if interface.iface_type() == InterfaceType::WifiPhy
            && !seen_profiles.insert(interface.profile_id().to_owned())
        {
            continue;
        }
        deduplicated.push(interface);
    }
    desired.interfaces = zyri::Interfaces::from_vec(deduplicated);
    Ok(profile_id)
}

fn parse_running_dns_resolver(content: &str) -> Option<DnsResolverClient> {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    let mut options = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((keyword, values)) = line.split_once(char::is_whitespace)
        else {
            continue;
        };
        let values = values
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if values.is_empty() {
            continue;
        }
        match keyword {
            "nameserver" | "server" => servers.extend(values),
            "search" | "domain" => search.extend(values),
            "options" => options.extend(values),
            _ => {}
        }
    }
    if servers.is_empty() && search.is_empty() && options.is_empty() {
        None
    } else {
        Some(DnsResolverClient {
            server: (!servers.is_empty()).then_some(servers),
            search: (!search.is_empty()).then_some(search),
            options: (!options.is_empty()).then_some(options),
        })
    }
}

fn with_operation(error: Error, operation_id: u64) -> Error {
    error.with_context(
        ErrorContext::default().with_transaction_id(operation_id.to_string()),
    )
}

fn warn_on_error<T>(operation: &str, result: Result<T, Error>) {
    if let Err(error) = result {
        log::warn!(target: "zyrid", "{operation} failed: {error}");
    }
}

fn commander_event_is_shutdown(event: &Event) -> bool {
    matches!(event.payload, EventPayload::Shutdown)
        || matches!(
            event.payload,
            EventPayload::Reconcile(ReconcileKind::Control)
        )
}

fn commander_event_requests_reconcile(event: &Event) -> bool {
    matches!(
        event.payload,
        EventPayload::Reconcile(_)
            | EventPayload::Link(LinkEvent::Observation { .. })
            | EventPayload::Link(LinkEvent::Satisfied { .. })
            | EventPayload::Wifi(_)
    )
}

fn dispatch_commander_event(
    service: &Arc<ConfigurationService>,
    manager: &Arc<JobManager>,
    to_switch: &EventSender,
    operations: &Arc<PendingOperations>,
    policy: &DaemonPolicy,
    epoch: Instant,
    stop: &Arc<AtomicBool>,
    event: Event,
) {
    let task_id = event.task_id;
    let generation = event.generation;
    match event.payload {
        EventPayload::Api(ApiEvent::Request { request, peer }) => {
            let received_at = event.observed_at;
            let context = RequestContext {
                peer,
                manager: Arc::clone(manager),
                observation: Arc::clone(&service.observation),
                configuration: Arc::clone(service),
                event_tx: to_switch.clone(),
                operations: Arc::clone(operations),
                policy: policy.clone(),
                epoch,
                received_at,
                stop: Arc::clone(stop),
            };
            let reply_to = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let reply = process_request(context, request);
                reply_to.send_api_reply(task_id, generation, reply);
            });
        }
        EventPayload::Api(ApiEvent::Cancel { operation }) => {
            log::debug!(
                target: "zyrid",
                "API task {} cancelled during {operation}",
                event.task_id
            );
        }
        EventPayload::Api(ApiEvent::Reply { .. }) => {
            log::debug!(
                target: "zyrid",
                "commander ignored an API reply event"
            );
        }
        EventPayload::Log(log_event) => {
            write_log_event(task_id, &log_event);
        }
        EventPayload::Operation(OperationEvent::Completed { result, .. }) => {
            operations.complete(task_id, result);
            to_switch.notify_observation(generation);
        }
        EventPayload::Ping { .. }
        | EventPayload::Pong { .. }
        | EventPayload::StopSwitch => {}
        EventPayload::Dhcp4(event) => {
            dispatch_dhcp4_event(
                service,
                to_switch,
                task_id,
                generation,
                event,
            );
        }
        EventPayload::Dhcp6(event) => {
            dispatch_dhcp6_event(
                service,
                to_switch,
                task_id,
                generation,
                event,
            );
        }
        EventPayload::Link(_)
        | EventPayload::Wifi(_)
        | EventPayload::Operation(OperationEvent::Progress { .. })
        | EventPayload::Operation(OperationEvent::Cancelled { .. })
        | EventPayload::Apply(_)
        | EventPayload::Reconcile(_)
        | EventPayload::Shutdown => {}
    }
}

fn dispatch_dhcp6_event(
    service: &Arc<ConfigurationService>,
    to_switch: &EventSender,
    task_id: TaskId,
    generation: u64,
    event: crate::switch::Dhcp6Event,
) {
    use crate::switch::Dhcp6Event;

    match event {
        Dhcp6Event::LeaseChanged { previous, lease } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.apply_dhcp6_lease(
                    *lease,
                    previous.map(|lease| *lease),
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to apply a DHCPv6 lease notification: \
                         {error}"
                    );
                }
            });
        }
        Dhcp6Event::LeaseExpired { lease, .. } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.withdraw_dhcp6_lease(
                    *lease,
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to withdraw an expired DHCPv6 lease: \
                         {error}"
                    );
                }
            });
        }
        Dhcp6Event::SessionStarted { profile, .. } => {
            service.note_dhcp6_session_started(&profile, generation);
        }
        Dhcp6Event::Failed { profile, error, .. } => {
            service.note_dhcp6_failure(&profile, error, generation);
        }
        Dhcp6Event::SessionStopped { profile, .. } => {
            service.note_dhcp6_session_stopped(&profile, generation);
        }
        Dhcp6Event::Sync { .. }
        | Dhcp6Event::Release { .. }
        | Dhcp6Event::Query
        | Dhcp6Event::Status(_) => {}
    }
}

fn dispatch_dhcp4_event(
    service: &Arc<ConfigurationService>,
    to_switch: &EventSender,
    task_id: TaskId,
    generation: u64,
    event: crate::switch::Dhcp4Event,
) {
    use crate::switch::Dhcp4Event;

    match event {
        Dhcp4Event::LeaseChanged { previous, lease } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.apply_dhcp4_lease(
                    *lease,
                    previous.map(|lease| *lease),
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to apply a DHCPv4 lease notification: \
                         {error}"
                    );
                }
            });
        }
        Dhcp4Event::LeaseExpired { lease, .. } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.withdraw_dhcp4_lease(
                    *lease,
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to withdraw an expired DHCPv4 lease: \
                         {error}"
                    );
                }
            });
        }
        Dhcp4Event::SessionStarted { profile, link } => {
            service.note_dhcp4_session_started(&profile, link, generation);
        }
        Dhcp4Event::Failed { profile, error, .. } => {
            service.note_dhcp4_failure(&profile, error, generation);
        }
        Dhcp4Event::SessionStopped { profile, .. } => {
            service.note_dhcp4_session_stopped(&profile, generation);
        }
        Dhcp4Event::Sync { .. }
        | Dhcp4Event::Release { .. }
        | Dhcp4Event::Query
        | Dhcp4Event::Status(_) => {}
    }
}

fn write_log_event(task_id: TaskId, event: &LogEvent) {
    if task_id.is_nil() {
        log::log!(target: &event.target, event.level, "{}", event.message);
    } else {
        // Client-visible streaming is not part of the current IPC frame
        // contract. Keep the correlation identity in the daemon log until
        // the API log sink is introduced.
        log::log!(
            target: &event.target,
            event.level,
            "task={} {}",
            task_id,
            event.message
        );
    }
}

#[cfg(test)]
#[path = "unit_tests/configuration.rs"]
mod tests;

#[cfg(test)]
pub(crate) fn tests_merged_wifi(
    desired: NetworkState,
    current: NetworkState,
) -> Result<MergedNetworkState, Error> {
    MergedNetworkState::from_observed(desired, None, current)
}
