// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{
    DhcpLease4, DhcpLease6, DnsCacheStatus, Error, LinkId, NetworkState,
    ObservationHealth, RadioPower, RadioSubsystem, ResolverFacts,
    ResolverStatus, RouterAdvertisementFacts, WifiLinkState, WifiObserved,
    WifiRfkillState,
};

use crate::secret::SecretValue;

/// Peer identity and its selected authorization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessInfo {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub privileged: bool,
}

/// Restore behavior after the applied configuration cannot be read.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RestorePolicy {
    /// Keep the control plane available with no committed configuration.
    #[default]
    Degraded,
    /// Refuse daemon startup when the applied configuration cannot be loaded.
    FailClosed,
}

impl RestorePolicy {
    /// Returns the stable command-line representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Degraded => "degraded",
            Self::FailClosed => "fail-closed",
        }
    }
}

/// Source selected for the committed desired state.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceSource {
    #[default]
    None,
    Primary,
}

/// Recovery outcome for durable desired state.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceState {
    #[default]
    NoState,
    Loaded,
    Degraded,
}

/// Per-profile boot activation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootActivationState {
    Absent,
    KernelSeen,
    UdevPending,
    UdevUnavailable,
    Ambiguous,
    Ready,
    WaitingCarrier,
    Applying,
    Active,
    Failed,
}

/// One configured profile's startup restore state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootActivationStatus {
    pub profile: String,
    pub state: BootActivationState,
    pub link: Option<LinkId>,
    pub link_name: Option<String>,
    pub error: Option<Error>,
}

/// Applied-configuration and DHCP lease persistence health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceStatus {
    pub state_directory: String,
    pub policy: RestorePolicy,
    pub source: PersistenceSource,
    pub state: PersistenceState,
    pub quarantined_files: Vec<String>,
    pub error: Option<Error>,
    pub boot_activations: Vec<BootActivationStatus>,
}

/// Lifecycle state of one DHCPv4 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dhcp4SessionState {
    Restoring,
    Discovering,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
    RetryWait,
    Expiring,
    Releasing,
    Released,
    Failed,
    Stopped,
}

/// Non-secret status and latest lease facts for one DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp4SessionStatus {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
    pub generation: u64,
    pub state: Dhcp4SessionState,
    pub lease: Option<DhcpLease4>,
    pub attempts: u32,
    pub next_retry_at_unix_ms: Option<u64>,
    pub error: Option<Error>,
}

/// Aggregate DHCPv4 runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp4Status {
    pub sessions: Vec<Dhcp4SessionStatus>,
}

/// Lifecycle state of one router-discovery session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaSessionState {
    Soliciting,
    Applying,
    Bound,
    RetryWait,
    Released,
    Failed,
}

/// Non-secret status and latest facts for one router-discovery session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaSessionStatus {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
    pub generation: u64,
    pub state: RaSessionState,
    pub facts: Option<RouterAdvertisementFacts>,
    pub attempts: u32,
    pub next_solicit_at_unix_ms: Option<u64>,
    pub dad_retry: u32,
    pub error: Option<Error>,
}

/// Lifecycle state of one DHCPv6 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dhcp6SessionState {
    Restoring,
    Soliciting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
    RetryWait,
    Expiring,
    Releasing,
    Released,
    Failed,
}

/// Non-secret status and latest lease facts for one DHCPv6 session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp6SessionStatus {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
    pub generation: u64,
    pub state: Dhcp6SessionState,
    pub lease: Option<DhcpLease6>,
    pub attempts: u32,
    pub next_retry_at_unix_ms: Option<u64>,
    pub dad_retry: u32,
    pub error: Option<Error>,
}

/// Aggregate IPv6 autoconfiguration runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Status {
    pub ra_sessions: Vec<RaSessionStatus>,
    pub dhcp6_sessions: Vec<Dhcp6SessionStatus>,
}

/// Non-secret association and state-machine facts for one Wi-Fi link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiLinkStatus {
    pub profile: String,
    pub interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkId>,
    pub state: WifiLinkState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<WifiObserved>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_key: Option<String>,
    pub rfkill: WifiRfkillState,
    pub scan_in_flight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// One kernel rfkill switch reported in daemon status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioSwitchStatus {
    pub index: u32,
    pub name: String,
    pub soft_blocked: bool,
    pub hard_blocked: bool,
}

/// Aggregated rfkill facts for one present subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioSubsystemStatus {
    pub subsystem: RadioSubsystem,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<RadioPower>,
    pub hard_blocked: bool,
    pub switches: Vec<RadioSwitchStatus>,
}

/// Aggregate radio control-plane status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioStatus {
    #[serde(default)]
    pub available: bool,
    /// True only when rfkill exposes independent Wi-Fi and Bluetooth
    /// switches.
    #[serde(default)]
    pub wifi_bluetooth_separable: bool,
    #[serde(default)]
    pub subsystems: Vec<RadioSubsystemStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Non-secret MACsec worker status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacsecLinkStatus {
    pub profile: String,
    pub interface: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Aggregate MACsec worker health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacsecStatus {
    pub links: Vec<MacsecLinkStatus>,
}

/// Non-secret IPsec connection status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecLinkStatus {
    pub profile: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Aggregate IPsec runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecStatus {
    pub links: Vec<IpsecLinkStatus>,
}

/// Aggregate Wi-Fi runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiStatus {
    pub links: Vec<WifiLinkStatus>,
}

/// Bounded daemon event-ingress admission counters.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct EventIngressStatus {
    pub capacity: usize,
    pub received: u64,
    pub coalesced: u64,
    pub busy: u64,
    pub backpressured: u64,
    pub disconnected: u64,
    pub dirty: bool,
}

/// Non-secret control-plane status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub daemon_version: String,
    pub network_state_version: u32,
    pub uptime_ms: u64,
    pub access: AccessInfo,
    pub configuration: String,
    pub configuration_revision: u64,
    #[serde(default)]
    pub event_ingress: EventIngressStatus,
    pub secret_material: SecretValue,
    pub persistence: PersistenceStatus,
    pub dhcp: Dhcp4Status,
    pub ipv6: Ipv6Status,
    pub wifi: WifiStatus,
    #[serde(default)]
    pub radio: RadioStatus,
    #[serde(default)]
    pub macsec: MacsecStatus,
    #[serde(default)]
    pub ipsec: IpsecStatus,
    pub resolver: ResolverFacts,
    pub resolver_file: ResolverStatus,
    pub dns_cache: DnsCacheStatus,
    pub observed: Option<NetworkState>,
    pub observation: Option<ObservationHealth>,
}

/// Commands and compiled capability groups reported by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub network_state_version: u32,
    pub features: Vec<String>,
    /// Interface types that can be configured by this daemon build.
    #[serde(default)]
    pub interface_types: Vec<String>,
    /// Commands available to the connected peer.
    pub commands: Vec<String>,
}
