// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{
    ContractVersion, DhcpLease4, DhcpLease6, DnsCacheStatus, Error, LinkId,
    NetworkState, ObservationHealth, ResolverFacts, ResolverStatus,
    RouterAdvertisementFacts, WifiLinkState, WifiObserved, WifiRfkillState,
};

use crate::{request::JobId, secret::SecretValue};

/// Peer identity and its selected authorization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessInfo {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub privileged: bool,
}

/// Restore behavior after durable state cannot be read.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RestorePolicy {
    /// Keep the control plane available with no committed configuration.
    #[default]
    Degraded,
    /// Refuse daemon startup when durable state cannot be restored.
    FailClosed,
}

impl RestorePolicy {
    /// Returns the stable command-line representation.
    #[must_use]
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
    LastKnownGood,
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
    Recovered,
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
    pub job_id: Option<JobId>,
    pub error: Option<Error>,
}

/// Durable-state and startup-restore health.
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
    pub job_id: Option<JobId>,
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
    pub job_id: Option<JobId>,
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
    pub job_id: Option<JobId>,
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

/// Non-secret OVS port status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvsPortStatus {
    pub name: String,
    pub interfaces: Vec<String>,
    pub external_ids: std::collections::BTreeMap<String, String>,
}

/// Non-secret OVS bridge status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvsBridgeStatus {
    pub name: String,
    pub ports: Vec<OvsPortStatus>,
    pub external_ids: std::collections::BTreeMap<String, String>,
}

/// Aggregate Open vSwitch runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvsStatus {
    pub bridges: Vec<OvsBridgeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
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

/// Central finite activation-monitor status for one profile and link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationMonitorStatus {
    pub profile: String,
    pub link: LinkId,
    pub generation: u64,
    pub query_attempt: u32,
    pub next_query_in_ms: u64,
}

/// Non-secret control-plane status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub daemon_version: String,
    pub protocol_version: u16,
    pub model_version: ContractVersion,
    pub uptime_ms: u64,
    pub access: AccessInfo,
    pub configuration: String,
    pub configuration_revision: u64,
    pub queue_capacity: usize,
    pub event_capacity: usize,
    pub dropped_events: u64,
    #[serde(default)]
    pub event_ingress: EventIngressStatus,
    #[serde(default)]
    pub activation_monitors: Vec<ActivationMonitorStatus>,
    pub job_count: usize,
    pub running_job_count: usize,
    pub secret_material: SecretValue,
    pub persistence: PersistenceStatus,
    pub dhcp: Dhcp4Status,
    pub ipv6: Ipv6Status,
    pub wifi: WifiStatus,
    #[serde(default)]
    pub ovs: OvsStatus,
    #[serde(default)]
    pub macsec: MacsecStatus,
    pub resolver: ResolverFacts,
    pub resolver_file: ResolverStatus,
    pub dns_cache: DnsCacheStatus,
    pub observed: Option<NetworkState>,
    pub observation: Option<ObservationHealth>,
}

/// Commands and compiled capability groups reported by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub protocol_version: u16,
    pub model_version: ContractVersion,
    pub features: Vec<String>,
    /// Interface types that can be configured by this daemon build.
    #[serde(default)]
    pub interface_types: Vec<String>,
    /// Commands available to the connected peer.
    pub commands: Vec<String>,
}

/// One item in the jobs listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSummary {
    pub id: JobId,
    pub state: JobState,
    pub stage: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Detailed state of one job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobDetails {
    pub id: JobId,
    pub state: JobState,
    pub stage: String,
    pub stages: Vec<String>,
    pub attempts: u8,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub deadline_ms: u64,
    pub error: Option<Error>,
}

/// Stable job lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobState {
    /// Returns whether no future transition is expected.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::TimedOut | Self::Cancelled
        )
    }
}
