// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Versioned, bounded wire contracts for the `zyri` client and `zyrid` daemon.

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned,
};
use zyri_model::{
    ContractVersion, DhcpLease4, DhcpLease6, DnsCacheStatus, Error, ErrorCode,
    LinkId, ObservationHealth, ObservedSnapshot, ResolverFacts, ResolverStatus,
    Retryability, RouterAdvertisementFacts, WifiLinkState, WifiObserved,
    WifiRfkillState,
};

mod network_state;
mod wifi_scan;

pub use network_state::{
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkDnsClient,
    NetworkDnsResolver, NetworkInterface, NetworkInterfaceState,
    NetworkInterfaceType, NetworkIpAddr, NetworkIpv4, NetworkIpv6,
    NetworkLinkState, NetworkRoute, NetworkRouteRule, NetworkRouteRuleAction,
    NetworkRouteRules, NetworkRouteType, NetworkRoutes, NetworkState,
    NetworkWifiAuthType, NetworkWifiConfig, NetworkWifiState,
    network_state_to_yaml, wifi_signal_percent,
};
pub use wifi_scan::{
    WifiAuthType, WifiAuthTypeDetailed, WifiScanResult, format_wifi_scan_table,
    signal_dbm_to_percent, wifi_scan_results_to_yaml,
};

/// Version of the wire protocol. It is independent of the model version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default control socket used by both binaries.
pub const DEFAULT_SOCKET_PATH: &str = "/run/zyri/zyri.sock";

/// Largest accepted or emitted frame body in bytes.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Time allowed for the version handshake.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 2_000;

/// Poll interval used while enforcing an absolute frame deadline.
pub const FRAME_READ_POLL_INTERVAL_MS: u64 = 100;

/// Default deadline attached to an ordinary request.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Largest deadline a client may request.
pub const MAX_REQUEST_DEADLINE_MS: u64 = 30_000;

/// Bounded daemon job queue capacity.
pub const JOB_QUEUE_CAPACITY: usize = 32;

/// Bounded daemon event queue capacity.
pub const EVENT_QUEUE_CAPACITY: usize = 256;

/// Text substituted for secret values that are not authorized for exposure.
pub const REDACTED_SECRET: &str = "[redacted]";

/// Returns the model contract used by this protocol version.
#[must_use]
pub const fn model_contract_version() -> ContractVersion {
    ContractVersion::CURRENT
}

/// Client opening message sent exactly once per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u16,
    pub model_version: ContractVersion,
}

impl ClientHello {
    /// Constructs the hello for the protocol implemented by this crate.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
        }
    }
}

/// Server handshake result. Rejections still identify the daemon's versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerHello {
    Accepted {
        protocol_version: u16,
        model_version: ContractVersion,
    },
    Rejected {
        protocol_version: u16,
        model_version: ContractVersion,
        error: Box<Error>,
    },
}

impl ServerHello {
    /// Builds an acceptance for the current protocol.
    #[must_use]
    pub const fn accepted() -> Self {
        Self::Accepted {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
        }
    }

    /// Builds a version-incompatibility rejection.
    #[must_use]
    pub fn rejected(message: impl Into<String>) -> Self {
        Self::rejected_with(protocol_error(message))
    }

    /// Builds a rejection carrying an existing typed error.
    #[must_use]
    pub fn rejected_with(error: Error) -> Self {
        Self::Rejected {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
            error: Box::new(error),
        }
    }
}

/// Client-generated request identifier.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(transparent)]
pub struct RequestId(u64);

impl RequestId {
    /// Constructs a request identifier. Zero is reserved and rejected by the
    /// daemon.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable job identifier.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(transparent)]
pub struct JobId(u64);

impl JobId {
    /// Constructs a job identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for JobId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::str::FromStr for JobId {
    type Err = std::num::ParseIntError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

/// One request after a successful handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub request_id: RequestId,
    pub deadline_ms: u64,
    pub command: Command,
}

impl Request {
    /// Returns whether this command exposes secret material or changes state.
    #[must_use]
    pub const fn requires_root(&self) -> bool {
        self.command.requires_root()
    }
}

/// Commands implemented by the daemon control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Command {
    Ping,
    Status {
        #[serde(default)]
        include_secrets: bool,
        #[serde(default)]
        fresh: bool,
    },
    Capabilities,
    Jobs,
    JobStatus {
        job_id: JobId,
    },
    WaitForJob {
        job_id: JobId,
    },
    Cancel {
        job_id: JobId,
    },
    /// Validates and applies a complete desired configuration asynchronously.
    Apply {
        /// YAML network state using the nipart schema.
        configuration: String,
        job_deadline_ms: u64,
    },
    /// Returns the current durable desired configuration.
    ShowConfig,
    /// Returns the current running network state using the nipart schema.
    ShowRunning,
    /// Scans for or dumps Wi-Fi scan results.
    WifiScan {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hidden_ssids: Vec<String>,
        #[serde(default)]
        dump: bool,
    },
    /// Enables or disables all Wi-Fi activity without changing saved state.
    WifiControl {
        enabled: bool,
    },
    /// Connects one Wi-Fi network and waits for association.
    WifiConnect {
        ssid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        hidden: bool,
        job_deadline_ms: u64,
    },
    /// Starts a control-plane-only staged job used to exercise the job
    /// substrate. It performs no kernel or interface work.
    StartControlJob {
        stage_delay_ms: u64,
        job_deadline_ms: u64,
    },
}

impl Command {
    /// Returns whether this command requires root privileges.
    #[must_use]
    pub const fn requires_root(&self) -> bool {
        matches!(
            self,
            Self::Status {
                include_secrets: true,
                ..
            } | Self::Cancel { .. }
                | Self::Apply { .. }
                | Self::WifiScan { dump: false, .. }
                | Self::WifiControl { .. }
                | Self::WifiConnect { .. }
                | Self::StartControlJob { .. }
        )
    }

    /// Returns the stable operation name used in typed error context.
    #[must_use]
    pub const fn operation_name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Status { .. } => "status",
            Self::Capabilities => "capabilities",
            Self::Jobs => "jobs",
            Self::JobStatus { .. } => "job_status",
            Self::WaitForJob { .. } => "wait_for_job",
            Self::Cancel { .. } => "cancel",
            Self::Apply { .. } => "apply",
            Self::ShowConfig => "show_config",
            Self::ShowRunning => "show_running",
            Self::WifiScan { .. } => "wifi_scan",
            Self::WifiControl { .. } => "wifi_control",
            Self::WifiConnect { .. } => "wifi_connect",
            Self::StartControlJob { .. } => "start_control_job",
        }
    }
}

/// Reply envelope preserving the request identifier and typed outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub request_id: RequestId,
    pub result: ReplyResult,
}

impl Reply {
    /// Creates a successful typed reply.
    #[must_use]
    pub fn success(request_id: RequestId, payload: ReplyPayload) -> Self {
        Self {
            request_id,
            result: ReplyResult::Success {
                payload: Box::new(payload),
            },
        }
    }

    /// Creates a typed error reply.
    #[must_use]
    pub const fn error(request_id: RequestId, error: Error) -> Self {
        Self {
            request_id,
            result: ReplyResult::Error { error },
        }
    }
}

/// Success or failure without a generic JSON value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReplyResult {
    Success { payload: Box<ReplyPayload> },
    Error { error: Error },
}

/// Typed successful command bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplyPayload {
    Pong {
        daemon_version: String,
        protocol_version: u16,
        model_version: ContractVersion,
    },
    Status {
        status: Box<Status>,
    },
    Capabilities {
        capabilities: Capabilities,
    },
    Jobs {
        jobs: Vec<JobSummary>,
    },
    Job {
        job: JobDetails,
    },
    DesiredConfiguration {
        revision: u64,
        configuration: Option<Box<NetworkState>>,
    },
    RunningState {
        state: Box<NetworkState>,
    },
    WifiScan {
        results: Vec<WifiScanResult>,
        active_ssids: Vec<String>,
    },
    WifiControl {
        enabled: bool,
    },
}

/// Serialization-time secret wrapper.
///
/// A redacted value retains no serialized secret material. The daemon only
/// constructs a revealed value after root authorization.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    value: String,
    revealed: bool,
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretValue")
            .field("value", &REDACTED_SECRET)
            .field("revealed", &self.revealed)
            .finish()
    }
}

impl SecretValue {
    /// Stores secret material but serializes only the redaction marker.
    #[must_use]
    pub fn redacted(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            revealed: false,
        }
    }

    /// Marks secret material for exposure. Callers must enforce root access.
    #[must_use]
    pub fn revealed(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            revealed: true,
        }
    }

    /// Returns whether serialization exposes the underlying value.
    #[must_use]
    pub const fn is_revealed(&self) -> bool {
        self.revealed
    }

    /// Returns the serialized representation.
    #[must_use]
    pub fn serialized(&self) -> &str {
        if self.revealed {
            &self.value
        } else {
            REDACTED_SECRET
        }
    }
}

impl Serialize for SecretValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.serialized())
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        let revealed = value != REDACTED_SECRET;
        Ok(Self { value, revealed })
    }
}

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
    pub association_generation: u64,
    pub scan_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<WifiObserved>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_key: Option<String>,
    pub rfkill: WifiRfkillState,
    pub attempts: u32,
    pub scan_in_flight: bool,
    pub scan_queued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Aggregate Wi-Fi runtime health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiStatus {
    pub links: Vec<WifiLinkStatus>,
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
    pub job_count: usize,
    pub running_job_count: usize,
    pub secret_material: SecretValue,
    pub persistence: PersistenceStatus,
    pub dhcp: Dhcp4Status,
    pub ipv6: Ipv6Status,
    pub wifi: WifiStatus,
    pub resolver: ResolverFacts,
    pub resolver_file: ResolverStatus,
    pub dns_cache: DnsCacheStatus,
    pub observed: Option<ObservedSnapshot>,
    pub observation: Option<ObservationHealth>,
}

/// Commands and compiled build features reported by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub protocol_version: u16,
    pub model_version: ContractVersion,
    pub features: Vec<String>,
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

/// Typed connection-level failure used before a request can be associated
/// with a request ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionFailure {
    pub error: Error,
}

/// Typed frame decoding and encoding failures.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    ZeroLength,
    TooLarge { length: usize, maximum: usize },
    InvalidJson(serde_json::Error),
    TooLargeAfterEncoding { length: usize, maximum: usize },
}

impl FrameError {
    /// Maps framing failures to stable public errors.
    #[must_use]
    pub fn into_error(self, operation: impl Into<String>) -> Error {
        match self {
            Self::Io(error) => Error::from_io(operation, &error),
            Self::ZeroLength => protocol_error("frame length must not be zero"),
            Self::TooLarge { length, maximum } => protocol_error(format!(
                "frame length {length} exceeds maximum {maximum}"
            )),
            Self::InvalidJson(error) => {
                protocol_error(format!("invalid JSON frame: {error}"))
            }
            Self::TooLargeAfterEncoding { length, maximum } => {
                protocol_error(format!(
                    "encoded frame length {length} exceeds maximum {maximum}"
                ))
            }
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::ZeroLength => formatter.write_str("zero-length frame"),
            Self::TooLarge { length, maximum } => {
                write!(
                    formatter,
                    "frame length {length} exceeds maximum {maximum}"
                )
            }
            Self::InvalidJson(error) => {
                write!(formatter, "invalid JSON: {error}")
            }
            Self::TooLargeAfterEncoding { length, maximum } => write!(
                formatter,
                "encoded frame length {length} exceeds maximum {maximum}"
            ),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidJson(error) => Some(error),
            Self::ZeroLength
            | Self::TooLarge { .. }
            | Self::TooLargeAfterEncoding { .. } => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Reads one length-prefixed frame and decodes it directly into `T`.
pub fn read_frame<T, R>(reader: &mut R) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
{
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header)?;
    read_frame_body_until(reader, header, None, || false)
}

/// Reads one length-prefixed frame and enforces one absolute read deadline.
///
/// The caller must configure the underlying reader with a finite per-read
/// timeout so this function regains control to check the absolute deadline.
pub fn read_frame_with_deadline<T, R>(
    reader: &mut R,
    deadline: Instant,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
{
    read_frame_with_deadline_and_cancel(reader, deadline, || false)
}

/// Reads one frame, enforcing an absolute deadline and cooperative
/// cancellation between every partial read.
pub fn read_frame_with_deadline_and_cancel<T, R, F>(
    reader: &mut R,
    deadline: Instant,
    cancelled: F,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
    F: Fn() -> bool,
{
    let mut header = [0_u8; 4];
    read_exact_until(reader, &mut header, deadline, &cancelled)?;
    read_frame_body_until(reader, header, Some(deadline), &cancelled)
}

fn read_frame_body_until<T, R, F>(
    reader: &mut R,
    header: [u8; 4],
    deadline: Option<Instant>,
    cancelled: F,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
    F: Fn() -> bool,
{
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(FrameError::ZeroLength);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            length,
            maximum: MAX_FRAME_BYTES,
        });
    }

    let mut body = vec![0_u8; length];
    if let Some(deadline) = deadline {
        read_exact_until(reader, &mut body, deadline, cancelled)?;
    } else {
        reader.read_exact(&mut body)?;
    }
    serde_json::from_slice(&body).map_err(FrameError::InvalidJson)
}

fn read_exact_until<R, F>(
    reader: &mut R,
    buffer: &mut [u8],
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    R: Read,
    F: Fn() -> bool,
{
    let mut filled = 0;
    while filled < buffer.len() {
        if cancelled() {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "frame read cancelled",
            )));
        }
        if Instant::now() >= deadline {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute frame read deadline exceeded",
            )));
        }
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(FrameError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "frame ended before its declared length",
                )));
            }
            Ok(read) => filled += read,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(())
}

/// Encodes one typed value directly as a length-prefixed JSON frame.
pub fn write_frame<T, W>(writer: &mut W, value: &T) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let (header, body) = encode_frame(value)?;
    writer.write_all(&header)?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Encodes one frame and enforces one absolute write deadline.
///
/// The caller must configure the underlying writer with a finite per-write
/// timeout so this function regains control to check the absolute deadline.
pub fn write_frame_with_deadline<T, W>(
    writer: &mut W,
    value: &T,
    deadline: Instant,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let (header, body) = encode_frame(value)?;
    write_all_until(writer, &header, deadline, || false)?;
    write_all_until(writer, &body, deadline, || false)?;
    writer.flush()?;
    Ok(())
}

/// Encodes one frame, enforcing an absolute deadline and cooperative
/// cancellation on every partial write.
pub fn write_frame_with_deadline_and_cancel<T, W, F>(
    writer: &mut W,
    value: &T,
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
    F: Fn() -> bool,
{
    let (header, body) = encode_frame(value)?;
    write_all_until(writer, &header, deadline, &cancelled)?;
    write_all_until(writer, &body, deadline, &cancelled)?;
    writer.flush()?;
    Ok(())
}

fn encode_frame<T>(value: &T) -> Result<([u8; 4], Vec<u8>), FrameError>
where
    T: Serialize + ?Sized,
{
    let body = serde_json::to_vec(value).map_err(FrameError::InvalidJson)?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLargeAfterEncoding {
            length: body.len(),
            maximum: MAX_FRAME_BYTES,
        });
    }
    let length = u32::try_from(body.len()).map_err(|_| {
        FrameError::TooLargeAfterEncoding {
            length: body.len(),
            maximum: MAX_FRAME_BYTES,
        }
    })?;
    if length == 0 {
        return Err(FrameError::ZeroLength);
    }
    Ok((length.to_be_bytes(), body))
}

fn write_all_until<W, F>(
    writer: &mut W,
    buffer: &[u8],
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    W: Write,
    F: Fn() -> bool,
{
    let mut written = 0;
    while written < buffer.len() {
        if cancelled() {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "frame write cancelled",
            )));
        }
        if Instant::now() >= deadline {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute frame write deadline exceeded",
            )));
        }
        match writer.write(&buffer[written..]) {
            Ok(0) => {
                return Err(FrameError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "frame writer stopped making progress",
                )));
            }
            Ok(count) => written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(())
}

/// Serializes a status-style reply as pretty JSON for the command line.
pub fn to_json_pretty<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(value)
}

/// Serializes a value as YAML for configuration and state files.
pub fn to_yaml<T: Serialize>(value: &T) -> Result<String, rmsd_yaml::Error> {
    rmsd_yaml::to_string(value)
}

/// Decodes one YAML configuration or state document.
pub fn from_yaml<T: DeserializeOwned>(
    value: &[u8],
) -> Result<T, rmsd_yaml::Error> {
    rmsd_yaml::from_reader(value)
}

/// Creates a stable protocol error.
#[must_use]
pub fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::Protocol,
        message,
        Retryability::AfterExternalChange,
    )
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Cursor, Read, Write},
        thread,
        time::{Duration, Instant},
    };

    use super::{
        ClientHello, FrameError, MAX_FRAME_BYTES, Request, RequestId,
        SecretValue, read_frame, read_frame_with_deadline,
        read_frame_with_deadline_and_cancel, write_frame,
        write_frame_with_deadline, write_frame_with_deadline_and_cancel,
    };

    struct SlowByteReader {
        inner: Cursor<Vec<u8>>,
        delay: Duration,
    }

    impl Read for SlowByteReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            thread::sleep(self.delay);
            let length = buffer.len().min(1);
            self.inner.read(&mut buffer[..length])
        }
    }

    struct SlowByteWriter {
        delay: Duration,
    }

    impl Write for SlowByteWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            thread::sleep(self.delay);
            Ok(buffer.len().min(1))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn typed_frame_round_trip() {
        let request = Request {
            request_id: RequestId::new(7),
            deadline_ms: 500,
            command: super::Command::Ping,
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).expect("encode");
        let decoded: Request =
            read_frame(&mut Cursor::new(bytes)).expect("decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn apply_configuration_round_trips_without_generic_json() {
        let request = Request {
            request_id: RequestId::new(8),
            deadline_ms: 500,
            command: super::Command::Apply {
                configuration: "version: 1\ninterfaces: []\n".to_owned(),
                job_deadline_ms: 30_000,
            },
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).expect("encode");
        let decoded: Request =
            read_frame(&mut Cursor::new(bytes)).expect("decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn zero_length_frame_is_rejected() {
        let result: Result<ClientHello, _> =
            read_frame(&mut Cursor::new([0_u8; 4]));
        assert!(matches!(result, Err(FrameError::ZeroLength)));
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let header = u32::try_from(MAX_FRAME_BYTES + 1)
            .expect("test frame size")
            .to_be_bytes();
        let result: Result<ClientHello, _> =
            read_frame(&mut Cursor::new(header));
        assert!(matches!(result, Err(FrameError::TooLarge { .. })));
    }

    #[test]
    fn absolute_frame_deadline_rejects_slow_byte_drips() {
        let mut reader = SlowByteReader {
            inner: Cursor::new(128_u32.to_be_bytes().to_vec()),
            delay: Duration::from_millis(15),
        };
        let deadline = Instant::now() + Duration::from_millis(20);

        let result: Result<ClientHello, _> =
            read_frame_with_deadline(&mut reader, deadline);
        assert!(matches!(
            result,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn absolute_frame_deadline_rejects_slow_write_progress() {
        let mut writer = SlowByteWriter {
            delay: Duration::from_millis(15),
        };
        let deadline = Instant::now() + Duration::from_millis(20);

        let result = write_frame_with_deadline(
            &mut writer,
            &ClientHello::current(),
            deadline,
        );
        assert!(matches!(
            result,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn frame_write_cancellation_is_checked_before_progress() {
        let mut writer = SlowByteWriter {
            delay: Duration::from_millis(1),
        };
        let result = write_frame_with_deadline_and_cancel(
            &mut writer,
            &ClientHello::current(),
            Instant::now() + Duration::from_secs(1),
            || true,
        );
        assert!(matches!(
            result,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::ConnectionAborted
        ));
    }

    #[test]
    fn frame_read_cancellation_is_checked_before_progress() {
        let mut reader = SlowByteReader {
            inner: Cursor::new(128_u32.to_be_bytes().to_vec()),
            delay: Duration::from_millis(1),
        };
        let result = read_frame_with_deadline_and_cancel::<ClientHello, _, _>(
            &mut reader,
            Instant::now() + Duration::from_secs(1),
            || true,
        );
        assert!(matches!(
            result,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::ConnectionAborted
        ));
    }

    #[test]
    fn truncated_frame_is_reported() {
        let mut bytes = vec![0_u8, 0, 0, 10];
        bytes.extend_from_slice(b"short");
        let result: Result<ClientHello, _> =
            read_frame(&mut Cursor::new(bytes));
        assert!(matches!(result, Err(FrameError::Io(_))));
    }

    #[test]
    fn secret_redaction_happens_during_serialization() {
        let redacted = SecretValue::redacted("top-secret");
        let json = serde_json::to_string(&redacted).expect("serialize");
        assert_eq!(json, "\"[redacted]\"");
        assert!(!json.contains("top-secret"));

        let revealed = SecretValue::revealed("root-only");
        let json = serde_json::to_string(&revealed).expect("serialize");
        assert_eq!(json, "\"root-only\"");
        assert!(!format!("{revealed:?}").contains("root-only"));
    }
}
