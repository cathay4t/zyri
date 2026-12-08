// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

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
    /// Validates and applies a partial desired configuration asynchronously.
    Apply {
        /// Opaque public YAML network state.
        configuration_yaml: String,
        job_deadline_ms: u64,
        #[serde(default)]
        options: ApplyOptions,
    },
    /// Activates one saved interface or profile without changing the durable
    /// configuration.
    Up {
        name: String,
        job_deadline_ms: u64,
    },
    /// Deactivates one saved interface or profile without changing the
    /// durable configuration.
    Down {
        name: String,
        job_deadline_ms: u64,
    },
    /// Returns the current durable desired configuration.
    ShowConfig {
        #[serde(default)]
        include_secrets: bool,
    },
    /// Returns the current running network state using the public schema.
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

/// Optional behavior for one apply transaction.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ApplyOptions {
    /// Skip the post-apply verification stage.
    #[serde(default)]
    pub no_verify: bool,
    /// Apply the runtime state without updating durable configuration.
    #[serde(default)]
    pub memory_only: bool,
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
            } | Self::ShowConfig {
                include_secrets: true,
            } | Self::Cancel { .. }
                | Self::Apply { .. }
                | Self::Up { .. }
                | Self::Down { .. }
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
            Self::Up { .. } => "up",
            Self::Down { .. } => "down",
            Self::ShowConfig { .. } => "show_config",
            Self::ShowRunning => "show_running",
            Self::WifiScan { .. } => "wifi_scan",
            Self::WifiControl { .. } => "wifi_control",
            Self::WifiConnect { .. } => "wifi_connect",
            Self::StartControlJob { .. } => "start_control_job",
        }
    }
}
