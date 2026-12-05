// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{ContractVersion, Error};

use crate::{
    network_state::NetworkState,
    request::RequestId,
    status::{Capabilities, JobDetails, JobSummary, Status},
    wifi_scan::WifiScanResult,
};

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
