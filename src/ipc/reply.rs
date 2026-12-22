// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::Error;

use crate::{
    request::RequestId,
    status::{Capabilities, Status},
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
    pub fn success(request_id: RequestId, payload: ReplyPayload) -> Self {
        Self {
            request_id,
            result: ReplyResult::Success {
                payload: Box::new(payload),
            },
        }
    }

    /// Creates a typed error reply.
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
        network_state_version: u32,
    },
    Status {
        status: Box<Status>,
    },
    Capabilities {
        capabilities: Capabilities,
    },
    Applied {
        revision: u64,
    },
    UpCompleted {
        name: String,
    },
    DownCompleted {
        name: String,
    },
    WifiConnectCompleted {
        ssid: String,
    },
    DesiredConfiguration {
        revision: u64,
        configuration_yaml: Option<String>,
    },
    RunningState {
        state_yaml: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        link_metadata: Vec<InterfaceMetadata>,
    },
    WifiScan {
        results: Vec<WifiScanResult>,
        active_ssids: Vec<String>,
    },
}

/// Kernel link facts which are not part of the public network-state YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceMetadata {
    pub name: String,
    pub ifindex: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alt_names: Vec<String>,
}
