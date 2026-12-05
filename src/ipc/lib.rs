// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Versioned, bounded wire contracts for the `zyri` client and `zyrid` daemon.

mod client;
mod constants;
mod encoding;
mod error;
mod frame;
mod handshake;
mod network_state;
mod reply;
mod request;
mod secret;
mod status;
mod wifi_scan;

pub use client::Client;
pub use constants::{
    DEFAULT_REQUEST_DEADLINE_MS, DEFAULT_SOCKET_PATH, EVENT_QUEUE_CAPACITY,
    FRAME_READ_POLL_INTERVAL_MS, HANDSHAKE_TIMEOUT_MS, JOB_QUEUE_CAPACITY,
    MAX_FRAME_BYTES, MAX_REQUEST_DEADLINE_MS, PROTOCOL_VERSION,
    REDACTED_SECRET, model_contract_version,
};
pub use encoding::{from_yaml, to_json_pretty, to_yaml};
pub use error::{ConnectionFailure, protocol_error};
pub use frame::{
    FrameError, read_frame, read_frame_with_deadline,
    read_frame_with_deadline_and_cancel, write_frame,
    write_frame_with_deadline, write_frame_with_deadline_and_cancel,
};
pub use handshake::{ClientHello, ServerHello};
pub use network_state::{
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkBondConfig,
    NetworkBondMode, NetworkBondOptions, NetworkBondPort, NetworkBridgeConfig,
    NetworkBridgeOptions, NetworkBridgePort, NetworkBridgeStpOptions,
    NetworkDnsClient, NetworkDnsResolver, NetworkInterface,
    NetworkInterfaceState, NetworkInterfaceType, NetworkIpAddr, NetworkIpv4,
    NetworkIpv6, NetworkLinkState, NetworkRoute, NetworkRouteRule,
    NetworkRouteRuleAction, NetworkRouteRules, NetworkRouteType, NetworkRoutes,
    NetworkState, NetworkStateSection, NetworkVethConfig, NetworkWifiAuthType,
    NetworkWifiConfig, NetworkWifiState, merge_network_states,
    network_state_section_to_yaml, network_state_to_yaml, wifi_signal_percent,
};
pub use reply::{Reply, ReplyPayload, ReplyResult};
pub use request::{ApplyOptions, Command, JobId, Request, RequestId};
pub use secret::SecretValue;
pub use status::{
    AccessInfo, BootActivationState, BootActivationStatus, Capabilities,
    Dhcp4SessionState, Dhcp4SessionStatus, Dhcp4Status, Dhcp6SessionState,
    Dhcp6SessionStatus, Ipv6Status, JobDetails, JobState, JobSummary,
    MacsecLinkStatus, MacsecStatus, OvsBridgeStatus, OvsPortStatus, OvsStatus,
    PersistenceSource, PersistenceState, PersistenceStatus, RaSessionState,
    RaSessionStatus, RestorePolicy, Status, WifiLinkStatus, WifiStatus,
};
pub use wifi_scan::{
    WifiAuthType, WifiAuthTypeDetailed, WifiScanResult, format_wifi_scan_table,
    signal_dbm_to_percent, wifi_scan_results_to_yaml,
};

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
