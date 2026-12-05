// SPDX-License-Identifier: Apache-2.0

const CAPABILITY_GROUPS: &[&str] = &[
    "core-network",
    "virtual-l2",
    "virtual-l3",
    "wifi",
    "dns-cache",
    "ovs",
    "macsec",
    "ipsec",
];

/// Returns the capability groups compiled into this daemon.
#[must_use]
pub fn enabled_features() -> Vec<String> {
    CAPABILITY_GROUPS.iter().map(ToString::to_string).collect()
}

/// Returns the stable daemon version line used by packaging checks.
#[must_use]
pub fn version_summary() -> String {
    let enabled = enabled_features().join(",");
    format!(
        "zyrid {} (protocol {}, model {}; {enabled})",
        env!("CARGO_PKG_VERSION"),
        zyri_ipc::PROTOCOL_VERSION,
        zyri_ipc::model_contract_version()
    )
}
