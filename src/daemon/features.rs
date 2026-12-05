// SPDX-License-Identifier: Apache-2.0

const ENABLED_FEATURES: &[&str] = &[
    #[cfg(feature = "core-network")]
    "core-network",
    #[cfg(feature = "virtual-l2")]
    "virtual-l2",
    #[cfg(feature = "virtual-l3")]
    "virtual-l3",
    #[cfg(feature = "wifi")]
    "wifi",
    #[cfg(feature = "dns-cache")]
    "dns-cache",
    #[cfg(feature = "ovs")]
    "ovs",
    #[cfg(feature = "macsec")]
    "macsec",
    #[cfg(feature = "ipsec")]
    "ipsec",
];

/// Returns the build features linked into this daemon.
#[must_use]
pub fn enabled_features() -> Vec<String> {
    ENABLED_FEATURES.iter().map(ToString::to_string).collect()
}

/// Returns the stable daemon version line used by packaging checks.
#[must_use]
pub fn version_summary() -> String {
    let enabled = enabled_features();
    let enabled = if enabled.is_empty() {
        "no optional features".to_owned()
    } else {
        enabled.join(",")
    };
    format!(
        "zyrid {} (protocol {}, model {}; {enabled})",
        env!("CARGO_PKG_VERSION"),
        zyri_ipc::PROTOCOL_VERSION,
        zyri_ipc::model_contract_version()
    )
}
