#![forbid(unsafe_code)]

#[cfg(feature = "dns-cache")]
use zyri_dns as _;
#[cfg(feature = "ipsec")]
use zyri_ipsec as _;
#[cfg(feature = "macsec")]
use zyri_macsec as _;
#[cfg(feature = "ovs")]
use zyri_ovs as _;
#[cfg(feature = "wifi")]
use zyri_wifi as _;
#[cfg(feature = "core-network")]
use {zyri_engine as _, zyri_linux as _};

const ENABLED_FEATURES: &[&str] = &[
    #[cfg(feature = "core-network")]
    "core-network",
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

fn main() {
    let enabled = ENABLED_FEATURES.join(",");
    let enabled = if enabled.is_empty() {
        "no optional features".to_owned()
    } else {
        enabled
    };
    println!("zyrid {} ({enabled})", env!("CARGO_PKG_VERSION"));
}
