// SPDX-License-Identifier: Apache-2.0

//! Build-time feature and runtime capability reporting.

use std::collections::BTreeSet;

use zyri::{
    Error, ErrorCode, ErrorContext, InterfaceKind, NetworkState, Retryability,
};
use zyri_ipc::BuildProfile;

/// A supported runtime interface type and the feature that provides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceCapability {
    pub name: &'static str,
    pub feature: &'static str,
}

/// Interface capabilities available in a build with the supplied features.
#[must_use]
pub fn interface_capabilities(features: &[String]) -> Vec<InterfaceCapability> {
    if !features.iter().any(|feature| feature == "core-network") {
        return Vec::new();
    }
    let mut capabilities = vec![
        InterfaceCapability {
            name: "loopback",
            feature: "core-network",
        },
        InterfaceCapability {
            name: "ethernet",
            feature: "core-network",
        },
    ];
    if features.iter().any(|feature| feature == "virtual-l2") {
        capabilities.extend([
            InterfaceCapability {
                name: "dummy",
                feature: "virtual-l2",
            },
            InterfaceCapability {
                name: "veth",
                feature: "virtual-l2",
            },
            InterfaceCapability {
                name: "bridge",
                feature: "virtual-l2",
            },
            InterfaceCapability {
                name: "bond",
                feature: "virtual-l2",
            },
        ]);
    }
    if features.iter().any(|feature| feature == "virtual-l3") {
        capabilities.extend([
            InterfaceCapability {
                name: "vlan",
                feature: "virtual-l3",
            },
            InterfaceCapability {
                name: "ipvlan",
                feature: "virtual-l3",
            },
            InterfaceCapability {
                name: "vrf",
                feature: "virtual-l3",
            },
            InterfaceCapability {
                name: "vxlan",
                feature: "virtual-l3",
            },
            InterfaceCapability {
                name: "wireguard",
                feature: "virtual-l3",
            },
        ]);
    }
    if features.iter().any(|feature| feature == "ovs") {
        capabilities.push(InterfaceCapability {
            name: "ovs_bridge",
            feature: "ovs",
        });
    }
    if features.iter().any(|feature| feature == "macsec") {
        capabilities.push(InterfaceCapability {
            name: "macsec",
            feature: "macsec",
        });
    }
    if features.iter().any(|feature| feature == "wifi") {
        capabilities.push(InterfaceCapability {
            name: "wifi",
            feature: "wifi",
        });
    }
    capabilities
}

/// Stable build profiles that are exercised by the feature matrix.
#[must_use]
pub fn build_profiles() -> Vec<BuildProfile> {
    [
        ("embedded-minimal", &[][..]),
        ("embedded-wifi", &["core-network", "wifi"][..]),
        ("embedded-router", &["core-network", "dns-cache"][..]),
        ("laptop", &["core-network", "wifi", "dns-cache"][..]),
        (
            "server",
            &[
                "core-network",
                "virtual-l2",
                "virtual-l3",
                "wifi",
                "dns-cache",
            ][..],
        ),
        (
            "full",
            &[
                "core-network",
                "virtual-l2",
                "virtual-l3",
                "wifi",
                "dns-cache",
                "ovs",
                "macsec",
                "ipsec",
            ][..],
        ),
    ]
    .into_iter()
    .map(|(name, features)| BuildProfile {
        name: name.to_owned(),
        features: features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect(),
    })
    .collect()
}

/// Commands exposed by one daemon build and authorization role.
#[must_use]
pub fn command_capabilities(
    features: &[String],
    privileged: bool,
) -> Vec<String> {
    let mut commands = vec![
        "ping".to_owned(),
        "status".to_owned(),
        "capabilities".to_owned(),
        "jobs".to_owned(),
        "job_status".to_owned(),
        "wait_for_job".to_owned(),
        "cancel".to_owned(),
        "start_control_job".to_owned(),
        "show_config".to_owned(),
        "show_running".to_owned(),
        "status_fresh".to_owned(),
    ];
    if features.iter().any(|feature| feature == "wifi") {
        commands.extend([
            "wifi_scan".to_owned(),
            "wifi_control".to_owned(),
            "wifi_connect".to_owned(),
        ]);
    }
    if privileged && features.iter().any(|feature| feature == "core-network") {
        commands.push("apply".to_owned());
    }
    commands
}

/// Validates that a desired state only requests capabilities in this build.
///
/// This check runs before a job is created, so a disabled feature cannot
/// allocate worker state or mutate the kernel.
pub fn validate_configuration(
    desired: &NetworkState,
    features: &[String],
) -> Result<(), Error> {
    let enabled = features.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let require =
        |feature: &'static str, detail: &str, profile: Option<&str>| {
            if enabled.contains(feature) {
                Ok(())
            } else {
                Err(unsupported(feature, detail, profile))
            }
        };

    if !desired.profiles.is_empty()
        || !desired.routes.is_empty()
        || !desired.rules.is_empty()
    {
        require(
            "core-network",
            "network interfaces, routes, and rules require the core-network \
             feature",
            None,
        )?;
    }
    for profile in &desired.profiles {
        match profile.kind {
            InterfaceKind::Loopback | InterfaceKind::Ethernet => {
                require(
                    "core-network",
                    "static network interfaces require the core-network \
                     feature",
                    Some(&profile.id),
                )?;
            }
            InterfaceKind::Wifi => {
                require(
                    "core-network",
                    "Wi-Fi layer-3 configuration requires the core-network \
                     feature",
                    Some(&profile.id),
                )?;
                require(
                    "wifi",
                    "Wi-Fi configuration requires the wifi feature",
                    Some(&profile.id),
                )?;
            }
            InterfaceKind::Dummy
            | InterfaceKind::Veth
            | InterfaceKind::Bridge
            | InterfaceKind::Bond => {
                require(
                    "virtual-l2",
                    "virtual L2 interfaces require the virtual-l2 feature",
                    Some(&profile.id),
                )?;
            }
            InterfaceKind::Vlan
            | InterfaceKind::IpVlan
            | InterfaceKind::Vrf
            | InterfaceKind::Vxlan
            | InterfaceKind::WireGuard => {
                require(
                    "virtual-l3",
                    "virtual L3 and tunnel interfaces require the virtual-l3 \
                     feature",
                    Some(&profile.id),
                )?;
            }
            InterfaceKind::OvsBridge => {
                require(
                    "ovs",
                    "Open vSwitch bridges require the ovs feature",
                    Some(&profile.id),
                )?;
            }
            InterfaceKind::Macsec => {
                require(
                    "macsec",
                    "MACsec interfaces require the macsec feature",
                    Some(&profile.id),
                )?;
            }
        }
    }
    if !desired.virtual_links.is_empty() {
        require(
            "virtual-l2",
            "virtual links require the virtual-l2 feature",
            None,
        )?;
    }
    if !desired.wifi.is_empty() {
        require(
            "wifi",
            "Wi-Fi configuration requires the wifi feature",
            None,
        )?;
    }
    if desired.resolver.is_some() {
        require(
            "dns-cache",
            "resolver-file ownership requires the dns-cache feature",
            None,
        )?;
    }
    if desired.cache.is_some() {
        require(
            "dns-cache",
            "DNS cache configuration requires the dns-cache feature",
            None,
        )?;
    }
    Ok(())
}

fn unsupported(
    feature: &'static str,
    detail: &str,
    profile: Option<&str>,
) -> Error {
    let mut context = ErrorContext::default()
        .with_operation("validate_capabilities")
        .with_resource_id(feature);
    if let Some(profile) = profile {
        context = context.with_profile(profile);
    }
    Error::new(
        ErrorCode::UnsupportedCapability,
        detail,
        Retryability::Never,
    )
    .with_context(context)
}

#[cfg(test)]
#[path = "unit_tests/capabilities.rs"]
mod tests;
