// SPDX-License-Identifier: Apache-2.0

//! Runtime capability reporting.

use std::collections::BTreeSet;

use zyri::{
    Error, ErrorCode, ErrorContext, InterfaceKind, NetworkState, Retryability,
};
/// A supported runtime interface type and the capability group that provides
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceCapability {
    pub name: &'static str,
    pub feature: &'static str,
}

/// Interface capabilities available for the supplied capability groups.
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
            InterfaceCapability {
                name: "hsr",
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
                name: "ip-tunnel",
                feature: "virtual-l3",
            },
            InterfaceCapability {
                name: "wireguard",
                feature: "virtual-l3",
            },
        ]);
    }
    if features.iter().any(|feature| feature == "macsec") {
        capabilities.push(InterfaceCapability {
            name: "macsec",
            feature: "macsec",
        });
    }
    if features.iter().any(|feature| feature == "ipsec") {
        capabilities.push(InterfaceCapability {
            name: "ipsec",
            feature: "ipsec",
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

/// Commands exposed for the supplied capability groups and authorization role.
pub fn command_capabilities(
    features: &[String],
    privileged: bool,
) -> Vec<String> {
    let mut commands = vec![
        "ping".to_owned(),
        "capabilities".to_owned(),
        "show_config".to_owned(),
        "show_running".to_owned(),
    ];
    if features.iter().any(|feature| feature == "wifi") {
        commands.extend(["wifi_scan".to_owned(), "wifi_connect".to_owned()]);
    }
    if privileged && features.iter().any(|feature| feature == "core-network") {
        commands.extend([
            "apply".to_owned(),
            "up".to_owned(),
            "down".to_owned(),
        ]);
    }
    commands
}

/// Validates that a desired state only requests enabled capability groups.
///
/// This check runs before an operation is accepted, so an unavailable
/// capability cannot allocate worker state or mutate the kernel.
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

    if desired.profiles().next().is_some()
        || desired
            .routes
            .config
            .as_ref()
            .is_some_and(|routes| !routes.is_empty())
        || desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .is_some_and(|rules| !rules.is_empty())
        || desired
            .radio
            .as_ref()
            .is_some_and(|radio| !radio.is_empty())
    {
        require(
            "core-network",
            "network interfaces, routes, rules, and radio control require the \
             core-network capability",
            None,
        )?;
    }
    for profile in desired.profiles() {
        let Some(kind) = profile.kind().ok() else {
            continue;
        };
        match kind {
            InterfaceKind::Loopback | InterfaceKind::Ethernet => {
                require(
                    "core-network",
                    "static network interfaces require the core-network \
                     capability",
                    Some(profile.profile_id()),
                )?;
            }
            InterfaceKind::Wifi => {
                require(
                    "core-network",
                    "Wi-Fi layer-3 configuration requires the core-network \
                     capability",
                    Some(profile.profile_id()),
                )?;
                require(
                    "wifi",
                    "Wi-Fi configuration requires the wifi capability",
                    Some(profile.profile_id()),
                )?;
            }
            InterfaceKind::Dummy
            | InterfaceKind::Veth
            | InterfaceKind::Bridge
            | InterfaceKind::Bond
            | InterfaceKind::Hsr => {
                require(
                    "virtual-l2",
                    "virtual L2 interfaces require the virtual-l2 capability",
                    Some(profile.profile_id()),
                )?;
            }
            InterfaceKind::Vlan
            | InterfaceKind::IpVlan
            | InterfaceKind::Vrf
            | InterfaceKind::Vxlan
            | InterfaceKind::IpTunnel
            | InterfaceKind::WireGuard => {
                require(
                    "virtual-l3",
                    "virtual L3 and tunnel interfaces require the virtual-l3 \
                     capability",
                    Some(profile.profile_id()),
                )?;
            }
            InterfaceKind::Macsec => {
                require(
                    "macsec",
                    "MACsec interfaces require the macsec capability",
                    Some(profile.profile_id()),
                )?;
            }
            InterfaceKind::Ipsec => {
                require(
                    "ipsec",
                    "IPsec connections require the ipsec capability",
                    Some(profile.profile_id()),
                )?;
            }
        }
    }
    if !desired.virtual_links().is_empty() {
        require(
            "virtual-l2",
            "virtual links require the virtual-l2 capability",
            None,
        )?;
    }
    if !desired.wifi().is_empty() {
        require(
            "wifi",
            "Wi-Fi configuration requires the wifi capability",
            None,
        )?;
    }
    if desired.resolver().is_some() {
        require(
            "dns-cache",
            "resolver-file ownership requires the dns-cache capability",
            None,
        )?;
    }
    if desired.cache().ok().flatten().is_some() {
        require(
            "dns-cache",
            "DNS cache configuration requires the dns-cache capability",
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
