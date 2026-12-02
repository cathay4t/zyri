// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::{
    Error, ErrorCode, InterfaceKind, InterfaceProfile, NetworkState,
    Retryability,
};

const MAX_PORTS_PER_CONTROLLER: usize = 128;
const MAX_LINK_NAME_BYTES: usize = 15;
const MIN_BRIDGE_PRIORITY: u16 = 0;
const MAX_BRIDGE_PRIORITY: u16 = 65_535;

/// Kernel virtual-link configuration attached to one interface profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VirtualLinkConfig {
    /// A Linux dummy link.
    Dummy,
    /// A veth pair. The configured profile owns the local end.
    Veth { peer: String },
    /// A Linux bridge controller and its ports.
    Bridge {
        #[serde(default)]
        ports: Vec<String>,
        #[serde(default)]
        options: BridgeOptions,
    },
    /// A Linux bonding controller and its ports.
    Bond {
        #[serde(default)]
        ports: Vec<String>,
        mode: BondMode,
        #[serde(default)]
        options: BondOptions,
    },
}

impl VirtualLinkConfig {
    /// Returns the required profile kind.
    #[must_use]
    pub const fn kind(&self) -> InterfaceKind {
        match self {
            Self::Dummy => InterfaceKind::Dummy,
            Self::Veth { .. } => InterfaceKind::Veth,
            Self::Bridge { .. } => InterfaceKind::Bridge,
            Self::Bond { .. } => InterfaceKind::Bond,
        }
    }

    /// Returns the controller ports, if this type is a controller.
    #[must_use]
    pub fn ports(&self) -> &[String] {
        match self {
            Self::Bridge { ports, .. } | Self::Bond { ports, .. } => ports,
            Self::Dummy | Self::Veth { .. } => &[],
        }
    }

    /// Returns whether the configuration must be recreated to change.
    #[must_use]
    pub fn requires_recreate(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dummy, Self::Dummy) => false,
            (Self::Veth { peer: left }, Self::Veth { peer: right }) => {
                left != right
            }
            (
                Self::Bridge { options: left, .. },
                Self::Bridge { options: right, .. },
            ) => left != right,
            (
                Self::Bond {
                    mode: left_mode,
                    options: left_options,
                    ..
                },
                Self::Bond {
                    mode: right_mode,
                    options: right_options,
                    ..
                },
            ) => left_mode != right_mode || left_options != right_options,
            _ => true,
        }
    }
}

/// One configured virtual link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLinkDesired {
    /// Profile ID that owns this link.
    pub profile: String,
    /// Virtual link type and attributes.
    #[serde(flatten)]
    pub config: VirtualLinkConfig,
}

impl VirtualLinkDesired {
    /// Returns the owning profile kind.
    #[must_use]
    pub const fn kind(&self) -> InterfaceKind {
        self.config.kind()
    }

    fn validate(&self, profile: &InterfaceProfile) -> Result<(), Error> {
        if self.profile != profile.id {
            return Err(invalid(format!(
                "virtual link references profile {:?}, but profile ID is {:?}",
                self.profile, profile.id
            )));
        }
        if self.kind() != profile.kind {
            return Err(invalid(format!(
                "virtual link for profile {:?} is {:?}, but profile kind is \
                 {:?}",
                self.profile,
                self.kind(),
                profile.kind
            )));
        }
        let crate::LinkSelector::Name(name) = &profile.selector else {
            return Err(invalid(format!(
                "virtual link profile {:?} must use a name selector",
                self.profile
            )));
        };
        validate_link_name(name, "virtual link name")?;
        match &self.config {
            VirtualLinkConfig::Dummy => {}
            VirtualLinkConfig::Veth { peer } => {
                validate_link_name(peer, "veth peer name")?;
                if peer == name {
                    return Err(invalid(format!(
                        "veth link {name:?} cannot peer with itself"
                    )));
                }
            }
            VirtualLinkConfig::Bridge { ports, options } => {
                validate_ports(ports)?;
                options.validate()?;
            }
            VirtualLinkConfig::Bond {
                ports,
                mode: _,
                options,
            } => {
                validate_ports(ports)?;
                options.validate()?;
            }
        }
        Ok(())
    }
}

/// Linux bridge options implemented by Zyri.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct BridgeOptions {
    #[serde(default)]
    pub stp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default)]
    pub vlan_filtering: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_default_pvid: Option<u16>,
    #[serde(default)]
    pub multicast_snooping: bool,
}

impl BridgeOptions {
    fn validate(&self) -> Result<(), Error> {
        if let Some(priority) = self.priority
            && !(MIN_BRIDGE_PRIORITY..=MAX_BRIDGE_PRIORITY).contains(&priority)
        {
            return Err(invalid(format!(
                "bridge priority {priority} is outside the supported range"
            )));
        }
        for (name, value) in [
            ("forward_delay", self.forward_delay),
            ("hello_time", self.hello_time),
            ("max_age", self.max_age),
        ] {
            if value == Some(0) {
                return Err(invalid(format!(
                    "bridge option {name} must be greater than zero"
                )));
            }
        }
        Ok(())
    }
}

/// Linux bonding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BondMode {
    BalanceRr,
    ActiveBackup,
    BalanceXor,
    Broadcast,
    #[serde(rename = "802.3ad")]
    Lacp,
    BalanceTlb,
    BalanceAlb,
}

/// Linux bonding options implemented by Zyri.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct BondOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub miimon: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downdelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_links: Option<u32>,
    #[serde(default)]
    pub use_carrier: bool,
}

impl BondOptions {
    fn validate(&self) -> Result<(), Error> {
        if self.miimon == Some(0)
            && (self.updelay.is_some() || self.downdelay.is_some())
        {
            return Err(invalid(
                "bond updelay and downdelay require a non-zero miimon",
            ));
        }
        if let Some(updelay) = self.updelay
            && let Some(miimon) = self.miimon
            && updelay % miimon != 0
        {
            return Err(invalid("bond updelay must be a multiple of miimon"));
        }
        if let Some(downdelay) = self.downdelay
            && let Some(miimon) = self.miimon
            && downdelay % miimon != 0
        {
            return Err(invalid("bond downdelay must be a multiple of miimon"));
        }
        Ok(())
    }
}

/// Validates virtual-link ownership, ports, and controller cycles.
pub(crate) fn validate_virtual_links(
    state: &NetworkState,
) -> Result<(), Error> {
    let profiles = state
        .profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut seen = HashSet::new();
    for link in &state.virtual_links {
        let Some(profile) = profiles.get(link.profile.as_str()) else {
            return Err(invalid(format!(
                "virtual link references unknown profile {:?}",
                link.profile
            )));
        };
        link.validate(profile)?;
        if !seen.insert(link.profile.as_str()) {
            return Err(invalid(format!(
                "duplicate virtual link for profile {:?}",
                link.profile
            )));
        }
        for port in link.config.ports() {
            let Some(port_profile) = profiles.get(port.as_str()) else {
                return Err(invalid(format!(
                    "virtual link profile {:?} references missing port \
                     profile {port:?}",
                    link.profile
                )));
            };
            if port_profile.id == link.profile {
                return Err(invalid(format!(
                    "virtual link profile {:?} cannot contain itself as a port",
                    link.profile
                )));
            }
        }
    }
    for profile in &state.profiles {
        let virtual_kind = matches!(
            profile.kind,
            InterfaceKind::Dummy
                | InterfaceKind::Veth
                | InterfaceKind::Bridge
                | InterfaceKind::Bond
        );
        if virtual_kind && !seen.contains(profile.id.as_str()) {
            return Err(invalid(format!(
                "virtual profile {:?} has no virtual link configuration",
                profile.id
            )));
        }
    }
    validate_graph(state)
}

fn validate_graph(state: &NetworkState) -> Result<(), Error> {
    let mut parent = std::collections::BTreeMap::new();
    for link in &state.virtual_links {
        for port in link.config.ports() {
            if let Some(existing) =
                parent.insert(port.clone(), link.profile.clone())
            {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to both {existing:?} and \
                     {:?}",
                    link.profile
                )));
            }
        }
    }
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for link in &state.virtual_links {
        visit(&link.profile, &parent, &mut visiting, &mut visited)?;
    }
    Ok(())
}

fn visit(
    profile: &str,
    parents: &std::collections::BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<(), Error> {
    if visited.contains(profile) {
        return Ok(());
    }
    if !visiting.insert(profile.to_owned()) {
        return Err(invalid(format!(
            "virtual link dependency cycle includes profile {profile:?}"
        )));
    }
    if let Some(parent) = parents.get(profile) {
        visit(parent, parents, visiting, visited)?;
    }
    visiting.remove(profile);
    visited.insert(profile.to_owned());
    Ok(())
}

fn validate_ports(ports: &[String]) -> Result<(), Error> {
    if ports.len() > MAX_PORTS_PER_CONTROLLER {
        return Err(invalid(format!(
            "controller contains {} ports; maximum is \
             {MAX_PORTS_PER_CONTROLLER}",
            ports.len()
        )));
    }
    let mut seen = HashSet::new();
    for port in ports {
        if port.is_empty() || port.chars().any(char::is_control) {
            return Err(invalid(
                "controller port profile IDs must not be empty or contain \
                 control characters",
            ));
        }
        if !seen.insert(port.as_str()) {
            return Err(invalid(format!(
                "controller contains duplicate port profile {port:?}"
            )));
        }
    }
    Ok(())
}

fn validate_link_name(name: &str, field: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > MAX_LINK_NAME_BYTES
        || name.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "{field} {name:?} must contain 1 to {MAX_LINK_NAME_BYTES} \
             printable bytes"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/virtual_link.rs"]
mod tests;
