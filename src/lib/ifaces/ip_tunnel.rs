// SPDX-License-Identifier: Apache-2.0

use std::{collections::BTreeSet, net::IpAddr};

use serde::{Deserialize, Serialize};

use super::BaseInterface;
use crate::{Error, ErrorCode, Retryability};

/// Maximum IPv6 flow label value (20 bits).
pub(crate) const IPV6_FLOW_LABEL_MAX: u32 = 0x000f_ffff;

/// IP tunnel interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct IpTunnelInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_tunnel: Option<IpTunnelConfig>,
}

impl IpTunnelInterface {
    /// Returns whether applying this IP tunnel requires recreating the link.
    pub(crate) fn config_differs_from(&self, current: &Self) -> bool {
        let Some(desired) = self.ip_tunnel.as_ref() else {
            return false;
        };
        let Some(current) = current.ip_tunnel.as_ref() else {
            return true;
        };
        let mode = desired.mode.or(current.mode);
        if desired.mode.is_some_and(|mode| Some(mode) != current.mode) {
            return true;
        }
        if desired
            .base_iface
            .as_deref()
            .is_some_and(|base| current.base_iface.as_deref() != Some(base))
        {
            return true;
        }
        if desired
            .local
            .is_some_and(|local| current.local != Some(local))
        {
            return true;
        }
        if desired
            .remote
            .is_some_and(|remote| current.remote != Some(remote))
        {
            return true;
        }
        if desired
            .ttl
            .is_some_and(|ttl| current.ttl.unwrap_or(0) != ttl)
        {
            return true;
        }
        if desired
            .tos
            .is_some_and(|tos| current.tos.unwrap_or(0) != tos)
        {
            return true;
        }
        if desired
            .fwmark
            .is_some_and(|fwmark| current.fwmark.unwrap_or(0) != fwmark)
        {
            return true;
        }
        let is_ipv6 =
            matches!(mode, Some(IpTunnelMode::Ip6ip6 | IpTunnelMode::Ipip6));
        if is_ipv6 {
            if desired
                .flow_label
                .is_some_and(|label| current.flow_label.unwrap_or(0) != label)
            {
                return true;
            }
            if desired
                .encap_limit
                .is_some_and(|limit| current.encap_limit.unwrap_or(0) != limit)
            {
                return true;
            }
            if let Some(desired_flags) = desired.ip6tun_flags.as_deref() {
                let desired_flags = configurable_flag_set(desired_flags);
                let current_flags = configurable_flag_set(
                    current.ip6tun_flags.as_deref().unwrap_or_default(),
                );
                if desired_flags != current_flags {
                    return true;
                }
            }
        } else if let Some(pmtu_disc) = desired.pmtu_disc
            && current.pmtu_disc.unwrap_or(true) != pmtu_disc
        {
            return true;
        }
        false
    }

    /// Returns whether changing to the desired IP tunnel requires deleting the
    /// existing link first.
    pub(crate) fn need_delete_before_change(&self, current: &Self) -> bool {
        self.config_differs_from(current)
    }

    /// Normalizes desired values for stable comparison and serialization.
    pub(crate) fn normalize(&mut self) {
        if let Some(config) = self.ip_tunnel.as_mut() {
            config.normalize();
        }
    }

    /// Validates IP tunnel specific configuration.
    pub(crate) fn validate_ip_tunnel(&self) -> Result<(), Error> {
        let config = self.ip_tunnel.as_ref().ok_or_else(|| {
            invalid(format!(
                "IP tunnel interface {:?} has no ip-tunnel section",
                self.base.name
            ))
        })?;
        let mode = config.mode.ok_or_else(|| {
            invalid(format!(
                "IP tunnel interface {:?} has no mode",
                self.base.name
            ))
        })?;
        if let Some(base_iface) = config.base_iface.as_deref() {
            crate::virtual_link::validate_parent(base_iface)?;
        }
        if let Some(flow_label) = config.flow_label
            && flow_label > IPV6_FLOW_LABEL_MAX
        {
            return Err(invalid(format!(
                "Flow label {flow_label} must be less than or equal to \
                 0x{IPV6_FLOW_LABEL_MAX:x}"
            )));
        }
        if !mode.is_ipv6()
            && config.ttl.unwrap_or(0) != 0
            && config.pmtu_disc == Some(false)
        {
            return Err(invalid(format!(
                "IP tunnel interface {:?} cannot disable pmtu-disc with a \
                 non-zero ttl",
                self.base.name
            )));
        }
        let (expect_ipv6, family) = match mode {
            IpTunnelMode::Ipip | IpTunnelMode::Sit => (false, "IPv4"),
            IpTunnelMode::Ip6ip6 | IpTunnelMode::Ipip6 => (true, "IPv6"),
        };
        for (name, address) in
            [("local", config.local), ("remote", config.remote)]
        {
            if let Some(address) = address
                && address.is_ipv6() != expect_ipv6
            {
                return Err(invalid(format!(
                    "IP tunnel interface {:?} mode {mode} requires {family} \
                     {name} address, got {address}",
                    self.base.name
                )));
            }
        }
        Ok(())
    }
}

/// IP tunnel configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct IpTunnelConfig {
    /// Tunnel mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<IpTunnelMode>,
    /// Parent interface name used to route encapsulated packets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    /// Local tunnel endpoint address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<IpAddr>,
    /// Remote tunnel endpoint address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<IpAddr>,
    /// Time-to-live value in the tunnel header.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub ttl: Option<u8>,
    /// Type-of-service value in the tunnel header.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub tos: Option<u8>,
    /// IPv6 flow label in the tunnel header.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub flow_label: Option<u32>,
    /// Flags for `ipip6` and `ip6ip6` tunnels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6tun_flags: Option<Vec<Ip6TunnelFlag>>,
    /// Whether Path MTU Discovery is enabled.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub pmtu_disc: Option<bool>,
    /// Encapsulation limit for IPv6 tunnels.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub encap_limit: Option<u8>,
    /// Firewall mark used to route the tunnel packets.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub fwmark: Option<u32>,
}

impl IpTunnelConfig {
    pub(crate) fn normalize(&mut self) {
        if let Some(flags) = self.ip6tun_flags.as_mut() {
            flags.sort_unstable();
            flags.dedup();
        }
    }

    /// Returns the configured parent interface, if any.
    pub(crate) fn parent(&self) -> Option<&str> {
        self.base_iface
            .as_deref()
            .filter(|parent| !parent.is_empty())
    }
}

/// Supported IP tunnel modes.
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
#[serde(rename_all = "kebab-case")]
pub enum IpTunnelMode {
    /// IPv4-over-IPv4 tunnel.
    Ipip,
    /// IPv6-over-IPv4 SIT tunnel.
    Sit,
    /// IPv6-over-IPv6 tunnel.
    Ip6ip6,
    /// IPv4-over-IPv6 tunnel.
    Ipip6,
}

impl IpTunnelMode {
    /// Returns the YAML mode name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipip => "ipip",
            Self::Sit => "sit",
            Self::Ip6ip6 => "ip6ip6",
            Self::Ipip6 => "ipip6",
        }
    }

    /// Returns whether the tunnel is transported over IPv6.
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::Ip6ip6 | Self::Ipip6)
    }
}

impl std::fmt::Display for IpTunnelMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// IPv6 tunnel flags.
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
#[serde(rename_all = "kebab-case")]
pub enum Ip6TunnelFlag {
    IgnEncapLimit,
    UseOrigTclass,
    UseOrigFlowlabel,
    Mip6Dev,
    RcvDscpCopy,
    UseOrigFwMark,
    AllowLocalRemote,
    CapXmit,
    CapRcv,
    CapPerPacket,
}

impl Ip6TunnelFlag {
    /// Returns whether the flag is controlled by the kernel rather than desired
    /// configuration.
    pub(crate) const fn is_read_only(self) -> bool {
        matches!(self, Self::CapXmit | Self::CapRcv | Self::CapPerPacket)
    }

    /// Returns the YAML flag name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IgnEncapLimit => "ign-encap-limit",
            Self::UseOrigTclass => "use-orig-tclass",
            Self::UseOrigFlowlabel => "use-orig-flowlabel",
            Self::Mip6Dev => "mip6-dev",
            Self::RcvDscpCopy => "rcv-dscp-copy",
            Self::UseOrigFwMark => "use-orig-fw-mark",
            Self::AllowLocalRemote => "allow-local-remote",
            Self::CapXmit => "cap-xmit",
            Self::CapRcv => "cap-rcv",
            Self::CapPerPacket => "cap-per-packet",
        }
    }
}

impl std::fmt::Display for Ip6TunnelFlag {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn configurable_flag_set(flags: &[Ip6TunnelFlag]) -> BTreeSet<Ip6TunnelFlag> {
    flags
        .iter()
        .copied()
        .filter(|flag| !flag.is_read_only())
        .collect()
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}
