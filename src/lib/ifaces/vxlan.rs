// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// VXLAN tunnel interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VxlanInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vxlan: Option<VxlanConfig>,
}

impl VxlanInterface {
    /// Returns whether applying this VXLAN requires recreating the link.
    pub(crate) fn config_differs_from(&self, current: &Self) -> bool {
        let Some(desired) = self.vxlan.as_ref() else {
            return false;
        };
        let Some(current) = current.vxlan.as_ref() else {
            return true;
        };
        desired
            .base_iface
            .as_deref()
            .is_some_and(|base| current.base_iface.as_deref() != Some(base))
            || desired.id.is_some_and(|id| current.id != Some(id))
            || desired
                .remote
                .is_some_and(|remote| current.remote != Some(remote))
            || desired
                .local
                .is_some_and(|local| current.local != Some(local))
            || desired.destination_port.is_some_and(|port| {
                port != current.destination_port.unwrap_or(4789)
            })
            || desired
                .learning
                .is_some_and(|value| value != current.learning.unwrap_or(true))
            || desired
                .ttl
                .is_some_and(|value| value != current.ttl.unwrap_or(0))
            || desired
                .tos
                .is_some_and(|value| value != current.tos.unwrap_or(0))
            || desired
                .ageing
                .is_some_and(|value| value != current.ageing.unwrap_or(300))
            || desired
                .max_address
                .is_some_and(|value| value != current.max_address.unwrap_or(0))
            || desired
                .src_port_min
                .is_some_and(|value| value != current.src_port_min.unwrap_or(0))
            || desired
                .src_port_max
                .is_some_and(|value| value != current.src_port_max.unwrap_or(0))
            || desired
                .proxy
                .is_some_and(|value| value != current.proxy.unwrap_or(false))
            || desired
                .rsc
                .is_some_and(|value| value != current.rsc.unwrap_or(false))
            || desired
                .l2miss
                .is_some_and(|value| value != current.l2miss.unwrap_or(false))
            || desired
                .l3miss
                .is_some_and(|value| value != current.l3miss.unwrap_or(false))
            || desired.udp_check_sum.is_some_and(|value| {
                value != current.udp_check_sum.unwrap_or(true)
            })
            || desired.udp6_zero_check_sum_tx.is_some_and(|value| {
                value != current.udp6_zero_check_sum_tx.unwrap_or(false)
            })
            || desired.udp6_zero_check_sum_rx.is_some_and(|value| {
                value != current.udp6_zero_check_sum_rx.unwrap_or(false)
            })
            || desired.remote_check_sum_tx.is_some_and(|value| {
                value != current.remote_check_sum_tx.unwrap_or(false)
            })
            || desired.remote_check_sum_rx.is_some_and(|value| {
                value != current.remote_check_sum_rx.unwrap_or(false)
            })
            || desired
                .gbp
                .is_some_and(|value| value != current.gbp.unwrap_or(false))
            || desired.remote_check_sum_no_partial.is_some_and(|value| {
                value != current.remote_check_sum_no_partial.unwrap_or(false)
            })
            || desired.collect_metadata.is_some_and(|value| {
                value != current.collect_metadata.unwrap_or(false)
            })
            || desired
                .label
                .is_some_and(|value| value != current.label.unwrap_or(0))
            || desired
                .gpe
                .is_some_and(|value| value != current.gpe.unwrap_or(false))
            || desired.ttl_inherit.is_some_and(|value| {
                value != current.ttl_inherit.unwrap_or(false)
            })
    }
}

/// VXLAN configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VxlanConfig {
    /// VXLAN Network Identifier (24-bit).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub id: Option<u32>,
    /// Device name of the base interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    /// Unicast or multicast IP address of the remote VTEP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<IpAddr>,
    /// IP address of the local VTEP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<IpAddr>,
    /// UDP destination port. Defaults to 4789 if not defined.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub destination_port: Option<u16>,
    /// Whether FDB learning is enabled. Defaults to true if not defined.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub learning: Option<bool>,
    /// TTL of the VXLAN tunnel protocol IP header.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub ttl: Option<u8>,
    /// TOS of the VXLAN tunnel protocol IP header.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub tos: Option<u8>,
    /// Lifetime in seconds of FDB entries learned by the kernel.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub ageing: Option<u32>,
    /// Maximum number of FDB entries.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub max_address: Option<u32>,
    /// Minimum UDP source port.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub src_port_min: Option<u16>,
    /// Maximum UDP source port.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub src_port_max: Option<u16>,
    /// ARP proxy.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub proxy: Option<bool>,
    /// Route short circuit.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub rsc: Option<bool>,
    /// Netlink L2 address lookup miss notification.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub l2miss: Option<bool>,
    /// Netlink L3 address lookup miss notification.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub l3miss: Option<bool>,
    /// UDP checksum computation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub udp_check_sum: Option<bool>,
    /// Allow sending IPv6 UDP packets with zero checksum.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub udp6_zero_check_sum_tx: Option<bool>,
    /// Allow receiving IPv6 UDP packets with zero checksum.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub udp6_zero_check_sum_rx: Option<bool>,
    /// Remote checksum offload for transmission.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub remote_check_sum_tx: Option<bool>,
    /// Remote checksum offload for reception.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub remote_check_sum_rx: Option<bool>,
    /// Group Based Policy extension.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub gbp: Option<bool>,
    /// Disable partial remote checksum.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub remote_check_sum_no_partial: Option<bool>,
    /// Collect metadata from incoming packets.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub collect_metadata: Option<bool>,
    /// IPv6 flow label. For IPv6 only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub label: Option<u32>,
    /// Generic Protocol Extension.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub gpe: Option<bool>,
    /// Inherit TTL from the inner packet.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub ttl_inherit: Option<bool>,
}
