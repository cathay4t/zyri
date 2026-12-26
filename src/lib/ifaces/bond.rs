// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Linux bonding controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<BondConfig>,
}

impl BondInterface {
    /// Returns whether the kernel determines the bond MAC from its active port.
    pub(crate) fn uses_active_port_mac(&self) -> bool {
        let Some(config) = self.bond.as_ref() else {
            return false;
        };
        config.mode == Some(BondMode::ActiveBackup)
            && config
                .options
                .as_ref()
                .and_then(|options| options.fail_over_mac)
                == Some(BondFailOverMac::Active)
    }

    /// Normalizes apply-time bond values for stable persisted state.
    pub(crate) fn normalize(&mut self) {
        if self.uses_active_port_mac() {
            self.base.mac_address = None;
        }
        let Some(config) = self.bond.as_mut() else {
            return;
        };
        if let Some(mac) = config
            .options
            .as_mut()
            .and_then(|options| options.ad_actor_system.as_mut())
        {
            mac.make_ascii_uppercase();
        }
        if let Some(ports) = config.ports.as_mut() {
            ports.sort_by(|left, right| left.name.cmp(&right.name));
        }
    }
}

/// Bond configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub mode: Option<BondMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<BondPortConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<BondOptions>,
}

/// Bond port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondPortConfig {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_i32_or_string"
    )]
    pub priority: Option<i32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub queue_id: Option<u16>,
}

/// Kernel bond options.
///
/// Field names intentionally follow the kernel option names in snake case.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondOptions {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ad-actor-sys-prio",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub ad_actor_sys_prio: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ad-actor-system"
    )]
    pub ad_actor_system: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ad-select",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub ad_select: Option<BondAdSelect>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ad-user-port-key",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub ad_user_port_key: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "all_slaves_active",
        alias = "all_ports_active",
        alias = "all-slaves-active",
        alias = "all-ports-active",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub all_ports_active: Option<BondAllPortActive>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "arp-all-targets",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub arp_all_targets: Option<BondArpAllTargets>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "arp-interval",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub arp_interval: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "arp-ip-target"
    )]
    pub arp_ip_target: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "arp-validate",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub arp_validate: Option<BondArpValidate>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "arp-missed-max",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub arp_missed_max: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub downdelay: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "fail-over-mac",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub fail_over_mac: Option<BondFailOverMac>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "lacp-rate",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub lacp_rate: Option<BondLacpRate>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "lacp-active",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub lacp_active: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "lp-interval",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub lp_interval: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub miimon: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "min-links",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub min_links: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "num-grat-arp",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub num_grat_arp: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "num-unsol-na",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub num_unsol_na: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "packets_per_slave",
        alias = "packets_per_port",
        alias = "packets-per-slave",
        alias = "packets-per-port",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub packets_per_port: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "peer-notif-delay",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub peer_notif_delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "primary-reselect",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub primary_reselect: Option<BondPrimaryReselect>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "resend-igmp",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub resend_igmp: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "tlb-dynamic-lb",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub tlb_dynamic_lb: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub updelay: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "use-carrier",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub use_carrier: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "xmit-hash-policy",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub xmit_hash_policy: Option<BondXmitHashPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ns-ip6-target"
    )]
    pub ns_ip6_target: Option<Vec<Ipv6Addr>>,
}

/// Bond mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondMode {
    #[serde(rename = "balance-rr", alias = "0")]
    BalanceRr,
    #[serde(rename = "active-backup", alias = "1")]
    ActiveBackup,
    #[serde(rename = "balance-xor", alias = "2")]
    BalanceXor,
    #[serde(rename = "broadcast", alias = "3")]
    Broadcast,
    #[serde(rename = "802.3ad", alias = "4", alias = "lacp")]
    Lacp,
    #[serde(rename = "balance-tlb", alias = "5")]
    BalanceTlb,
    #[serde(rename = "balance-alb", alias = "6")]
    BalanceAlb,
}

/// 802.3ad aggregation selection logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondAdSelect {
    #[serde(rename = "stable", alias = "0")]
    Stable,
    #[serde(rename = "bandwidth", alias = "1")]
    Bandwidth,
    #[serde(rename = "count", alias = "2")]
    Count,
    #[serde(rename = "actor_port_prio", alias = "actor-port-prio", alias = "3")]
    ActorPortPrio,
}

/// Equal to the kernel `all_slaves_active` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondAllPortActive {
    #[serde(rename = "dropped", alias = "0")]
    Dropped,
    #[serde(rename = "delivered", alias = "1")]
    Delivered,
}

/// The kernel `arp_all_targets` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondArpAllTargets {
    #[serde(rename = "any", alias = "0")]
    Any,
    #[serde(rename = "all", alias = "1")]
    All,
}

/// The kernel `arp_validate` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondArpValidate {
    #[serde(rename = "none", alias = "0")]
    None,
    #[serde(rename = "active", alias = "1")]
    Active,
    #[serde(rename = "backup", alias = "2")]
    Backup,
    #[serde(rename = "all", alias = "3")]
    All,
    #[serde(rename = "filter", alias = "4")]
    Filter,
    #[serde(rename = "filter_active", alias = "filter-active", alias = "5")]
    FilterActive,
    #[serde(rename = "filter_backup", alias = "filter-backup", alias = "6")]
    FilterBackup,
}

/// The kernel `fail_over_mac` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondFailOverMac {
    #[serde(rename = "none", alias = "0")]
    None,
    #[serde(rename = "active", alias = "1")]
    Active,
    #[serde(rename = "follow", alias = "2")]
    Follow,
}

/// LACP PDU rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondLacpRate {
    #[serde(rename = "slow", alias = "0")]
    Slow,
    #[serde(rename = "fast", alias = "1")]
    Fast,
}

/// Primary port reselection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondPrimaryReselect {
    #[serde(rename = "always", alias = "0")]
    Always,
    #[serde(rename = "better", alias = "1")]
    Better,
    #[serde(rename = "failure", alias = "2")]
    Failure,
}

/// Transmit hash policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BondXmitHashPolicy {
    #[serde(rename = "layer2", alias = "0")]
    Layer2,
    #[serde(rename = "layer3+4", alias = "1")]
    Layer34,
    #[serde(rename = "layer2+3", alias = "2")]
    Layer23,
    #[serde(rename = "encap2+3", alias = "3")]
    Encap23,
    #[serde(rename = "encap3+4", alias = "4")]
    Encap34,
    #[serde(rename = "vlan+srcmac", alias = "5")]
    VlanSrcMac,
}
