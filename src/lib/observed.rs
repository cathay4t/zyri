// SPDX-License-Identifier: Apache-2.0

use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, Interface, Retryability};

/// Kernel ifindex and daemon incarnation for one live network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId {
    pub ifindex: u32,
    incarnation: u64,
}

impl LinkId {
    /// Constructs a link identity from a kernel ifindex without an observed
    /// incarnation, primarily for requests and test fixtures.
    #[must_use]
    pub const fn new(ifindex: u32) -> Self {
        Self {
            ifindex,
            incarnation: 0,
        }
    }

    /// Adds the daemon-assigned incarnation for a live link.
    #[must_use]
    pub const fn with_incarnation(ifindex: u32, incarnation: u64) -> Self {
        Self {
            ifindex,
            incarnation,
        }
    }

    /// Returns the daemon-assigned incarnation, or zero for synthetic IDs.
    #[must_use]
    pub const fn incarnation(self) -> u64 {
        self.incarnation
    }
}

impl Serialize for LinkId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u32(self.ifindex)
    }
}

impl<'de> Deserialize<'de> for LinkId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        u32::deserialize(deserializer).map(Self::new)
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "if{}", self.ifindex)
    }
}

/// Address family used by normalized IP observations.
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
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    /// Returns the family for an IP address.
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

/// One IP prefix with an explicitly validated prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpPrefix {
    pub address: IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    /// Constructs a prefix after validating its address family and length.
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, Error> {
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        if prefix_len > maximum {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "IPv{maximum} prefix length {prefix_len} exceeds {maximum}"
                ),
                Retryability::Never,
            ));
        }
        Ok(Self {
            address,
            prefix_len,
        })
    }

    /// Returns the address family.
    #[must_use]
    pub const fn family(self) -> IpFamily {
        IpFamily::of(self.address)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix_len)
    }
}

/// Stable address resource key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AddressId {
    pub link: LinkId,
    pub address: IpAddr,
    pub prefix_len: u8,
}

/// Durable selector used to resolve a configured logical interface.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum LinkSelector {
    PermanentMac(String),
    SysfsPath(String),
    Name(String),
    AlternativeName(String),
}

impl LinkSelector {
    /// Returns whether this selector matches one running interface.
    #[must_use]
    pub fn matches(&self, interface: &Interface) -> bool {
        let base = interface.base();
        match self {
            Self::PermanentMac(expected) => {
                let actual = base
                    .permanent_mac_address
                    .as_deref()
                    .or(base.mac_address.as_deref());
                actual.is_some_and(|actual| {
                    normalize_mac(actual) == normalize_mac(expected)
                })
            }
            Self::SysfsPath(expected) => {
                base.sysfs_path.as_deref().is_some_and(|actual| {
                    normalize_path(actual) == normalize_path(expected)
                })
            }
            Self::Name(expected) => interface.name() == expected,
            Self::AlternativeName(expected) => {
                base.alternative_names.iter().any(|name| name == expected)
            }
        }
    }
}

fn normalize_mac(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

fn normalize_path(value: &str) -> &str {
    value.trim_end_matches('/')
}

/// Source that produced an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSource {
    Rtnetlink,
    Udev,
    PeriodicReconciliation,
    FreshQuery,
}

/// Snapshot facet invalidated by an observation.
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
#[serde(rename_all = "snake_case")]
pub enum ObservationFacet {
    Links,
    Addresses,
    Routes,
    Rules,
    WifiPhys,
}

/// Health and work counters for the observed-state service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationHealth {
    pub monitor_connected: bool,
    pub reconnect_count: u64,
    pub udev_available: bool,
    pub source_events: u64,
    pub coalesced_events: u64,
    pub last_error: Option<Error>,
}
/// One observed link addition, removal, or carrier transition.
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
pub struct LinkTransition {
    pub link: LinkId,
    pub previous_carrier: Option<bool>,
    pub carrier: Option<bool>,
}

impl LinkTransition {
    /// Returns whether the link appeared in the newer snapshot.
    #[must_use]
    pub const fn is_added(self) -> bool {
        self.previous_carrier.is_none() && self.carrier.is_some()
    }

    /// Returns whether the link disappeared from the newer snapshot.
    #[must_use]
    pub const fn is_removed(self) -> bool {
        self.previous_carrier.is_some() && self.carrier.is_none()
    }

    /// Returns whether the link is currently carrier-up.
    #[must_use]
    pub fn is_up(self) -> bool {
        self.carrier == Some(true)
    }

    /// Returns whether the link is absent or carrier-down.
    #[must_use]
    pub const fn is_down(self) -> bool {
        !matches!(self.carrier, Some(true))
    }
}
