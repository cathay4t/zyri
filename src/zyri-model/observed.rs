// SPDX-License-Identifier: Apache-2.0

use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, Retryability};

/// Stable identifier for one Linux network namespace.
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
pub struct NetworkNamespaceId {
    pub device: u64,
    pub inode: u64,
}

impl NetworkNamespaceId {
    /// Constructs a network namespace identifier from namespace metadata.
    #[must_use]
    pub const fn new(device: u64, inode: u64) -> Self {
        Self { device, inode }
    }
}

impl fmt::Display for NetworkNamespaceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.device, self.inode)
    }
}

/// Opaque identity unique to one presence of a kernel link.
///
/// The value remains stable while the link exists and changes when the link is
/// deleted and recreated, even if its name and ifindex are reused.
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
#[serde(transparent)]
pub struct LinkIncarnation(u64);

impl LinkIncarnation {
    /// Constructs an opaque incarnation identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the opaque value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable identity for one live kernel link.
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
pub struct LinkId {
    pub network_namespace: NetworkNamespaceId,
    pub ifindex: u32,
    pub incarnation: LinkIncarnation,
}

impl LinkId {
    /// Constructs a stable link identity.
    #[must_use]
    pub const fn new(
        network_namespace: NetworkNamespaceId,
        ifindex: u32,
        incarnation: LinkIncarnation,
    ) -> Self {
        Self {
            network_namespace,
            ifindex,
            incarnation,
        }
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}/{}",
            self.network_namespace,
            self.ifindex,
            self.incarnation.get()
        )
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

/// Stable route resource key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteId {
    pub network_namespace: NetworkNamespaceId,
    pub family: IpFamily,
    pub destination: Option<IpPrefix>,
    pub table: u32,
    pub priority: Option<u32>,
}

/// Stable policy-rule resource key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleId {
    pub network_namespace: NetworkNamespaceId,
    pub family: IpFamily,
    pub priority: Option<u32>,
    pub table: u32,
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
    /// Returns whether this selector matches the current link incarnation.
    #[must_use]
    pub fn matches(&self, link: &ObservedLink) -> bool {
        match self {
            Self::PermanentMac(expected) => {
                let actual = link
                    .permanent_mac
                    .as_deref()
                    .or(link.hardware_address.as_deref());
                actual.is_some_and(|actual| {
                    normalize_mac(actual) == normalize_mac(expected)
                })
            }
            Self::SysfsPath(expected) => {
                link.sysfs_path.as_deref().is_some_and(|actual| {
                    normalize_path(actual) == normalize_path(expected)
                })
            }
            Self::Name(expected) => link.name == *expected,
            Self::AlternativeName(expected) => {
                link.alternative_names.iter().any(|name| name == expected)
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

/// Explicit state of udev processing for a link.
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
pub enum UdevState {
    /// The kernel exposed the link, but udev has not created an entry yet.
    KernelSeen,
    /// Udev has an entry for the link, but processing is not complete for the
    /// current incarnation.
    Pending,
    /// The current udev database entry has been validated for this
    /// incarnation.
    Ready,
    /// No udev database is available, so readiness cannot be established.
    Unavailable,
}

/// Validated udev identity associated with one link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkUdevState {
    pub state: UdevState,
    pub identity: Option<String>,
    pub initialized_usec: Option<u64>,
}

impl LinkUdevState {
    /// Returns whether configuration may be applied to this link.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.state, UdevState::Ready)
    }
}

/// Read-only Wi-Fi PHY attributes exposed by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiPhyObservation {
    pub name: String,
    pub index: Option<u32>,
    pub device_path: Option<String>,
    pub mac_address: Option<String>,
}

/// One observed kernel link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedLink {
    pub id: LinkId,
    pub name: String,
    pub alternative_names: Vec<String>,
    pub kind: Option<String>,
    pub mtu: Option<u32>,
    pub hardware_address: Option<String>,
    pub permanent_mac: Option<String>,
    pub sysfs_path: Option<String>,
    pub admin_up: bool,
    pub carrier: bool,
    pub running: bool,
    pub oper_state: String,
    pub udev: LinkUdevState,
    pub wifi_phy: Option<WifiPhyObservation>,
    /// Durable L3 network identity supplied by a link owner such as the
    /// Wi-Fi worker. BSSID changes within one SSID must not change this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_network_key: Option<String>,
    /// Whether the owning PHY has authorized address configuration.
    #[serde(default = "default_phy_authorized")]
    pub phy_authorized: bool,
}

impl ObservedLink {
    /// Returns whether the link is safe to use for configuration.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.udev.is_ready()
    }

    /// Returns whether address-configuration work may start on this link.
    #[must_use]
    pub const fn is_l3_authorized(&self) -> bool {
        self.phy_authorized
    }
}

const fn default_phy_authorized() -> bool {
    true
}

/// IPv6 address flag indicating duplicate-address detection is in progress.
pub const IFA_F_TENTATIVE: u32 = 0x40;
/// IPv6 address flag indicating duplicate-address detection failed.
pub const IFA_F_DADFAILED: u32 = 0x08;

/// One observed IP address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAddress {
    pub id: AddressId,
    pub link: LinkId,
    pub family: IpFamily,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub scope: String,
    pub flags: u32,
    pub label: Option<String>,
    /// Remaining preferred lifetime in seconds for address-lifetime aware
    /// addresses. `None` means the kernel did not report a lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_lifetime_seconds: Option<u32>,
    /// Remaining valid lifetime in seconds for address-lifetime aware
    /// addresses. `None` means the kernel did not report a lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_lifetime_seconds: Option<u32>,
}

impl ObservedAddress {
    /// Returns whether duplicate-address detection is still running.
    #[must_use]
    pub const fn is_tentative(&self) -> bool {
        self.flags & IFA_F_TENTATIVE != 0
    }

    /// Returns whether duplicate-address detection rejected this address.
    #[must_use]
    pub const fn is_dad_failed(&self) -> bool {
        self.flags & IFA_F_DADFAILED != 0
    }

    /// Returns whether this address is usable for new connections.
    #[must_use]
    pub fn is_preferred(&self) -> bool {
        !self.is_tentative()
            && !self.is_dad_failed()
            && self.preferred_lifetime_seconds != Some(0)
    }
}

/// One observed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedRoute {
    pub id: RouteId,
    pub destination: Option<IpPrefix>,
    pub gateway: Option<IpAddr>,
    pub source: Option<IpAddr>,
    pub output_link: Option<LinkId>,
    pub protocol: String,
    pub scope: String,
    pub kind: String,
    pub flags: u32,
    /// Remaining route lifetime in seconds when the kernel exposes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_seconds: Option<u32>,
}

/// One observed policy routing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedRule {
    pub id: RuleId,
    pub source: Option<IpPrefix>,
    pub destination: Option<IpPrefix>,
    pub iifname: Option<String>,
    pub oifname: Option<String>,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub action: String,
    pub flags: u32,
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

/// Machine-readable resource key carried by a normalized observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "key", rename_all = "snake_case")]
pub enum ObservedResource {
    Link(Option<LinkId>),
    Address(AddressId),
    Route(RouteId),
    Rule(RuleId),
    WifiPhy(String),
}

/// One normalized observation before reconciliation updates a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedObservation {
    pub network_namespace: NetworkNamespaceId,
    pub source: ObservationSource,
    pub source_sequence: u64,
    pub resource: Option<ObservedResource>,
    pub facets: Vec<ObservationFacet>,
}

/// Non-fatal problem encountered while reading kernel attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationWarning {
    pub source: ObservationSource,
    pub resource: Option<ObservedResource>,
    pub message: String,
}

/// Total resources seen before response-size limits were applied.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct ObservationCounts {
    pub links: usize,
    pub addresses: usize,
    pub routes: usize,
    pub rules: usize,
    pub wifi_phys: usize,
}

/// One internally consistent observed-state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSnapshot {
    pub generation: u64,
    pub captured_at_unix_ms: u64,
    pub network_namespace: NetworkNamespaceId,
    pub links: Vec<ObservedLink>,
    pub addresses: Vec<ObservedAddress>,
    pub routes: Vec<ObservedRoute>,
    pub rules: Vec<ObservedRule>,
    pub wifi_phys: Vec<WifiPhyObservation>,
    pub counts: ObservationCounts,
    pub truncated: Vec<ObservationFacet>,
    pub warnings: Vec<ObservationWarning>,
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        AddressId, IFA_F_DADFAILED, IFA_F_TENTATIVE, IpFamily, IpPrefix,
        LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
        NetworkNamespaceId, ObservedAddress, ObservedLink, UdevState,
    };

    fn observed_link() -> ObservedLink {
        let namespace = NetworkNamespaceId::new(1, 2);
        ObservedLink {
            id: LinkId::new(namespace, 7, LinkIncarnation::new(42)),
            name: "eth0".to_owned(),
            alternative_names: vec!["lan0".to_owned()],
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("aa:bb:cc:dd:ee:ff".to_owned()),
            permanent_mac: Some("AA-BB-CC-DD-EE-FF".to_owned()),
            sysfs_path: Some("/sys/devices/pci0/net/eth0".to_owned()),
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: Some("net/eth0".to_owned()),
                initialized_usec: Some(10),
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }
    }

    #[test]
    fn selectors_match_durable_identities_not_only_names() {
        let link = observed_link();

        assert!(
            LinkSelector::PermanentMac("aa:bb:cc:dd:ee:ff".to_owned())
                .matches(&link)
        );
        assert!(
            LinkSelector::SysfsPath("/sys/devices/pci0/net/eth0/".to_owned())
                .matches(&link)
        );
        assert!(LinkSelector::Name("eth0".to_owned()).matches(&link));
        assert!(
            LinkSelector::AlternativeName("lan0".to_owned()).matches(&link)
        );
        assert!(!LinkSelector::Name("eth1".to_owned()).matches(&link));
    }

    #[test]
    fn only_ready_udev_state_is_applicable() {
        let mut link = observed_link();
        assert!(link.is_ready());

        link.udev.state = UdevState::Pending;
        assert!(!link.is_ready());
        link.udev.state = UdevState::Unavailable;
        assert!(!link.is_ready());
    }

    #[test]
    fn duplicate_address_flags_control_preference() {
        let address = ObservedAddress {
            id: AddressId {
                link: LinkId::new(
                    NetworkNamespaceId::new(1, 2),
                    7,
                    LinkIncarnation::new(42),
                ),
                address: IpAddr::V6("2001:db8::10".parse().expect("address")),
                prefix_len: 64,
            },
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(42),
            ),
            family: IpFamily::Ipv6,
            address: IpAddr::V6("2001:db8::10".parse().expect("address")),
            prefix_len: 64,
            scope: "universe".to_owned(),
            flags: IFA_F_TENTATIVE,
            label: None,
            preferred_lifetime_seconds: Some(3600),
            valid_lifetime_seconds: Some(7200),
        };
        assert!(address.is_tentative());
        assert!(!address.is_preferred());

        let failed = ObservedAddress {
            flags: IFA_F_DADFAILED,
            ..address.clone()
        };
        assert!(failed.is_dad_failed());
        assert!(!failed.is_preferred());

        let deprecated = ObservedAddress {
            flags: 0,
            preferred_lifetime_seconds: Some(0),
            ..address
        };
        assert!(!deprecated.is_preferred());
    }

    #[test]
    fn prefix_validation_and_family_are_consistent() {
        let prefix = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24)
            .expect("valid IPv4 prefix");
        assert_eq!(prefix.family(), IpFamily::Ipv4);
        assert_eq!(prefix.to_string(), "192.0.2.1/24");

        IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)
            .expect_err("invalid IPv4 prefix length");
    }
}
