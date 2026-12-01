#![forbid(unsafe_code)]
//! Shared state and error contracts for Zyri.

mod desired;
mod dhcp;
mod error;
mod observed;

pub use desired::{
    DESIRED_STATE_VERSION, DesiredState, InterfaceKind, InterfaceProfile,
    MAIN_ROUTE_TABLE, StaticRoute, StaticRule, format_mac_address,
    parse_mac_address,
};
pub use dhcp::{
    DHCP4_DEFAULT_ROUTE_METRIC, Dhcp4Config, Dhcp4Route, DhcpLease4,
    dhcp4_route_table,
};
pub use error::{Error, ErrorCause, ErrorCode, ErrorContext, Retryability};
pub use observed::{
    AddressId, IpFamily, IpPrefix, LinkId, LinkIncarnation, LinkSelector,
    LinkUdevState, NetworkNamespaceId, NormalizedObservation,
    ObservationCounts, ObservationFacet, ObservationHealth, ObservationSource,
    ObservationWarning, ObservedAddress, ObservedLink, ObservedResource,
    ObservedRoute, ObservedRule, ObservedSnapshot, RouteId, RuleId, UdevState,
    WifiPhyObservation,
};
use serde::{Deserialize, Serialize};

/// Version of the shared model contract.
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
pub struct ContractVersion(u16);

impl ContractVersion {
    /// The model contract implemented by this crate.
    pub const CURRENT: Self = Self(5);

    /// Constructs a contract version from its wire value.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl std::fmt::Display for ContractVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::ContractVersion;

    #[test]
    fn contract_version_round_trips() {
        let json = serde_json::to_string(&ContractVersion::CURRENT)
            .expect("serialize version");
        let decoded: ContractVersion =
            serde_json::from_str(&json).expect("deserialize version");

        assert_eq!(json, "5");
        assert_eq!(decoded, ContractVersion::CURRENT);
    }
}
