// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

use serde::{Deserialize, Serialize};

use crate::{
    Error, ErrorCode, IpPrefix, LinkId, MAIN_ROUTE_TABLE, Retryability,
};

/// Default metric for routes learned through DHCPv4.
pub const DHCP4_DEFAULT_ROUTE_METRIC: u32 = 100;

const MAX_DHCP_ROUTES: usize = 256;
const MAX_DHCP_DNS_SERVERS: usize = 16;
const MAX_DHCP_SEARCH_DOMAINS: usize = 32;
const MAX_DHCP_DOMAIN_BYTES: usize = 253;
const MINIMUM_MTU: u32 = 68;
const MAXIMUM_MTU: u32 = 65_536;

/// DHCPv4 client policy attached to one interface profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp4Config {
    /// Optional client identifier sent in DHCP option 61.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_identifier: Option<String>,
    /// Optional host name sent in DHCP option 12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Metric used for the DHCP-learned default and classless routes.
    #[serde(default = "default_route_metric")]
    pub route_metric: u32,
}

impl Default for Dhcp4Config {
    fn default() -> Self {
        Self {
            client_identifier: None,
            hostname: None,
            route_metric: DHCP4_DEFAULT_ROUTE_METRIC,
        }
    }
}

impl Dhcp4Config {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.client_identifier.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 255
                || value.chars().any(char::is_control)
        }) {
            return Err(invalid(
                "DHCPv4 client identifier must contain 1 to 255 printable \
                 bytes",
            ));
        }
        if self.hostname.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 255
                || value.chars().any(char::is_control)
        }) {
            return Err(invalid(
                "DHCPv4 hostname must contain 1 to 255 printable bytes",
            ));
        }
        Ok(())
    }
}

const fn default_route_metric() -> u32 {
    DHCP4_DEFAULT_ROUTE_METRIC
}

/// One IPv4 route supplied by DHCP option 121 or a default router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp4Route {
    /// Route destination. `None` denotes a default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpPrefix>,
    /// Optional next hop. `None` denotes an on-link route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Ipv4Addr>,
}

impl Dhcp4Route {
    fn validate(&self) -> Result<(), Error> {
        if let Some(destination) = self.destination {
            if destination.address.is_ipv6() {
                return Err(invalid("DHCPv4 route has an IPv6 destination"));
            }
            IpPrefix::new(destination.address, destination.prefix_len)?;
            validate_network_prefix(destination)?;
        }
        if self.gateway.is_some_and(|gateway| {
            gateway.is_unspecified()
                || gateway.is_broadcast()
                || gateway.is_multicast()
        }) {
            return Err(invalid("DHCPv4 route has an invalid gateway"));
        }
        Ok(())
    }
}

/// A validated lease and all address-configuration facts learned through
/// DHCPv4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpLease4 {
    /// Profile whose address network produced this lease.
    pub profile: String,
    /// Live link incarnation used when the lease was acquired or renewed.
    pub link: LinkId,
    /// Durable address-network identity, excluding a roaming BSSID.
    pub network_key: String,
    /// Stable fingerprint of the DHCP-relevant profile configuration.
    pub profile_generation: u64,
    /// Lease address and subnet prefix.
    pub address: IpPrefix,
    /// Selected DHCP server identifier.
    pub server: Ipv4Addr,
    /// Default and classless routes learned from the server.
    #[serde(default)]
    pub routes: Vec<Dhcp4Route>,
    /// DNS recursive resolvers from DHCP option 6.
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    /// RFC 3397 domain-search names from DHCP option 119.
    #[serde(default)]
    pub search_domains: Vec<String>,
    /// Interface MTU advertised through DHCP option 26.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// MTU restored when this DHCP-managed MTU is withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_mtu: Option<u32>,
    /// Routing-table metric used for routes learned with this lease.
    pub route_metric: u32,
    /// Lease duration supplied by the server.
    pub lease_duration_seconds: u32,
    /// Wall-clock time at which the latest ACK was validated.
    pub renewed_at_unix_ms: u64,
    /// Start of the renewal period (`T1`).
    pub renew_at_unix_ms: u64,
    /// Start of the rebinding period (`T2`).
    pub rebind_at_unix_ms: u64,
    /// Time after which the lease and its kernel state are withdrawn.
    pub expires_at_unix_ms: u64,
}

impl DhcpLease4 {
    /// Validates all persisted or worker-produced lease fields.
    pub fn validate(&self) -> Result<(), Error> {
        if self.profile.is_empty()
            || self.profile.len() > 128
            || self.profile.chars().any(char::is_control)
        {
            return Err(invalid("DHCPv4 lease has an invalid profile ID"));
        }
        if self.network_key.is_empty()
            || self.network_key.len() > 1024
            || self.network_key.chars().any(char::is_control)
        {
            return Err(invalid(
                "DHCPv4 lease has an invalid address-network key",
            ));
        }
        let IpAddr::V4(address) = self.address.address else {
            return Err(invalid("DHCPv4 lease has an IPv6 address"));
        };
        IpPrefix::new(IpAddr::V4(address), self.address.prefix_len)?;
        if address.is_unspecified()
            || address.is_broadcast()
            || address.is_multicast()
            || address.is_loopback()
        {
            return Err(invalid("DHCPv4 lease has an invalid address"));
        }
        if self.server.is_unspecified()
            || self.server.is_broadcast()
            || self.server.is_multicast()
        {
            return Err(invalid(
                "DHCPv4 lease has an invalid server identifier",
            ));
        }
        if self.routes.len() > MAX_DHCP_ROUTES {
            return Err(invalid("DHCPv4 lease contains too many routes"));
        }
        let mut routes = HashSet::new();
        for route in &self.routes {
            route.validate()?;
            if !routes.insert(*route) {
                return Err(invalid("DHCPv4 lease contains a duplicate route"));
            }
        }
        if self.dns_servers.len() > MAX_DHCP_DNS_SERVERS {
            return Err(invalid("DHCPv4 lease contains too many DNS servers"));
        }
        let mut dns = HashSet::new();
        for server in &self.dns_servers {
            if server.is_unspecified()
                || server.is_broadcast()
                || server.is_multicast()
                || !dns.insert(*server)
            {
                return Err(invalid(
                    "DHCPv4 lease contains an invalid or duplicate DNS server",
                ));
            }
        }
        if self.search_domains.len() > MAX_DHCP_SEARCH_DOMAINS {
            return Err(invalid(
                "DHCPv4 lease contains too many search domains",
            ));
        }
        let mut domains = HashSet::new();
        for domain in &self.search_domains {
            validate_domain(domain)?;
            if !domains.insert(domain) {
                return Err(invalid(
                    "DHCPv4 lease contains a duplicate search domain",
                ));
            }
        }
        for mtu in [self.mtu, self.original_mtu].into_iter().flatten() {
            if !(MINIMUM_MTU..=MAXIMUM_MTU).contains(&mtu) {
                return Err(invalid(format!(
                    "DHCPv4 lease MTU {mtu} is outside \
                     {MINIMUM_MTU}..={MAXIMUM_MTU}"
                )));
            }
        }
        if self.lease_duration_seconds == 0 {
            return Err(invalid("DHCPv4 lease duration must be non-zero"));
        }
        if !(self.renewed_at_unix_ms <= self.renew_at_unix_ms
            && self.renew_at_unix_ms <= self.rebind_at_unix_ms
            && self.rebind_at_unix_ms <= self.expires_at_unix_ms)
        {
            return Err(invalid(
                "DHCPv4 lease timers are not in renew/rebind/expiry order",
            ));
        }
        Ok(())
    }

    /// Returns whether the lease is expired at one wall-clock timestamp.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    /// Returns whether renewal should begin at one wall-clock timestamp.
    #[must_use]
    pub const fn needs_renewal_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.renew_at_unix_ms
    }

    /// Rebinds the saved facts to a live link incarnation after daemon restart.
    #[must_use]
    pub fn with_link(&self, link: LinkId) -> Self {
        let mut lease = self.clone();
        lease.link = link;
        lease
    }
}

fn validate_domain(domain: &str) -> Result<(), Error> {
    if domain.is_empty()
        || domain.len() > MAX_DHCP_DOMAIN_BYTES
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-'))
        })
    {
        return Err(invalid(format!(
            "DHCPv4 lease has an invalid search domain {domain:?}"
        )));
    }
    Ok(())
}

fn validate_network_prefix(prefix: IpPrefix) -> Result<(), Error> {
    let IpAddr::V4(address) = prefix.address else {
        return Err(invalid("DHCPv4 route has an IPv6 destination"));
    };
    let mask = if prefix.prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.prefix_len))
    };
    if u32::from(address) & !mask != 0 {
        return Err(invalid(format!(
            "DHCPv4 route destination {prefix} has host bits set"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Returns the route table used by DHCPv4 routes.
#[must_use]
pub const fn dhcp4_route_table() -> u32 {
    MAIN_ROUTE_TABLE
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{Dhcp4Config, Dhcp4Route, DhcpLease4};
    use crate::{IpPrefix, LinkId, LinkIncarnation, NetworkNamespaceId};

    fn lease() -> DhcpLease4 {
        DhcpLease4 {
            profile: "lan".to_owned(),
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(8),
            ),
            network_key: "mac:020000000001".to_owned(),
            profile_generation: 9,
            address: IpPrefix::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                24,
            )
            .expect("address"),
            server: Ipv4Addr::new(192, 0, 2, 1),
            routes: vec![Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
            search_domains: vec!["example.test".to_owned()],
            mtu: Some(1400),
            original_mtu: Some(1500),
            route_metric: 100,
            lease_duration_seconds: 3600,
            renewed_at_unix_ms: 1_000,
            renew_at_unix_ms: 1_800_000,
            rebind_at_unix_ms: 3_000_000,
            expires_at_unix_ms: 3_600_000,
        }
    }

    #[test]
    fn valid_lease_round_trips_and_rebinds_to_a_live_link() {
        let lease = lease();
        lease.validate().expect("valid lease");
        let encoded = serde_json::to_vec(&lease).expect("serialize");
        let decoded: DhcpLease4 =
            serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(decoded, lease);

        let live = LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(99),
        );
        let restored = lease.with_link(live);
        assert_eq!(restored.link, live);
        assert_eq!(restored.address, lease.address);
    }

    #[test]
    fn invalid_routes_domains_and_timers_are_rejected() {
        let mut invalid = lease();
        invalid.routes.push(invalid.routes[0]);
        assert!(invalid.validate().is_err());

        let mut invalid = lease();
        invalid.search_domains = vec!["bad..example".to_owned()];
        assert!(invalid.validate().is_err());

        let mut invalid = lease();
        invalid.renew_at_unix_ms = invalid.expires_at_unix_ms + 1;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn dhcp_configuration_defaults_to_a_distinct_route_metric() {
        let config: Dhcp4Config =
            serde_json::from_str("{}").expect("default DHCP config");
        assert_eq!(config, Dhcp4Config::default());
        config.validate().expect("valid default");
    }

    #[test]
    fn onlink_default_route_is_valid_for_dhcp_option_121() {
        Dhcp4Route {
            destination: None,
            gateway: None,
        }
        .validate()
        .expect("on-link default route");
    }
}
