// SPDX-License-Identifier: Apache-2.0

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
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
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

    let live =
        LinkId::new(NetworkNamespaceId::new(1, 2), 7, LinkIncarnation::new(99));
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
