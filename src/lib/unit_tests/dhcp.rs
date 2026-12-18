// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::{Dhcp4Config, Dhcp4Route, DhcpLease4};
use crate::{ErrorCode, InterfaceIpv4, InterfaceType, IpPrefix, LinkId};

fn lease() -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: LinkId::new(7),
        network_key: "mac:020000000001".to_owned(),
        profile_generation: 9,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            metric: 100,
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

    let live = LinkId::new(7);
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
        metric: 100,
    }
    .validate()
    .expect("on-link default route");
}

#[test]
fn interface_type_default_route_metrics_follow_networkmanager_ordering() {
    assert!(
        InterfaceType::Wireguard.default_route_metric()
            < InterfaceType::Ethernet.default_route_metric()
    );
    assert!(
        InterfaceType::Ethernet.default_route_metric()
            < InterfaceType::WifiPhy.default_route_metric()
    );
    assert_eq!(InterfaceType::Wireguard.default_route_metric(), 50);
    assert_eq!(InterfaceType::Ethernet.default_route_metric(), 100);
    assert_eq!(InterfaceType::Veth.default_route_metric(), 100);
    assert_eq!(InterfaceType::WifiPhy.default_route_metric(), 600);
    assert_eq!(InterfaceType::WifiCfg.default_route_metric(), 600);
    assert_eq!(InterfaceType::Unknown.default_route_metric(), 10_000);
}

#[test]
fn ipv4_auto_route_metric_uses_explicit_value_and_auto_for_unset_or_minus_one()
{
    let mut ipv4 = InterfaceIpv4 {
        enabled: Some(true),
        dhcp: Some(true),
        ..InterfaceIpv4::default()
    };
    assert_eq!(ipv4.dhcp4().expect("DHCPv4 config").route_metric, None);

    ipv4.auto_route_metric = Some(-1);
    ipv4.validate().expect("-1 means automatic");
    assert_eq!(ipv4.dhcp4().expect("DHCPv4 config").route_metric, None);

    ipv4.auto_route_metric = Some(0);
    ipv4.validate().expect("zero is a valid IPv4 metric");
    assert_eq!(ipv4.dhcp4().expect("DHCPv4 config").route_metric, Some(0));

    ipv4.auto_route_metric = Some(42);
    ipv4.validate().expect("explicit metric");
    assert_eq!(ipv4.dhcp4().expect("DHCPv4 config").route_metric, Some(42));
}

#[test]
fn ipv4_auto_route_metric_rejects_invalid_values() {
    let mut ipv4 = InterfaceIpv4 {
        enabled: Some(true),
        dhcp: Some(true),
        ..InterfaceIpv4::default()
    };
    ipv4.auto_route_metric = Some(-2);
    assert_eq!(
        ipv4.validate().expect_err("negative metric").code(),
        ErrorCode::InvalidRequest
    );
    ipv4.auto_route_metric = Some(i64::from(u32::MAX) + 1);
    assert_eq!(
        ipv4.validate().expect_err("overflow metric").code(),
        ErrorCode::InvalidRequest
    );
}

#[test]
fn duplicate_destination_and_metric_is_rejected() {
    let mut invalid = lease();
    invalid.routes.push(Dhcp4Route {
        destination: None,
        gateway: Some(Ipv4Addr::new(192, 0, 2, 2)),
        metric: 100,
    });
    assert!(invalid.validate().is_err());
}
