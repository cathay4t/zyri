// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use mozim::{DhcpV4ClasslessRoute, DhcpV4Lease};
use zyri::{
    BaseInterface, Dhcp4Config, Dhcp4Route, DhcpLease4, EthernetInterface,
    Interface, IpPrefix,
};

use super::{
    Dhcp4ExchangeRequest, classful_prefix, lease_from_mozim,
    mozim_lease_from_saved, prefix_from_mask,
};

fn link() -> Interface {
    let base = BaseInterface {
        name: "eth0".to_owned(),
        kernel_iface_name: "eth0".to_owned(),
        state: zyri::InterfaceState::Up,
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:07".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:07".to_owned()),
        ifindex: 7,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

#[allow(clippy::field_reassign_with_default)]
fn mozim_lease() -> DhcpV4Lease {
    let mut lease = DhcpV4Lease::default();
    lease.yiaddr = Ipv4Addr::new(192, 0, 2, 10);
    lease.subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
    lease.srv_id = Ipv4Addr::new(192, 0, 2, 1);
    lease.t1_sec = 1800;
    lease.t2_sec = 3150;
    lease.lease_time_sec = 3600;
    lease.dns_srvs = Some(vec![
        Ipv4Addr::new(192, 0, 2, 53),
        Ipv4Addr::new(198, 51, 100, 53),
    ]);
    lease.gateways = Some(vec![Ipv4Addr::new(192, 0, 2, 1)]);
    lease.mtu = Some(1400);
    lease.domain_search = Some(vec!["example.test".to_owned()]);
    lease
}

#[test]
fn mozim_lease_maps_address_routes_dns_mtu_and_timers() {
    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        route_metric: 100,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let lease =
        lease_from_mozim(&request, &mozim_lease(), 1_000).expect("lease");

    assert_eq!(
        lease.address,
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("prefix")
    );
    assert_eq!(lease.server, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        lease.routes,
        [Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            metric: 100,
        }]
    );
    assert_eq!(lease.dns_servers.len(), 2);
    assert_eq!(lease.search_domains, ["example.test"]);
    assert_eq!(lease.mtu, Some(1400));
    assert_eq!(lease.original_mtu, Some(1500));
    assert_eq!(lease.lease_duration_seconds, 3600);
    assert_eq!(
        lease.expires_at_unix_ms - lease.renewed_at_unix_ms,
        3_600_000
    );
    assert_eq!(lease.renew_at_unix_ms - lease.renewed_at_unix_ms, 1_800_000);
    assert_eq!(
        lease.rebind_at_unix_ms - lease.renewed_at_unix_ms,
        3_150_000
    );
}

#[test]
fn classless_routes_replace_gateway_option() {
    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        route_metric: 100,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let mut lease = mozim_lease();
    lease.gateways = Some(vec![Ipv4Addr::new(198, 51, 100, 1)]);
    lease.classless_routes = Some(vec![
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_length: 0,
            router: Ipv4Addr::new(192, 0, 2, 1),
        },
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::new(198, 51, 100, 0),
            prefix_length: 24,
            router: Ipv4Addr::new(192, 0, 2, 254),
        },
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::new(203, 0, 113, 128),
            prefix_length: 25,
            router: Ipv4Addr::UNSPECIFIED,
        },
    ]);
    let lease =
        lease_from_mozim(&request, &lease, 1_000).expect("classless routes");
    assert_eq!(
        lease.routes,
        [
            Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                metric: 100,
            },
            Dhcp4Route {
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                        24,
                    )
                    .expect("prefix"),
                ),
                gateway: Some(Ipv4Addr::new(192, 0, 2, 254)),
                metric: 100,
            },
            Dhcp4Route {
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 128)),
                        25,
                    )
                    .expect("prefix"),
                ),
                gateway: None,
                metric: 100,
            },
        ]
    );
}

#[test]
fn multiple_default_gateways_get_successive_route_metrics() {
    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        route_metric: 321,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let mut lease = mozim_lease();
    lease.gateways = Some(vec![
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::UNSPECIFIED,
    ]);
    let lease = lease_from_mozim(&request, &lease, 1_000).expect("gateways");
    assert_eq!(lease.route_metric, 321);
    assert_eq!(
        lease.routes,
        [
            Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                metric: 321,
            },
            Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 2)),
                metric: 322,
            },
        ]
    );
}

#[test]
fn multiple_classless_default_routes_get_successive_route_metrics() {
    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        route_metric: 400,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let mut lease = mozim_lease();
    lease.classless_routes = Some(vec![
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_length: 0,
            router: Ipv4Addr::new(192, 0, 2, 1),
        },
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::new(198, 51, 100, 0),
            prefix_length: 24,
            router: Ipv4Addr::new(192, 0, 2, 254),
        },
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_length: 0,
            router: Ipv4Addr::new(192, 0, 2, 2),
        },
    ]);
    let lease =
        lease_from_mozim(&request, &lease, 1_000).expect("classless routes");
    assert_eq!(
        lease
            .routes
            .iter()
            .map(|route| route.metric)
            .collect::<Vec<_>>(),
        [400, 400, 401]
    );
}

#[test]
fn domain_name_is_used_when_domain_search_is_absent() {
    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        route_metric: 100,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let mut lease = mozim_lease();
    lease.domain_search = None;
    lease.domain_name = Some("fallback.test".to_owned());
    let lease = lease_from_mozim(&request, &lease, 1_000).expect("lease");
    assert_eq!(lease.search_domains, ["fallback.test"]);
}

#[test]
fn subnet_masks_must_be_contiguous() {
    assert_eq!(
        prefix_from_mask(Ipv4Addr::new(255, 255, 255, 0)).expect("prefix"),
        24
    );
    assert!(prefix_from_mask(Ipv4Addr::new(255, 0, 255, 0)).is_err());
    assert_eq!(classful_prefix(Ipv4Addr::new(10, 0, 0, 1)), 8);
    assert_eq!(classful_prefix(Ipv4Addr::new(172, 16, 0, 1)), 16);
    assert_eq!(classful_prefix(Ipv4Addr::new(192, 0, 2, 1)), 24);
}

#[test]
fn saved_lease_is_restored_for_mozim_reboot_and_release() {
    let lease = saved_lease();
    let restored = mozim_lease_from_saved(&lease).expect("restored lease");
    assert_eq!(restored.yiaddr, Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(restored.srv_id, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(restored.subnet_mask, Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!((restored.t1_sec, restored.t2_sec), (1800, 3150));
    assert_eq!(restored.lease_time_sec, 3600);
    assert_eq!(
        restored.domain_search,
        Some(vec!["example.test".to_owned()])
    );
    assert_eq!(restored.mtu, Some(1400));
    assert_eq!(
        restored.classless_routes,
        Some(vec![DhcpV4ClasslessRoute {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_length: 0,
            router: Ipv4Addr::new(192, 0, 2, 1),
        }])
    );
}

fn saved_lease() -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: link().link_id(),
        network_key: "wired:mac:020000000007".to_owned(),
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
        renew_at_unix_ms: 1_801_000,
        rebind_at_unix_ms: 3_151_000,
        expires_at_unix_ms: 3_601_000,
    }
}
