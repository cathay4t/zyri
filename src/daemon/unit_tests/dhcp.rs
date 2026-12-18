// SPDX-License-Identifier: Apache-2.0

use zyri::LinkId;
use zyri_ipc::Dhcp4SessionState;

use super::Dhcp4Runtime;
use crate::dhcp_session::Dhcp4SessionIdentity;

fn identity(network_key: &str) -> Dhcp4SessionIdentity {
    Dhcp4SessionIdentity {
        profile: "lan".to_owned(),
        link: LinkId::new(7),
        network_key: network_key.to_owned(),
        profile_generation: 11,
    }
}

#[test]
fn a_network_key_change_starts_a_new_generation_and_hides_the_old_lease() {
    let mut runtime = Dhcp4Runtime::default();
    let first = runtime.select(identity("wifi:ssid:a"));
    runtime.sessions.get_mut("lan").expect("session").lease =
        Some(dhcp_lease("wifi:ssid:a"));
    let second = runtime.select(identity("wifi:ssid:b"));
    let session = runtime.sessions.get("lan").expect("new session");
    assert!(second.changed);
    assert_ne!(first.generation, second.generation);
    assert!(session.lease.is_none());
    assert!(session.obsolete_lease.is_some());
    assert_eq!(session.state, Dhcp4SessionState::Discovering);
}

fn dhcp_lease(network_key: &str) -> zyri::DhcpLease4 {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri::{Dhcp4Route, IpPrefix};

    zyri::DhcpLease4 {
        profile: "lan".to_owned(),
        link: identity(network_key).link,
        network_key: network_key.to_owned(),
        profile_generation: 11,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            metric: 100,
        }],
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 3_600_000,
    }
}
