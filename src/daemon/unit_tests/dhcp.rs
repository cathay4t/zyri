// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use zyri::LinkId;
use zyri_ipc::{Dhcp4SessionState, JobId};

use super::{Dhcp4Runtime, retry_delay_ms};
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

#[test]
fn status_tracks_job_id_for_the_current_profile() {
    let mut runtime = Dhcp4Runtime::default();
    let generation = runtime.select(identity("wired")).generation;
    let token = runtime.begin_job("lan");
    runtime.attach_job_id(token, JobId::new(42));
    let status = runtime.status();
    assert_eq!(status.sessions.len(), 1);
    assert_eq!(status.sessions[0].generation, generation);
    assert_eq!(status.sessions[0].job_id, Some(JobId::new(42)));
    assert_eq!(status.sessions[0].state, Dhcp4SessionState::Discovering);
}

#[test]
fn link_down_fences_the_session_for_cleanup() {
    let mut runtime = Dhcp4Runtime::default();
    let identity = identity("wifi:ssid:a");
    let generation = runtime.select(identity.clone()).generation;
    {
        let session = runtime.sessions.get_mut("lan").expect("session");
        session.lease = Some(dhcp_lease("wifi:ssid:a"));
        session.state = Dhcp4SessionState::Bound;
    }

    let fences = runtime.fence_link(&BTreeSet::from([identity.link]));

    assert_eq!(fences.len(), 1);
    assert_eq!(fences[0].identity, identity);
    assert_ne!(fences[0].generation, generation);
    assert!(fences[0].lease.is_some());
    assert!(!fences[0].active_job);
    assert_eq!(
        runtime.sessions.get("lan").expect("session").state,
        Dhcp4SessionState::Releasing
    );
}

#[test]
fn link_down_fence_reports_the_running_job() {
    let mut runtime = Dhcp4Runtime::default();
    let identity = identity("wired");
    runtime.select(identity.clone());
    let token = runtime.begin_job("lan");
    runtime.attach_job_id(token, JobId::new(42));

    let fences = runtime.fence_link(&BTreeSet::from([identity.link]));

    assert_eq!(fences.len(), 1);
    assert!(fences[0].active_job);
    assert_eq!(fences[0].active_job_id, Some(JobId::new(42)));
}

#[test]
fn link_down_fence_ignores_other_links() {
    let mut runtime = Dhcp4Runtime::default();
    let identity = identity("wired");
    runtime.select(identity.clone());

    let fences = runtime.fence_link(&BTreeSet::from([LinkId::new(8)]));

    assert!(fences.is_empty());
    assert_eq!(
        runtime.sessions.get("lan").expect("session").state,
        Dhcp4SessionState::Discovering
    );
}

#[test]
fn retry_backoff_is_bounded() {
    assert_eq!(retry_delay_ms(0), 1_000);
    assert_eq!(retry_delay_ms(1), 2_000);
    assert_eq!(retry_delay_ms(10), 60_000);
}

#[test]
fn beginning_and_finishing_a_job_is_race_safe_with_late_id_attachment() {
    let mut runtime = Dhcp4Runtime::default();
    let token = runtime.begin_job("lan");
    assert!(runtime.finish_job(token).is_some());
    runtime.attach_job_id(token, JobId::new(7));
    assert!(runtime.active.is_empty());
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
