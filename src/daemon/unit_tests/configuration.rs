// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use zyri::{
    Dhcp4Route, DhcpLease4, ErrorCode, Interface, InterfaceKind, IpPrefix,
    LinkId, LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
    NetworkState, ObservedLink, ObservedSnapshot, UdevState,
};

use crate::{
    configuration::ConfigurationService,
    jobs::{JobManager, JobManagerConfig},
    observation::ObservationService,
    persistence::PersistenceStore,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn persistence() -> (Arc<PersistenceStore>, PathBuf) {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "zyri-configuration-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    let (store, loaded) =
        PersistenceStore::open(path.clone(), zyri_ipc::RestorePolicy::Degraded)
            .expect("persistence store");
    assert!(loaded.is_none());
    (store, path)
}

fn configuration(
    observation: Arc<ObservationService>,
    persistence: Arc<PersistenceStore>,
) -> Arc<ConfigurationService> {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let resolver = std::env::temp_dir().join(format!(
        "zyri-configuration-resolv-{}-{sequence}.conf",
        std::process::id()
    ));
    let _ = fs::remove_file(&resolver);
    Arc::new(ConfigurationService::new(
        observation,
        persistence,
        None,
        resolver,
        &std::env::temp_dir(),
    ))
}

#[test]
fn show_config_is_empty_before_first_commit() {
    let observation = Arc::new(ObservationService::start().expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    assert_eq!(service.show(), (0, None));
    assert!(service.summary().contains("no desired"));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn invalid_configuration_is_rejected_before_job_creation() {
    let observation = Arc::new(ObservationService::start().expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
    let mut invalid = NetworkState::empty();
    invalid.version = 99;
    let error = service
        .start_apply(
            &manager,
            invalid,
            2_000,
            zyri_ipc::ApplyOptions::default(),
        )
        .expect_err("invalid config");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    assert!(manager.list().is_empty());
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn carrier_activation_commit_does_not_rewrite_saved_configuration() {
    let observation = Arc::new(ObservationService::start().expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = NetworkState::empty();
    service
        .commit_apply(0, &desired, Some(1), true)
        .expect("initial configuration commit");
    assert_eq!(service.show(), (1, Some(desired.clone())));

    service
        .commit_activation(1)
        .expect("carrier activation commit");
    assert_eq!(service.show(), (1, Some(desired)));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn stale_link_incarnation_is_rejected_before_mutation() {
    use zyri::engine::{NetworkOperation, TransactionAdapter};

    let observation = Arc::new(ObservationService::start().expect("observer"));
    let snapshot = observation.cached().expect("snapshot").0;
    let link = snapshot
        .links
        .iter()
        .find(|link| link.mtu.is_some())
        .expect("link with MTU");
    let stale = LinkId::new(
        link.id.network_namespace,
        link.id.ifindex,
        LinkIncarnation::new(link.id.incarnation.get().wrapping_add(1)),
    );
    let executor = zyri_netconf::linux::NetworkExecutor::new();
    let adapter = super::HostAdapter {
        observation: &observation,
        executor: &executor,
    };
    let error = adapter
        .execute(
            &NetworkOperation::SetMtu {
                link: stale,
                mtu: link.mtu.expect("MTU"),
            },
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .expect_err("stale incarnation must fail");
    assert_eq!(error.code(), ErrorCode::Conflict);
}

#[test]
fn absent_and_udev_pending_profiles_are_visible_without_jobs() {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "zyri-boot-status-{}-{sequence}",
        std::process::id()
    ));
    let desired = crate::test_support::ethernet_state("lan", "eth0");
    let (store, _) =
        PersistenceStore::open(path.clone(), zyri_ipc::RestorePolicy::Degraded)
            .expect("persistence");
    store
        .commit(
            None,
            &crate::persistence::LoadedConfiguration::new(1, desired.clone()),
        )
        .expect("persist desired state");
    let (persistence, loaded) =
        PersistenceStore::open(path.clone(), zyri_ipc::RestorePolicy::Degraded)
            .expect("reload persistence");
    let observation = Arc::new(ObservationService::start().expect("observer"));
    let service = Arc::new(ConfigurationService::new(
        observation,
        persistence,
        loaded,
        std::env::temp_dir().join("zyri-configuration-loaded-resolv.conf"),
        &std::env::temp_dir(),
    ));
    let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
    let namespace = NetworkNamespaceId::new(1, 2);
    let mut snapshot = ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: Vec::new(),
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    };
    service
        .reconcile_boot_activation(&manager, &snapshot)
        .expect("absent reconciliation");
    assert_eq!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::Absent
    );
    assert!(manager.list().is_empty());

    snapshot.links.push(ObservedLink {
        id: LinkId::new(namespace, 7, LinkIncarnation::new(1)),
        name: "eth0".to_owned(),
        alternative_names: Vec::new(),
        kind: Some("ethernet".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac: Some("02:00:00:00:00:01".to_owned()),
        sysfs_path: None,
        admin_up: false,
        carrier: false,
        running: false,
        oper_state: "DOWN".to_owned(),
        udev: LinkUdevState {
            state: UdevState::Pending,
            identity: None,
            initialized_usec: None,
        },
        wifi_phy: None,
        address_network_key: None,
        phy_authorized: true,
    });
    snapshot.generation = 2;
    service
        .reconcile_boot_activation(&manager, &snapshot)
        .expect("pending reconciliation");
    assert_eq!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::UdevPending
    );
    assert!(manager.list().is_empty());

    snapshot.links[0].udev.state = UdevState::Ready;
    snapshot.generation = 3;
    service
        .reconcile_boot_activation(&manager, &snapshot)
        .expect("ready reconciliation");
    assert_eq!(manager.list().len(), 1);
    assert!(matches!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::Applying
            | zyri_ipc::BootActivationState::Failed
    ));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn shutdown_releases_persistence_for_an_active_saved_lease() {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri::engine::Dhcp4SessionIdentity;
    use zyri_ipc::Dhcp4SessionState;

    use crate::dhcp::ManagedDhcp4Session;

    let (persistence, path) = persistence();
    let observation = Arc::new(ObservationService::start().expect("observer"));
    let service = configuration(observation, Arc::clone(&persistence));
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "lan",
            "type": "ethernet",
            "state": "up",
            "auto-connect": true,
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }));
    service
        .commit_apply(0, &desired, Some(1), true)
        .expect("commit DHCP profile");
    let identity = Dhcp4SessionIdentity {
        profile: "lan".to_owned(),
        link: LinkId::new(
            NetworkNamespaceId::new(999, 1000),
            7,
            LinkIncarnation::new(8),
        ),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 9,
    };
    let lease = DhcpLease4 {
        profile: "lan".to_owned(),
        link: identity.link,
        network_key: identity.network_key.clone(),
        profile_generation: identity.profile_generation,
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
    };
    persistence
        .commit_dhcp4_leases(std::slice::from_ref(&lease))
        .expect("persist active lease");
    {
        let mut runtime = service
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.loaded = true;
        let generation = runtime.tracker.select(identity.clone()).generation;
        runtime.persisted.insert("lan".to_owned(), lease.clone());
        runtime.sessions.insert(
            "lan".to_owned(),
            ManagedDhcp4Session {
                identity,
                generation,
                state: Dhcp4SessionState::Bound,
                lease: Some(lease),
                obsolete_lease: None,
                attempts: 1,
                next_retry_at_unix_ms: None,
                error: None,
                restore_attempted: true,
            },
        );
    }
    let manager = JobManager::new(JobManagerConfig::default());
    service
        .shutdown_dhcp4(&manager)
        .expect("shutdown DHCP cleanup");
    assert!(
        persistence
            .load_dhcp4_leases()
            .expect("saved leases")
            .is_empty()
    );
    assert_eq!(
        service.dhcp_status().sessions[0].state,
        Dhcp4SessionState::Released
    );
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn missing_dhcp_lease_resources_request_replan() {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri::{
        IpFamily, ObservationCounts, ObservedAddress, ObservedRoute, RouteId,
    };

    let namespace = NetworkNamespaceId::new(1, 2);
    let link_id = LinkId::new(namespace, 7, LinkIncarnation::new(8));
    let profile: Interface = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "lan",
            "type": "ethernet",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }))
    .interfaces
    .get("lan")
    .expect("lan")
    .clone();
    let lease = DhcpLease4 {
        profile: "lan".to_owned(),
        link: link_id,
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
        }],
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        mtu: Some(1400),
        original_mtu: Some(1500),
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 3_600_000,
    };
    let mut observed = ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: vec![ObservedLink {
            id: link_id,
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    };
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));

    observed.addresses.push(ObservedAddress {
        id: zyri::AddressId {
            link: link_id,
            address: lease.address.address,
            prefix_len: lease.address.prefix_len,
        },
        link: link_id,
        family: IpFamily::Ipv4,
        address: lease.address.address,
        prefix_len: lease.address.prefix_len,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));

    observed.routes.push(ObservedRoute {
        id: RouteId {
            network_namespace: namespace,
            family: IpFamily::Ipv4,
            destination: None,
            table: 254,
            priority: Some(lease.route_metric),
        },
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        output_link: Some(link_id),
        protocol: "dhcp".to_owned(),
        scope: "universe".to_owned(),
        kind: "unicast".to_owned(),
        flags: 0,
        lifetime_seconds: None,
    });
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));
    observed.links[0].mtu = Some(1400);
    assert!(!super::dhcp4_lease_needs_replan(
        &profile, &lease, &observed
    ));
}

#[test]
fn saved_lease_restore_matches_durable_identity_and_ignores_expiry() {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri::engine::Dhcp4SessionIdentity;

    use crate::dhcp::Dhcp4Runtime;

    let old_link =
        LinkId::new(NetworkNamespaceId::new(1, 2), 7, LinkIncarnation::new(8));
    let live_link =
        LinkId::new(NetworkNamespaceId::new(1, 2), 7, LinkIncarnation::new(9));
    let lease = DhcpLease4 {
        profile: "lan".to_owned(),
        link: old_link,
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 11,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: Vec::new(),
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
    };
    let identity = Dhcp4SessionIdentity {
        profile: "lan".to_owned(),
        link: live_link,
        network_key: lease.network_key.clone(),
        profile_generation: lease.profile_generation,
    };
    let mut runtime = Dhcp4Runtime::default();
    runtime.persisted.insert("lan".to_owned(), lease.clone());

    let restored = super::restored_saved_dhcp4_lease(
        &runtime, &identity, live_link, 2_000,
    )
    .expect("valid saved lease");
    assert_eq!(restored.link, live_link);

    let mut changed_key = identity.clone();
    changed_key.network_key = "wired:mac:020000000002".to_owned();
    assert!(
        super::restored_saved_dhcp4_lease(
            &runtime,
            &changed_key,
            live_link,
            2_000,
        )
        .is_none()
    );
    assert!(
        super::restored_saved_dhcp4_lease(
            &runtime, &identity, live_link, 3_600_000,
        )
        .is_none()
    );
    assert!(
        super::expired_saved_dhcp4_lease(
            &runtime, &identity, live_link, 3_600_000,
        )
        .is_some()
    );
}

#[test]
fn wifi_connect_builds_a_valid_persisted_profile() {
    use zyri::{ObservationCounts, WifiPhyObservation, WifiSecurity};

    let namespace = NetworkNamespaceId::new(1, 2);
    let link = LinkId::new(namespace, 7, LinkIncarnation::new(3));
    let snapshot = ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: vec![ObservedLink {
            id: link,
            name: "wlan0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("wifi".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: Some(WifiPhyObservation {
                name: "phy0".to_owned(),
                index: Some(0),
                device_path: None,
                mac_address: Some("02:00:00:00:00:01".to_owned()),
            }),
            address_network_key: None,
            phy_authorized: true,
        }],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    };
    let mut desired = NetworkState::empty();
    let profile = super::prepare_wifi_connect(
        &mut desired,
        &snapshot,
        "Home",
        Some("12345678".to_owned()),
        true,
    )
    .expect("prepare Wi-Fi connect");
    desired.validate().expect("valid desired state");

    assert_eq!(profile, "Home");
    let profile = desired.profile("Home").expect("Wi-Fi profile");
    assert_eq!(profile.kind().ok(), Some(InterfaceKind::Wifi));
    assert_eq!(
        profile.selector().expect("selector"),
        LinkSelector::PermanentMac("02:00:00:00:00:01".to_owned())
    );
    assert!(profile.dhcp4().is_some());
    let wifi = desired.wifi_for_profile("Home").expect("wifi policy");
    assert_eq!(wifi.profile, "Home");
    assert_eq!(wifi.networks[0].security, WifiSecurity::Wpa2Psk);
    assert!(wifi.networks[0].hidden);
    assert_eq!(wifi.networks[0].password.as_deref(), Some("12345678"));
}

#[test]
fn wifi_connect_probe_removes_fallback_networks() {
    use serde_json::json;

    let desired: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "profile-name": "wlan",
                "type": "wifi-phy",
                "state": "up",
                "wifi": {"ssid": "First", "password": "12345678"}
            },
            {
                "name": "first",
                "profile-name": "first",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "First",
                    "password": "12345678",
                    "base-iface": "wlan"
                }
            },
            {
                "name": "second",
                "profile-name": "second",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Second",
                    "password": "12345678",
                    "base-iface": "wlan"
                }
            },
            {
                "name": "unbound",
                "profile-name": "unbound",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Unbound", "password": "12345678"}
            }
        ]
    }))
    .expect("desired state");

    let probe = super::wifi_connect_probe(&desired, "wlan", "Second");
    assert_eq!(
        probe
            .interfaces
            .wifi_profiles()
            .map(Interface::profile_id)
            .collect::<Vec<_>>(),
        vec!["second"]
    );
    let wifi = probe.wifi_for_profile("wlan").expect("wifi policy");
    assert_eq!(
        wifi.networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        vec!["Second"]
    );
}
