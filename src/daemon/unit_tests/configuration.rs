// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use zyri::{
    BaseInterface, Dhcp4Route, Dhcp6Mode, DhcpLease4, DummyInterface,
    ErrorCode, EthernetInterface, Interface, InterfaceKind, InterfaceLinkState,
    InterfaceState, IpPrefix, Ipv6Config, LinkId, LinkSelector, NetworkState,
    ResourceLeaseKey, WifiConfig, WifiPhyInterface, WifiState,
};

use crate::{
    configuration::ConfigurationService,
    jobs::{JobManager, JobManagerConfig},
    observation::ObservationService,
    persistence::PersistenceStore,
};

fn live_ethernet(
    name: &str,
    ifindex: u32,
    up: bool,
    carrier: bool,
) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: if up {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        },
        link_state: Some(if carrier {
            InterfaceLinkState::Up
        } else {
            InterfaceLinkState::Down
        }),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        ifindex,
        carrier,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn live_wifi(name: &str, ifindex: u32) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Up),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        ifindex,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::WifiPhy(WifiPhyInterface { base, wifi: None })
}

fn live_dummy(name: &str, ifindex: u32) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Up),
        mtu: Some(1500),
        ifindex,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::Dummy(DummyInterface { base })
}

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn persistence() -> (Arc<PersistenceStore>, PathBuf) {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "zyri-configuration-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let (store, loaded) = PersistenceStore::open_with_config_directory(
        root.join("state"),
        Some(root.join("config")),
        root.join("runtime"),
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("persistence store");
    assert!(loaded.is_none());
    (store, root)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_config_is_empty_before_first_commit() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    assert_eq!(service.show(), (0, None));
    assert!(service.summary().contains("no desired"));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_configuration_is_rejected_before_job_creation() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn carrier_activation_commit_does_not_rewrite_saved_configuration() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciler_materializes_wifi_cfg_l3_after_association() {
    use zyri::{NetworkOperation, plan_profile_restore};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Home"}
            }
        ]
    }));
    service
        .commit_apply(0, &desired, None, true)
        .expect("commit saved Wi-Fi profile");

    let mut link = live_wifi("wlan0", 7);
    if let Interface::WifiPhy(interface) = &mut link {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let observed = NetworkState::from_interfaces(vec![link]);

    let (_, raw_desired) = service.show();
    assert!(
        raw_desired
            .as_ref()
            .expect("saved state")
            .profile("wlan0")
            .expect("PHY profile")
            .addresses()
            .is_empty(),
        "the userspace profile owns the saved L3 configuration"
    );

    let (_, materialized) = service.reconciler_desired(&observed);
    let materialized = materialized.expect("materialized desired state");
    assert_eq!(
        materialized
            .profile("wlan0")
            .expect("materialized PHY profile")
            .addresses(),
        vec![
            IpPrefix::new("192.0.2.99".parse().expect("address"), 24)
                .expect("prefix")
        ]
    );
    let plan = plan_profile_restore(&materialized, &observed, "wlan0")
        .expect("link-up restore plan");
    assert!(
        plan.resources
            .iter()
            .flat_map(|resource| &resource.operations)
            .any(|operation| matches!(
                &operation.operation,
                NetworkOperation::AddAddress(id)
                    if id.address
                        == "192.0.2.99"
                            .parse::<std::net::IpAddr>()
                            .expect("address")
            )),
        "link-up restore must add the static address from the wifi-cfg profile"
    );

    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_activation_skips_bare_wifi_phy_and_clears_stale_retry() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Home"}
            }
        ]
    }));
    service
        .commit_apply(0, &desired, None, true)
        .expect("commit saved Wi-Fi profile");
    let revision = service.show().0;
    {
        let mut boot = service
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.explicitly_applied_revision = None;
        boot.retries.insert(
            (ResourceLeaseKey::Link(LinkId::new(7)), revision, 0),
            super::BootRetry {
                attempts: 1,
                retry_at: Some(Instant::now() - Duration::from_secs(1)),
            },
        );
    }

    let mut link = live_wifi("wlan0", 7);
    if let Interface::WifiPhy(interface) = &mut link {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let observed = NetworkState::from_interfaces(vec![link]);

    service
        .reconcile_boot_activation(&manager, &observed)
        .expect("boot reconciliation");

    assert!(manager.list().is_empty());
    assert!(
        service
            .persistence_status()
            .boot_activations
            .iter()
            .all(|status| status.profile != "wlan0")
    );
    assert!(
        service.next_reconcile_timeout() >= Duration::from_secs(30),
        "a skipped PHY must not leave a 10 ms reconcile timer"
    );

    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn stateful_dhcp6_waits_for_ra_managed_flag() {
    use super::{Ipv6JobKind, Ipv6Runtime, reconcile_dhcp6_session};

    let profile = crate::test_support::interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        Some(1500),
        Some("02:00:00:00:00:01".to_owned()),
        Vec::new(),
        None,
        Some(Ipv6Config {
            ra: true,
            dhcp6: Dhcp6Mode::Stateful,
            ..Ipv6Config::default()
        }),
    );
    let mut link = live_ethernet("eth0", 7, true, true);
    let mut runtime = Ipv6Runtime::default();
    let mut actions = Vec::new();

    reconcile_dhcp6_session(&mut runtime, &profile, &link, 1_000, &mut actions);
    assert!(
        actions.is_empty(),
        "DHCPv6 must wait until the RA M flag is present"
    );
    assert_eq!(
        runtime.dhcp6_sessions["lan"].state,
        zyri_ipc::Dhcp6SessionState::RetryWait
    );

    link.base_mut().ipv6_ra_managed = true;
    reconcile_dhcp6_session(&mut runtime, &profile, &link, 1_000, &mut actions);
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].kind, Ipv6JobKind::Dhcp6Acquire);
}

#[test]
fn dhcp6_does_not_start_without_autoconf() {
    use super::{Ipv6Runtime, reconcile_dhcp6_session};

    let profile = crate::test_support::interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        Some(1500),
        Some("02:00:00:00:00:01".to_owned()),
        Vec::new(),
        None,
        Some(Ipv6Config {
            ra: false,
            dhcp6: Dhcp6Mode::Stateful,
            ..Ipv6Config::default()
        }),
    );
    let mut link = live_ethernet("eth0", 7, true, true);
    link.base_mut().ipv6_ra_managed = true;
    let mut runtime = Ipv6Runtime::default();
    let mut actions = Vec::new();

    reconcile_dhcp6_session(&mut runtime, &profile, &link, 1_000, &mut actions);

    assert!(
        actions.is_empty(),
        "DHCPv6 must not start when autoconf is disabled"
    );
    assert_eq!(
        runtime.dhcp6_sessions["lan"].state,
        zyri_ipc::Dhcp6SessionState::RetryWait
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_apply_does_not_schedule_redundant_auto_connect_job() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
    manager.start_workers().expect("start job workers");
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "qgsaved",
            "type": "dummy",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "address": [{
                    "ip": "192.0.2.20",
                    "prefix-length": 24
                }]
            }
        }]
    }));

    service
        .commit_apply(0, &desired, None, true)
        .expect("initial configuration commit");
    let snapshot =
        NetworkState::from_interfaces(vec![live_dummy("qgsaved", 2)]);
    service
        .reconcile_boot_activation(&manager, &snapshot)
        .expect("boot reconciliation");
    service
        .reconcile_auto_connect(&manager, &snapshot)
        .expect("auto-connect reconciliation");

    assert!(
        manager.list().is_empty(),
        "explicit apply must not schedule redundant auto-connect work"
    );
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn wifi_rollback_marks_probe_only_networks_absent() {
    let previous = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "profile-name": "Home",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "permanent-mac-address": "02:00:00:00:00:01",
                "state": "up"
            },
            {
                "name": "Home",
                "profile-name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Home",
                    "password": "12345678",
                    "base-iface": "Home"
                }
            }
        ]
    }));
    let attempted = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "profile-name": "Home",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "permanent-mac-address": "02:00:00:00:00:01",
                "state": "up"
            },
            {
                "name": "Home",
                "profile-name": "Home",
                "type": "wifi-cfg",
                "state": "absent",
                "wifi": {
                    "ssid": "Home",
                    "password": "12345678",
                    "base-iface": "Home"
                }
            },
            {
                "name": "Guest",
                "profile-name": "Guest",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Guest",
                    "password": "wrong-password",
                    "base-iface": "Home"
                }
            }
        ]
    }));

    let rollback =
        super::wifi_connect_rollback_state(Some(&previous), &attempted);
    let home = rollback
        .interfaces
        .wifi_profiles()
        .find(|interface| {
            interface.wifi().is_some_and(|wifi| wifi.ssid == "Home")
        })
        .expect("saved Home profile");
    assert_eq!(home.base().state, InterfaceState::Up);
    let guest = rollback
        .interfaces
        .wifi_profiles()
        .find(|interface| {
            interface.wifi().is_some_and(|wifi| wifi.ssid == "Guest")
        })
        .expect("probe Guest profile");
    assert_eq!(guest.base().state, InterfaceState::Absent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absent_and_udev_pending_profiles_are_visible_without_jobs() {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "zyri-boot-status-{}-{sequence}",
        std::process::id()
    ));
    let state = root.join("state");
    let config = root.join("config");
    let runtime = root.join("runtime");
    let desired = crate::test_support::ethernet_state("lan", "eth0");
    let (store, _) = PersistenceStore::open_with_config_directory(
        state.clone(),
        Some(config.clone()),
        runtime.clone(),
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("persistence");
    store
        .commit(&crate::persistence::LoadedConfiguration::new(
            1,
            desired.clone(),
        ))
        .expect("persist desired state");
    let (persistence, loaded) = PersistenceStore::open_with_config_directory(
        state,
        Some(config),
        runtime,
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("reload persistence");
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let service = Arc::new(ConfigurationService::new(
        observation,
        persistence,
        loaded,
        std::env::temp_dir().join("zyri-configuration-loaded-resolv.conf"),
        &std::env::temp_dir(),
    ));
    let manager = Arc::new(JobManager::new(JobManagerConfig::default()));
    manager.start_workers().expect("start job workers");
    let empty = NetworkState::empty();
    service
        .reconcile_boot_activation(&manager, &empty)
        .expect("absent reconciliation");
    assert_eq!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::Absent
    );
    assert!(manager.list().is_empty());

    let snapshot = NetworkState::from_interfaces(vec![live_ethernet(
        "eth0", 7, false, false,
    )]);
    service
        .reconcile_boot_activation(&manager, &snapshot)
        .expect("ready reconciliation");
    assert_eq!(manager.list().len(), 1);
    assert!(matches!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::Applying
            | zyri_ipc::BootActivationState::Failed
    ));
    fs::remove_dir_all(root).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_releases_persistence_for_an_active_saved_lease() {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri_ipc::Dhcp4SessionState;

    use crate::{
        dhcp::ManagedDhcp4Session, dhcp_session::Dhcp4SessionIdentity,
    };

    let (persistence, path) = persistence();
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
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
        link: LinkId::new(7),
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

    let link_id = LinkId::new(7);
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
    let mut observed = NetworkState::from_interfaces(vec![live_ethernet(
        "eth0",
        link_id.ifindex,
        true,
        true,
    )]);
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));

    let interface = observed.interfaces.get_mut("eth0").expect("eth0");
    interface.base_mut().ipv4 = Some(zyri::InterfaceIpv4 {
        enabled: Some(true),
        addresses: Some(vec![zyri::InterfaceIpAddr {
            ip: lease.address.address,
            prefix_length: lease.address.prefix_len,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..zyri::InterfaceIpv4::default()
    });
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));

    observed.routes.running = Some(vec![zyri::RouteEntry {
        state: None,
        destination: Some("0.0.0.0/0".to_owned()),
        next_hop_interface: Some("eth0".to_owned()),
        next_hop_address: Some("192.0.2.1".to_owned()),
        metric: Some(i64::from(lease.route_metric)),
        table_id: Some(254),
        route_type: None,
        source: None,
    }]);
    assert!(super::dhcp4_lease_needs_replan(&profile, &lease, &observed));
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .mtu = Some(1400);
    assert!(!super::dhcp4_lease_needs_replan(
        &profile, &lease, &observed
    ));
}

#[test]
fn saved_lease_restore_matches_durable_identity_and_ignores_expiry() {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::{dhcp::Dhcp4Runtime, dhcp_session::Dhcp4SessionIdentity};

    let old_link = LinkId::new(7);
    let live_link = LinkId::new(7);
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
    use zyri::WifiSecurity;

    let link = LinkId::new(7);
    let snapshot =
        NetworkState::from_interfaces(vec![live_wifi("wlan0", link.ifindex)]);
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
    let merged = crate::configuration::tests_merged_wifi(
        desired.clone(),
        snapshot.clone(),
    )
    .expect("merged Wi-Fi state");
    merged
        .gen_state_for_apply()
        .validate()
        .expect("probe apply state validates");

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
    let merged = zyri::MergedNetworkState::new(
        probe,
        NetworkState::empty(),
        Some(desired),
    )
    .expect("merged probe state");
    let probe = merged.gen_state_for_save().without_absent_profiles();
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

#[test]
fn up_state_marks_the_saved_profile_up_with_its_routes_and_rules() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "office",
            "type": "ethernet",
            "state": "down",
            "auto-connect": false,
            "ipv4": {"enabled": true, "dhcp": true}
        }],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "office"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "unrelated"
                }
            ]
        },
        "route-rules": {
            "config": [{
                "family": "ipv4",
                "iif": "eth0",
                "priority": 100,
                "table-id": 100
            }]
        }
    }));

    let profile =
        super::find_saved_profile(&saved, "office").expect("profile name");
    let desired = super::up_state_for_profile(&saved, profile);
    assert_eq!(desired.interfaces.len(), 1);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.profile_id(), "office");
    assert!(target.base().state.is_up());
    assert_eq!(
        target.base().auto_connect,
        Some(zyri::InterfaceAutoConnect::Bool(false)),
        "explicit activation must not change the saved policy"
    );
    assert_eq!(
        desired
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|route| route.destination.as_deref())
            .collect::<Vec<_>>(),
        ["198.51.100.0/24"]
    );
    assert_eq!(
        desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default()
            .iter()
            .filter_map(|rule| rule.iif.as_deref())
            .collect::<Vec<_>>(),
        ["eth0"]
    );
    assert!(super::find_saved_profile(&saved, "eth0").is_some());
    assert!(super::find_saved_profile(&saved, "missing").is_none());
}

#[test]
fn up_state_for_a_wifi_profile_includes_its_phy() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "down"
            },
            {
                "name": "office-network",
                "type": "wifi-cfg",
                "state": "down",
                "wifi": {
                    "ssid": "OfficeNetwork",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "OfficeNetwork").expect("SSID");
    assert_eq!(
        super::wifi_activation_target(&saved, profile),
        Some(("wlan0".to_owned(), "OfficeNetwork".to_owned()))
    );
    let desired = super::up_state_for_profile(&saved, profile);
    assert_eq!(
        desired
            .interfaces
            .iter()
            .map(Interface::name)
            .collect::<Vec<_>>(),
        ["wlan0", "office-network"]
    );
    assert!(
        desired
            .interfaces
            .iter()
            .all(|interface| interface.base().state.is_up())
    );
}

#[test]
fn up_state_prioritizes_the_requested_wifi_profile_over_saved_fallbacks() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Gris-X9",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Gris-X9",
                    "base-iface": "wlan0"
                }
            },
            {
                "name": "Gris-WIFI6",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Gris-WIFI6",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "Gris-WIFI6").expect("SSID");
    let desired = super::up_state_for_profile(&saved, profile);
    let wifi = desired.wifi_for_profile("wlan0").expect("Wi-Fi PHY policy");
    assert_eq!(
        wifi.networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        ["Gris-X9", "Gris-WIFI6"]
    );
    let fallback = &wifi.networks[0];
    let target = &wifi.networks[1];
    assert!(
        target.priority > fallback.priority,
        "the explicitly activated profile must win scan selection"
    );
}

#[test]
fn boot_retry_backoff_prevents_tight_retry_loops() {
    use std::time::{Duration, Instant};

    use zyri::{Error, ErrorCode, LinkId, ResourceLeaseKey, Retryability};

    use super::{
        BootRetry, BootRuntime, boot_attempt_allowed, boot_retry_after,
        boot_retry_due,
    };

    let now = Instant::now();
    let lease = ResourceLeaseKey::Link(LinkId::new(4));
    let attempt = (lease, 1, 1);
    let mut boot = BootRuntime::default();
    assert!(boot_attempt_allowed(&boot, lease, &attempt, now));
    boot.attempted.insert(attempt);
    assert!(
        !boot_attempt_allowed(&boot, lease, &attempt, now),
        "a completed attempt without a retry must remain suppressed"
    );
    let retry = boot_retry_after(Retryability::AfterDelay, 1, now);
    assert_eq!(retry.retry_at, Some(now + Duration::from_millis(2_000)));
    assert!(!boot_retry_due(&retry, now));
    assert!(!boot_retry_due(&retry, now + Duration::from_millis(1_999)));
    assert!(boot_retry_due(&retry, now + Duration::from_millis(2_000)));

    let capped = boot_retry_after(Retryability::AfterDelay, 32, now);
    assert_eq!(
        capped.retry_at,
        Some(now + Duration::from_secs(60)),
        "boot retries must be bounded"
    );

    let permanent = Error::new(
        ErrorCode::InvalidRequest,
        "invalid saved profile",
        Retryability::Never,
    );
    let permanent_retry = boot_retry_after(permanent.retryability(), 1, now);
    assert_eq!(
        permanent_retry,
        BootRetry {
            attempts: 1,
            retry_at: None,
        }
    );
    boot.retries.insert(attempt, permanent_retry);
    assert!(
        !boot_attempt_allowed(
            &boot,
            lease,
            &attempt,
            now + Duration::from_secs(60)
        ),
        "a non-retryable failure must not be retried in a tight loop"
    );

    boot.retries.insert(attempt, retry);
    assert!(!boot_attempt_allowed(
        &boot,
        lease,
        &attempt,
        now + Duration::from_millis(1_999)
    ));
    assert!(boot_attempt_allowed(
        &boot,
        lease,
        &attempt,
        now + Duration::from_millis(2_000)
    ));
}

#[test]
fn wifi_conflict_message_has_no_alignment_padding() {
    let error = super::ConfigurationService::wifi_associated_elsewhere_error(
        "wlan0",
        "Gris-X9",
        "Gris-WIFI6",
    );
    assert_eq!(
        error.message(),
        "Wi-Fi profile \"wlan0\" is associated with \"Gris-X9\" while waiting \
         for \"Gris-WIFI6\""
    );
}

#[test]
fn down_state_downs_a_physical_profile_and_purges_l3() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "office",
            "type": "ethernet",
            "state": "up",
            "auto-connect": true,
            "ipv4": {
                "enabled": true,
                "dhcp": true,
                "address": [{
                    "ip": "192.0.2.10",
                    "prefix-length": 24
                }]
            },
            "ipv6": {
                "enabled": true,
                "autoconf": true,
                "address": [{
                    "ip": "2001:db8::10",
                    "prefix-length": 64
                }]
            }
        }],
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "office"
            }]
        },
        "route-rules": {
            "config": [{
                "family": "ipv4",
                "iif": "eth0",
                "priority": 100,
                "table-id": 100
            }]
        }
    }));

    let profile =
        super::find_saved_profile(&saved, "office").expect("profile name");
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Down);
    assert_eq!(target.base().auto_connect, profile.base().auto_connect);
    let ipv4 = target.base().ipv4.as_ref().expect("IPv4");
    assert_eq!(ipv4.enabled, Some(false));
    assert_eq!(ipv4.dhcp, Some(false));
    assert_eq!(ipv4.addresses, Some(Vec::new()));
    let ipv6 = target.base().ipv6.as_ref().expect("IPv6");
    assert_eq!(ipv6.enabled, Some(true));
    assert_eq!(ipv6.autoconf, Some(false));
    assert_eq!(ipv6.dhcp, Some(false));
    assert_eq!(ipv6.addresses, Some(Vec::new()));
    assert_eq!(
        desired
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|route| route.state)
            .collect::<Vec<_>>(),
        [Some(zyri::RouteState::Absent)]
    );
    assert_eq!(
        desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default()
            .iter()
            .map(|rule| rule.state)
            .collect::<Vec<_>>(),
        [Some(zyri::RouteRuleState::Absent)]
    );
}

#[test]
fn down_state_removes_a_virtual_profile() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "dummy0",
            "type": "dummy",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }));

    let profile = super::find_saved_profile(&saved, "dummy0").expect("dummy");
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Absent);
    assert_eq!(
        target.base().ipv4.as_ref().and_then(|ipv4| ipv4.dhcp),
        Some(false)
    );
}

#[test]
fn down_state_drops_a_wifi_cfg_network_from_the_phy_policy() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "office-network",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "OfficeNetwork",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "OfficeNetwork").expect("SSID");
    assert_eq!(saved.wifi_for_profile("wlan0").unwrap().networks.len(), 1);
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Down);
    assert!(desired.wifi_for_profile("wlan0").is_none());
}

fn managed_wifi(
    ifindex: u32,
    ssid: Option<&str>,
    has_l3: bool,
) -> super::ManagedWifiPhy {
    let wifi_state = if ssid.is_some() {
        zyri::WifiState::Completed
    } else {
        zyri::WifiState::Disconnected
    };
    managed_wifi_in_state(ifindex, ssid, has_l3, Some(wifi_state))
}

fn managed_wifi_in_state(
    ifindex: u32,
    ssid: Option<&str>,
    has_l3: bool,
    wifi_state: Option<zyri::WifiState>,
) -> super::ManagedWifiPhy {
    super::ManagedWifiPhy {
        link: LinkId::new(ifindex),
        interface: live_wifi("wlan0", ifindex),
        observed_name: "wlan0".to_owned(),
        ssid: ssid.map(str::to_owned),
        wifi_state,
        has_l3,
    }
}

#[test]
fn first_wifi_association_marks_l3_for_reapply() {
    use super::{WifiLinkRuntime, update_wifi_link_runtime};

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        Instant::now(),
    );

    assert!(decision.purge_links.is_empty());
    assert!(runtime[&LinkId::new(7)].needs_l3_reapply);
}

#[test]
fn wifi_disconnect_waits_for_grace_before_ip_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let phy = managed_wifi(7, None, true);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();

    let decision =
        update_wifi_link_runtime(std::slice::from_ref(&phy), &mut runtime, now);
    assert!(decision.purge_links.is_empty());
    assert!(!decision.l3_blocked_links.contains(&LinkId::new(7)));
    assert_eq!(
        runtime[&LinkId::new(7)].purge_deadline,
        Some(now + WIFI_DISCONNECT_PURGE_GRACE)
    );

    let decision = update_wifi_link_runtime(
        std::slice::from_ref(&phy),
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE / 2,
    );
    assert!(decision.purge_links.is_empty());

    let decision = update_wifi_link_runtime(
        std::slice::from_ref(&phy),
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert_eq!(
        decision.disconnected_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert!(!decision.l3_blocked_links.contains(&LinkId::new(7)));

    let decision = update_wifi_link_runtime(
        &[phy],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.l3_blocked_links.contains(&LinkId::new(7)));
}

#[test]
fn wifi_connecting_with_stale_l3_does_not_schedule_a_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    for state in [
        zyri::WifiState::Scanning,
        zyri::WifiState::Connecting,
        zyri::WifiState::Unknown,
    ] {
        let phy = managed_wifi_in_state(7, None, true, Some(state));
        let decision = update_wifi_link_runtime(&[phy], &mut runtime, now);
        assert!(decision.purge_links.is_empty());
        assert!(
            runtime[&LinkId::new(7)].purge_deadline.is_none(),
            "{state:?} must not start the disconnect purge timer"
        );
    }

    let phy = managed_wifi_in_state(
        7,
        None,
        true,
        Some(zyri::WifiState::Disconnected),
    );
    let decision = update_wifi_link_runtime(&[phy], &mut runtime, now);
    assert!(decision.purge_links.is_empty());
    assert_eq!(
        runtime[&LinkId::new(7)].purge_deadline,
        Some(now + WIFI_DISCONNECT_PURGE_GRACE)
    );
}

#[test]
fn wifi_reconnect_to_same_ssid_cancels_disconnect_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let disconnected = managed_wifi(7, None, true);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    let _ = update_wifi_link_runtime(&[disconnected], &mut runtime, now);
    assert!(
        update_wifi_link_runtime(
            &[managed_wifi(7, Some("Home"), true)],
            &mut runtime,
            now + WIFI_DISCONNECT_PURGE_GRACE / 2,
        )
        .purge_links
        .is_empty()
    );
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE * 2,
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.disconnected_links.is_empty());
}

#[test]
fn wifi_ssid_change_purges_previous_ip_before_reconfiguration() {
    use super::{WifiLinkRuntime, update_wifi_link_runtime};

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now,
    );
    assert!(decision.purge_links.is_empty());

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Office"), true)],
        &mut runtime,
        now + std::time::Duration::from_millis(1),
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert!(decision.disconnected_links.is_empty());
    assert!(
        !decision.l3_blocked_links.contains(&LinkId::new(7)),
        "the new SSID L3 must be applied in the same job after the purge"
    );
}

#[test]
fn wifi_purge_state_clears_ip_and_running_routes() {
    let managed = vec![managed_wifi(7, None, true)];
    let mut observed =
        crate::test_support::running_state(vec![live_wifi("wlan0", 7)]);
    observed.routes.running = Some(vec![zyri::RouteEntry {
        state: None,
        destination: Some("0.0.0.0/0".to_owned()),
        next_hop_interface: Some("wlan0".to_owned()),
        next_hop_address: Some("192.0.2.1".to_owned()),
        metric: Some(100),
        table_id: Some(254),
        route_type: None,
        source: None,
    }]);
    let purge = super::wifi_phy_purge_state(
        &managed,
        &std::collections::BTreeSet::from([LinkId::new(7)]),
        &observed,
        1,
    );
    let phy = purge.interfaces.iter().next().expect("purge PHY");
    let ipv4 = phy.base().ipv4.as_ref().expect("IPv4 purge");
    assert_eq!(ipv4.enabled, Some(false));
    assert_eq!(ipv4.dhcp, Some(false));
    assert!(ipv4.addresses.as_ref().is_some_and(Vec::is_empty));
    let ipv6 = phy.base().ipv6.as_ref().expect("IPv6 purge");
    assert_eq!(ipv6.enabled, Some(true));
    assert_eq!(ipv6.autoconf, Some(false));
    assert!(ipv6.addresses.as_ref().is_some_and(Vec::is_empty));
    let route = purge
        .routes
        .config
        .as_deref()
        .and_then(|routes| routes.first())
        .expect("running route purge");
    assert_eq!(route.state, Some(zyri::RouteState::Absent));
}

#[test]
fn wifi_address_purge_plan_removes_observed_unicast_addresses_and_routes() {
    let managed = vec![managed_wifi(7, None, true)];
    let mut observed =
        crate::test_support::running_state(vec![live_wifi("wlan0", 7)]);
    let phy = observed
        .interfaces
        .iter_mut()
        .next()
        .expect("observed Wi-Fi PHY");
    phy.base_mut().ipv4 = Some(zyri::InterfaceIpv4 {
        enabled: Some(true),
        dhcp: Some(true),
        addresses: Some(vec![zyri::InterfaceIpAddr {
            ip: "192.0.2.5".parse().expect("IPv4"),
            prefix_length: 24,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..zyri::InterfaceIpv4::default()
    });
    phy.base_mut().ipv6 = Some(zyri::InterfaceIpv6 {
        enabled: Some(true),
        autoconf: Some(true),
        addresses: Some(vec![
            zyri::InterfaceIpAddr {
                ip: "fe80::1".parse().expect("link-local"),
                prefix_length: 64,
                valid_life_time: None,
                preferred_life_time: None,
            },
            zyri::InterfaceIpAddr {
                ip: "2001:db8::5".parse().expect("global IPv6"),
                prefix_length: 64,
                valid_life_time: None,
                preferred_life_time: None,
            },
        ]),
        ..zyri::InterfaceIpv6::default()
    });
    observed.routes.running = Some(vec![zyri::RouteEntry {
        state: None,
        destination: Some("0.0.0.0/0".to_owned()),
        next_hop_interface: Some("wlan0".to_owned()),
        next_hop_address: Some("192.0.2.1".to_owned()),
        metric: Some(100),
        table_id: Some(254),
        route_type: None,
        source: None,
    }]);

    let plan = super::wifi_phy_address_purge_plan(
        &managed,
        &std::collections::BTreeSet::from([LinkId::new(7)]),
        &observed,
    );
    let operations = &plan.resources[0].operations;
    let removed_addresses = operations
        .iter()
        .filter_map(|operation| match &operation.operation {
            zyri::NetworkOperation::RemoveAddress(id) => {
                Some(id.address.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        removed_addresses,
        vec!["192.0.2.5".to_owned(), "2001:db8::5".to_owned()]
    );
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        zyri::NetworkOperation::RemoveRoute(route)
            if route.link == LinkId::new(7)
                && route.gateway
                    == Some("192.0.2.1".parse().expect("gateway"))
    )));
}

#[test]
fn wifi_purge_retry_backoff_is_not_cleared_by_reconnect() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let now = Instant::now();
    let link = LinkId::new(7);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    runtime.insert(
        link,
        WifiLinkRuntime {
            last_ssid: Some("Home".to_owned()),
            needs_purge: true,
            needs_l3_reapply: true,
            purge_deadline: Some(now + WIFI_DISCONNECT_PURGE_GRACE),
            purge_in_flight: false,
            l3_retry_deadline: None,
        },
    );

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + Duration::from_secs(1),
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.l3_blocked_links.contains(&link));

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([link])
    );
}
