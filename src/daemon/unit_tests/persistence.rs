// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "core-network")]
use std::net::{IpAddr, Ipv4Addr};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

#[cfg(feature = "core-network")]
use zyri::{
    Dhcp4Route, DhcpLease4, InterfaceKind, InterfaceProfile, IpPrefix, LinkId,
    LinkIncarnation, LinkSelector, NetworkNamespaceId, VirtualLinkConfig,
    VirtualLinkDesired, WifiDesired, WifiProfile, WifiSecurity, WireguardPeer,
    WireguardSecret,
};
use zyri::{ErrorCode, NETWORK_STATE_VERSION, NetworkState};
use zyri_ipc::{PersistenceSource, PersistenceState, RestorePolicy};

#[cfg(feature = "core-network")]
use super::DHCP_LEASES_FILE;
use super::{
    APPLIED_CONFIG_FILE, APPLIED_SECRETS_FILE, AtomicWriteStage,
    CURRENT_CONFIG_FILE, LAST_GOOD_CONFIG_FILE, LoadedConfiguration,
    PersistenceStore, SECRET_DIRECTORY, write_atomic,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn test_directory() -> PathBuf {
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir()
        .join(format!("zyri-m05-{}-{sequence}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).expect("create test directory");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .expect("set test directory permissions");
    path
}

fn loaded(revision: u64) -> LoadedConfiguration {
    LoadedConfiguration::new(revision, NetworkState::empty())
}

fn secret_file(directory: &Path) -> PathBuf {
    let mut files = fs::read_dir(directory.join(SECRET_DIRECTORY))
        .expect("secret directory")
        .map(|entry| entry.expect("secret entry").path())
        .collect::<Vec<_>>();
    assert_eq!(files.len(), 1, "expected one immutable secret file");
    files.pop().expect("secret file")
}

fn open(
    path: &Path,
    policy: RestorePolicy,
) -> (Arc<PersistenceStore>, Option<LoadedConfiguration>) {
    PersistenceStore::open(path.to_path_buf(), policy)
        .expect("open persistence store")
}

fn open_with_config(
    state_path: &Path,
    config_path: &Path,
) -> (Arc<PersistenceStore>, Option<LoadedConfiguration>) {
    PersistenceStore::open_with_config_directory(
        state_path.to_path_buf(),
        Some(config_path.to_path_buf()),
        RestorePolicy::Degraded,
    )
    .expect("open persistence store with applied configuration")
}

#[cfg(feature = "core-network")]
fn wifi_desired() -> NetworkState {
    NetworkState {
        version: NETWORK_STATE_VERSION,
        virtual_links: Vec::new(),
        profiles: vec![InterfaceProfile {
            id: "wlan".to_owned(),
            selector: LinkSelector::Name("wlan0".to_owned()),
            kind: InterfaceKind::Wifi,
            up: true,
            auto_connect: true,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: None,
            ipv6: None,
        }],
        wifi: vec![WifiDesired {
            profile: "wlan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa3Psk,
                password: Some("correct horse".to_owned()),
                priority: 1,
                bssid: None,
                hidden: false,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }],
        routes: Vec::new(),
        rules: Vec::new(),
        resolver: None,
        cache: None,
    }
}

#[cfg(feature = "core-network")]
#[test]
fn applied_yaml_round_trips_with_secrets_in_separate_file() {
    let state_directory = test_directory();
    let config_directory = state_directory.join("config");
    let (store, loaded) = open_with_config(&state_directory, &config_directory);
    assert!(loaded.is_none());
    let desired = wifi_desired();
    store
        .commit(None, &LoadedConfiguration::new(1, desired.clone()))
        .expect("commit applied configuration");
    drop(store);

    let applied_path = config_directory.join(APPLIED_CONFIG_FILE);
    let secrets_path = config_directory.join(APPLIED_SECRETS_FILE);
    let applied = fs::read_to_string(&applied_path).expect("applied YAML");
    let secrets = fs::read_to_string(&secrets_path).expect("secret YAML");
    assert!(
        applied.contains(
            "type: wifi-phy
"
        ),
        "{applied}"
    );
    assert!(
        applied.contains(
            "auth-type: WPA3-PSK
"
        ),
        "{applied}"
    );
    assert!(!applied.contains("correct horse"), "{applied}");
    assert!(secrets.contains("correct horse"), "{secrets}");
    assert_eq!(
        fs::metadata(&applied_path)
            .expect("applied metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&secrets_path)
            .expect("secret metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let (_, reopened) = open_with_config(&state_directory, &config_directory);
    let reopened = reopened.expect("applied configuration");
    assert_eq!(reopened.revision, 1);
    assert_eq!(reopened.desired, desired);
    fs::remove_dir_all(state_directory).expect("remove test directory");
}

#[cfg(all(feature = "core-network", feature = "virtual-l3"))]
#[test]
fn wireguard_private_material_is_written_only_to_the_secret_sidecar() {
    let state_directory = test_directory();
    let config_directory = state_directory.join("config");
    let (store, loaded) = open_with_config(&state_directory, &config_directory);
    assert!(loaded.is_none());
    let private_key = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
    let public_key = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
    let mut desired = NetworkState::empty();
    desired.profiles.push(InterfaceProfile {
        id: "wg0".to_owned(),
        selector: LinkSelector::Name("wg0".to_owned()),
        kind: InterfaceKind::WireGuard,
        up: true,
        auto_connect: false,
        mtu: None,
        mac_address: None,
        addresses: Vec::new(),
        dhcp4: None,
        ipv6: None,
    });
    desired.virtual_links.push(VirtualLinkDesired {
        profile: "wg0".to_owned(),
        config: VirtualLinkConfig::WireGuard {
            private_key: WireguardSecret::new(private_key).expect("key"),
            listen_port: Some(51820),
            fwmark: None,
            peers: vec![WireguardPeer {
                public_key: public_key.to_owned(),
                preshared_key: Some(
                    WireguardSecret::new(
                        "JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=",
                    )
                    .expect("preshared key"),
                ),
                endpoint: None,
                allowed_ips: Vec::new(),
                persistent_keepalive: None,
            }],
        },
    });
    store
        .commit(None, &LoadedConfiguration::new(1, desired.clone()))
        .expect("commit applied configuration");
    let applied =
        fs::read_to_string(config_directory.join(APPLIED_CONFIG_FILE))
            .expect("applied YAML");
    let secrets =
        fs::read_to_string(config_directory.join(APPLIED_SECRETS_FILE))
            .expect("secret YAML");
    assert!(!applied.contains(private_key), "{applied}");
    assert!(secrets.contains(private_key), "{secrets}");
    let (_, reopened) = open_with_config(&state_directory, &config_directory);
    assert_eq!(reopened.expect("reopened").desired, desired);
    fs::remove_dir_all(state_directory).expect("remove test directory");
}

#[cfg(feature = "core-network")]
#[test]
fn applied_files_load_without_legacy_metadata() {
    let state_directory = test_directory();
    let config_directory = test_directory();
    let desired = wifi_desired();
    super::write_applied_pair(
        &config_directory.join(APPLIED_CONFIG_FILE),
        &config_directory.join(APPLIED_SECRETS_FILE),
        &desired,
    )
    .expect("write applied pair");

    let (_, loaded) = open_with_config(&state_directory, &config_directory);
    let loaded = loaded.expect("applied configuration");
    assert_eq!(loaded.revision, 0);
    assert_eq!(loaded.desired, desired);
    fs::remove_dir_all(state_directory).expect("remove state directory");
    fs::remove_dir_all(config_directory).expect("remove config directory");
}

#[test]
fn valid_primary_round_trips_without_secret_in_nonsecret_file() {
    let directory = test_directory();
    let (store, state) = open(&directory, RestorePolicy::Degraded);
    assert!(state.is_none());
    store
        .commit(None, &loaded(1))
        .expect("commit first revision");
    let status = store.status();
    assert_eq!(status.source, PersistenceSource::Primary);
    assert_eq!(status.state, PersistenceState::Loaded);

    let secret = store.secret_material().expect("secret material");
    let configuration =
        fs::read(directory.join(CURRENT_CONFIG_FILE)).expect("config");
    assert!(!String::from_utf8_lossy(&configuration).contains(&secret));
    let configuration_metadata =
        fs::metadata(directory.join(CURRENT_CONFIG_FILE))
            .expect("configuration metadata");
    assert_eq!(configuration_metadata.permissions().mode() & 0o777, 0o600);
    let secret_directory = directory.join(SECRET_DIRECTORY);
    for path in [directory.as_path(), secret_directory.as_path()] {
        assert_eq!(
            fs::metadata(path)
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    let secret_metadata =
        fs::metadata(secret_file(&directory)).expect("secret metadata");
    assert_eq!(secret_metadata.permissions().mode() & 0o777, 0o600);

    let (_, reopened) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(reopened.expect("loaded state").revision, 1);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn secret_is_durable_before_the_first_configuration_commit() {
    let directory = test_directory();
    let (first, state) = open(&directory, RestorePolicy::Degraded);
    assert!(state.is_none());
    let first_secret = first.secret_material().expect("first secret");
    assert!(secret_file(&directory).is_file());
    drop(first);

    let (second, _) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(
        second.secret_material().expect("second secret"),
        first_secret
    );
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn corrupt_primary_recovers_last_good_and_quarantines_bytes() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");
    let corrupt = b"{not-json";
    fs::write(directory.join(CURRENT_CONFIG_FILE), corrupt)
        .expect("corrupt primary");

    let (reopened, state) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(state.expect("last good state").revision, 1);
    let status = reopened.status();
    assert_eq!(status.source, PersistenceSource::LastKnownGood);
    assert_eq!(status.state, PersistenceState::Degraded);
    assert_eq!(status.quarantined_files.len(), 1);
    let quarantined =
        directory.join(status.quarantined_files.first().expect("path"));
    assert_eq!(fs::read(quarantined).expect("quarantine bytes"), corrupt);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn post_rename_commit_failure_restores_the_previous_snapshot() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    super::FAIL_CURRENT_WRITE_AFTER_RENAME.with(|fail| fail.set(true));
    let error = store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect_err("simulated post-rename failure");
    assert_eq!(error.code(), ErrorCode::Io);

    let (_, reopened) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(reopened.expect("previous snapshot").revision, 1);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn fail_closed_rejects_corrupt_primary() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");
    fs::write(directory.join(CURRENT_CONFIG_FILE), b"corrupt")
        .expect("corrupt primary");

    let error =
        PersistenceStore::open(directory.clone(), RestorePolicy::FailClosed)
            .expect_err("fail-closed restore");
    assert_eq!(error.code(), ErrorCode::StateCorrupt);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn corrupt_current_secret_can_fall_back_to_independent_last_good_secret() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");
    let (_, current) = open(&directory, RestorePolicy::Degraded);
    let current = current.expect("current state");
    fs::set_permissions(
        directory.join(current.secret_file),
        fs::Permissions::from_mode(0o644),
    )
    .expect("make current secret readable");

    let (reopened, recovered) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(recovered.expect("last good state").revision, 1);
    assert_eq!(reopened.status().source, PersistenceSource::LastKnownGood);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn modified_secret_content_is_rejected_by_its_content_hash() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");
    let (_, current) = open(&directory, RestorePolicy::Degraded);
    let current = current.expect("current state");
    fs::write(
        directory.join(current.secret_file),
        br#"{"format_version":1,"control_plane_secret":"modified"}"#,
    )
    .expect("modify secret");

    let (_, recovered) = open(&directory, RestorePolicy::Degraded);
    assert_eq!(recovered.expect("last good state").revision, 1);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn degraded_mode_starts_without_state_when_both_copies_are_corrupt() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");
    fs::write(directory.join(CURRENT_CONFIG_FILE), b"corrupt current")
        .expect("corrupt current");
    fs::write(directory.join(LAST_GOOD_CONFIG_FILE), b"corrupt last good")
        .expect("corrupt last good");

    let (reopened, state) = open(&directory, RestorePolicy::Degraded);
    assert!(state.is_none());
    let status = reopened.status();
    assert_eq!(status.state, PersistenceState::Degraded);
    assert_eq!(status.quarantined_files.len(), 2);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn fail_closed_rejects_missing_or_permissive_state() {
    let directory = test_directory();
    let error =
        PersistenceStore::open(directory.clone(), RestorePolicy::FailClosed)
            .expect_err("missing state");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    fs::set_permissions(
        secret_file(&directory),
        fs::Permissions::from_mode(0o644),
    )
    .expect("make secret readable");
    let error =
        PersistenceStore::open(directory.clone(), RestorePolicy::FailClosed)
            .expect_err("permissive secret");
    assert_eq!(error.code(), ErrorCode::StateCorrupt);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn interrupted_atomic_write_never_exposes_partial_contents() {
    let directory = test_directory();
    let path = directory.join("snapshot.yml");
    let old = br#"{"value":"old"}"#;
    let new = br#"{"value":"new"}"#;
    let stages = [
        AtomicWriteStage::BeforeTemporaryCreate,
        AtomicWriteStage::TemporaryCreated,
        AtomicWriteStage::ContentsWritten,
        AtomicWriteStage::FileSynced,
        AtomicWriteStage::BeforeRename,
        AtomicWriteStage::Renamed,
        AtomicWriteStage::BeforeDirectorySync,
        AtomicWriteStage::DirectorySynced,
    ];
    for interrupted in stages {
        fs::write(&path, old).expect("write old snapshot");
        let result = write_atomic(&path, new, &mut |stage| {
            if stage == interrupted {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "simulated power loss",
                ))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err(), "interruption {interrupted:?}");
        let visible = fs::read(&path).expect("visible snapshot");
        assert!(
            visible == old || visible == new,
            "partial snapshot after {interrupted:?}: {visible:?}"
        );
    }
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn concurrent_readers_see_only_complete_snapshot_pairs() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(1)).expect("commit first");
    store
        .commit(Some(&loaded(1)), &loaded(2))
        .expect("commit second");

    let complete = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(4));
    let writer_directory = directory.clone();
    let writer_complete = Arc::clone(&complete);
    let writer_barrier = Arc::clone(&barrier);
    let writer = thread::spawn(move || {
        writer_barrier.wait();
        let (writer, _) =
            PersistenceStore::open(writer_directory, RestorePolicy::Degraded)
                .expect("writer store");
        let mut previous = loaded(2);
        for revision in 3..=16 {
            let current = loaded(revision);
            writer
                .commit(Some(&previous), &current)
                .expect("replace snapshot");
            previous = current;
        }
        writer_complete.store(true, Ordering::Release);
    });
    let mut readers = Vec::new();
    for _ in 0..2 {
        let reader_complete = Arc::clone(&complete);
        let reader_barrier = Arc::clone(&barrier);
        let reader_directory = directory.clone();
        readers.push(thread::spawn(move || {
            reader_barrier.wait();
            while !reader_complete.load(Ordering::Acquire) {
                let (_, loaded) = PersistenceStore::open(
                    reader_directory.clone(),
                    RestorePolicy::Degraded,
                )
                .expect("read complete snapshot");
                assert!(loaded.is_some_and(|state| {
                    (1..=16).contains(&state.revision)
                }));
            }
        }));
    }
    barrier.wait();
    let writer_result = writer.join();
    complete.store(true, Ordering::Release);
    writer_result.expect("writer");
    for reader in readers {
        reader.join().expect("reader");
    }
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn configuration_references_an_immutable_secret_sidecar() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store.commit(None, &loaded(7)).expect("write configuration");
    let (_, reopened) = open(&directory, RestorePolicy::Degraded);
    let loaded = reopened.expect("loaded configuration");
    assert_eq!(loaded.revision, 7);
    assert!(loaded.secret_file.starts_with(SECRET_DIRECTORY));
    assert!(loaded.secret_file.ends_with(".yml"));
    assert!(directory.join(&loaded.secret_file).is_file());
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
#[cfg(feature = "core-network")]
fn pending_transaction_round_trips_and_is_removed_after_finish() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store
        .begin_transaction(9, 0, &NetworkState::empty())
        .expect("begin transaction");
    let pending = store.pending_transactions().expect("pending transactions");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, 9);
    assert_eq!(pending[0].base_revision, 0);
    store.finish_transaction(9).expect("finish transaction");
    assert!(store.pending_transactions().expect("pending").is_empty());
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
#[cfg(feature = "core-network")]
fn restarted_job_ids_do_not_overwrite_older_pending_transactions() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store
        .begin_transaction(9, 0, &NetworkState::empty())
        .expect("begin older transaction");
    store
        .begin_transaction(9, 1, &NetworkState::empty())
        .expect("begin newer transaction");
    store
        .finish_transaction(9)
        .expect("finish newer transaction");
    let pending = store.pending_transactions().expect("remaining pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].base_revision, 0);
    store
        .finish_recovered_transaction(&pending[0])
        .expect("finish recovered transaction");
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[cfg(feature = "core-network")]
fn dhcp_lease() -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(9),
        ),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 11,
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
#[cfg(feature = "core-network")]
fn dhcp_leases_round_trip_atomically_and_are_removed() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    let lease = dhcp_lease();
    store
        .commit_dhcp4_leases(std::slice::from_ref(&lease))
        .expect("persist DHCP lease");
    assert!(directory.join(DHCP_LEASES_FILE).is_file());
    assert_eq!(store.load_dhcp4_leases().expect("load lease"), [lease]);

    store
        .commit_dhcp4_leases(&[])
        .expect("remove persisted lease");
    assert!(
        store
            .load_dhcp4_leases()
            .expect("empty lease set")
            .is_empty()
    );
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
#[cfg(feature = "core-network")]
fn corrupt_dhcp_lease_snapshot_is_quarantined() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    fs::write(directory.join(DHCP_LEASES_FILE), b"{not-json")
        .expect("write corrupt lease snapshot");
    fs::set_permissions(
        directory.join(DHCP_LEASES_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .expect("set lease permissions");
    assert!(store.load_dhcp4_leases().expect("degraded load").is_empty());
    assert_eq!(store.status().state, PersistenceState::Degraded);
    assert!(!directory.join(DHCP_LEASES_FILE).exists());
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
#[cfg(feature = "core-network")]
fn fail_closed_rejects_a_corrupt_dhcp_lease_snapshot() {
    let directory = test_directory();
    let (store, _) = open(&directory, RestorePolicy::Degraded);
    store
        .commit(None, &loaded(1))
        .expect("commit configuration");
    drop(store);
    let lease_path = directory.join(DHCP_LEASES_FILE);
    fs::write(&lease_path, b"{not-json").expect("write corrupt leases");
    fs::set_permissions(&lease_path, fs::Permissions::from_mode(0o600))
        .expect("set lease permissions");

    let (store, _) = open(&directory, RestorePolicy::FailClosed);
    assert!(store.load_dhcp4_leases().is_err());
    fs::remove_dir_all(directory).expect("remove test directory");
}
