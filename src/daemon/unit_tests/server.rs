// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};

use zyri::{
    DESIRED_STATE_VERSION, DesiredState, ErrorCode, InterfaceKind,
    InterfaceProfile, LinkSelector, WifiDesired, WifiProfile, WifiSecurity,
};

use super::{
    Daemon, DaemonConfig, SocketIdentity, UnixListener, cleanup_owned_socket,
    validate_control_directory, visible_configuration,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn non_root_show_config_redacts_wifi_passphrases() {
    let desired = DesiredState {
        version: DESIRED_STATE_VERSION,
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
                security: WifiSecurity::Wpa2Psk,
                password: Some("correct horse".to_owned()),
                priority: 0,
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
    };
    let root_yaml = visible_configuration(true, Some(desired.clone()))
        .expect("root configuration")
        .expect("root YAML");
    let root: zyri_schema::NetworkState =
        zyri_schema::from_yaml(root_yaml.as_bytes()).expect("parse root YAML");
    let root_wifi = root
        .interfaces
        .iter()
        .find_map(|interface| interface.wifi.as_ref())
        .expect("root Wi-Fi configuration");
    assert_eq!(root_wifi.password.as_deref(), Some("correct horse"));
    let unprivileged_yaml = visible_configuration(false, Some(desired))
        .expect("non-root configuration")
        .expect("non-root YAML");
    let unprivileged: zyri_schema::NetworkState =
        zyri_schema::from_yaml(unprivileged_yaml.as_bytes())
            .expect("parse non-root YAML");
    let unprivileged_wifi = unprivileged
        .interfaces
        .iter()
        .find_map(|interface| interface.wifi.as_ref())
        .expect("non-root Wi-Fi configuration");
    assert_eq!(
        unprivileged_wifi.password.as_deref(),
        Some(zyri::REDACTED_WIFI_SECRET)
    );
}

#[test]
fn cleanup_never_removes_a_replacement_socket() {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "zyri-socket-identity-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    let path = directory.join("control.sock");

    let first = UnixListener::bind(&path).expect("bind first socket");
    let first_identity =
        SocketIdentity::from_path(&path).expect("first identity");
    fs::remove_file(&path).expect("unlink first socket");
    let second = UnixListener::bind(&path).expect("bind second socket");
    let second_identity =
        SocketIdentity::from_path(&path).expect("second identity");

    cleanup_owned_socket(&path, first_identity);
    assert!(path.exists(), "replacement socket was unlinked");
    cleanup_owned_socket(&path, second_identity);
    assert!(!path.exists(), "owned socket was not unlinked");

    drop(first);
    drop(second);
    fs::remove_dir_all(&directory).expect("remove test directory");
}

#[test]
fn writable_control_directory_is_rejected() {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "zyri-socket-permissions-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o777))
        .expect("make directory writable");

    let error = validate_control_directory(&directory)
        .expect_err("shared-writable directory must be rejected");
    assert_eq!(error.code(), ErrorCode::PermissionDenied);

    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("restore directory permissions");
    fs::remove_dir_all(&directory).expect("remove test directory");
}

#[test]
fn relative_control_socket_path_is_rejected() {
    let result = Daemon::bind(
        DaemonConfig {
            socket_path: "relative.sock".into(),
            ..DaemonConfig::default()
        },
        Vec::new(),
    );
    let error = match result {
        Ok(_) => panic!("relative socket path was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}
