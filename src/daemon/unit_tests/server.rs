// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

use zyri::ErrorCode;

use super::{
    Daemon, DaemonConfig, SocketIdentity, StopHandle, UnixListener, UnixStream,
    cleanup_owned_socket, validate_control_directory, visible_configuration,
    wait_for_activity,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_socket_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir()
        .join(format!("zyri-{label}-{}-{sequence}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    let path = directory.join("control.sock");
    (directory, path)
}

#[test]
fn accept_wait_reports_listener_activity() {
    let (directory, path) = test_socket_path("accept-ready");
    let listener = UnixListener::bind(&path).expect("bind listener");
    let (wakeup_reader, _wakeup_writer) =
        UnixStream::pair().expect("create wakeup socket");
    let waiter = thread::spawn(move || {
        wait_for_activity(&listener, &wakeup_reader).expect("wait for accept")
    });

    let _client = UnixStream::connect(&path).expect("connect client");
    assert!(waiter.join().expect("join waiter"));
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn stop_handle_wakes_the_accept_wait() {
    let (directory, path) = test_socket_path("accept-stop");
    let listener = UnixListener::bind(&path).expect("bind listener");
    let (wakeup_reader, wakeup_writer) =
        UnixStream::pair().expect("create wakeup socket");
    let stop = StopHandle {
        stop: Arc::new(AtomicBool::new(false)),
        wakeup: Arc::new(Mutex::new(wakeup_writer)),
    };
    let waiter = thread::spawn(move || {
        wait_for_activity(&listener, &wakeup_reader).expect("wait for accept")
    });

    stop.store(true, Ordering::Release);
    assert!(!waiter.join().expect("join waiter"));
    assert!(stop.load(Ordering::Acquire));
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn non_root_show_config_redacts_wifi_passphrases() {
    let desired = crate::test_support::wifi_state(
        "wlan",
        "wlan0",
        "Home",
        Some("correct horse"),
        "WPA2-PSK",
        true,
    );
    let root_yaml = visible_configuration(true, Some(desired.clone()))
        .expect("root configuration")
        .expect("root YAML");
    let root: zyri_schema::NetworkState =
        zyri_schema::from_yaml(root_yaml.as_bytes()).expect("parse root YAML");
    let root_wifi = root
        .interfaces
        .iter()
        .find_map(|interface| interface.wifi())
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
        .find_map(|interface| interface.wifi())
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
