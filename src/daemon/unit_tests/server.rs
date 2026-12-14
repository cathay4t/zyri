// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use zyri::ErrorCode;

use super::{
    Daemon, DaemonConfig, SocketIdentity, StopHandle, UnixListener,
    cleanup_owned_socket, validate_control_directory,
};
use crate::control::visible_configuration;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn stop_handle_wakes_an_async_wait() {
    let notify = Arc::new(tokio::sync::Notify::new());
    let stop = StopHandle {
        stop: Arc::new(AtomicBool::new(false)),
        notify: Arc::clone(&notify),
    };
    let wait_notify = Arc::clone(&notify);
    let waiter = tokio::spawn(async move {
        wait_notify.notified().await;
    });

    stop.store(true, Ordering::Release);
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("stop notification")
        .expect("waiter");
    assert!(stop.load(Ordering::Acquire));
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
    let root: zyri::NetworkState =
        zyri::NetworkState::from_yaml(root_yaml.as_bytes())
            .expect("parse root YAML");
    let root_wifi = root
        .interfaces
        .iter()
        .find_map(|interface| interface.wifi())
        .expect("root Wi-Fi configuration");
    assert_eq!(root_wifi.password.as_deref(), Some("correct horse"));
    let unprivileged_yaml = visible_configuration(false, Some(desired))
        .expect("non-root configuration")
        .expect("non-root YAML");
    let unprivileged: zyri::NetworkState =
        zyri::NetworkState::from_yaml(unprivileged_yaml.as_bytes())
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

#[tokio::test]
async fn api_reply_completes_the_registered_pending_task() {
    let pending: super::PendingApiRequests = Arc::default();
    let task_id = crate::switch::TaskId::new();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (request, _logs) = super::PendingApiRequest::new(tx);
    let _registration =
        super::PendingRegistration::register(&pending, task_id, request);
    let reply = zyri_ipc::Reply::success(
        zyri_ipc::RequestId::new(7),
        zyri_ipc::ReplyPayload::Pong {
            daemon_version: "test".to_owned(),
            network_state_version: zyri::NETWORK_STATE_VERSION,
        },
    );
    let event = crate::switch::Event::api_reply(
        crate::switch::Endpoint::Commander,
        crate::switch::Endpoint::Api,
        task_id,
        0,
        reply.clone(),
    );
    super::dispatch_api_event(&pending, event);
    assert_eq!(rx.await.expect("reply"), reply);
}

#[tokio::test]
async fn api_reply_for_a_disconnected_task_is_dropped() {
    let pending: super::PendingApiRequests = Arc::default();
    let task_id = crate::switch::TaskId::new();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let (request, _logs) = super::PendingApiRequest::new(tx);
    {
        let _registration =
            super::PendingRegistration::register(&pending, task_id, request);
    }
    let reply = zyri_ipc::Reply::success(
        zyri_ipc::RequestId::new(8),
        zyri_ipc::ReplyPayload::Pong {
            daemon_version: "test".to_owned(),
            network_state_version: zyri::NETWORK_STATE_VERSION,
        },
    );
    let event = crate::switch::Event::api_reply(
        crate::switch::Endpoint::Commander,
        crate::switch::Endpoint::Api,
        task_id,
        0,
        reply,
    );
    super::dispatch_api_event(&pending, event);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn api_log_event_reaches_the_waiting_connection() {
    let pending: super::PendingApiRequests = Arc::default();
    let task_id = crate::switch::TaskId::new();
    let (tx, _reply_rx) = tokio::sync::oneshot::channel();
    let (request, mut logs) = super::PendingApiRequest::new(tx);
    let _registration =
        super::PendingRegistration::register(&pending, task_id, request);
    let log = crate::switch::LogEvent {
        for_event_id: None,
        level: log::Level::Warn,
        target: "zyrid".to_owned(),
        message: "test diagnostic".to_owned(),
    };
    let event = crate::switch::Event::log(
        crate::switch::Endpoint::Commander,
        crate::switch::Endpoint::Api,
        task_id,
        3,
        log,
    );
    let event_id = event.event_id.to_string();
    super::dispatch_api_event(&pending, event);
    let record = logs.recv().await.expect("relayed log record");
    assert_eq!(record.event_id, event_id);
    assert_eq!(record.level, zyri_ipc::LogLevel::Warn);
    assert_eq!(record.target, "zyrid");
    assert_eq!(record.message, "test diagnostic");
}

#[test]
fn wifi_transitions_emit_link_up_and_down_with_fresh_events() {
    use std::collections::HashMap;

    use zyri::{Error, ErrorCode, Retryability};

    use crate::switch::WifiEvent;

    let mut previous = HashMap::new();
    let disconnected = zyri_netconf::WifiStateChange {
        interface: "wlan0".to_owned(),
        profile: Some("wifi0".to_owned()),
        revision: 1,
        connected: false,
        ssid: None,
        error: None,
    };
    let events = super::wifi_transition_events(&mut previous, &disconnected);
    assert_eq!(events, vec![WifiEvent::Configured]);

    let connected = zyri_netconf::WifiStateChange {
        connected: true,
        ssid: Some("Home".to_owned()),
        revision: 2,
        ..disconnected.clone()
    };
    let events = super::wifi_transition_events(&mut previous, &connected);
    assert_eq!(events.len(), 2);
    assert!(matches!(events[0], WifiEvent::Configured));
    assert!(matches!(
        &events[1],
        WifiEvent::LinkUp { phy, profile, ssid, .. }
            if phy == "wlan0" && profile == "wifi0" && ssid == "Home"
    ));

    let lost = zyri_netconf::WifiStateChange {
        connected: false,
        ssid: None,
        revision: 3,
        ..connected
    };
    let events = super::wifi_transition_events(&mut previous, &lost);
    assert_eq!(events.len(), 2);
    assert!(matches!(
        &events[1],
        WifiEvent::LinkDown { phy, profile, .. }
            if phy == "wlan0" && profile.as_deref() == Some("wifi0")
    ));

    let failed = zyri_netconf::WifiStateChange {
        error: Some(Error::new(
            ErrorCode::AuthenticationFailed,
            "bad password",
            Retryability::Never,
        )),
        revision: 4,
        ..lost
    };
    let events = super::wifi_transition_events(&mut previous, &failed);
    assert_eq!(events.len(), 2);
    assert!(matches!(&events[1], WifiEvent::Failed { .. }));
}
