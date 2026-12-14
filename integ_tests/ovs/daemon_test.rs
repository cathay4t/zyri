// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::NetworkState;
use zyri_integ_tests::support::{
    Root, TestDirectory, apply_configuration, root, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

#[rstest]
#[ignore = "requires a working Open vSwitch kernel datapath"]
fn ovs_bridge_apply_and_remove(root: Root, test_directory: TestDirectory) {
    root.run("ovs_bridge_apply_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let bridge = format!("zyrib{}", std::process::id());
        let port = format!("zyrip{}", std::process::id());
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        apply_configuration(&mut client, &configuration(&bridge, &port))
            .expect("apply");
        assert!(ip_show(&bridge));
        assert!(ip_show(&port));
        let ReplyPayload::Status { status } = client
            .execute(
                Command::Status {
                    include_secrets: false,
                    fresh: false,
                },
                1_000,
            )
            .expect("status")
        else {
            panic!("unexpected status");
        };
        assert!(
            status.ovs.bridges.iter().any(|item| item.name == bridge),
            "{:?}",
            status.ovs
        );

        let cleanup = format!(
            r#"
version: 1
interfaces:
- name: {port}
  type: dummy
  state: absent
- name: {bridge}
  type: ovs-bridge
  state: absent
"#
        );
        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(cleanup.as_bytes()).expect("cleanup"),
        )
        .expect("apply");
        assert!(!ip_show(&bridge));
        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn configuration(bridge: &str, port: &str) -> NetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: {port}
  type: dummy
  state: up
- name: {bridge}
  type: ovs-bridge
  state: up
  bridge:
    ports:
    - name: {port}
"#
    );
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn ip_show(name: &str) -> bool {
    ProcessCommand::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ip")
        .success()
}

fn start_daemon(
    socket: &Path,
    state_directory: &Path,
) -> (zyrid::StopHandle, thread::JoinHandle<()>) {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
            config_directory: Some(state_directory.with_file_name("config")),
            resolver_path: socket.with_file_name("resolv.conf"),
            restore_policy: RestorePolicy::Degraded,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )
    .expect("bind daemon");
    let stop = daemon.stop_handle();
    let thread = thread::spawn(move || daemon.run().expect("daemon"));
    (stop, thread)
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("control socket {} did not appear", path.display());
}
