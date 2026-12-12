// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::Command as ProcessCommand,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri_integ_tests::support::{
    Binary, NetworkNamespace, TestDirectory, netns, test_directory,
};
use zyri_ipc::{Client, Command, JobId, JobState, ReplyPayload, RestorePolicy};
use zyri_schema::{Interface, NetworkState};
use zyrid::{Daemon, DaemonConfig};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
const CLEANUP_YAML: &str = r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: absent
"#;
const PRESHARED_KEY: &str = "TqIkTsTSxWJ1vSnhUW2oXFAtB5l9hRFWdgn2BrKX3ik=";

const WIREGUARD_DOC: &str = include_str!("../../docs/features/wireguard.md");

fn yaml_examples() -> Vec<&'static str> {
    let mut examples = Vec::new();
    let mut remainder = WIREGUARD_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    examples
}

#[test]
fn documented_wireguard_examples_parse() {
    let examples = yaml_examples();
    assert_eq!(examples.len(), 2, "unexpected WireGuard documentation");
    for (index, example) in examples.iter().enumerate() {
        zyri_schema::from_yaml::<NetworkState>(example.as_bytes())
            .unwrap_or_else(|error| {
                panic!("WireGuard example {index} does not parse: {error}")
            });
    }
}

#[test]
fn documented_endpoint_is_required() {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    peers:
    - public-key: {PEER_KEY}
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
    );
    let state = zyri_schema::from_yaml::<NetworkState>(yaml.as_bytes())
        .expect("parse WireGuard peer without endpoint");
    let error = state.validate().expect_err("endpoint must be required");
    assert!(error.to_string().contains("endpoint"), "{error}");
}

#[rstest]
fn nipart_static_ip_fixture_applies(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("nipart_static_ip_fixture_applies", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let fixture = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.3
      prefix-length: 24
  wireguard:
    public-key: JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - endpoint: 192.0.2.0:51820
      public-key: {PEER_KEY}
      preshared-key: {PRESHARED_KEY}
      persistent-keepalive: 0
      allowed-ips:
      - ip: 0.0.0.0
        prefix-length: 0
      - ip: '::'
        prefix-length: 0
      protocol-version: 1
"#
        );
        let job = start_apply(&mut client, &fixture);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        assert!(ip_show("wg0"), "nipart fixture did not create wg0");
        let addresses =
            command_output("ip", &["-4", "addr", "show", "dev", "wg0"]);
        assert!(
            addresses.contains("192.0.2.3/24"),
            "missing fixture address: {addresses}"
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (connection, mut handle, _) =
                nl_wireguard::new_connection().expect("WireGuard connection");
            tokio::spawn(connection);
            let config =
                handle.get_by_name("wg0").await.expect("WireGuard query");
            assert_eq!(config.listen_port, Some(51820));
            let peers = config.peers.expect("peers");
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].public_key.as_deref(), Some(PEER_KEY));
            assert_eq!(peers[0].preshared_key.as_deref(), Some(PRESHARED_KEY));
        });

        let shown = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("show saved")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(!shown.contains("protocol-version"), "{shown}");
        assert!(!shown.contains("public-key: JKoss"), "{shown}");

        let cleanup = start_apply(&mut client, CLEANUP_YAML);
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup failed: {:?}",
            cleanup.error
        );
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn documented_host_to_host_tunnel_applies(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("documented_host_to_host_tunnel_applies", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let job = start_apply(&mut client, yaml_examples()[0]);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        assert!(ip_show("wg0"), "documented tunnel was not created");
        let addresses =
            command_output("ip", &["-4", "addr", "show", "dev", "wg0"]);
        assert!(
            addresses.contains("10.200.0.2/24"),
            "missing documented address: {addresses}"
        );

        let running = match client
            .execute(Command::ShowRunning, 30_000)
            .expect("show running state")
        {
            ReplyPayload::RunningState { state_yaml } => state_yaml,
            reply => panic!("unexpected running state reply: {reply:?}"),
        };
        let state = zyri_schema::from_yaml::<NetworkState>(running.as_bytes())
            .expect("parse running state");
        let Interface::Wireguard(interface) = state
            .interfaces
            .iter()
            .find(|interface| interface.name() == "wg0")
            .expect("wg0 running state")
        else {
            panic!("wg0 is not reported as WireGuard");
        };
        let wireguard = interface
            .wireguard
            .as_ref()
            .expect("running state has no WireGuard configuration");
        assert!(wireguard.public_key.is_some(), "{running}");
        assert!(wireguard.private_key.is_none());
        assert!(running.contains(zyri_schema::HIDE_SECRET_STR), "{running}");
        assert_eq!(wireguard.listen_port, Some(51820));
        let peers = wireguard.peers.as_ref().expect("running peers");
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        assert_eq!(peer.public_key, PEER_KEY);
        assert_eq!(
            peer.endpoint,
            Some("198.51.100.20:51820".parse().expect("endpoint"))
        );
        assert_eq!(peer.persistent_keepalive, Some(25));
        assert_eq!(
            peer.allowed_ips.as_ref().expect("allowed IPs")[0]
                .ip
                .to_string(),
            "10.200.0.0"
        );
        assert_eq!(
            peer.allowed_ips.as_ref().expect("allowed IPs")[0].prefix_length,
            24
        );
        assert!(!running.contains(PRIVATE_KEY), "{running}");

        let cli_output = ProcessCommand::new(Binary::Zyri.path())
            .arg("--socket")
            .arg(&socket)
            .args(["show", "wg0"])
            .output()
            .expect("run zyri show wg0");
        assert!(
            cli_output.status.success(),
            "zyri show wg0 failed: {}",
            String::from_utf8_lossy(&cli_output.stderr)
        );
        let cli_yaml = String::from_utf8_lossy(&cli_output.stdout);
        assert!(cli_yaml.contains("wireguard:"), "{cli_yaml}");
        assert!(cli_yaml.contains(PEER_KEY), "{cli_yaml}");
        assert!(!cli_yaml.contains(PRIVATE_KEY), "{cli_yaml}");
        let cli_state = zyri_schema::from_yaml::<NetworkState>(
            cli_output.stdout.as_slice(),
        )
        .expect("parse zyri show wg0 output");
        let Interface::Wireguard(cli_interface) = cli_state
            .interfaces
            .iter()
            .find(|interface| interface.name() == "wg0")
            .expect("wg0 in zyri show output")
        else {
            panic!("wg0 is not reported as WireGuard by zyri show");
        };
        let cli_wireguard = cli_interface
            .wireguard
            .as_ref()
            .expect("zyri show output has no WireGuard configuration");
        assert_eq!(cli_wireguard.listen_port, Some(51820));
        assert_eq!(
            cli_wireguard.peers.as_ref().expect("CLI peers")[0].endpoint,
            Some("198.51.100.20:51820".parse().expect("endpoint"))
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (connection, mut handle, _) =
                nl_wireguard::new_connection().expect("WireGuard connection");
            tokio::spawn(connection);
            let config =
                handle.get_by_name("wg0").await.expect("WireGuard query");
            assert_eq!(config.listen_port, Some(51820));
            assert_eq!(config.private_key.as_deref(), Some(PRIVATE_KEY));
            let peers = config.peers.expect("peers");
            assert_eq!(peers.len(), 1);
            let peer = &peers[0];
            assert_eq!(peer.public_key.as_deref(), Some(PEER_KEY));
            assert_eq!(
                peer.endpoint,
                Some("198.51.100.20:51820".parse().expect("endpoint"))
            );
            assert_eq!(peer.persistent_keepalive, Some(25));
            let allowed_ips = peer.allowed_ips.as_ref().expect("allowed IPs");
            assert_eq!(allowed_ips.len(), 1);
            assert_eq!(allowed_ips[0].ip_addr.to_string(), "10.200.0.0");
            assert_eq!(allowed_ips[0].prefix_length, 24);
        });

        let cleanup = start_apply(&mut client, CLEANUP_YAML);
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup failed: {:?}",
            cleanup.error
        );
        assert!(!ip_show("wg0"), "documented tunnel was not removed");

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn wireguard_settings_change_without_recreating_the_link(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "wireguard_settings_change_without_recreating_the_link",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let initial = format!(
                r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
            );
            let job = start_apply(&mut client, &initial);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            let mtu_only = format!(
                r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  mtu: 1280
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
            );
            let job = start_apply(&mut client, &mtu_only);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            let changed = format!(
                r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51821
    peers:
    - public-key: {PEER_KEY}
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
            );
            let job = start_apply(&mut client, &changed);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (connection, mut handle, _) =
                    nl_wireguard::new_connection()
                        .expect("WireGuard connection");
                tokio::spawn(connection);
                let config =
                    handle.get_by_name("wg0").await.expect("WireGuard query");
                assert_eq!(config.listen_port, Some(51821));
                assert_eq!(config.peers.as_ref().map(Vec::len), Some(1));
                assert_eq!(
                    config.peers.as_ref().unwrap()[0].public_key.as_deref(),
                    Some(PEER_KEY)
                );
            });

            let cleanup = start_apply(&mut client, CLEANUP_YAML);
            let cleanup = wait_for_job(&mut client, cleanup);
            assert_eq!(
                cleanup.state,
                JobState::Succeeded,
                "cleanup failed: {:?}",
                cleanup.error
            );
            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

#[rstest]
fn auto_connect_false_wireguard_is_reactivated_with_its_configuration(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "auto_connect_false_wireguard_is_reactivated_with_its_configuration",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let desired = format!(
                r#"
version: 1
interfaces:
- name: wg0
  profile-name: wg-manual
  type: wireguard
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 10.200.0.2
      prefix-length: 24
  ipv6:
    enabled: false
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 192.0.2.1:51820
      persistent-keepalive: 25
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
            );
            let job = start_apply(&mut client, &desired);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
            assert_wireguard_runtime();

            let job = start_down(&mut client, "wg-manual");
            let job = wait_for_job(&mut client, job);
            assert_eq!(
                job.state,
                JobState::Succeeded,
                "down failed: {:?}",
                job.error
            );
            assert!(!ip_show("wg0"), "down left wg0 in runtime state");

            let saved = match client
                .execute(
                    Command::ShowConfig {
                        include_secrets: true,
                    },
                    30_000,
                )
                .expect("show saved")
            {
                ReplyPayload::DesiredConfiguration {
                    configuration_yaml: Some(yaml),
                    ..
                } => yaml,
                _ => panic!("unexpected show config reply"),
            };
            let saved: NetworkState =
                zyri_schema::from_yaml(saved.as_bytes()).expect("parse saved");
            let saved = saved.profile("wg-manual").expect("saved profile");
            assert_eq!(saved.base().state, zyri::InterfaceState::Up);
            assert_eq!(
                saved.base().auto_connect,
                Some(zyri::InterfaceAutoConnect::Bool(false))
            );

            let job = start_up(&mut client, "wg-manual");
            let job = wait_for_job(&mut client, job);
            assert_eq!(
                job.state,
                JobState::Succeeded,
                "up failed: {:?}",
                job.error
            );
            assert!(ip_show("wg0"), "up did not recreate wg0");
            assert_wireguard_runtime();

            let cleanup = start_apply(&mut client, CLEANUP_YAML);
            let cleanup = wait_for_job(&mut client, cleanup);
            assert_eq!(
                cleanup.state,
                JobState::Succeeded,
                "cleanup failed: {:?}",
                cleanup.error
            );
            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

#[rstest]
fn auto_connect_wireguard_is_restored_after_daemon_restart(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "auto_connect_wireguard_is_restored_after_daemon_restart",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let desired = format!(
                r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  auto-connect: true
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 10.200.0.2
      prefix-length: 24
  ipv6:
    enabled: false
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 192.0.2.1:51820
      persistent-keepalive: 25
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
            );
            let job = start_apply(&mut client, &desired);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
            assert_wireguard_runtime();

            drop(client);
            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");

            let status = ProcessCommand::new("ip")
                .args(["link", "del", "dev", "wg0"])
                .status()
                .expect("delete wg0");
            assert!(status.success(), "could not simulate wg0 loss");

            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            wait_for_wireguard_restore();
            assert_wireguard_runtime();

            let mut client = Client::connect(&socket).expect("reconnect");
            let cleanup = start_apply(&mut client, CLEANUP_YAML);
            let cleanup = wait_for_job(&mut client, cleanup);
            assert_eq!(
                cleanup.state,
                JobState::Succeeded,
                "cleanup failed: {:?}",
                cleanup.error
            );
            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

fn assert_wireguard_runtime() {
    let addresses = command_output("ip", &["-4", "addr", "show", "dev", "wg0"]);
    assert!(addresses.contains("10.200.0.2/24"), "{addresses}");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (connection, mut handle, _) =
            nl_wireguard::new_connection().expect("WireGuard connection");
        tokio::spawn(connection);
        let config = handle.get_by_name("wg0").await.expect("WireGuard query");
        assert_eq!(config.private_key.as_deref(), Some(PRIVATE_KEY));
        assert_eq!(config.listen_port, Some(51820));
        let peers = config.peers.expect("peers");
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        assert_eq!(peer.public_key.as_deref(), Some(PEER_KEY));
        assert_eq!(
            peer.endpoint,
            Some("192.0.2.1:51820".parse().expect("endpoint"))
        );
        assert_eq!(peer.persistent_keepalive, Some(25));
        let allowed_ips = peer.allowed_ips.as_ref().expect("allowed IPs");
        assert_eq!(allowed_ips.len(), 1);
        assert_eq!(allowed_ips[0].ip_addr.to_string(), "10.200.0.0");
        assert_eq!(allowed_ips[0].prefix_length, 24);
    });
}

fn wait_for_wireguard_restore() {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if ip_show("wg0") {
            let addresses =
                command_output("ip", &["-4", "addr", "show", "dev", "wg0"]);
            if addresses.contains("10.200.0.2/24") && wireguard_runtime_ready()
            {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "restarted daemon did not restore wg0 and its address"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn wireguard_runtime_ready() -> bool {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let Ok((connection, mut handle, _)) = nl_wireguard::new_connection()
        else {
            return false;
        };
        tokio::spawn(connection);
        let Ok(config) = handle.get_by_name("wg0").await else {
            return false;
        };
        config.private_key.as_deref() == Some(PRIVATE_KEY)
            && config.listen_port == Some(51820)
            && config.peers.as_ref().is_some_and(|peers| {
                peers.len() == 1
                    && peers[0].public_key.as_deref() == Some(PEER_KEY)
            })
    })
}

#[rstest]
fn omitted_peers_preserve_existing_wireguard_peers(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("omitted_peers_preserve_existing_wireguard_peers", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
        );
        let job = start_apply(&mut client, &initial);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let without_peers = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51821
"#
        );
        let job = start_apply(&mut client, &without_peers);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (connection, mut handle, _) =
                nl_wireguard::new_connection().expect("WireGuard connection");
            tokio::spawn(connection);
            let config =
                handle.get_by_name("wg0").await.expect("WireGuard query");
            assert_eq!(config.listen_port, Some(51821));
            assert_eq!(
                config.peers.as_ref().map(Vec::len),
                Some(1),
                "omitting peers removed the existing peer"
            );
            assert_eq!(
                config.peers.as_ref().unwrap()[0].public_key.as_deref(),
                Some(PEER_KEY)
            );
        });

        let shown = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("show config")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(shown.contains(PEER_KEY), "{shown}");

        let cleanup = start_apply(&mut client, CLEANUP_YAML);
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup failed: {:?}",
            cleanup.error
        );
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn redacted_wireguard_keys_preserve_existing_values(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("redacted_wireguard_keys_preserve_existing_values", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      preshared-key: {PRESHARED_KEY}
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
        );
        let job = start_apply(&mut client, &initial);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let redacted = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: "[redacted]"
    listen-port: 51821
    peers:
    - public-key: {PEER_KEY}
      preshared-key: "[redacted]"
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
"#
        );
        let job = start_apply(&mut client, &redacted);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (connection, mut handle, _) =
                nl_wireguard::new_connection().expect("WireGuard connection");
            tokio::spawn(connection);
            let config =
                handle.get_by_name("wg0").await.expect("WireGuard query");
            assert_eq!(config.listen_port, Some(51821));
            assert_eq!(config.private_key.as_deref(), Some(PRIVATE_KEY));
            let peer = &config.peers.as_ref().expect("peers")[0];
            assert_eq!(peer.preshared_key.as_deref(), Some(PRESHARED_KEY));
        });

        let shown = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: true,
                },
                30_000,
            )
            .expect("show config")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(shown.contains(PRIVATE_KEY), "{shown}");
        assert!(shown.contains(PRESHARED_KEY), "{shown}");

        let cleanup = start_apply(&mut client, CLEANUP_YAML);
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup failed: {:?}",
            cleanup.error
        );
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn absent_wireguard_is_removed_after_external_deletion(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "absent_wireguard_is_removed_after_external_deletion",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let initial = format!(
                r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
"#
            );
            let job = start_apply(&mut client, &initial);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
            assert!(ip_show("wg0"), "initial apply did not create wg0");

            let status = ProcessCommand::new("ip")
                .args(["link", "del", "wg0"])
                .status()
                .expect("delete wg0");
            assert!(status.success(), "out-of-band deletion failed: {status}");
            assert!(!ip_show("wg0"), "wg0 was not deleted out of band");

            let absent = r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: absent
"#;
            let job = start_apply(&mut client, absent);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            let shown = match client
                .execute(
                    Command::ShowConfig {
                        include_secrets: false,
                    },
                    30_000,
                )
                .expect("show saved")
            {
                ReplyPayload::DesiredConfiguration {
                    configuration_yaml: Some(yaml),
                    ..
                } => yaml,
                _ => panic!("unexpected show config reply"),
            };
            assert!(
                !shown.contains("wg0"),
                "saved config still has wg0: {shown}"
            );

            let job = start_apply(&mut client, absent);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

#[rstest]
fn shown_saved_wireguard_redacts_keys_and_reapplies(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("shown_saved_wireguard_redacts_keys_and_reapplies", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = format!(
            r#"
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
"#
        );
        let job = start_apply(&mut client, &initial);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let shown = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("show saved")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(!shown.contains(PRIVATE_KEY), "{shown}");
        assert!(shown.contains("<_hidden_>"), "{shown}");

        let job = start_apply(&mut client, &shown);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let shown = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: true,
                },
                30_000,
            )
            .expect("show saved secrets")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(shown.contains(PRIVATE_KEY), "{shown}");

        let cleanup = start_apply(&mut client, CLEANUP_YAML);
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup failed: {:?}",
            cleanup.error
        );
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

fn start_apply(client: &mut Client, yaml: &str) -> JobId {
    match client
        .execute(
            Command::Apply {
                configuration_yaml: yaml.to_owned(),
                job_deadline_ms: 30_000,
                options: zyri_ipc::ApplyOptions::default(),
            },
            30_000,
        )
        .expect("apply command")
    {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("apply did not return a job"),
    }
}

fn start_up(client: &mut Client, name: &str) -> JobId {
    match client
        .execute(
            Command::Up {
                name: name.to_owned(),
                job_deadline_ms: 30_000,
            },
            30_000,
        )
        .expect("up command")
    {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("up did not return a job"),
    }
}

fn start_down(client: &mut Client, name: &str) -> JobId {
    match client
        .execute(
            Command::Down {
                name: name.to_owned(),
                job_deadline_ms: 30_000,
            },
            30_000,
        )
        .expect("down command")
    {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("down did not return a job"),
    }
}

fn wait_for_job(client: &mut Client, job_id: JobId) -> zyri_ipc::JobDetails {
    match client
        .execute(Command::WaitForJob { job_id }, 30_000)
        .expect("wait job")
    {
        ReplyPayload::Job { job } => job,
        _ => panic!("wait did not return job"),
    }
}

fn start_daemon(
    socket: &Path,
    state_directory: &Path,
) -> (zyrid::StopHandle, thread::JoinHandle<()>) {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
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
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {}", path.display());
}

fn ip_show(name: &str) -> bool {
    ProcessCommand::new("ip")
        .args(["link", "show", "dev", name])
        .output()
        .expect("run ip")
        .status
        .success()
}

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = ProcessCommand::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run {program} {arguments:?}: {error}"));
    assert!(
        output.status.success(),
        "{program} {arguments:?} failed with {}",
        output.status
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}
