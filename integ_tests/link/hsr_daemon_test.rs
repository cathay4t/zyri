// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{HsrProtocol, Interface, NetworkState};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_yaml, netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

#[rstest]
fn hsr_prp_apply_observes_updates_and_removes(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("hsr_prp_apply_observes_updates_and_removes", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mhsrp0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
- name: mhsrp1
  type: dummy
  state: up
"#,
        )
        .expect("create HSR ports");
        assert!(
            command_output("ip", &["-4", "addr", "show", "dev", "mhsrp0"])
                .contains("192.0.2.10/24")
        );

        let prp = r#"version: 1
interfaces:
- name: mhsr
  type: hsr
  state: up
  mac-address: 02:00:00:00:0A:0B
  hsr:
    port1: mhsrp0
    port2: mhsrp1
    multicast-spec: 40
    protocol: prp
"#;
        apply_yaml(&mut client, prp).expect("create PRP link");
        assert!(ip_show("mhsr"), "HSR link was not created");
        let details = ip_json("mhsr")["linkinfo"]["info_data"].clone();
        assert_eq!(details["slave1"], "mhsrp0");
        assert_eq!(details["slave2"], "mhsrp1");
        assert_eq!(details["proto"], 1);
        assert_eq!(details["supervision_addr"], "01:15:4e:00:01:28");
        assert_eq!(
            ip_json("mhsr")["address"]
                .as_str()
                .expect("HSR MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:0a:0b"
        );
        assert_eq!(
            ip_json("mhsrp0")["address"]
                .as_str()
                .expect("port1 MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:0a:0b"
        );
        assert_eq!(
            ip_json("mhsrp1")["address"]
                .as_str()
                .expect("port2 MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:0a:0b"
        );
        assert!(
            !command_output("ip", &["-4", "addr", "show", "dev", "mhsrp0"])
                .contains("192.0.2.10/24"),
            "HSR port IPv4 address was not disabled"
        );
        let state = running_state(&mut client);
        let Interface::Hsr(hsr) =
            state.interface_by_name("mhsr").expect("mhsr")
        else {
            panic!("mhsr is not observed as HSR");
        };
        let config = hsr.hsr.as_ref().expect("observed HSR config");
        assert_eq!(config.port1.as_deref(), Some("mhsrp0"));
        assert_eq!(config.port2.as_deref(), Some("mhsrp1"));
        assert_eq!(config.interlink, None);
        assert_eq!(config.multicast_spec, Some(40));
        assert_eq!(config.protocol, Some(HsrProtocol::Prp));
        assert_eq!(
            config.supervision_address.as_deref(),
            Some("01:15:4E:00:01:28")
        );
        let port1 = state.interface_by_name("mhsrp0").expect("port1");
        assert_eq!(
            port1.base().ipv4.as_ref().and_then(|ipv4| ipv4.enabled),
            Some(false)
        );
        assert_eq!(revision(&mut client), 2);

        apply_yaml(&mut client, prp).expect("reapply PRP link");
        assert_eq!(revision(&mut client), 2);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mhsrp2
  type: dummy
  state: up
- name: mhsr
  type: hsr
  state: up
  hsr:
    port1: mhsrp0
    port2: mhsrp1
    interlink: mhsrp2
    multicast-spec: 10
    protocol: hsr-2012
"#,
        )
        .expect("update HSR link");
        let details = ip_json("mhsr")["linkinfo"]["info_data"].clone();
        assert_eq!(details["slave1"], "mhsrp0");
        assert_eq!(details["slave2"], "mhsrp1");
        assert_eq!(details["interlink"], "mhsrp2");
        assert_eq!(details["proto"], 0);
        assert_eq!(details["version"], 1);
        assert_eq!(details["supervision_addr"], "01:15:4e:00:01:0a");
        let state = running_state(&mut client);
        let Interface::Hsr(hsr) =
            state.interface_by_name("mhsr").expect("mhsr")
        else {
            panic!("mhsr is not observed as HSR");
        };
        let config = hsr.hsr.as_ref().expect("observed HSR config");
        assert_eq!(config.interlink.as_deref(), Some("mhsrp2"));
        assert_eq!(config.multicast_spec, Some(10));
        assert_eq!(config.protocol, Some(HsrProtocol::Hsr2012));
        assert_eq!(hsr.base.mac_address.as_deref(), Some("02:00:00:00:0A:0B"));
        assert_eq!(revision(&mut client), 3);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mhsr
  type: hsr
  state: absent
"#,
        )
        .expect("remove HSR link");
        assert!(!ip_show("mhsr"), "HSR link survived removal");
        assert!(ip_show("mhsrp0"), "port1 must remain after HSR removal");
        assert!(ip_show("mhsrp1"), "port2 must remain after HSR removal");
        assert!(ip_show("mhsrp2"), "interlink must remain after HSR removal");

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn hsr_prp_default_mac_syncs_ports(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("hsr_prp_default_mac_syncs_ports", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mhd0
  type: dummy
  state: up
- name: mhd1
  type: dummy
  state: up
"#,
        )
        .expect("create HSR ports");
        let port1_mac = ip_json("mhd0")["address"]
            .as_str()
            .expect("port1 MAC")
            .to_ascii_lowercase();
        let port2_mac = ip_json("mhd1")["address"]
            .as_str()
            .expect("port2 MAC")
            .to_ascii_lowercase();
        assert_ne!(port1_mac, port2_mac);

        let desired = r#"version: 1
interfaces:
- name: mhdhsr
  type: hsr
  state: up
  hsr:
    port1: mhd0
    port2: mhd1
    multicast-spec: 0
    protocol: prp
"#;
        apply_yaml(&mut client, desired).expect("create PRP link");
        assert_eq!(
            ip_json("mhdhsr")["address"]
                .as_str()
                .expect("HSR MAC")
                .to_ascii_lowercase(),
            port1_mac
        );
        assert_eq!(
            ip_json("mhd0")["address"]
                .as_str()
                .expect("port1 MAC")
                .to_ascii_lowercase(),
            port1_mac
        );
        assert_eq!(
            ip_json("mhd1")["address"]
                .as_str()
                .expect("port2 MAC")
                .to_ascii_lowercase(),
            port1_mac
        );
        apply_yaml(&mut client, desired).expect("reapply PRP link");
        assert_eq!(revision(&mut client), 2);

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn running_state(client: &mut Client) -> NetworkState {
    match client
        .execute(Command::ShowRunning, 30_000)
        .expect("show running")
    {
        ReplyPayload::RunningState { state_yaml, .. } => {
            NetworkState::from_yaml(state_yaml.as_bytes())
                .expect("parse running state")
        }
        _ => panic!("unexpected show running reply"),
    }
}

fn revision(client: &mut Client) -> u64 {
    match client
        .execute(
            Command::ShowConfig {
                include_secrets: false,
            },
            30_000,
        )
        .expect("show config")
    {
        ReplyPayload::DesiredConfiguration { revision, .. } => revision,
        _ => panic!("unexpected show config reply"),
    }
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

fn ip_json(name: &str) -> serde_json::Value {
    let output = ProcessCommand::new("ip")
        .args(["-d", "-j", "link", "show", "dev", name])
        .output()
        .expect("ip show JSON");
    assert!(output.status.success(), "ip show JSON failed for {name}");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ip JSON");
    value[0].clone()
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
