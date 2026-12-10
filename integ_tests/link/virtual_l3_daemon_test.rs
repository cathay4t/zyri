// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, netns, test_directory,
};
use zyri_ipc::{Client, Command, JobId, JobState, ReplyPayload, RestorePolicy};
use zyri_schema::NetworkState as PublicNetworkState;
use zyrid::{Daemon, DaemonConfig};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
const PARENT_LINK: &str = "vdep0";
const PARENT_PEER: &str = "vdep1";
const VLAN_LINK: &str = "vdep0.100";

#[rstest]
fn deleted_vlan_is_recreated_from_saved_dependencies(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "deleted_vlan_is_recreated_from_saved_dependencies",
        || {
            create_veth();
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let desired = vlan_configuration();
            let job = start_apply(&mut client, desired);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
            assert!(ip_show(VLAN_LINK), "VLAN was not created");

            delete_link(VLAN_LINK);
            wait_for_vlan();

            let cleanup = start_apply(&mut client, vlan_cleanup_configuration());
            let cleanup = wait_for_job(&mut client, cleanup);
            assert_eq!(
                cleanup.state,
                JobState::Succeeded,
                "cleanup failed: {:?}",
                cleanup.error
            );
            stop.store(true, Ordering::Release);
            thread.join().expect("join daemon");
            delete_link(PARENT_LINK);
        },
    );
}

#[rstest]
fn virtual_l3_apply_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("virtual_l3_apply_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let desired = configuration();
        let job_id = start_apply(&mut client, desired);
        let job = wait_for_job(&mut client, job_id);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        for name in [
            "m07base",
            "m07vlan",
            "m07ipvlan",
            "m07vrf",
            "m07vxlan",
            "m07wg",
        ] {
            assert!(ip_show(name), "missing {name}");
        }
        let empty = cleanup_configuration();
        let job_id = start_public_apply(&mut client, empty);
        let job = wait_for_job(&mut client, job_id);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        for name in [
            "m07base",
            "m07vlan",
            "m07ipvlan",
            "m07vrf",
            "m07vxlan",
            "m07wg",
        ] {
            assert!(!ip_show(name), "leftover {name}");
        }
        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn configuration() -> PublicNetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: m07base
  type: dummy
  state: up
- name: m07vlan
  type: vlan
  state: up
  vlan:
    id: 10
    base-iface: m07base
- name: m07ipvlan
  type: ipvlan
  state: up
  ipvlan:
    base-iface: m07base
    mode: l3
- name: m07vrf
  type: vrf
  state: up
  vrf:
    table-id: 100
- name: m07vxlan
  type: vxlan
  state: up
  vxlan:
    id: 100
    base-iface: m07base
    dstport: 4789
- name: m07wg
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 192.0.2.1:51820
      allowed-ips:
      - ip: 10.0.0.0
        prefix-length: 24
"#
    );
    zyri_schema::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn vlan_configuration() -> PublicNetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: {PARENT_LINK}
  type: veth
  state: up
  veth:
    peer: {PARENT_PEER}
- name: {VLAN_LINK}
  type: vlan
  state: up
  vlan:
    id: 100
    base-iface: {PARENT_LINK}
"#
    );
    zyri_schema::from_yaml(yaml.as_bytes()).expect("parse VLAN configuration")
}

fn vlan_cleanup_configuration() -> PublicNetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: {VLAN_LINK}
  type: vlan
  state: absent
- name: {PARENT_LINK}
  type: veth
  state: absent
  veth:
    peer: {PARENT_PEER}
"#
    );
    zyri_schema::from_yaml(yaml.as_bytes()).expect("parse VLAN cleanup")
}
fn cleanup_configuration() -> PublicNetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m07base
  type: dummy
  state: absent
- name: m07vlan
  type: vlan
  state: absent
- name: m07ipvlan
  type: ipvlan
  state: absent
- name: m07vrf
  type: vrf
  state: absent
- name: m07vxlan
  type: vxlan
  state: absent
- name: m07wg
  type: wireguard
  state: absent
"#;
    zyri_schema::from_yaml(yaml.as_bytes()).expect("parse cleanup")
}

fn start_apply(
    client: &mut Client,
    configuration: PublicNetworkState,
) -> JobId {
    start_public_apply(client, configuration)
}

fn start_public_apply(
    client: &mut Client,
    configuration: PublicNetworkState,
) -> JobId {
    let configuration =
        zyri_schema::network_state_to_yaml(&configuration).expect("YAML");
    match client
        .execute(
            Command::Apply {
                configuration_yaml: configuration,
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

fn wait_for_job(client: &mut Client, job_id: JobId) -> zyri_ipc::JobDetails {
    match client
        .execute(Command::WaitForJob { job_id }, 30_000)
        .expect("wait job")
    {
        ReplyPayload::Job { job } => job,
        _ => panic!("wait did not return job"),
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
        thread::sleep(Duration::from_millis(20));
    }
    panic!("control socket {} did not appear", path.display());
}

fn wait_for_vlan() {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if ip_show(VLAN_LINK) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("pending VLAN was not created after its parent appeared");
}

fn create_veth() {
    let status = ProcessCommand::new("ip")
        .args([
            "link",
            "add",
            PARENT_LINK,
            "type",
            "veth",
            "peer",
            "name",
            PARENT_PEER,
        ])
        .status()
        .expect("create veth");
    assert!(status.success(), "failed to create test veth");
}

fn delete_link(name: &str) {
    let _ = ProcessCommand::new("ip")
        .args(["link", "del", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
