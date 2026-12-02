// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use zyri_ipc::{
    Client, Command, JobId, JobState, NetworkState as IpcNetworkState,
    ReplyPayload, RestorePolicy,
};
use zyrid::{Daemon, DaemonConfig};

const CHILD_ENV: &str = "ZYRI_M07_APPLY_CHILD";
const TEST_NAME: &str = "virtual_l3_apply_and_remove";
const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";

#[test]
fn virtual_l3_apply_and_remove() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }
    let directory =
        PathBuf::from(format!("/tmp/zyri-m07-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("set permissions");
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
    let empty = IpcNetworkState::empty();
    let job_id = start_nipart_apply(&mut client, empty);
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
    let _ = fs::remove_dir_all(directory);
}

fn configuration() -> IpcNetworkState {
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
      allowed-ips: [10.0.0.0/24]
"#
    );
    zyri_ipc::from_yaml(yaml.as_bytes()).expect("parse configuration")
}
fn start_apply(client: &mut Client, configuration: IpcNetworkState) -> JobId {
    start_nipart_apply(client, configuration)
}

fn start_nipart_apply(
    client: &mut Client,
    configuration: IpcNetworkState,
) -> JobId {
    let configuration =
        zyri_ipc::network_state_to_yaml(&configuration).expect("YAML");
    match client
        .execute(
            Command::Apply {
                configuration,
                job_deadline_ms: 30_000,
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
) -> (
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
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

fn run_in_network_namespace() {
    let executable = env::current_exe().expect("current test executable");
    let mut command = if effective_uid() == 0 {
        let mut command = ProcessCommand::new("unshare");
        command.env(CHILD_ENV, "1");
        command.args([
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    } else {
        let mut command = ProcessCommand::new("sudo");
        command.args([
            "-n",
            "env",
            "ZYRI_M07_APPLY_CHILD=1",
            "unshare",
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    };
    let status = command.status().expect("launch network-namespace test");
    assert!(
        status.success(),
        "network-namespace child failed with {status}"
    );
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}
