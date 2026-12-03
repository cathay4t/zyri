// SPDX-License-Identifier: Apache-2.0

#![cfg(all(
    feature = "macsec",
    feature = "core-network",
    feature = "virtual-l2"
))]

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use zyri::{ErrorCode, NetworkState as DesiredNetworkState};
use zyri_ipc::{
    Client, Command, JobDetails, JobId, JobState,
    NetworkState as IpcNetworkState, ReplyPayload, RestorePolicy,
};
use zyrid::{Daemon, DaemonConfig};

const CHILD_ENV: &str = "ZYRI_M14_APPLY_CHILD";
const TEST_NAME: &str = "macsec_apply_rotate_status_and_remove";
const FIRST_CAK: &str = "00112233445566778899aabbccddeeff";
const ROTATED_CAK: &str = "ffeeddccbbaa99887766554433221100";

#[test]
fn macsec_apply_rotate_status_and_remove() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }
    // `shuli-wired` resolves interfaces through sysfs. A fresh sysfs mount
    // is required for the new network namespace to expose its devices.
    sh_ok("mount --make-rprivate /");
    sh_ok("mount -t sysfs sysfs /sys");
    let _veth = VethPair::setup("m14da", "m14db");

    let directory =
        PathBuf::from(format!("/tmp/zyri-m14-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("set permissions");
    let socket = directory.join("control.sock");
    let state_directory = directory.join("state");
    let (stop, thread) = start_daemon(&socket, &state_directory);
    wait_for_socket(&socket);
    let mut client = Client::connect(&socket).expect("connect");

    let invalid = configuration("00", "lab");
    let error = client
        .execute(
            Command::Apply {
                configuration: zyri_ipc::network_state_to_yaml(&invalid)
                    .expect("YAML"),
                job_deadline_ms: 30_000,
            },
            30_000,
        )
        .expect_err("invalid CAK must be rejected before a job starts");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    assert!(!link_exists("m14dmac0"), "invalid apply created a netdev");
    assert!(!link_exists("m14dmac1"), "invalid apply created a netdev");

    let job_id = start_apply(&mut client, configuration(FIRST_CAK, "6c6162"));
    let job = wait_for_job(&mut client, job_id);
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert!(link_exists("m14dmac0"), "missing m14dmac0");
    assert!(link_exists("m14dmac1"), "missing m14dmac1");
    wait_for_connected(&mut client, 2);
    assert_status_keeps_secrets(&mut client, FIRST_CAK);

    // Key rotation restarts both workers and re-establishes MKA.
    let job_id = start_apply(&mut client, configuration(ROTATED_CAK, "6c6162"));
    let job = wait_for_job(&mut client, job_id);
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    wait_for_connected(&mut client, 2);
    assert_status_keeps_secrets(&mut client, ROTATED_CAK);

    // Removing the MACsec configuration stops the workers and deletes the
    // netdevs while the parent veth profiles stay configured.
    let job_id = start_apply(&mut client, parent_configuration());
    let job = wait_for_job(&mut client, job_id);
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    wait_for_removed(&mut client);

    stop.store(true, Ordering::Release);
    thread.join().expect("join daemon");
    let _ = fs::remove_dir_all(directory);
}

fn parent_configuration() -> IpcNetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m14da
  type: veth
  state: up
  veth:
    peer: m14da-peer
- name: m14db
  type: veth
  state: up
  veth:
    peer: m14db-peer
"#;
    zyri_ipc::from_yaml(yaml.as_bytes()).expect("parse parents")
}

fn configuration(cak: &str, ckn: &str) -> IpcNetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: m14da
  type: veth
  state: up
  veth:
    peer: m14da-peer
- name: m14db
  type: veth
  state: up
  veth:
    peer: m14db-peer
- name: m14dmac0
  type: macsec
  state: up
  macsec:
    base-iface: m14da
    cak: {cak}
    ckn: {ckn}
    key-server-priority: 10
    can-be-key-server: true
    replay-window: 32
    encrypt: true
- name: m14dmac1
  type: macsec
  state: up
  macsec:
    base-iface: m14db
    cak: {cak}
    ckn: {ckn}
    key-server-priority: 255
    can-be-key-server: false
    replay-window: 32
    encrypt: true
"#
    );
    zyri_ipc::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn start_apply(client: &mut Client, configuration: IpcNetworkState) -> JobId {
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

fn wait_for_job(client: &mut Client, job_id: JobId) -> JobDetails {
    match client
        .execute(Command::WaitForJob { job_id }, 30_000)
        .expect("wait job")
    {
        ReplyPayload::Job { job } => job,
        _ => panic!("wait did not return job"),
    }
}

fn wait_for_connected(client: &mut Client, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = status(client);
        if status.macsec.links.len() == count
            && status
                .macsec
                .links
                .iter()
                .all(|link| link.state == "connected")
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("MACsec workers never connected: {:?}", status.macsec);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_removed(client: &mut Client) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = status(client);
        if status.macsec.links.is_empty()
            && !link_exists("m14dmac0")
            && !link_exists("m14dmac1")
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("MACsec workers were not stopped: {:?}", status.macsec);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn status(client: &mut Client) -> zyri_ipc::Status {
    match client
        .execute(
            Command::Status {
                include_secrets: false,
                fresh: false,
            },
            30_000,
        )
        .expect("status")
    {
        ReplyPayload::Status { status } => *status,
        _ => panic!("unexpected status reply"),
    }
}

fn assert_status_keeps_secrets(client: &mut Client, cak: &str) {
    let status = status(client);
    let encoded = serde_json::to_string(&status).expect("encode status");
    assert!(!encoded.contains(cak), "status leaked the MACsec CAK");
    assert!(!encoded.contains("6c6162"), "status leaked the MACsec CKN");
    let configuration = match client
        .execute(Command::ShowConfig, 30_000)
        .expect("show config")
    {
        ReplyPayload::DesiredConfiguration {
            configuration: Some(configuration),
            ..
        } => configuration,
        _ => panic!("missing desired configuration"),
    };
    let desired: DesiredNetworkState =
        configuration.to_network_state(None).expect("configuration");
    let encoded = serde_json::to_string(&desired.redacted()).expect("state");
    assert!(
        !encoded.contains(cak),
        "redacted state leaked the MACsec CAK"
    );
    assert!(
        !encoded.contains("6c6162"),
        "redacted state leaked the MACsec CKN"
    );
}

fn link_exists(name: &str) -> bool {
    ProcessCommand::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ip")
        .success()
}

struct VethPair {
    first: &'static str,
}

impl VethPair {
    fn setup(first: &'static str, second: &'static str) -> Self {
        let _ = ProcessCommand::new("ip")
            .args(["link", "del", first])
            .output();
        sh_ok(&format!("ip link add {first} type veth peer name {second}"));
        sh_ok(&format!("ip link set {first} up"));
        sh_ok(&format!("ip link set {second} up"));
        Self { first }
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        let _ = ProcessCommand::new("ip")
            .args(["link", "del", self.first])
            .output();
    }
}

fn sh_ok(command: &str) {
    let output = ProcessCommand::new("bash")
        .arg("-c")
        .arg(command)
        .output()
        .expect("spawn shell");
    assert!(
        output.status.success(),
        "command failed ({command}) status={:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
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
            "--mount",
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
            "ZYRI_M14_APPLY_CHILD=1",
            "unshare",
            "--net",
            "--mount",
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
