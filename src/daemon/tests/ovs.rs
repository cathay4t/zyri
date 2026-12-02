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

const CHILD_ENV: &str = "ZYRI_M13_APPLY_CHILD";
const TEST_NAME: &str = "ovs_bridge_apply_and_remove";

#[test]
fn ovs_bridge_apply_and_remove() {
    if env::var_os(CHILD_ENV).is_none() {
        run_as_root();
        return;
    }
    let directory =
        PathBuf::from(format!("/tmp/zyri-m13-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("set permissions");
    let socket = directory.join("control.sock");
    let state_directory = directory.join("state");
    let bridge = format!("zyrib{}", std::process::id());
    let port = format!("zyrip{}", std::process::id());
    let (stop, thread) = start_daemon(&socket, &state_directory);
    wait_for_socket(&socket);
    let mut client = Client::connect(&socket).expect("connect");

    let job_id = start_apply(&mut client, configuration(&bridge, &port));
    let job = wait_for_job(&mut client, job_id);
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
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

    let job_id = start_nipart_apply(&mut client, IpcNetworkState::empty());
    let job = wait_for_job(&mut client, job_id);
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert!(!ip_show(&bridge));
    stop.store(true, Ordering::Release);
    thread.join().expect("join daemon");
    let _ = fs::remove_dir_all(directory);
}

fn configuration(bridge: &str, port: &str) -> IpcNetworkState {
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

fn run_as_root() {
    if effective_uid() == 0 {
        return;
    }
    let executable = env::current_exe().expect("current test executable");
    let status = ProcessCommand::new("sudo")
        .args([
            "-n",
            "env",
            "ZYRI_M13_APPLY_CHILD=1",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ])
        .status()
        .expect("launch OVS test");
    assert!(status.success(), "OVS test failed with {status}");
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}
