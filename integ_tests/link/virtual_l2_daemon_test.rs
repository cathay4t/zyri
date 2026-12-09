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

#[rstest]
fn virtual_l2_apply_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("virtual_l2_apply_and_remove", || {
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
        assert!(ip_show("m06dummy"));
        assert!(ip_show("m06br"));
        assert!(ip_show("m06veth"));
        assert!(ip_show("m06peer"));
        let details = ProcessCommand::new("ip")
            .args(["-d", "link", "show", "dev", "m06dummy"])
            .output()
            .expect("ip show");
        assert!(
            String::from_utf8_lossy(&details.stdout).contains("master m06br")
        );

        let empty = cleanup_configuration();
        let job_id = start_public_apply(&mut client, empty);
        let job = wait_for_job(&mut client, job_id);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        assert!(!ip_show("m06dummy"));
        assert!(!ip_show("m06br"));
        assert!(!ip_show("m06veth"));
        assert!(!ip_show("m06peer"));

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn configuration() -> PublicNetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m06dummy
  type: dummy
  state: up
- name: m06br
  type: linux-bridge
  state: up
  bridge:
    ports:
    - name: m06dummy
- name: m06veth
  type: veth
  state: up
  veth:
    peer: m06peer
"#;
    zyri_schema::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn cleanup_configuration() -> PublicNetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m06dummy
  type: dummy
  state: absent
- name: m06br
  type: linux-bridge
  state: absent
- name: m06veth
  type: veth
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
