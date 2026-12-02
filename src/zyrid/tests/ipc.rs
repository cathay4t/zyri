// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use zyri_client::Client;
use zyri_model::{ContractVersion, ErrorCode};
use zyri_proto::{
    ClientHello, Command, ConnectionFailure, JobState, MAX_FRAME_BYTES,
    ReplyPayload, ReplyResult, Request, RequestId, ServerHello, read_frame,
    write_frame,
};
use zyrid::{Daemon, DaemonConfig};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("zyri-m02-{}-{sequence}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set test directory permissions");
        Self { path }
    }

    fn socket(&self) -> PathBuf {
        self.path.join("zyri.sock")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunningDaemon {
    _directory: TestDirectory,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    daemon: Arc<zyrid::JobManager>,
}

impl RunningDaemon {
    fn start(socket: PathBuf, directory: TestDirectory) -> Self {
        Self::start_with_client_limit(socket, directory, 8)
    }

    fn start_with_client_limit(
        socket: PathBuf,
        directory: TestDirectory,
        max_clients: usize,
    ) -> Self {
        let state_directory = directory.path.join("state");
        let daemon = Daemon::bind(
            DaemonConfig {
                socket_path: socket.clone(),
                state_directory,
                config_directory: None,
                resolver_path: directory.path.join("resolv.conf"),
                restore_policy: zyri_proto::RestorePolicy::Degraded,
                job_workers: 2,
                job_queue_capacity: 8,
                event_capacity: 16,
                max_clients,
            },
            vec!["test".to_owned()],
        )
        .expect("bind daemon");
        let stop = daemon.stop_handle();
        let jobs = Arc::clone(daemon.jobs());
        let thread = thread::spawn(move || daemon.run().expect("run daemon"));
        wait_for_path(&socket, Duration::from_secs(2));
        Self {
            _directory: directory,
            socket,
            stop,
            thread: Some(thread),
            daemon: jobs,
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("join daemon");
        }
    }
}

fn start_daemon() -> RunningDaemon {
    let directory = TestDirectory::new();
    let socket = directory.socket();
    RunningDaemon::start(socket, directory)
}

fn start_daemon_with_client_limit(max_clients: usize) -> RunningDaemon {
    let directory = TestDirectory::new();
    let socket = directory.socket();
    RunningDaemon::start_with_client_limit(socket, directory, max_clients)
}

fn wait_for_path(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn client_commands_and_non_root_redaction_work() {
    let daemon = start_daemon();
    let mut client = Client::connect(&daemon.socket).expect("connect");

    assert!(matches!(
        client.execute(Command::Ping, 1_000).expect("ping"),
        ReplyPayload::Pong { .. }
    ));
    let status = client
        .execute(
            Command::Status {
                include_secrets: false,
                fresh: false,
            },
            1_000,
        )
        .expect("status");
    let ReplyPayload::Status { status } = status else {
        panic!("unexpected status payload");
    };
    assert!(!status.access.privileged);
    assert_eq!(status.secret_material.serialized(), "[redacted]");
    let observed = status.observed.expect("cached observed snapshot");
    assert!(!observed.links.is_empty());
    assert_ne!(observed.network_namespace.inode, 0);
    assert!(
        status
            .observation
            .expect("observation health")
            .monitor_connected
    );

    let fresh = client
        .execute(
            Command::Status {
                include_secrets: false,
                fresh: true,
            },
            2_000,
        )
        .expect("fresh status");
    let ReplyPayload::Status { status: fresh } = fresh else {
        panic!("unexpected fresh status payload");
    };
    assert!(
        fresh.observed.expect("fresh observed snapshot").generation
            >= observed.generation
    );

    let secret_error = client
        .execute(
            Command::Status {
                include_secrets: true,
                fresh: false,
            },
            1_000,
        )
        .expect_err("non-root secret query must fail");
    assert_eq!(secret_error.code(), ErrorCode::PermissionDenied);

    assert!(matches!(
        client
            .execute(Command::Capabilities, 1_000)
            .expect("capabilities"),
        ReplyPayload::Capabilities { .. }
    ));
    assert!(matches!(
        client.execute(Command::Jobs, 1_000).expect("jobs"),
        ReplyPayload::Jobs { .. }
    ));
}

#[test]
fn protocol_version_mismatch_is_typed_and_connection_is_closed() {
    let daemon = start_daemon();
    let error = Client::connect_with_hello(
        &daemon.socket,
        ClientHello {
            protocol_version: zyri_proto::PROTOCOL_VERSION + 1,
            model_version: ContractVersion::CURRENT,
        },
    )
    .expect_err("incompatible client must be rejected");

    assert_eq!(error.code(), ErrorCode::Protocol);
    assert!(error.message().contains("incompatible handshake"));
    let mut client =
        Client::connect(&daemon.socket).expect("daemon remains live");
    client.execute(Command::Ping, 1_000).expect("ping");
}

#[test]
fn saturated_client_limit_returns_a_typed_handshake_error() {
    let daemon = start_daemon_with_client_limit(1);
    let _idle_client =
        UnixStream::connect(&daemon.socket).expect("hold client slot");

    let error = Client::connect(&daemon.socket)
        .expect_err("second client must be rejected");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
}

#[test]
fn oversized_malformed_and_truncated_frames_fail_cleanly() {
    let daemon = start_daemon();

    let mut oversized = UnixStream::connect(&daemon.socket).expect("connect");
    oversized
        .write_all(
            &(u32::try_from(MAX_FRAME_BYTES + 1).expect("frame size"))
                .to_be_bytes(),
        )
        .expect("write oversized header");
    let failure: ConnectionFailure =
        read_frame(&mut oversized).expect("typed oversized failure");
    assert_eq!(failure.error.code(), ErrorCode::Protocol);

    let mut malformed = UnixStream::connect(&daemon.socket).expect("connect");
    malformed.write_all(&1_u32.to_be_bytes()).expect("header");
    malformed.write_all(b"{").expect("malformed body");
    let failure: ConnectionFailure =
        read_frame(&mut malformed).expect("typed malformed failure");
    assert_eq!(failure.error.code(), ErrorCode::Protocol);

    let mut truncated = UnixStream::connect(&daemon.socket).expect("connect");
    truncated.write_all(&100_u32.to_be_bytes()).expect("header");
    truncated.write_all(b"short").expect("partial body");
    drop(truncated);
    thread::sleep(Duration::from_millis(20));

    let mut client =
        Client::connect(&daemon.socket).expect("daemon remains live");
    client.execute(Command::Ping, 1_000).expect("ping");
}

#[test]
fn request_deadline_times_out_without_cancelling_job() {
    let daemon = start_daemon();
    let job = daemon
        .daemon
        .start_control_job(40, 2_000)
        .expect("start detached job");
    let mut client = Client::connect(&daemon.socket).expect("connect");

    let error = client
        .execute(Command::WaitForJob { job_id: job.id }, 20)
        .expect_err("wait should time out");
    assert_eq!(error.code(), ErrorCode::Timeout);

    let completed = daemon
        .daemon
        .wait(job.id, Duration::from_secs(2))
        .expect("job remains detached");
    assert_eq!(completed.state, zyri_proto::JobState::Succeeded);
}

#[test]
fn client_disconnect_detaches_running_job() {
    let daemon = start_daemon();
    let job = daemon
        .daemon
        .start_control_job(35, 2_000)
        .expect("start job");
    let mut client = Client::connect(&daemon.socket).expect("connect");
    let list = client.execute(Command::Jobs, 1_000).expect("jobs");
    assert!(matches!(list, ReplyPayload::Jobs { .. }));
    drop(client);

    let completed = daemon
        .daemon
        .wait(job.id, Duration::from_secs(2))
        .expect("job completed after disconnect");
    assert_eq!(completed.state, zyri_proto::JobState::Succeeded);
}

#[test]
fn daemon_stop_interrupts_active_wait() {
    let daemon = start_daemon();
    let job = daemon
        .daemon
        .start_control_job(500, 5_000)
        .expect("start long job");
    let mut client = Client::connect(&daemon.socket).expect("connect waiter");
    let started = Instant::now();
    let waiter = thread::spawn(move || {
        client.execute(Command::WaitForJob { job_id: job.id }, 5_000)
    });
    thread::sleep(Duration::from_millis(50));

    daemon.stop.store(true, Ordering::Release);
    let error = waiter
        .join()
        .expect("join waiter")
        .expect_err("stopping daemon must cancel wait");
    assert!(matches!(error.code(), ErrorCode::Cancelled | ErrorCode::Io));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn raw_request_ids_are_echoed_and_zero_is_rejected() {
    let daemon = start_daemon();
    let mut stream = UnixStream::connect(&daemon.socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("timeout");
    write_frame(&mut stream, &ClientHello::current()).expect("hello");
    let hello: ServerHello = read_frame(&mut stream).expect("server hello");
    assert_eq!(hello, ServerHello::accepted());

    write_frame(
        &mut stream,
        &Request {
            request_id: RequestId::new(0),
            deadline_ms: 100,
            command: Command::Ping,
        },
    )
    .expect("request");
    let reply: zyri_proto::Reply = read_frame(&mut stream).expect("reply");
    assert_eq!(reply.request_id, RequestId::new(0));
    let ReplyResult::Error { error } = reply.result else {
        panic!("zero request ID must fail");
    };
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[test]
fn sigterm_stops_foreground_daemon_and_removes_socket() {
    let directory = TestDirectory::new();
    let socket = directory.socket();
    let state_directory = directory.path.join("state");
    let config_directory = directory.path.join("config");
    let binary = env!("CARGO_BIN_EXE_zyrid");
    let mut child = ProcessCommand::new(binary)
        .args([
            "--socket",
            socket.to_str().expect("UTF-8 socket"),
            "--state-dir",
            state_directory.to_str().expect("UTF-8 state directory"),
            "--config-dir",
            config_directory.to_str().expect("UTF-8 config directory"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zyrid");
    wait_for_path(&socket, Duration::from_secs(3));

    // SAFETY: the PID belongs to the child process created above and the
    // signal only requests its graceful foreground shutdown.
    let result =
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(
        result,
        0,
        "send SIGTERM: {}",
        std::io::Error::last_os_error()
    );
    let status = child.wait().expect("wait for zyrid");
    assert!(status.success(), "zyrid did not exit successfully");
    assert!(!socket.exists(), "daemon did not remove its socket");
}

#[test]
fn root_peer_probe_child() {
    let Ok(socket) = std::env::var("ZYRI_ROOT_PEER_SOCKET") else {
        return;
    };
    let mut client = Client::connect(socket).expect("root child connect");
    let status = client
        .execute(
            Command::Status {
                include_secrets: true,
                fresh: false,
            },
            1_000,
        )
        .expect("root secret status");
    let ReplyPayload::Status { status } = status else {
        panic!("unexpected status payload");
    };
    assert!(status.access.privileged);
    assert!(status.secret_material.is_revealed());
    assert_ne!(status.secret_material.serialized(), "[redacted]");
    assert_eq!(status.secret_material.serialized().len(), 64);

    let started = client
        .execute(
            Command::StartControlJob {
                stage_delay_ms: 500,
                job_deadline_ms: 5_000,
            },
            1_000,
        )
        .expect("root start job");
    let ReplyPayload::Job { job } = started else {
        panic!("unexpected start job payload");
    };
    let current = client
        .execute(Command::JobStatus { job_id: job.id }, 1_000)
        .expect("root job status");
    let ReplyPayload::Job { job: current } = current else {
        panic!("unexpected job status payload");
    };
    assert_eq!(current.id, job.id);
    assert!(!current.state.is_terminal());
    let cancelled = client
        .execute(Command::Cancel { job_id: job.id }, 1_000)
        .expect("root cancel");
    let ReplyPayload::Job { job } = cancelled else {
        panic!("unexpected cancel payload");
    };
    assert_eq!(job.state, JobState::Cancelled);
    assert!(matches!(
        client
            .execute(Command::Capabilities, 1_000)
            .expect("root caps"),
        ReplyPayload::Capabilities { .. }
    ));
}

#[test]
fn actual_root_peer_credentials_authorize_secrets_and_mutation() {
    if std::env::var_os("ZYRI_ROOT_PEER_SOCKET").is_some() {
        return;
    }
    if !is_effective_root() {
        let available = ProcessCommand::new("sudo")
            .args(["-n", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        assert!(
            available,
            "root peer coverage requires UID 0 or passwordless sudo"
        );
    }

    let daemon = start_daemon();
    let executable = std::env::current_exe().expect("current test executable");
    let mut command = if is_effective_root() {
        ProcessCommand::new(executable)
    } else {
        let mut command = ProcessCommand::new("sudo");
        command.args(["-n", "env"]);
        command.arg(format!(
            "ZYRI_ROOT_PEER_SOCKET={}",
            Path::new(&daemon.socket).display()
        ));
        command.arg(executable);
        command
    };
    if is_effective_root() {
        command.env(
            "ZYRI_ROOT_PEER_SOCKET",
            Path::new(&daemon.socket).display().to_string(),
        );
    }
    let status = command
        .args(["--exact", "root_peer_probe_child", "--nocapture"])
        .status()
        .expect("run root peer probe");
    assert!(status.success(), "root peer probe failed");
}

fn is_effective_root() -> bool {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() == 0 }
}
