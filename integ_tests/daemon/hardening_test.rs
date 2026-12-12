// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixDatagram},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri_integ_tests::support::{Binary, Root, root};
use zyri_ipc::{Client, Command as ControlCommand, ReplyPayload};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("zyri-hardening-{}-{sequence}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set permissions");
        Self { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn notify_socket(directory: &TestDirectory) -> (UnixDatagram, PathBuf) {
    let path = directory.path.join("notify.sock");
    let socket = UnixDatagram::bind(&path).expect("bind notify socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    (socket, path)
}

fn wait_notify(socket: &UnixDatagram, expected: &str) {
    let mut buffer = [0_u8; 256];
    let length = socket.recv(&mut buffer).expect("receive readiness");
    assert_eq!(&buffer[..length], expected.as_bytes());
}

fn spawn_daemon(
    directory: &TestDirectory,
    socket: &Path,
    notify: &Path,
) -> Child {
    Command::new(Binary::Zyrid.path())
        .args([
            "--socket",
            socket.to_str().expect("socket path"),
            "--state-dir",
            directory.path.join("state").to_str().expect("state path"),
            "--config-dir",
            directory.path.join("config").to_str().expect("config path"),
        ])
        .env("NOTIFY_SOCKET", notify)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon")
}

fn wait_control(socket: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            child.try_wait().expect("daemon status").is_none(),
            "daemon exited before control readiness"
        );
        if let Ok(mut client) = Client::connect(socket)
            && matches!(
                client.execute(ControlCommand::Ping, 500),
                Ok(ReplyPayload::Pong { .. })
            )
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for control readiness"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn cli_binary() -> Option<PathBuf> {
    let candidate = Binary::Zyri.path();
    candidate.is_file().then_some(candidate)
}

fn root_wrapper() -> Option<Vec<&'static str>> {
    if nix::unistd::geteuid().is_root() {
        return Some(Vec::new());
    }
    let status = Command::new("sudo")
        .args(["-n", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    status.success().then_some(vec!["sudo", "-n"])
}

fn stop(child: &mut Child) {
    // SAFETY: kill only sends SIGTERM to the directly spawned child.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().expect("wait for daemon").is_none() {
        assert!(Instant::now() < deadline, "daemon did not stop");
        thread::sleep(Duration::from_millis(20));
    }
}

#[rstest]
fn readiness_crash_restart_and_clean_shutdown_are_observable(root: Root) {
    root.run(
        "readiness_crash_restart_and_clean_shutdown_are_observable",
        || {
            let directory = TestDirectory::new();
            let socket = directory.path.join("zyri.sock");
            let (notify, notify_path) = notify_socket(&directory);
            let mut daemon = spawn_daemon(&directory, &socket, &notify_path);
            wait_notify(&notify, "READY=1");
            wait_control(&socket, &mut daemon);

            let applied = if let (Some(wrapper), Some(cli)) =
                (root_wrapper(), cli_binary())
            {
                let config = directory.path.join("empty.yml");
                fs::write(&config, "version: 1\ninterfaces: []\n")
                    .expect("config");
                let mut command = if wrapper.is_empty() {
                    Command::new(&cli)
                } else {
                    let mut command = Command::new("sudo");
                    command.args(["-n", cli.to_str().expect("CLI path")]);
                    command
                };
                let status = command
                    .args([
                        "--socket",
                        socket.to_str().expect("socket path"),
                        "apply",
                        "--file",
                        config.to_str().expect("config path"),
                        "--wait",
                    ])
                    .stdout(Stdio::null())
                    .status()
                    .expect("run apply");
                status.success()
            } else {
                false
            };

            daemon.kill().expect("kill daemon");
            let _ = daemon.wait().expect("reap daemon");
            let logs = {
                use std::io::Read;
                let mut logs = String::new();
                daemon
                    .stderr
                    .take()
                    .expect("stderr")
                    .read_to_string(&mut logs)
                    .expect("read logs");
                logs
            };
            assert!(logs.contains("event=\"daemon_start\""));
            assert!(logs.contains("event=\"apply_start\"") || !applied);
            assert!(logs.contains("event=\"apply_commit\"") || !applied);

            let mut restarted = spawn_daemon(&directory, &socket, &notify_path);
            wait_notify(&notify, "READY=1");
            wait_control(&socket, &mut restarted);
            if applied {
                let mut client = Client::connect(&socket).expect("connect");
                let ReplyPayload::Status { status } = client
                    .execute(
                        ControlCommand::Status {
                            include_secrets: false,
                            fresh: false,
                        },
                        1_000,
                    )
                    .expect("status")
                else {
                    panic!("unexpected status");
                };
                assert_eq!(
                    status.persistence.source,
                    zyri_ipc::PersistenceSource::Primary
                );
            }
            stop(&mut restarted);
            assert!(!socket.exists(), "daemon did not remove its socket");
        },
    );
}
