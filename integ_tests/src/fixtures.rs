// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    future::Future,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use rstest::fixture;

static DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);
const NETNS_SYSFS_SETUP: &str =
    "mount --make-rprivate / && mount -t sysfs sysfs /sys && exec \"$@\"";

/// A temporary directory removed when the test fixture is dropped.
pub struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    pub fn new(prefix: &str) -> Self {
        let sequence = DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "zyri-integ-{prefix}-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create integration-test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set integration-test directory permissions");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.path.join(path)
    }

    pub fn socket(&self) -> PathBuf {
        self.join("zyri.sock")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[fixture]
pub fn test_directory(#[default("test")] prefix: &str) -> TestDirectory {
    TestDirectory::new(prefix)
}

/// Fixture that re-executes a test inside a private network namespace.
///
/// The fixture is intentionally cooperative: the test body is passed to
/// [`NetworkNamespace::run`], so the parent process only supervises the
/// namespace child and the child executes the test body.
pub struct NetworkNamespace {
    child: bool,
}

impl NetworkNamespace {
    pub fn new() -> Self {
        Self {
            child: env::var_os("ZYRI_INTEG_NETNS_CHILD").is_some(),
        }
    }

    pub fn is_child(&self) -> bool {
        self.child
    }

    pub fn run<F>(&self, test_name: &str, body: F)
    where
        F: FnOnce(),
    {
        if self.child {
            body();
            return;
        }

        let executable = env::current_exe().expect("current integration test");
        let mut command = if effective_uid() == 0 {
            let mut command = Command::new("unshare");
            command.env("ZYRI_INTEG_NETNS_CHILD", "1");
            command.args(["--net", "--mount", "--fork", "--mount-proc"]);
            command.args(["sh", "-c", NETNS_SYSFS_SETUP, "zyri-integ-test"]);
            command.arg(executable);
            command
        } else {
            let mut command = Command::new("sudo");
            command.args([
                "-n",
                "env",
                "ZYRI_INTEG_NETNS_CHILD=1",
                "unshare",
                "--net",
                "--mount",
                "--fork",
                "--mount-proc",
                "sh",
                "-c",
                NETNS_SYSFS_SETUP,
                "zyri-integ-test",
            ]);
            command.arg(executable);
            command
        };
        command.args([
            "--exact",
            test_name,
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ]);
        let status = command
            .status()
            .expect("launch integration test in network namespace");
        assert!(
            status.success(),
            "network-namespace integration child failed with {status}"
        );
    }
}

/// A background Tokio runtime for integration tests that need spawned tasks
/// while the test body remains synchronous.
pub struct TestRuntime {
    handle: tokio::runtime::Handle,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TestRuntime {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("create integration Tokio runtime");
        let handle = runtime.handle().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = thread::spawn(move || {
            runtime.block_on(async move {
                let _ = stopped.await;
            });
        });
        Self {
            handle,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn run<F, T>(&self, future: F) -> T
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (reply, received) = std::sync::mpsc::sync_channel(1);
        self.handle.spawn(async move {
            let _ = reply.send(future.await);
        });
        received.recv().expect("integration runtime task")
    }
}

impl Default for TestRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TestRuntime {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Default for NetworkNamespace {
    fn default() -> Self {
        Self::new()
    }
}

#[fixture]
pub fn network_namespace() -> NetworkNamespace {
    NetworkNamespace::new()
}

#[fixture]
pub fn netns() -> NetworkNamespace {
    NetworkNamespace::new()
}

/// Fixture that re-executes a test as root without changing namespaces.
pub struct Root {
    child: bool,
}

impl Root {
    pub fn new() -> Self {
        Self {
            child: env::var_os("ZYRI_INTEG_ROOT_CHILD").is_some(),
        }
    }

    pub fn run<F>(&self, test_name: &str, body: F)
    where
        F: FnOnce(),
    {
        if self.child || effective_uid() == 0 {
            body();
            return;
        }

        let executable = env::current_exe().expect("current integration test");
        let status = Command::new("sudo")
            .args([
                "-n",
                "env",
                "ZYRI_INTEG_ROOT_CHILD=1",
                executable.to_str().expect("UTF-8 test executable"),
                "--exact",
                test_name,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .status()
            .expect("launch privileged integration test");
        assert!(
            status.success(),
            "privileged integration child failed with {status}"
        );
    }
}

impl Default for Root {
    fn default() -> Self {
        Self::new()
    }
}

#[fixture]
pub fn root() -> Root {
    Root::new()
}

/// A child process that is killed and reaped on drop.
pub struct ChildGuard {
    child: Option<std::process::Child>,
}

impl ChildGuard {
    pub fn new(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn child_mut(&mut self) -> &mut std::process::Child {
        self.child.as_mut().expect("child already stopped")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A named network namespace removed on drop.
pub struct NamespaceGuard {
    name: String,
}

impl NamespaceGuard {
    pub fn create(name: &str) -> Self {
        run_ip(&["netns", "add", name]);
        Self {
            name: name.to_owned(),
        }
    }
}

impl Drop for NamespaceGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "delete", &self.name])
            .status();
    }
}

/// A veth pair removed on drop.
pub struct VethPair {
    first: String,
}

impl VethPair {
    pub fn setup(first: &str, second: &str) -> Self {
        let _ = Command::new("ip").args(["link", "del", first]).output();
        run_ip(&["link", "add", first, "type", "veth", "peer", "name", second]);
        run_ip(&["link", "set", first, "up"]);
        run_ip(&["link", "set", second, "up"]);
        Self {
            first: first.to_owned(),
        }
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.first])
            .output();
    }
}

/// A dummy interface removed on drop.
pub struct DummyLink {
    name: String,
}

impl DummyLink {
    pub fn create(name: &str) -> Self {
        let _ = Command::new("ip").args(["link", "del", name]).output();
        run_ip(&["link", "add", name, "type", "dummy"]);
        Self {
            name: name.to_owned(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for DummyLink {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .output();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binary {
    Zyri,
    Zyrid,
}

impl Binary {
    pub fn path(self) -> PathBuf {
        let name = match self {
            Self::Zyri => "zyri",
            Self::Zyrid => "zyrid",
        };
        let variable = match self {
            Self::Zyri => "ZYRI_ZYRI_BIN",
            Self::Zyrid => "ZYRI_ZYRID_BIN",
        };
        if let Some(path) = env::var_os(variable) {
            return PathBuf::from(path);
        }

        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace = manifest.parent().expect("workspace root");
        let target = env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace.join("target"));
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        target.join(profile).join(name)
    }
}

pub fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

pub fn run_ip(arguments: &[&str]) {
    let status = Command::new("ip")
        .args(arguments)
        .status()
        .unwrap_or_else(|error| panic!("run ip {arguments:?}: {error}"));
    assert!(status.success(), "ip {arguments:?} failed with {status}");
}

pub fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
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

pub fn ifindex(name: &str) -> u32 {
    let output = command_output("ip", &["-o", "link", "show", "dev", name]);
    output
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}

pub fn wait_for_path(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

pub fn wait_for_socket(path: &Path) {
    wait_for_path(path, Duration::from_secs(5));
}

/// Applies a network state and waits for the terminal daemon reply.
pub fn apply_yaml(
    client: &mut zyri_ipc::Client,
    yaml: &str,
) -> Result<(), zyri::Error> {
    match client.execute(
        zyri_ipc::Command::Apply {
            configuration_yaml: yaml.to_owned(),
            task_deadline_ms: 30_000,
            options: zyri_ipc::ApplyOptions::default(),
        },
        30_000,
    )? {
        zyri_ipc::ReplyPayload::Applied { .. } => Ok(()),
        _ => panic!("apply returned an unexpected reply"),
    }
}

/// Applies a network state and waits for the terminal daemon reply.
pub fn apply_configuration(
    client: &mut zyri_ipc::Client,
    configuration: &zyri::NetworkState,
) -> Result<(), zyri::Error> {
    let yaml = configuration.to_yaml().expect("configuration YAML");
    apply_yaml(client, &yaml)
}

/// Activates one saved profile and waits for the terminal daemon reply.
pub fn activate_profile(
    client: &mut zyri_ipc::Client,
    name: &str,
) -> Result<(), zyri::Error> {
    match client.execute(
        zyri_ipc::Command::Up {
            name: name.to_owned(),
            task_deadline_ms: 30_000,
        },
        30_000,
    )? {
        zyri_ipc::ReplyPayload::UpCompleted { .. } => Ok(()),
        _ => panic!("up returned an unexpected reply"),
    }
}

/// Deactivates one saved profile and waits for the terminal daemon reply.
pub fn deactivate_profile(
    client: &mut zyri_ipc::Client,
    name: &str,
) -> Result<(), zyri::Error> {
    match client.execute(
        zyri_ipc::Command::Down {
            name: name.to_owned(),
            task_deadline_ms: 30_000,
        },
        30_000,
    )? {
        zyri_ipc::ReplyPayload::DownCompleted { .. } => Ok(()),
        _ => panic!("down returned an unexpected reply"),
    }
}

/// Connects one Wi-Fi network and waits for the terminal daemon reply.
pub fn connect_wifi(
    client: &mut zyri_ipc::Client,
    ssid: &str,
    password: Option<&str>,
    hidden: bool,
) -> Result<(), zyri::Error> {
    match client.execute(
        zyri_ipc::Command::WifiConnect {
            ssid: ssid.to_owned(),
            password: password.map(str::to_owned),
            hidden,
            task_deadline_ms: 30_000,
        },
        30_000,
    )? {
        zyri_ipc::ReplyPayload::WifiConnectCompleted { .. } => Ok(()),
        _ => panic!("Wi-Fi connect returned an unexpected reply"),
    }
}
