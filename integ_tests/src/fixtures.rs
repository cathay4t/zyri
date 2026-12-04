// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use libc::geteuid;
use rstest::fixture;

static DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory removed when the test fixture is dropped.
pub struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    #[must_use]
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

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.path.join(path)
    }

    #[must_use]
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
    #[must_use]
    pub fn new() -> Self {
        Self {
            child: env::var_os("ZYRI_INTEG_NETNS_CHILD").is_some(),
        }
    }

    #[must_use]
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
    #[must_use]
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
    #[must_use]
    pub fn new(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[must_use]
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
    #[must_use]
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
    #[must_use]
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
    #[must_use]
    pub fn create(name: &str) -> Self {
        let _ = Command::new("ip").args(["link", "del", name]).output();
        run_ip(&["link", "add", name, "type", "dummy"]);
        Self {
            name: name.to_owned(),
        }
    }

    #[must_use]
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
    #[must_use]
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

#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { geteuid() }
}

pub fn run_ip(arguments: &[&str]) {
    let status = Command::new("ip")
        .args(arguments)
        .status()
        .unwrap_or_else(|error| panic!("run ip {arguments:?}: {error}"));
    assert!(status.success(), "ip {arguments:?} failed with {status}");
}

#[must_use]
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

#[must_use]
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
