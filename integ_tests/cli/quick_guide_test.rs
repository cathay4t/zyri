// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Output},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use rstest::rstest;
use zyri_integ_tests::support::{
    Binary, NetworkNamespace, TestDirectory, netns, test_directory,
    wait_for_socket,
};
use zyri_ipc::{JobState, ReplyPayload};
use zyri_schema::NetworkState;
use zyrid::{Daemon, DaemonConfig};

struct RunningDaemon {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningDaemon {
    fn start(socket: &Path, state_directory: &Path, resolver: &Path) -> Self {
        let daemon = Daemon::bind(
            DaemonConfig {
                socket_path: socket.to_path_buf(),
                state_directory: state_directory.to_path_buf(),
                resolver_path: resolver.to_path_buf(),
                restore_policy: zyri_ipc::RestorePolicy::Degraded,
                ..DaemonConfig::default()
            },
            zyrid::enabled_features(),
        )
        .expect("bind daemon");
        let stop = daemon.stop_handle();
        let thread = thread::spawn(move || daemon.run().expect("run daemon"));
        wait_for_socket(socket);
        Self {
            stop,
            thread: Some(thread),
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

#[rstest]
fn quick_guide_show_modes_and_filters(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("quick_guide_show_modes_and_filters", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let _daemon =
            RunningDaemon::start(&socket, &state_directory, &resolver);

        let host = write_config(
            directory,
            "host.yml",
            r#"version: 1
interfaces:
- name: qg0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
- name: route
  type: dummy
  state: up
"#,
        );
        let dns = write_config(
            directory,
            "dns.yml",
            r#"version: 1
dns-resolver:
  config:
    server:
    - 192.0.2.53
"#,
        );
        let job =
            zyri_apply(&socket, &[path(&host), path(&dns), "--timeout", "60s"]);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

        let all = zyri_state(&socket, &["show", "--all"]);
        assert!(all.routes.running.is_some());
        assert!(
            all.interfaces
                .iter()
                .any(|interface| interface.name() == "qg0")
        );
        assert_eq!(
            all.interfaces
                .iter()
                .find(|interface| interface.name() == "qg0")
                .expect("qg0")
                .mac_address()
                .map(str::len),
            Some(17)
        );

        let brief = zyri_state(&socket, &["show"]);
        assert!(brief.routes.running.is_none(), "default show is brief");
        assert!(
            brief
                .interfaces
                .iter()
                .any(|interface| interface.name() == "qg0")
        );
        assert!(
            brief
                .interfaces
                .iter()
                .any(|interface| interface.name() == "route")
        );
        assert!(
            brief
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.config.as_ref())
                .is_some(),
            "saved DNS configuration is part of the overview"
        );

        let one = zyri_state(&socket, &["show", "qg0"]);
        assert_eq!(
            one.interfaces
                .iter()
                .map(|interface| interface.name())
                .collect::<Vec<_>>(),
            ["qg0"]
        );
        assert!(one.dns_resolver.is_none());
        assert!(
            one.routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .all(|route| route.next_hop_interface.as_deref() == Some("qg0"))
        );

        let route_section = zyri_state(&socket, &["show", "route"]);
        assert!(route_section.interfaces.is_empty());
        assert!(route_section.routes.running.is_some());
        assert!(route_section.dns_resolver.is_none());

        let dns_section = zyri_state(&socket, &["show", "dns"]);
        assert!(dns_section.interfaces.is_empty());
        assert!(
            dns_section
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.running.as_ref())
                .is_some()
        );

        let forced_iface = zyri_state(&socket, &["show", "--iface", "route"]);
        assert_eq!(
            forced_iface
                .interfaces
                .iter()
                .map(|interface| interface.name())
                .collect::<Vec<_>>(),
            ["route"]
        );

        let saved = zyri_state(&socket, &["show", "-s"]);
        assert_eq!(saved.interfaces.len(), 2);
        assert!(saved.routes.running.is_none());
        assert!(
            saved
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.config.as_ref())
                .is_some()
        );

        let saved_iface = zyri_state(&socket, &["show", "qg0", "-s"]);
        assert_eq!(
            saved_iface
                .interfaces
                .iter()
                .map(|interface| interface.name())
                .collect::<Vec<_>>(),
            ["qg0"]
        );

        let saved_dns = zyri_state(&socket, &["show", "dns", "-s"]);
        assert!(saved_dns.interfaces.is_empty());
        assert!(
            saved_dns
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.config.as_ref())
                .is_some()
        );
    });
}

#[rstest]
fn quick_guide_apply_multiple_files_and_memory_only(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("quick_guide_apply_multiple_files_and_memory_only", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let daemon = RunningDaemon::start(&socket, &state_directory, &resolver);

        let host = write_config(
            directory,
            "host.yml",
            r#"version: 1
interfaces:
- name: qgsaved
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.20
      prefix-length: 24
"#,
        );
        let dns = write_config(
            directory,
            "dns.yml",
            r#"version: 1
dns-resolver:
  config:
    server:
    - 192.0.2.53
"#,
        );
        let job =
            zyri_apply(&socket, &[path(&host), path(&dns), "--timeout", "60s"]);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        let saved = zyri_state(&socket, &["show", "-s"]);
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgsaved")
        );
        assert!(
            saved
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.config.as_ref())
                .is_some()
        );

        let no_verify = write_config(
            directory,
            "no-verify.yml",
            r#"version: 1
interfaces:
- name: qgnoverify
  type: dummy
  state: up
"#,
        );
        let job = zyri_apply(
            &socket,
            &[path(&no_verify), "--no-verify", "--timeout", "60s"],
        );
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        let saved = zyri_state(&socket, &["show", "-s"]);
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgnoverify")
        );
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgsaved"),
            "a partial apply must preserve unrelated saved profiles"
        );
        assert!(
            saved
                .dns_resolver
                .as_ref()
                .and_then(|dns| dns.config.as_ref())
                .is_some(),
            "a partial apply must preserve unrelated DNS configuration"
        );

        let memory = write_config(
            directory,
            "memory.yml",
            r#"version: 1
interfaces:
- name: qgmemory
  type: dummy
  state: up
"#,
        );
        let job = zyri_apply(
            &socket,
            &[path(&memory), "--memory-only", "--timeout", "60s"],
        );
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
        let running = zyri_state(&socket, &["show", "--all"]);
        assert!(
            running
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgmemory")
        );
        let saved = zyri_state(&socket, &["show", "-s"]);
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgnoverify")
        );
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgsaved")
        );
        assert!(
            !saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgmemory"),
            "memory-only apply must not update durable state"
        );

        drop(daemon);
        let _daemon =
            RunningDaemon::start(&socket, &state_directory, &resolver);
        let saved = zyri_state(&socket, &["show", "-s"]);
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgnoverify"),
            "durable state survives a daemon restart"
        );
        assert!(
            saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgsaved"),
            "partial applies are merged into durable state"
        );
        assert!(
            !saved
                .interfaces
                .iter()
                .any(|iface| iface.name() == "qgmemory"),
            "memory-only state is lost after a daemon restart"
        );

        let invalid_timeout =
            zyri_output(&socket, &["apply", path(&host), "--timeout", "0s"]);
        assert!(!invalid_timeout.status.success());

        let missing = write_config(
            directory,
            "missing.yml",
            r#"version: 1
interfaces:
- name: qgmissing
  type: ethernet
  state: up
"#,
        );
        let failed = zyri_output(
            &socket,
            &["apply", path(&missing), "--timeout", "60s"],
        );
        assert!(
            !failed.status.success(),
            "a failed apply must exit with a non-zero status"
        );
        assert!(
            String::from_utf8_lossy(&failed.stderr)
                .contains("dependency_unavailable"),
            "failed apply must report its typed error: {}",
            String::from_utf8_lossy(&failed.stderr)
        );
    });
}

fn path(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn write_config(directory: &Path, name: &str, content: &str) -> PathBuf {
    let path = directory.join(name);
    fs::write(&path, content).expect("write configuration");
    path
}

fn zyri_output(socket: &Path, arguments: &[&str]) -> Output {
    ProcessCommand::new(Binary::Zyri.path())
        .arg("--socket")
        .arg(socket)
        .args(arguments)
        .output()
        .expect("run zyri")
}

fn zyri_state(socket: &Path, arguments: &[&str]) -> NetworkState {
    let output = zyri_output(socket, arguments);
    assert!(
        output.status.success(),
        "zyri {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    zyri_schema::from_yaml(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "parse zyri {arguments:?} output: {error}\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn zyri_apply(socket: &Path, arguments: &[&str]) -> zyri_ipc::JobDetails {
    let mut command = vec!["apply"];
    command.extend_from_slice(arguments);
    let output = zyri_output(socket, &command);
    assert!(
        output.status.success(),
        "zyri {command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match serde_json::from_slice::<ReplyPayload>(&output.stdout) {
        Ok(ReplyPayload::Job { job }) => job,
        Ok(other) => panic!("unexpected apply reply: {other:?}"),
        Err(error) => panic!(
            "parse apply reply: {error}\n{}",
            String::from_utf8_lossy(&output.stdout)
        ),
    }
}
