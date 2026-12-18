// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Output},
    sync::atomic::Ordering,
    thread,
};

use rstest::rstest;
use zyri::NetworkState;
use zyri_integ_tests::support::{
    Binary, NetworkNamespace, TestDirectory, netns, run_ip, test_directory,
    wait_for_socket,
};
use zyrid::{Daemon, DaemonConfig};

struct RunningDaemon {
    stop: zyrid::StopHandle,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningDaemon {
    fn start(socket: &Path, state_directory: &Path, resolver: &Path) -> Self {
        let daemon = Daemon::bind(
            DaemonConfig {
                socket_path: socket.to_path_buf(),
                state_directory: state_directory.to_path_buf(),
                config_directory: Some(
                    state_directory.with_file_name("config"),
                ),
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
        zyri_apply(&socket, &[path(&host), path(&dns), "--timeout", "60s"]);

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

        let saved_with_secrets =
            zyri_state(&socket, &["show", "--show-secrets"]);
        assert_eq!(saved_with_secrets.interfaces.len(), 2);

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
        zyri_apply(&socket, &[path(&host), path(&dns), "--timeout", "60s"]);

        let changed = write_config(
            directory,
            "changed.yml",
            r#"version: 1
interfaces:
- name: qgsaved
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.21
      prefix-length: 24
"#,
        );
        let output = zyri_output(
            &socket,
            &["apply", path(&changed), "--timeout", "60s"],
        );
        assert!(
            output.status.success(),
            "apply diff failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Changed state"), "{stdout}");
        assert!(stdout.contains("192.0.2.21"), "{stdout}");

        let output = zyri_output(
            &socket,
            &["apply", path(&changed), "--timeout", "60s"],
        );
        assert!(
            output.status.success(),
            "idempotent apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Nothing changed"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );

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
        zyri_apply(
            &socket,
            &[path(&no_verify), "--no-verify", "--timeout", "60s"],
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
        let output = zyri_output(
            &socket,
            &["apply", path(&memory), "--memory-only", "--timeout", "60s"],
        );
        assert!(
            output.status.success(),
            "memory-only apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Changed state"), "{stdout}");
        assert!(stdout.contains("qgmemory"), "{stdout}");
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
            failed.stdout.is_empty(),
            "a failed synchronous apply must not print a task JSON reply: {}",
            String::from_utf8_lossy(&failed.stdout)
        );
        assert!(
            String::from_utf8_lossy(&failed.stderr)
                .contains("dependency_unavailable"),
            "failed apply must report its typed error: {}",
            String::from_utf8_lossy(&failed.stderr)
        );
    });
}

#[rstest]
fn quick_guide_edit_updates_only_the_selected_profile(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("quick_guide_edit_updates_only_the_selected_profile", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let _daemon =
            RunningDaemon::start(&socket, &state_directory, &resolver);

        let host = write_config(
            directory,
            "edit-host.yml",
            r#"version: 1
interfaces:
- name: qgedit0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.30
      prefix-length: 24
- name: qgkeep0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.40
      prefix-length: 24
"#,
        );
        zyri_apply(&socket, &[path(&host), "--timeout", "60s"]);

        let editor = directory.join("edit-qg0.sh");
        fs::write(
            &editor,
            "#!/bin/sh\nsleep 6\nsed -i 's/192.0.2.30/192.0.2.31/' \"$1\"\n",
        )
        .expect("write editor script");
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o755))
            .expect("make editor script executable");

        let output =
            zyri_edit_output(&socket, &["edit", "qgedit0"], Some(&editor));
        assert!(
            output.status.success(),
            "zyri edit failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Changed state"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("192.0.2.31"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );

        let saved = zyri_state(&socket, &["show", "-s"]);
        assert_eq!(
            saved
                .interfaces
                .iter()
                .find(|interface| interface.name() == "qgedit0")
                .expect("edited profile")
                .addresses()
                .into_iter()
                .map(|address| address.to_string())
                .collect::<Vec<_>>(),
            ["192.0.2.31/24"]
        );
        assert_eq!(
            saved
                .interfaces
                .iter()
                .find(|interface| interface.name() == "qgkeep0")
                .expect("unselected profile")
                .addresses()
                .into_iter()
                .map(|address| address.to_string())
                .collect::<Vec<_>>(),
            ["198.51.100.40/24"]
        );
        let unchanged = zyri_edit_output(
            &socket,
            &["edit", "qgedit0"],
            Some(Path::new("true")),
        );
        assert!(
            unchanged.status.success(),
            "no-op edit failed: {}",
            String::from_utf8_lossy(&unchanged.stderr)
        );
        assert!(
            String::from_utf8_lossy(&unchanged.stdout)
                .contains("Nothing changed"),
            "{}",
            String::from_utf8_lossy(&unchanged.stdout)
        );

        let missing = zyri_edit_output(
            &socket,
            &["edit", "no-such-profile"],
            Some(Path::new("true")),
        );
        assert!(!missing.status.success());
        assert!(
            String::from_utf8_lossy(&missing.stderr)
                .contains("No interface or profile 'no-such-profile'"),
            "{}",
            String::from_utf8_lossy(&missing.stderr)
        );
    });
}

#[rstest]
fn quick_guide_edit_uses_running_state_for_unsaved_interface(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "quick_guide_edit_uses_running_state_for_unsaved_interface",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let _daemon =
                RunningDaemon::start(&socket, &state_directory, &resolver);

            let host = write_config(
                directory,
                "edit-running-host.yml",
                r#"version: 1
interfaces:
- name: qgrunkeep0
  type: dummy
  state: up
"#,
            );
            zyri_apply(&socket, &[path(&host), "--timeout", "60s"]);

            let transient = write_config(
                directory,
                "edit-running-transient.yml",
                r#"version: 1
interfaces:
- name: qgrunedit0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.60
      prefix-length: 24
  ipv6:
    enabled: false
"#,
            );
            let output = zyri_output(
                &socket,
                &[
                    "apply",
                    path(&transient),
                    "--memory-only",
                    "--timeout",
                    "60s",
                ],
            );
            assert!(
                output.status.success(),
                "memory-only apply failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let saved = zyri_state(&socket, &["show", "-s"]);
            assert!(
                !saved
                    .interfaces
                    .iter()
                    .any(|interface| interface.name() == "qgrunedit0"),
                "memory-only interface must not be in saved configuration"
            );

            let editor = directory.join("edit-qgrun0.sh");
            fs::write(
                &editor,
                "#!/bin/sh\nsed -i 's/192.0.2.60/192.0.2.61/' \"$1\"\n",
            )
            .expect("write editor script");
            fs::set_permissions(&editor, fs::Permissions::from_mode(0o755))
                .expect("make editor script executable");

            let output = zyri_edit_output(
                &socket,
                &["edit", "qgrunedit0"],
                Some(&editor),
            );
            assert!(
                output.status.success(),
                "zyri edit failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("Changed state"), "{stdout}");
            assert!(stdout.contains("192.0.2.61"), "{stdout}");

            let saved = zyri_state(&socket, &["show", "-s"]);
            assert_eq!(
                saved
                    .interfaces
                    .iter()
                    .find(|interface| interface.name() == "qgrunedit0")
                    .expect("edited interface was saved")
                    .addresses()
                    .into_iter()
                    .map(|address| address.to_string())
                    .collect::<Vec<_>>(),
                ["192.0.2.61/24"]
            );
            assert!(
                saved
                    .interfaces
                    .iter()
                    .any(|interface| interface.name() == "qgrunkeep0"),
                "unrelated saved interface must be preserved"
            );
            let running = zyri_state(&socket, &["show", "qgrunedit0"]);
            assert_eq!(
                running
                    .interfaces
                    .iter()
                    .find(|interface| interface.name() == "qgrunedit0")
                    .expect("edited interface is running")
                    .addresses()
                    .into_iter()
                    .map(|address| address.to_string())
                    .collect::<Vec<_>>(),
                ["192.0.2.61/24"]
            );

            let unchanged = zyri_edit_output(
                &socket,
                &["edit", "qgrunedit0"],
                Some(Path::new("true")),
            );
            assert!(
                unchanged.status.success(),
                "no-op edit failed: {}",
                String::from_utf8_lossy(&unchanged.stderr)
            );
            assert!(
                String::from_utf8_lossy(&unchanged.stdout)
                    .contains("Nothing changed"),
                "{}",
                String::from_utf8_lossy(&unchanged.stdout)
            );
        },
    );
}

#[rstest]
fn quick_guide_up_activates_a_saved_manual_profile(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("quick_guide_up_activates_a_saved_manual_profile", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let _daemon =
            RunningDaemon::start(&socket, &state_directory, &resolver);

        let config = write_config(
            directory,
            "up.yml",
            r#"version: 1
interfaces:
- name: qgup0
  profile-name: qgup-office
  type: dummy
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.91
      prefix-length: 24
  ipv6:
    enabled: false
"#,
        );
        zyri_apply(&socket, &[path(&config), "--timeout", "60s"]);

        run_ip(&["link", "set", "qgup0", "down"]);
        run_ip(&["address", "flush", "dev", "qgup0"]);
        let output =
            zyri_output(&socket, &["up", "qgup-office", "--timeout", "60s"]);
        assert!(
            output.status.success(),
            "zyri up failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("Interface qgup-office is up"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );

        let state = zyri_state(&socket, &["show", "qgup0"]);
        let link = state
            .interfaces
            .iter()
            .find(|interface| interface.name() == "qgup0")
            .expect("activated dummy");
        let addresses = link
            .addresses()
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>();
        assert!(
            addresses.iter().any(|address| address == "192.0.2.91/24"),
            "{addresses:?}"
        );
    });
}

#[rstest]
fn quick_guide_down_deactivates_a_saved_profile(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("quick_guide_down_deactivates_a_saved_profile", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let _daemon =
            RunningDaemon::start(&socket, &state_directory, &resolver);

        let config = write_config(
            directory,
            "down.yml",
            r#"version: 1
interfaces:
- name: qgdn0
  profile-name: qgdn-office
  type: dummy
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.92
      prefix-length: 24
  ipv6:
    enabled: false
"#,
        );
        zyri_apply(&socket, &[path(&config), "--timeout", "60s"]);

        let output =
            zyri_output(&socket, &["down", "qgdn-office", "--timeout", "60s"]);
        assert!(
            output.status.success(),
            "zyri down failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("Interface qgdn-office is down"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );

        let running = zyri_state(&socket, &["show", "--all"]);
        assert!(
            running
                .interfaces
                .iter()
                .all(|interface| interface.name() != "qgdn0"),
            "down did not remove the virtual profile from running state"
        );
        let saved = zyri_state(&socket, &["show", "-s"]);
        assert!(
            saved
                .interfaces
                .iter()
                .any(|interface| interface.name() == "qgdn0"),
            "down changed the durable configuration"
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

fn zyri_edit_output(
    socket: &Path,
    arguments: &[&str],
    editor: Option<&Path>,
) -> Output {
    let mut command = ProcessCommand::new(Binary::Zyri.path());
    command
        .arg("--socket")
        .arg(socket)
        .args(arguments)
        .env_remove("VISUAL");
    match editor {
        Some(editor) => command.env("EDITOR", editor),
        None => command.env_remove("EDITOR"),
    };
    command.output().expect("run zyri edit")
}

fn zyri_state(socket: &Path, arguments: &[&str]) -> NetworkState {
    let output = zyri_output(socket, arguments);
    assert!(
        output.status.success(),
        "zyri {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    NetworkState::from_yaml(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "parse zyri {arguments:?} output: {error}\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn zyri_apply(socket: &Path, arguments: &[&str]) {
    let mut command = vec!["apply"];
    command.extend_from_slice(arguments);
    let output = zyri_output(socket, &command);
    assert!(
        output.status.success(),
        "zyri {command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
