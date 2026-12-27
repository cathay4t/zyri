// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{Interface, InterfaceState, NetworkState};
use zyri_integ_tests::support::{
    ChildGuard, NamespaceGuard, NetworkNamespace, TestDirectory, apply_yaml,
    command_output, netns, test_directory,
};
use zyri_ipc::{Client, Command as IpcCommand, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

const CLIENT_LINK: &str = "ipc0";
const SERVER_LINK: &str = "ips0";
const SERVER_NAMESPACE: &str = "zyri-ipsec-srv";
const PROFILE: &str = "ipsec-cli-conn";
const PSK: &str =
    "JjyNzrnHTnMqzloKaMuq2uCfJvSSUqTYdAXqD2U2OCFyVIJUUEHmXihBbPrUcmik";
const CLEANUP_YAML: &str = r#"
version: 1
interfaces:
- name: ipsec-cli-conn
  type: ipsec
  state: absent
"#;

fn config_yaml() -> String {
    format!(
        r#"
version: 1
interfaces:
- name: {PROFILE}
  type: ipsec
  state: up
  ipsec:
    psk: {PSK}
    local: 192.0.2.2
    local-id: client.example.org
    remote: 192.0.2.1
    remote-id: server.example.org
    local-ts:
    - 10.10.0.2/32
    remote-ts:
    - 10.10.0.1/32
"#
    )
}

#[rstest]
fn ipsec_psk_tunnel_apply_status_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("ipsec_psk_tunnel_apply_status_and_remove", || {
        let root = test_directory.path();
        let _server_namespace = NamespaceGuard::create(SERVER_NAMESPACE);
        setup_networks();
        let server_swanctl = write_server_config(root);
        let server_vici = root.join("server/run/charon.vici");
        let _server_charon = start_server_charon(root, &server_vici);
        wait_for_path(&server_vici, Duration::from_secs(5));
        load_server_connection(&server_swanctl, &server_vici);

        let socket = root.join("control.sock");
        let state_directory = root.join("state");
        let daemon = start_daemon(&socket, &state_directory);
        wait_for_path(&socket, Duration::from_secs(5));
        let mut client = Client::connect(&socket).expect("connect");

        apply_yaml(&mut client, &config_yaml())
            .expect("apply IPsec PSK tunnel");
        wait_for_tunnel();

        let shown = match client
            .execute(
                IpcCommand::ShowConfig {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("show config")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(!shown.contains(PSK), "saved config leaked PSK: {shown}");
        assert!(shown.contains(zyri::HIDE_SECRET_STR), "{shown}");

        let shown_secrets = match client
            .execute(
                IpcCommand::ShowConfig {
                    include_secrets: true,
                },
                30_000,
            )
            .expect("show config secrets")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => yaml,
            _ => panic!("unexpected show config reply"),
        };
        assert!(shown_secrets.contains(PSK), "{shown_secrets}");

        let running = match client
            .execute(IpcCommand::ShowRunning, 30_000)
            .expect("show running")
        {
            ReplyPayload::RunningState { state_yaml, .. } => state_yaml,
            reply => panic!("unexpected running reply: {reply:?}"),
        };
        assert!(
            !running.contains(PSK),
            "running state leaked PSK: {running}"
        );
        let running_state = NetworkState::from_yaml(running.as_bytes())
            .expect("parse running state");
        let Interface::Ipsec(ipsec) = running_state
            .interfaces
            .iter()
            .find(|interface| interface.name() == PROFILE)
            .expect("running IPsec profile")
        else {
            panic!("running profile is not IPsec: {running}");
        };
        assert_eq!(ipsec.base.state, InterfaceState::Up, "{running}");
        assert!(ipsec.ipsec.is_some(), "{running}");

        let status = match client
            .execute(
                IpcCommand::Status {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("status")
        {
            ReplyPayload::Status { status } => status,
            _ => panic!("unexpected status reply"),
        };
        let encoded = serde_json::to_string(&status).expect("encode status");
        assert!(!encoded.contains(PSK), "status leaked IPsec PSK");
        let link = status
            .ipsec
            .links
            .iter()
            .find(|link| link.profile == PROFILE)
            .expect("IPsec status");
        assert_eq!(link.state, "connected", "{:?}", status.ipsec);
        let observed = status.observed.expect("observed state");
        assert!(
            observed.interfaces.iter().any(|interface| matches!(
                interface,
                Interface::Ipsec(_)
            ) && interface.name()
                == PROFILE),
            "status observation has no IPsec interface"
        );

        let xfrm_state = command_output("ip", &["xfrm", "state"]);
        assert!(
            xfrm_state.contains("192.0.2.2")
                && xfrm_state.contains("192.0.2.1"),
            "missing XFRM state: {xfrm_state}"
        );
        let xfrm_policy = command_output("ip", &["xfrm", "policy"]);
        assert!(
            xfrm_policy.contains("10.10.0.2/32")
                && xfrm_policy.contains("10.10.0.1/32"),
            "missing XFRM policy: {xfrm_policy}"
        );

        // A partial update using the redacted marker must keep the PSK and
        // report no revision change.
        let revision_before = status.configuration_revision;
        apply_yaml(
            &mut client,
            &format!(
                r#"
version: 1
interfaces:
- name: {PROFILE}
  type: ipsec
  state: up
  ipsec:
    psk: "{marker}"
"#,
                marker = zyri::HIDE_SECRET_STR
            ),
        )
        .expect("reapply redacted PSK");
        let config_after = match client
            .execute(
                IpcCommand::ShowConfig {
                    include_secrets: true,
                },
                30_000,
            )
            .expect("show config")
        {
            ReplyPayload::DesiredConfiguration {
                revision,
                configuration_yaml,
            } => (revision, configuration_yaml),
            _ => panic!("unexpected show config reply"),
        };
        assert_eq!(config_after.0, revision_before);
        assert!(
            config_after.1.unwrap_or_default().contains(PSK),
            "redacted reapply changed the PSK"
        );

        apply_yaml(&mut client, CLEANUP_YAML).expect("remove IPsec profile");
        wait_for_xfrm_removed();
        let running = match client
            .execute(IpcCommand::ShowRunning, 30_000)
            .expect("show running after removal")
        {
            ReplyPayload::RunningState { state_yaml, .. } => state_yaml,
            _ => panic!("unexpected running reply"),
        };
        let running_state = NetworkState::from_yaml(running.as_bytes())
            .expect("parse running state");
        assert!(
            !running_state
                .interfaces
                .iter()
                .any(|interface| matches!(interface, Interface::Ipsec(_))),
            "removed IPsec profile remains in running state"
        );

        drop(client);
        daemon.stop();
    });
}

#[rstest]
fn ipsec_named_interface_creates_xfrm_link_and_removes_it(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "ipsec_named_interface_creates_xfrm_link_and_removes_it",
        || {
            let root = test_directory.path();
            let _server_namespace = NamespaceGuard::create(SERVER_NAMESPACE);
            setup_networks_xfrm();
            let server_swanctl = write_server_config(root);
            let server_vici = root.join("server/run/charon.vici");
            let _server_charon = start_server_charon(root, &server_vici);
            wait_for_path(&server_vici, Duration::from_secs(5));
            load_server_connection(&server_swanctl, &server_vici);

            let socket = root.join("control.sock");
            let state_directory = root.join("state");
            let daemon = start_daemon(&socket, &state_directory);
            wait_for_path(&socket, Duration::from_secs(5));
            let mut client = Client::connect(&socket).expect("connect");

            let yaml = format!(
                r#"
version: 1
interfaces:
- name: {PROFILE}
  type: ipsec
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 10.10.0.2
      prefix-length: 32
  ipsec:
    psk: {PSK}
    local: 192.0.2.2
    local-id: client.example.org
    remote: 192.0.2.1
    remote-id: server.example.org
    local-ts:
    - 10.10.0.2/32
    remote-ts:
    - 10.10.0.1/32
    ipsec-interface: ipsec43
"#
            );
            apply_yaml(&mut client, &yaml).expect("apply IPsec XFRM tunnel");
            assert!(link_exists("ipsec43"), "missing ipsec43 XFRM link");
            let link_info =
                command_output("ip", &["-d", "link", "show", "dev", "ipsec43"]);
            assert!(
                link_info.contains("xfrm") && link_info.contains("if_id"),
                "unexpected ipsec43 link: {link_info}"
            );
            let addresses =
                command_output("ip", &["-4", "addr", "show", "dev", "ipsec43"]);
            assert!(
                addresses.contains("10.10.0.2/32"),
                "missing XFRM interface address: {addresses}"
            );
            run_ip(&["route", "add", "10.10.0.1/32", "dev", "ipsec43"]);
            wait_for_ping("10.10.0.1");
            let state = command_output("ip", &["-d", "xfrm", "state"]);
            assert!(
                state.contains("if_id"),
                "XFRM state is not attached to ipsec43: {state}"
            );

            apply_yaml(&mut client, CLEANUP_YAML)
                .expect("remove IPsec XFRM profile");
            let deadline = Instant::now() + Duration::from_secs(5);
            while link_exists("ipsec43") {
                assert!(
                    Instant::now() < deadline,
                    "ipsec43 survived IPsec removal"
                );
                thread::sleep(Duration::from_millis(50));
            }

            drop(client);
            daemon.stop();
        },
    );
}

fn setup_networks_xfrm() {
    run_ip(&[
        "link",
        "add",
        CLIENT_LINK,
        "type",
        "veth",
        "peer",
        "name",
        SERVER_LINK,
        "netns",
        SERVER_NAMESPACE,
    ]);
    run_ip(&["link", "set", CLIENT_LINK, "up"]);
    run_ip(&["address", "add", "192.0.2.2/24", "dev", CLIENT_LINK]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", "lo", "up"]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", SERVER_LINK, "up"]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "address",
        "add",
        "192.0.2.1/24",
        "dev",
        SERVER_LINK,
    ]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "address",
        "add",
        "10.10.0.1/32",
        "dev",
        "lo",
    ]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "route",
        "add",
        "10.10.0.2/32",
        "via",
        "192.0.2.2",
        "dev",
        SERVER_LINK,
    ]);
}

fn wait_for_ping(address: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let output = Command::new("ping")
            .args(["-c", "1", "-W", "1", address])
            .output()
            .expect("run ping");
        if output.status.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "IPsec tunnel did not carry traffic to {address}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn link_exists(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ip link show")
        .success()
}

fn setup_networks() {
    run_ip(&[
        "link",
        "add",
        CLIENT_LINK,
        "type",
        "veth",
        "peer",
        "name",
        SERVER_LINK,
        "netns",
        SERVER_NAMESPACE,
    ]);
    run_ip(&["link", "set", CLIENT_LINK, "up"]);
    run_ip(&["address", "add", "192.0.2.2/24", "dev", CLIENT_LINK]);
    run_ip(&["address", "add", "10.10.0.2/32", "dev", "lo"]);
    run_ip(&[
        "route",
        "add",
        "10.10.0.1/32",
        "via",
        "192.0.2.1",
        "dev",
        CLIENT_LINK,
    ]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", "lo", "up"]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", SERVER_LINK, "up"]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "address",
        "add",
        "192.0.2.1/24",
        "dev",
        SERVER_LINK,
    ]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "address",
        "add",
        "10.10.0.1/32",
        "dev",
        "lo",
    ]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "route",
        "add",
        "10.10.0.2/32",
        "via",
        "192.0.2.2",
        "dev",
        SERVER_LINK,
    ]);
}

fn write_server_config(root: &Path) -> PathBuf {
    let directory = root.join("server");
    let _ = fs::remove_dir_all(&directory);
    for name in [
        "x509", "x509ca", "x509ocsp", "x509aa", "x509ac", "x509crl", "pubkey",
        "private", "rsa", "ecdsa", "pkcs8", "pkcs12", "run",
    ] {
        fs::create_dir_all(directory.join(name))
            .expect("server credential dir");
    }
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("server dir mode");
    let strongswan = directory.join("strongswan.conf");
    fs::write(
        &strongswan,
        format!(
            "include /etc/strongswan.conf\ncharon {{\n  filelog {{\n    zyri \
             {{\n      path = {}\n      default = 1\n      append = yes\n      \
             flush_line = yes\n    }}\n  }}\n  plugins {{\n    vici {{\n      \
             socket = unix://{}\n    }}\n  }}\n}}\n",
            directory.join("charon.log").display(),
            directory.join("run/charon.vici").display(),
        ),
    )
    .expect("write server strongswan.conf");
    let swanctl = directory.join("swanctl.conf");
    fs::write(
        &swanctl,
        format!(
            r#"connections {{
  srv {{
    version = 2
    local_addrs = 192.0.2.1
    remote_addrs = 192.0.2.2
    local {{
      auth = psk
      id = server.example.org
    }}
    remote {{
      auth = psk
      id = client.example.org
    }}
    children {{
      srv {{
        local_ts = 10.10.0.1/32
        remote_ts = 10.10.0.2/32
      }}
    }}
  }}
}}
secrets {{
  ike-srv {{
    id-1 = server.example.org
    id-2 = client.example.org
    secret = "{PSK}"
  }}
}}
"#
        ),
    )
    .expect("write server swanctl.conf");
    fs::set_permissions(&swanctl, fs::Permissions::from_mode(0o600))
        .expect("server swanctl mode");
    swanctl
}

fn start_server_charon(root: &Path, _vici: &Path) -> ChildGuard {
    let directory = root.join("server");
    let charon = find_charon_binary().expect("strongSwan charon binary");
    let script = format!(
        "mount --make-rprivate / && mount -t tmpfs tmpfs /run && exec env \
         STRONGSWAN_CONF='{}' SWANCTL_DIR='{}' '{}'",
        directory.join("strongswan.conf").display(),
        directory.display(),
        charon.display(),
    );
    ChildGuard::new(
        Command::new("ip")
            .args([
                "netns",
                "exec",
                SERVER_NAMESPACE,
                "unshare",
                "--mount",
                "sh",
                "-c",
                &script,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start peer charon"),
    )
}

fn load_server_connection(swanctl: &Path, vici: &Path) {
    let output = Command::new("swanctl")
        .args([
            "--load-all",
            "--file",
            swanctl.to_string_lossy().as_ref(),
            "--uri",
            &format!("unix://{}", vici.display()),
        ])
        .output()
        .expect("run swanctl load server");
    assert!(
        output.status.success(),
        "server swanctl load failed: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn find_charon_binary() -> Option<PathBuf> {
    for candidate in [
        "/usr/lib/strongswan/charon",
        "/usr/libexec/ipsec/charon",
        "/usr/lib/ipsec/charon",
        "/usr/sbin/charon",
        "/usr/bin/charon",
    ] {
        let path = Path::new(candidate);
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    None
}

fn wait_for_tunnel() {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let output = Command::new("ping")
            .args(["-c", "1", "-W", "1", "-I", "10.10.0.2", "10.10.0.1"])
            .output()
            .expect("run ping");
        if output.status.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "IPsec tunnel did not carry traffic: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_xfrm_removed() {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let state = command_output("ip", &["xfrm", "state"]);
        let policy = command_output("ip", &["xfrm", "policy"]);
        if !state.contains("192.0.2.1") && !policy.contains("10.10.0.1/32") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "XFRM state or policy survived IPsec removal:\n{state}\n{policy}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn run_ip(arguments: &[&str]) {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run ip {arguments:?}: {error}"));
    assert!(
        output.status.success(),
        "ip {arguments:?} failed with {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn wait_for_path(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

struct DaemonProcess {
    stop: Option<zyrid::StopHandle>,
    thread: Option<thread::JoinHandle<()>>,
}

impl DaemonProcess {
    fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Release);
        }
        if let Some(thread) = self.thread.take() {
            thread.join().expect("daemon lifecycle");
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Release);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_daemon(socket: &Path, state_directory: &Path) -> DaemonProcess {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
            config_directory: Some(state_directory.with_file_name("config")),
            resolver_path: socket.with_file_name("resolv.conf"),
            restore_policy: RestorePolicy::Degraded,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )
    .expect("bind daemon");
    let stop = daemon.stop_handle();
    let thread = thread::spawn(move || daemon.run().expect("daemon"));
    DaemonProcess {
        stop: Some(stop),
        thread: Some(thread),
    }
}
