// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{Interface, IpTunnelMode, NetworkState};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_yaml, netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

#[rstest]
fn ip_tunnel_ipip_apply_observes_updates_and_removes(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("ip_tunnel_ipip_apply_observes_updates_and_removes", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mtbase0
  type: dummy
  state: up
"#,
        )
        .expect("create base interface");

        let initial = r#"version: 1
interfaces:
- name: mtipip0
  type: ip-tunnel
  state: up
  mtu: 1480
  ip-tunnel:
    mode: ipip
    base-iface: mtbase0
    local: 192.0.2.1
    remote: 192.0.2.2
    ttl: 42
    tos: 22
    pmtu-disc: true
    fwmark: 7
"#;
        apply_yaml(&mut client, initial).expect("create IPIP tunnel");
        assert!(ip_show("mtipip0"), "IPIP tunnel was not created");
        let details = ip_json("mtipip0")["linkinfo"]["info_data"].clone();
        assert_eq!(ip_json("mtipip0")["linkinfo"]["info_kind"], "ipip");
        assert_eq!(details["local"], "192.0.2.1");
        assert_eq!(details["remote"], "192.0.2.2");
        assert_eq!(details["ttl"], 42);
        assert_eq!(details["pmtudisc"], true);
        let state = running_state(&mut client);
        let Interface::IpTunnel(tunnel) =
            state.interface_by_name("mtipip0").expect("mtipip0")
        else {
            panic!("mtipip0 is not observed as IP tunnel");
        };
        let config = tunnel.ip_tunnel.as_ref().expect("observed IPIP config");
        assert_eq!(config.mode, Some(IpTunnelMode::Ipip));
        assert_eq!(config.base_iface.as_deref(), Some("mtbase0"));
        assert_eq!(
            config.local,
            Some("192.0.2.1".parse().expect("local address"))
        );
        assert_eq!(
            config.remote,
            Some("192.0.2.2".parse().expect("remote address"))
        );
        assert_eq!(config.ttl, Some(42));
        assert_eq!(config.tos, Some(22));
        assert_eq!(config.pmtu_disc, Some(true));
        assert_eq!(config.fwmark, Some(7));
        assert_eq!(revision(&mut client), 2);

        apply_yaml(&mut client, initial).expect("reapply IPIP tunnel");
        assert_eq!(revision(&mut client), 2);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mtipip0
  type: ip-tunnel
  state: up
  mtu: 1480
  ip-tunnel:
    mode: ipip
    base-iface: mtbase0
    local: 192.0.2.1
    remote: 192.0.2.3
    ttl: 0
    tos: 33
    pmtu-disc: false
    fwmark: 8
"#,
        )
        .expect("update IPIP tunnel");
        let details = ip_json("mtipip0")["linkinfo"]["info_data"].clone();
        assert_eq!(details["local"], "192.0.2.1");
        assert_eq!(details["remote"], "192.0.2.3");
        assert_eq!(details["pmtudisc"], false);
        let state = running_state(&mut client);
        let Interface::IpTunnel(tunnel) =
            state.interface_by_name("mtipip0").expect("mtipip0")
        else {
            panic!("mtipip0 is not observed as IP tunnel");
        };
        let config = tunnel.ip_tunnel.as_ref().expect("updated IPIP config");
        assert_eq!(
            config.remote,
            Some("192.0.2.3".parse().expect("remote address"))
        );
        assert_eq!(config.ttl, Some(0));
        assert_eq!(config.tos, Some(33));
        assert_eq!(config.pmtu_disc, Some(false));
        assert_eq!(config.fwmark, Some(8));
        assert_eq!(revision(&mut client), 3);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: mtipip0
  type: ip-tunnel
  state: absent
"#,
        )
        .expect("remove IPIP tunnel");
        assert!(!ip_show("mtipip0"), "IPIP tunnel survived removal");
        assert!(ip_show("mtbase0"), "base interface must remain");

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn ip_tunnel_ipv6_and_sit_modes_apply_observe_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "ip_tunnel_ipv6_and_sit_modes_apply_observe_and_remove",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let desired = r#"version: 1
interfaces:
- name: mtsit0
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: sit
    local: 192.0.2.11
    remote: 192.0.2.12
    ttl: 32
    tos: 12
    pmtu-disc: true
- name: mtip6ip6
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: ip6ip6
    local: 2001:db8:e::1
    remote: 2001:db8:e::2
    ttl: 42
    tos: 22
    flow-label: 4224
    ip6tun-flags:
    - ign-encap-limit
    - mip6-dev
    encap-limit: 4
    fwmark: 9
- name: mtipip6
  type: ip-tunnel
  state: up
  ip-tunnel:
    mode: ipip6
    local: 2001:db8:f::1
    remote: 2001:db8:f::2
    ttl: 43
    flow-label: 4225
    encap-limit: 5
"#;
            apply_yaml(&mut client, desired).expect("create IP tunnels");
            for name in ["mtsit0", "mtip6ip6", "mtipip6"] {
                assert!(ip_show(name), "missing tunnel {name}");
            }

            let sit = ip_json("mtsit0");
            assert_eq!(sit["linkinfo"]["info_kind"], "sit");
            let sit = sit["linkinfo"]["info_data"].clone();
            assert_eq!(sit["local"], "192.0.2.11");
            assert_eq!(sit["remote"], "192.0.2.12");
            assert_eq!(sit["ttl"], 32);
            assert_eq!(sit["pmtudisc"], true);

            let ip6ip6 = ip_json("mtip6ip6");
            assert_eq!(ip6ip6["linkinfo"]["info_kind"], "ip6tnl");
            let ip6ip6_data = ip6ip6["linkinfo"]["info_data"].clone();
            assert_eq!(ip6ip6_data["proto"], "ip6ip6");
            assert_eq!(ip6ip6_data["local"], "2001:db8:e::1");
            assert_eq!(ip6ip6_data["remote"], "2001:db8:e::2");
            assert_eq!(ip6ip6_data["ttl"], 42);
            assert_eq!(ip6ip6_data["tclass"], "0x16");
            assert_eq!(ip6ip6_data["flowlabel"], "0x01080");

            let ipip6 = ip_json("mtipip6");
            assert_eq!(ipip6["linkinfo"]["info_kind"], "ip6tnl");
            assert_eq!(ipip6["linkinfo"]["info_data"]["proto"], "ipip6");

            let state = running_state(&mut client);
            let Interface::IpTunnel(sit) =
                state.interface_by_name("mtsit0").expect("mtsit0")
            else {
                panic!("mtsit0 is not observed as IP tunnel");
            };
            let sit = sit.ip_tunnel.as_ref().expect("SIT config");
            assert_eq!(sit.mode, Some(IpTunnelMode::Sit));
            assert_eq!(sit.ttl, Some(32));
            assert_eq!(sit.tos, Some(12));
            assert_eq!(sit.pmtu_disc, Some(true));

            let Interface::IpTunnel(ip6ip6) =
                state.interface_by_name("mtip6ip6").expect("mtip6ip6")
            else {
                panic!("mtip6ip6 is not observed as IP tunnel");
            };
            let ip6ip6 = ip6ip6.ip_tunnel.as_ref().expect("IP6IP6 config");
            assert_eq!(ip6ip6.mode, Some(IpTunnelMode::Ip6ip6));
            assert_eq!(
                ip6ip6.local,
                Some("2001:db8:e::1".parse().expect("local"))
            );
            assert_eq!(
                ip6ip6.remote,
                Some("2001:db8:e::2".parse().expect("remote"))
            );
            assert_eq!(ip6ip6.ttl, Some(42));
            assert_eq!(ip6ip6.tos, Some(22));
            assert_eq!(ip6ip6.flow_label, Some(4224));
            assert_eq!(ip6ip6.encap_limit, Some(4));
            assert_eq!(ip6ip6.fwmark, Some(9));
            let flags = ip6ip6.ip6tun_flags.as_ref().expect("IP6IP6 flags");
            assert!(flags.contains(&zyri::Ip6TunnelFlag::IgnEncapLimit));
            assert!(flags.contains(&zyri::Ip6TunnelFlag::Mip6Dev));

            let Interface::IpTunnel(ipip6) =
                state.interface_by_name("mtipip6").expect("mtipip6")
            else {
                panic!("mtipip6 is not observed as IP tunnel");
            };
            let ipip6 = ipip6.ip_tunnel.as_ref().expect("IPIP6 config");
            assert_eq!(ipip6.mode, Some(IpTunnelMode::Ipip6));
            assert_eq!(ipip6.ttl, Some(43));
            assert_eq!(ipip6.flow_label, Some(4225));
            assert_eq!(ipip6.encap_limit, Some(5));
            assert_eq!(revision(&mut client), 1);

            apply_yaml(&mut client, desired).expect("reapply IP tunnels");
            assert_eq!(revision(&mut client), 1);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: mtsit0
  type: ip-tunnel
  state: absent
- name: mtip6ip6
  type: ip-tunnel
  state: absent
- name: mtipip6
  type: ip-tunnel
  state: absent
"#,
            )
            .expect("remove IP tunnels");
            for name in ["mtsit0", "mtip6ip6", "mtipip6"] {
                assert!(!ip_show(name), "leftover tunnel {name}");
            }

            stop.store(true, Ordering::Release);
            thread.join().expect("join daemon");
        },
    );
}

fn running_state(client: &mut Client) -> NetworkState {
    match client
        .execute(Command::ShowRunning, 30_000)
        .expect("show running")
    {
        ReplyPayload::RunningState { state_yaml, .. } => {
            NetworkState::from_yaml(state_yaml.as_bytes())
                .expect("parse running state")
        }
        _ => panic!("unexpected show running reply"),
    }
}

fn revision(client: &mut Client) -> u64 {
    match client
        .execute(
            Command::ShowConfig {
                include_secrets: false,
            },
            30_000,
        )
        .expect("show config")
    {
        ReplyPayload::DesiredConfiguration { revision, .. } => revision,
        _ => panic!("unexpected show config reply"),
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

fn ip_json(name: &str) -> serde_json::Value {
    let output = ProcessCommand::new("ip")
        .args(["-d", "-j", "link", "show", "dev", name])
        .output()
        .expect("ip show JSON");
    assert!(output.status.success(), "ip show JSON failed for {name}");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ip JSON");
    value[0].clone()
}

fn start_daemon(
    socket: &Path,
    state_directory: &Path,
) -> (zyrid::StopHandle, thread::JoinHandle<()>) {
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
