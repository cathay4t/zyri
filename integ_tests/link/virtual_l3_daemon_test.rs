// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    Interface, NetworkState, VlanProtocol, VlanQosMapping,
    VlanRegistrationProtocol,
};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_configuration, netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
const PARENT_LINK: &str = "vdep0";
const PARENT_PEER: &str = "vdep1";
const VLAN_LINK: &str = "vdep0.100";

#[rstest]
fn deleted_vlan_is_recreated_from_saved_dependencies(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("deleted_vlan_is_recreated_from_saved_dependencies", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        apply_configuration(&mut client, &vlan_configuration()).expect("apply");
        assert!(ip_show(VLAN_LINK), "VLAN was not created");

        delete_link(VLAN_LINK);
        wait_for_vlan();

        apply_configuration(&mut client, &vlan_cleanup_configuration())
            .expect("apply");
        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
        delete_link(PARENT_LINK);
    });
}

#[rstest]
fn virtual_l3_apply_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("virtual_l3_apply_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let desired = configuration();
        apply_configuration(&mut client, &desired).expect("apply");
        for name in [
            "m07base",
            "m07vlan",
            "m07ipvlan",
            "m07vrf",
            "m07vxlan",
            "m07wg",
        ] {
            assert!(ip_show(name), "missing {name}");
        }
        let empty = cleanup_configuration();
        apply_configuration(&mut client, &empty).expect("apply");
        for name in [
            "m07base",
            "m07vlan",
            "m07ipvlan",
            "m07vrf",
            "m07vxlan",
            "m07wg",
        ] {
            assert!(!ip_show(name), "leftover {name}");
        }
        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn vlan_apply_observes_options_and_updates(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("vlan_apply_observes_options_and_updates", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let desired = vlan_document();
        apply_configuration(&mut client, &desired).expect("apply VLAN");
        assert!(ip_show("m07vlan"), "VLAN was not created");
        let state = running_state(&mut client);
        let Interface::Vlan(vlan) =
            state.interface_by_name("m07vlan").expect("observed VLAN")
        else {
            panic!("m07vlan is not observed as a VLAN");
        };
        let config = vlan.vlan.as_ref().expect("VLAN config");
        assert_eq!(config.base_iface.as_deref(), Some("m07vbase"));
        assert_eq!(config.id, Some(100));
        assert_eq!(config.protocol, Some(VlanProtocol::Ieee8021Ad));
        assert_eq!(
            config.registration_protocol,
            Some(VlanRegistrationProtocol::Gvrp)
        );
        assert_eq!(config.reorder_headers, Some(false));
        assert_eq!(config.loose_binding, Some(true));
        assert_eq!(config.bridge_binding, Some(true));
        assert_eq!(
            config.ingress_qos_map.as_deref(),
            Some(
                [
                    VlanQosMapping { from: 2, to: 4 },
                    VlanQosMapping { from: 3, to: 5 },
                ]
                .as_slice()
            )
        );
        assert_eq!(
            config.egress_qos_map.as_deref(),
            Some(
                [
                    VlanQosMapping { from: 1, to: 2 },
                    VlanQosMapping { from: 3, to: 6 },
                ]
                .as_slice()
            )
        );
        assert_eq!(revision(&mut client), 1);

        apply_configuration(&mut client, &desired).expect("reapply VLAN");
        assert_eq!(revision(&mut client), 1);

        let update = r#"version: 1
interfaces:
- name: m07vlan
  type: vlan
  state: up
  vlan:
    registration-protocol: mvrp
    reorder-headers: true
    loose-binding: false
    ingress-qos-map:
    - from: 4
      to: 6
    egress-qos-map: []
"#;
        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(update.as_bytes()).expect("parse update"),
        )
        .expect("update VLAN");
        assert!(ip_show("m07vlan"), "VLAN disappeared after update");
        let state = running_state(&mut client);
        let Interface::Vlan(vlan) =
            state.interface_by_name("m07vlan").expect("observed VLAN")
        else {
            panic!("m07vlan is not observed as a VLAN");
        };
        let config = vlan.vlan.as_ref().expect("VLAN config");
        assert_eq!(config.base_iface.as_deref(), Some("m07vbase"));
        assert_eq!(config.id, Some(100));
        assert_eq!(config.protocol, Some(VlanProtocol::Ieee8021Ad));
        assert_eq!(
            config.registration_protocol,
            Some(VlanRegistrationProtocol::Mvrp)
        );
        assert_eq!(config.reorder_headers, Some(true));
        assert_eq!(config.loose_binding, Some(false));
        assert_eq!(config.bridge_binding, Some(true));
        assert_eq!(
            config.ingress_qos_map.as_deref(),
            Some([VlanQosMapping { from: 4, to: 6 }].as_slice())
        );
        assert_eq!(config.egress_qos_map, None);
        assert_eq!(revision(&mut client), 2);

        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(update.as_bytes()).expect("parse update"),
        )
        .expect("reapply VLAN update");
        assert_eq!(revision(&mut client), 2);

        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(
                br#"version: 1
interfaces:
- name: m07vlan
  type: vlan
  state: absent
- name: m07vbase
  type: dummy
  state: absent
"#,
            )
            .expect("parse cleanup"),
        )
        .expect("remove VLAN");
        assert!(!ip_show("m07vlan"));
        assert!(!ip_show("m07vbase"));

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn vxlan_apply_observes_options_and_updates(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("vxlan_apply_observes_options_and_updates", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let desired = vxlan_document();
        apply_configuration(&mut client, &desired).expect("apply VXLAN");
        assert!(ip_show("m07vxlan"), "VXLAN was not created");
        let state = running_state(&mut client);
        let Interface::Vxlan(vxlan) =
            state.interface_by_name("m07vxlan").expect("observed VXLAN")
        else {
            panic!("m07vxlan is not observed as a VXLAN");
        };
        let config = vxlan.vxlan.as_ref().expect("VXLAN config");
        assert_eq!(config.base_iface.as_deref(), Some("m07vbase"));
        assert_eq!(config.id, Some(100));
        assert_eq!(config.local, Some("192.0.2.10".parse().expect("local")));
        assert_eq!(
            config.remote,
            Some("198.51.100.10".parse().expect("remote"))
        );
        assert_eq!(config.destination_port, Some(4789));
        assert_eq!(config.learning, Some(false));
        assert_eq!(config.ttl, Some(16));
        assert_eq!(config.tos, Some(24));
        assert_eq!(config.ageing, Some(300));
        assert_eq!(config.max_address, Some(512));
        assert_eq!(config.src_port_min, Some(1000));
        assert_eq!(config.src_port_max, Some(2000));
        assert_eq!(config.proxy, Some(true));
        assert_eq!(config.rsc, Some(true));
        assert_eq!(config.l2miss, Some(true));
        assert_eq!(config.l3miss, Some(true));
        assert_eq!(config.udp_check_sum, Some(true));
        assert_eq!(config.udp6_zero_check_sum_tx, Some(true));
        assert_eq!(config.udp6_zero_check_sum_rx, Some(true));
        assert_eq!(config.remote_check_sum_tx, Some(true));
        assert_eq!(config.remote_check_sum_rx, Some(true));
        assert_eq!(config.gbp, Some(true));
        assert_eq!(config.remote_check_sum_no_partial, Some(true));
        assert_eq!(config.collect_metadata, Some(false));
        assert_eq!(config.gpe, Some(false));
        assert_eq!(config.ttl_inherit, Some(true));
        assert_eq!(revision(&mut client), 1);

        apply_configuration(&mut client, &desired).expect("reapply VXLAN");
        assert_eq!(revision(&mut client), 1);

        let update = r#"version: 1
interfaces:
- name: m07vxlan
  type: vxlan
  state: up
  vxlan:
    learning: true
    ttl: 64
    ageing: 600
    max-address: 1024
    proxy: false
    rsc: false
    ttl-inherit: false
"#;
        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(update.as_bytes()).expect("parse update"),
        )
        .expect("update VXLAN");
        assert!(ip_show("m07vxlan"), "VXLAN disappeared after update");
        let state = running_state(&mut client);
        let Interface::Vxlan(vxlan) =
            state.interface_by_name("m07vxlan").expect("observed VXLAN")
        else {
            panic!("m07vxlan is not observed as a VXLAN");
        };
        let config = vxlan.vxlan.as_ref().expect("VXLAN config");
        assert_eq!(config.id, Some(100));
        assert_eq!(config.base_iface.as_deref(), Some("m07vbase"));
        assert_eq!(config.destination_port, Some(4789));
        assert_eq!(config.learning, Some(true));
        assert_eq!(config.ttl, Some(64));
        assert_eq!(config.tos, Some(24));
        assert_eq!(config.ageing, Some(600));
        assert_eq!(config.max_address, Some(1024));
        assert_eq!(config.src_port_min, Some(1000));
        assert_eq!(config.src_port_max, Some(2000));
        assert_eq!(config.proxy, Some(false));
        assert_eq!(config.rsc, Some(false));
        assert_eq!(config.l2miss, Some(true));
        assert_eq!(config.l3miss, Some(true));
        assert_eq!(config.udp_check_sum, Some(true));
        assert_eq!(config.udp6_zero_check_sum_tx, Some(true));
        assert_eq!(config.udp6_zero_check_sum_rx, Some(true));
        assert_eq!(config.remote_check_sum_tx, Some(true));
        assert_eq!(config.remote_check_sum_rx, Some(true));
        assert_eq!(config.gbp, Some(true));
        assert_eq!(config.remote_check_sum_no_partial, Some(true));
        assert_eq!(config.ttl_inherit, Some(false));
        assert_eq!(revision(&mut client), 2);

        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(update.as_bytes()).expect("parse update"),
        )
        .expect("reapply VXLAN update");
        assert_eq!(revision(&mut client), 2);

        apply_configuration(
            &mut client,
            &NetworkState::from_yaml(
                br#"version: 1
interfaces:
- name: m07vxlan
  type: vxlan
  state: absent
- name: m07vbase
  type: dummy
  state: absent
"#,
            )
            .expect("parse cleanup"),
        )
        .expect("remove VXLAN");
        assert!(!ip_show("m07vxlan"));
        assert!(!ip_show("m07vbase"));

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn vxlan_document() -> NetworkState {
    NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: m07vbase
  type: dummy
  state: up
- name: m07vxlan
  type: vxlan
  state: up
  vxlan:
    base-iface: m07vbase
    id: 100
    local: 192.0.2.10
    remote: 198.51.100.10
    destination-port: 4789
    learning: false
    ttl: 16
    tos: 24
    ageing: 300
    max-address: 512
    src-port-min: 1000
    src-port-max: 2000
    proxy: true
    rsc: true
    l2miss: true
    l3miss: true
    udp-check-sum: true
    udp6-zero-check-sum-tx: true
    udp6-zero-check-sum-rx: true
    remote-check-sum-tx: true
    remote-check-sum-rx: true
    gbp: true
    remote-check-sum-no-partial: true
    collect-metadata: false
    ttl-inherit: true
"#,
    )
    .expect("parse VXLAN configuration")
}

fn vlan_document() -> NetworkState {
    NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: m07vbase
  type: dummy
  state: up
- name: m07vlan
  type: vlan
  state: up
  vlan:
    base-iface: m07vbase
    id: 100
    protocol: 802.1ad
    registration-protocol: gvrp
    reorder-headers: false
    loose-binding: true
    bridge-binding: true
    ingress-qos-map:
    - from: 3
      to: 5
    - from: 2
      to: 4
    egress-qos-map:
    - from: 1
      to: 2
    - from: 3
      to: 6
"#,
    )
    .expect("parse VLAN configuration")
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

fn configuration() -> NetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: m07base
  type: dummy
  state: up
- name: m07vlan
  type: vlan
  state: up
  vlan:
    id: 10
    base-iface: m07base
- name: m07ipvlan
  type: ipvlan
  state: up
  ipvlan:
    base-iface: m07base
    mode: l3
- name: m07vrf
  type: vrf
  state: up
  vrf:
    table-id: 100
- name: m07vxlan
  type: vxlan
  state: up
  vxlan:
    id: 100
    base-iface: m07base
    destination-port: 4789
- name: m07wg
  type: wireguard
  state: up
  wireguard:
    private-key: {PRIVATE_KEY}
    listen-port: 51820
    peers:
    - public-key: {PEER_KEY}
      endpoint: 192.0.2.1:51820
      allowed-ips:
      - ip: 10.0.0.0
        prefix-length: 24
"#
    );
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn vlan_configuration() -> NetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: {PARENT_LINK}
  type: veth
  state: up
  veth:
    peer: {PARENT_PEER}
- name: {VLAN_LINK}
  type: vlan
  state: up
  vlan:
    id: 100
    base-iface: {PARENT_LINK}
"#
    );
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse VLAN configuration")
}

fn vlan_cleanup_configuration() -> NetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: {VLAN_LINK}
  type: vlan
  state: absent
- name: {PARENT_LINK}
  type: veth
  state: absent
  veth:
    peer: {PARENT_PEER}
"#
    );
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse VLAN cleanup")
}
fn cleanup_configuration() -> NetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m07base
  type: dummy
  state: absent
- name: m07vlan
  type: vlan
  state: absent
- name: m07ipvlan
  type: ipvlan
  state: absent
- name: m07vrf
  type: vrf
  state: absent
- name: m07vxlan
  type: vxlan
  state: absent
- name: m07wg
  type: wireguard
  state: absent
"#;
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse cleanup")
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

fn wait_for_vlan() {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if ip_show(VLAN_LINK) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("pending VLAN was not created after its parent appeared");
}

fn delete_link(name: &str) {
    let _ = ProcessCommand::new("ip")
        .args(["link", "del", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
