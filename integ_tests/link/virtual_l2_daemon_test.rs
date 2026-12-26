// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{Interface, NetworkState};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_configuration, apply_yaml, ifindex,
    netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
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
        apply_configuration(&mut client, &desired).expect("apply");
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
        apply_configuration(&mut client, &empty).expect("apply");
        assert!(!ip_show("m06dummy"));
        assert!(!ip_show("m06br"));
        assert!(!ip_show("m06veth"));
        assert!(!ip_show("m06peer"));

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn bond_apply_observes_options_and_updates_ports(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("bond_apply_observes_options_and_updates_ports", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let desired = bond_configuration();
        apply_configuration(&mut client, &desired).expect("apply bond");
        assert!(ip_show("m06bond"));
        assert!(ip_show("m06bp0"));
        assert!(ip_show("m06bp1"));
        let original_ifindex = ifindex("m06bond");
        let state = running_state(&mut client);
        let Interface::Bond(bond) =
            state.interface_by_name("m06bond").expect("observed bond")
        else {
            panic!("m06bond is not observed as a bond");
        };
        let config = bond.bond.as_ref().expect("bond config");
        assert_eq!(config.mode, Some(zyri::BondMode::ActiveBackup));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.miimon, Some(100));
        assert_eq!(options.updelay, Some(100));
        assert_eq!(options.downdelay, Some(100));
        assert_eq!(options.peer_notif_delay, Some(100));
        assert_eq!(options.use_carrier, Some(true));
        assert_eq!(options.arp_interval, Some(0));
        assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::Any));
        assert_eq!(options.arp_validate, Some(zyri::BondArpValidate::None));
        assert_eq!(options.arp_missed_max, Some(3));
        assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::None));
        assert_eq!(options.primary.as_deref(), Some("m06bp0"));
        assert_eq!(
            options.primary_reselect,
            Some(zyri::BondPrimaryReselect::Failure)
        );
        assert_eq!(
            options.all_ports_active,
            Some(zyri::BondAllPortActive::Delivered)
        );
        assert_eq!(options.min_links, Some(1));
        assert_eq!(options.lp_interval, Some(2));
        assert_eq!(options.resend_igmp, Some(4));
        assert_eq!(options.num_grat_arp, Some(2));
        assert_eq!(options.num_unsol_na, Some(2));
        let ports = config.ports.as_ref().expect("bond ports");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].name, "m06bp0");
        assert_eq!(ports[0].priority, Some(5));
        assert_eq!(ports[0].queue_id, Some(1));
        assert_eq!(ports[1].name, "m06bp1");
        assert_eq!(ports[1].priority, Some(10));
        assert_eq!(ports[1].queue_id, Some(2));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["primary"], "m06bp0");
        assert_eq!(details["min_links"], 1);
        assert_eq!(details["all_slaves_active"], 1);

        apply_configuration(&mut client, &desired).expect("reapply bond");
        assert_eq!(revision(&mut client), 1);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    ports:
    - name: m06bp0
      priority: 20
      queue-id: 3
    - name: m06bp1
      priority: 10
      queue-id: 4
"#,
        )
        .expect("update bond ports");
        assert_eq!(ifindex("m06bond"), original_ifindex);
        let state = running_state(&mut client);
        let Interface::Bond(bond) =
            state.interface_by_name("m06bond").expect("observed bond")
        else {
            panic!("m06bond is not observed as a bond");
        };
        let ports = bond
            .bond
            .as_ref()
            .expect("bond config")
            .ports
            .as_ref()
            .expect("bond ports");
        assert_eq!(ports[0].priority, Some(20));
        assert_eq!(ports[0].queue_id, Some(3));
        assert_eq!(ports[1].priority, Some(10));
        assert_eq!(ports[1].queue_id, Some(4));
        let slave = ip_json("m06bp0")["linkinfo"]["info_slave_data"].clone();
        assert_eq!(slave["prio"], 20);
        assert_eq!(slave["queue_id"], 3);
        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    ports:
    - name: m06bp0
      priority: 20
      queue-id: 3
    - name: m06bp1
      priority: 10
      queue-id: 4
"#,
        )
        .expect("reapply bond ports");
        assert_eq!(revision(&mut client), 2);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: balance-rr
    options:
      packets_per_slave: 4
"#,
        )
        .expect("change bond mode");
        let state = running_state(&mut client);
        let Interface::Bond(bond) =
            state.interface_by_name("m06bond").expect("observed bond")
        else {
            panic!("m06bond is not observed as a bond");
        };
        let config = bond.bond.as_ref().expect("bond config");
        assert_eq!(config.mode, Some(zyri::BondMode::BalanceRr));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.packets_per_port, Some(4));
        let ports = config.ports.as_ref().expect("bond ports");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].name, "m06bp0");
        assert_eq!(ports[0].priority, None);
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "balance-rr");
        assert_eq!(details["packets_per_slave"], 4);
        assert_eq!(revision(&mut client), 3);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: absent
- name: m06bp0
  type: dummy
  state: absent
- name: m06bp1
  type: dummy
  state: absent
"#,
        )
        .expect("remove bond");
        assert!(!ip_show("m06bond"));
        assert!(!ip_show("m06bp0"));
        assert!(!ip_show("m06bp1"));

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn bridge_apply_observes_options_and_updates_ports_vlans(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "bridge_apply_observes_options_and_updates_ports_vlans",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect");

            let desired = bridge_configuration();
            apply_configuration(&mut client, &desired).expect("apply bridge");
            assert!(ip_show("m06br0"));
            assert!(ip_show("m06br0p0"));
            assert!(ip_show("m06br0p1"));

            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let config = bridge.bridge.as_ref().expect("bridge config");
            let options = config.options.as_ref().expect("bridge options");
            assert_eq!(
                options.group_addr.as_deref(),
                Some("01:80:C2:00:00:05")
            );
            assert_eq!(options.group_fwd_mask, Some(0xf8));
            assert_eq!(options.hash_max, Some(256));
            assert_eq!(options.mac_ageing_time, Some(300));
            assert_eq!(options.multicast_last_member_count, Some(10));
            assert_eq!(options.multicast_last_member_interval, Some(200));
            assert_eq!(options.multicast_membership_interval, Some(30000));
            assert_eq!(options.multicast_querier, Some(true));
            assert_eq!(options.multicast_querier_interval, Some(26500));
            assert_eq!(options.multicast_query_interval, Some(12800));
            assert_eq!(options.multicast_query_response_interval, Some(2000));
            assert_eq!(options.multicast_query_use_ifaddr, Some(true));
            assert_eq!(
                options.multicast_router,
                Some(zyri::LinuxBridgeMulticastRouterType::Enabled)
            );
            assert_eq!(options.multicast_snooping, Some(true));
            assert_eq!(options.multicast_startup_query_count, Some(4));
            assert_eq!(options.multicast_startup_query_interval, Some(4000));
            assert_eq!(options.vlan_filtering, Some(true));
            assert_eq!(options.vlan_default_pvid, Some(2));
            assert_eq!(
                options.vlan_protocol,
                Some(zyri::VlanProtocol::Ieee8021Ad)
            );
            let stp = options.stp.as_ref().expect("stp options");
            assert_eq!(stp.enabled, Some(true));
            assert_eq!(stp.forward_delay, Some(20));
            assert_eq!(stp.hello_time, Some(2));
            assert_eq!(stp.max_age, Some(20));
            assert_eq!(stp.priority, Some(10000));

            let ports = config.ports.as_ref().expect("bridge ports");
            assert_eq!(ports.len(), 2);
            assert_eq!(ports[0].name, "m06br0p0");
            assert_eq!(ports[0].stp_hairpin_mode, Some(true));
            assert_eq!(ports[0].stp_path_cost, Some(200));
            assert_eq!(ports[0].stp_priority, Some(10));
            let trunk_vlan = ports[0].vlan.as_ref().expect("trunk vlan");
            assert_eq!(trunk_vlan.mode, Some(zyri::LinuxBridgeVlanMode::Trunk));
            assert_eq!(trunk_vlan.enable_native, Some(true));
            assert_eq!(trunk_vlan.tag, Some(300));
            assert_eq!(
                trunk_vlan.trunk_tags.as_deref(),
                Some(
                    [
                        zyri::LinuxBridgeVlanTrunkTag::Id(100),
                        zyri::LinuxBridgeVlanTrunkTag::IdRange(
                            zyri::LinuxBridgeVlanRange { min: 200, max: 290 }
                        ),
                    ]
                    .as_slice()
                )
            );
            assert_eq!(ports[1].name, "m06br0p1");
            let access_vlan = ports[1].vlan.as_ref().expect("access vlan");
            assert_eq!(
                access_vlan.mode,
                Some(zyri::LinuxBridgeVlanMode::Access)
            );
            assert_eq!(access_vlan.tag, Some(305));
            let bridge_vlan = config.vlan.as_ref().expect("bridge vlan");
            assert_eq!(
                bridge_vlan.mode,
                Some(zyri::LinuxBridgeVlanMode::Access)
            );
            assert_eq!(bridge_vlan.tag, Some(400));

            let details = ip_json("m06br0")["linkinfo"]["info_data"].clone();
            assert_eq!(details["forward_delay"], 2000);
            assert_eq!(details["vlan_default_pvid"], 2);
            assert_eq!(details["vlan_protocol"], "802.1ad");
            assert_eq!(details["mcast_router"], 2);

            apply_configuration(&mut client, &desired).expect("reapply bridge");
            assert_eq!(revision(&mut client), 1);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    options:
      hash-max: 512
"#,
            )
            .expect("update bridge options");
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let config = bridge.bridge.as_ref().expect("bridge config");
            assert_eq!(
                config.options.as_ref().and_then(|options| options.hash_max),
                Some(512)
            );
            assert_eq!(
                config.vlan.as_ref().and_then(|vlan| vlan.tag),
                Some(400)
            );
            let ports = config.ports.as_ref().expect("bridge ports");
            assert_eq!(ports[0].stp_hairpin_mode, Some(true));
            assert_eq!(ports[0].stp_path_cost, Some(200));
            assert_eq!(ports[0].stp_priority, Some(10));
            assert_eq!(
                ports[0].vlan.as_ref().and_then(|vlan| vlan.tag),
                Some(300)
            );
            assert_eq!(
                ports[1].vlan.as_ref().and_then(|vlan| vlan.tag),
                Some(305)
            );
            let details = ip_json("m06br0")["linkinfo"]["info_data"].clone();
            assert_eq!(details["mcast_hash_max"], 512);
            assert_eq!(revision(&mut client), 2);
            let updated_ifindex = ifindex("m06br0");

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    ports:
    - name: m06br0p0
      vlan:
        mode: access
        tag: 310
    - name: m06br0p1
"#,
            )
            .expect("update bridge port VLANs");
            assert_eq!(ifindex("m06br0"), updated_ifindex);
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let ports = bridge
                .bridge
                .as_ref()
                .expect("bridge config")
                .ports
                .as_ref()
                .expect("bridge ports");
            assert_eq!(ports[0].vlan.as_ref().and_then(|v| v.tag), Some(310));
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(305));
            assert_eq!(revision(&mut client), 3);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    vlan: {}
"#,
            )
            .expect("clear bridge self VLAN");
            assert_eq!(ifindex("m06br0"), updated_ifindex);
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            assert!(
                bridge
                    .bridge
                    .as_ref()
                    .expect("bridge config")
                    .vlan
                    .is_none()
            );
            let ports = bridge
                .bridge
                .as_ref()
                .expect("bridge config")
                .ports
                .as_ref()
                .expect("bridge ports");
            assert_eq!(ports[0].vlan.as_ref().and_then(|v| v.tag), Some(310));
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(305));
            assert_eq!(revision(&mut client), 4);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    options:
      stp:
        enabled: false
"#,
            )
            .expect("disable bridge STP");
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let options = bridge
                .bridge
                .as_ref()
                .expect("bridge config")
                .options
                .as_ref()
                .expect("bridge options");
            assert_eq!(
                options.stp.as_ref().and_then(|stp| stp.enabled),
                Some(false)
            );
            let ports = bridge
                .bridge
                .as_ref()
                .expect("bridge config")
                .ports
                .as_ref()
                .expect("bridge ports");
            assert_eq!(ports[0].vlan.as_ref().and_then(|v| v.tag), Some(310));
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(305));
            let details = ip_json("m06br0")["linkinfo"]["info_data"].clone();
            assert_eq!(details["stp_state"], 0);
            assert_eq!(details["forward_delay"], 1500);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: absent
- name: m06br0p0
  type: dummy
  state: absent
- name: m06br0p1
  type: dummy
  state: absent
"#,
            )
            .expect("remove bridge");
            assert!(!ip_show("m06br0"));
            assert!(!ip_show("m06br0p0"));
            assert!(!ip_show("m06br0p1"));

            stop.store(true, Ordering::Release);
            thread.join().expect("join daemon");
        },
    );
}

fn bridge_configuration() -> NetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    options:
      group-addr: 01:80:C2:00:00:05
      group-fwd-mask: 248
      hash-max: 256
      mac-ageing-time: 300
      multicast-last-member-count: 10
      multicast-last-member-interval: 200
      multicast-membership-interval: 30000
      multicast-querier: true
      multicast-querier-interval: 26500
      multicast-query-interval: 12800
      multicast-query-response-interval: 2000
      multicast-query-use-ifaddr: true
      multicast-router: enabled
      multicast-snooping: true
      multicast-startup-query-count: 4
      multicast-startup-query-interval: 4000
      stp:
        enabled: true
        forward-delay: 20
        hello-time: 2
        max-age: 20
        priority: 10000
      vlan-filtering: true
      vlan-default-pvid: 2
      vlan-protocol: 802.1ad
    ports:
    - name: m06br0p0
      stp-hairpin-mode: true
      stp-path-cost: 200
      stp-priority: 10
      vlan:
        mode: trunk
        enable-native: true
        tag: 300
        trunk-tags:
        - id: 100
        - id-range:
            min: 200
            max: 290
    - name: m06br0p1
      vlan:
        mode: access
        tag: 305
    vlan:
      mode: access
      tag: 400
- name: m06br0p0
  type: dummy
  state: up
- name: m06br0p1
  type: dummy
  state: up
"#;
    NetworkState::from_yaml(yaml.as_bytes())
        .expect("parse bridge configuration")
}

fn bond_configuration() -> NetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: active-backup
    options:
      miimon: 100
      updelay: 100
      downdelay: 100
      peer_notif_delay: 100
      use_carrier: true
      arp_interval: 0
      arp_all_targets: any
      arp_validate: none
      arp_missed_max: 3
      fail_over_mac: none
      primary: m06bp0
      primary_reselect: failure
      all_slaves_active: delivered
      min_links: 1
      lp_interval: 2
      resend_igmp: 4
      num_grat_arp: 2
      num_unsol_na: 2
    ports:
    - name: m06bp0
      priority: 5
      queue-id: 1
    - name: m06bp1
      priority: 10
      queue-id: 2
- name: m06bp0
  type: dummy
  state: up
- name: m06bp1
  type: dummy
  state: up
"#;
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse bond configuration")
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

fn configuration() -> NetworkState {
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
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn cleanup_configuration() -> NetworkState {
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
