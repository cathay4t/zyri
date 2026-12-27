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
fn dummy_properties_apply_update_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("dummy_properties_apply_update_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = r#"version: 1
interfaces:
- name: m06d0
  type: dummy
  state: up
  description: initial dummy
  mtu: 1400
  mac-address: 02:00:00:00:06:10
  auto-connect: true
  ethtool:
    feature:
      rx-gro: false
      tx-generic-segmentation: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: false
"#;
        apply_yaml(&mut client, initial).expect("create dummy");
        assert!(ip_show("m06d0"), "dummy was not created");
        let original_ifindex = ifindex("m06d0");
        let details = ip_json("m06d0");
        assert_eq!(details["mtu"], 1400);
        assert_eq!(
            details["address"]
                .as_str()
                .expect("dummy MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:06:10"
        );
        assert!(
            command_output("ip", &["-4", "addr", "show", "dev", "m06d0"])
                .contains("192.0.2.10/24")
        );
        let features = command_output("ethtool", &["-k", "m06d0"]);
        assert!(
            features.contains("generic-receive-offload: off"),
            "{features}"
        );
        assert!(
            features.contains("generic-segmentation-offload: off"),
            "{features}"
        );

        let updated = r#"version: 1
interfaces:
- name: m06d0
  type: dummy
  state: up
  description: updated dummy
  mtu: 1500
  mac-address: 02:00:00:00:06:11
  auto-connect: false
  ethtool:
    feature:
      rx-gro: true
      tx-generic-segmentation: true
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.20
      prefix-length: 24
  ipv6:
    enabled: true
    dhcp: false
    autoconf: false
    address:
    - ip: 2001:db8::20
      prefix-length: 64
"#;
        apply_yaml(&mut client, updated).expect("update dummy");
        assert_eq!(ifindex("m06d0"), original_ifindex);
        let details = ip_json("m06d0");
        assert_eq!(details["mtu"], 1500);
        assert_eq!(
            details["address"]
                .as_str()
                .expect("dummy MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:06:11"
        );
        let ipv4 =
            command_output("ip", &["-4", "addr", "show", "dev", "m06d0"]);
        assert!(ipv4.contains("192.0.2.20/24"), "{ipv4}");
        assert!(!ipv4.contains("192.0.2.10/24"), "{ipv4}");
        let ipv6 =
            command_output("ip", &["-6", "addr", "show", "dev", "m06d0"]);
        assert!(ipv6.contains("2001:db8::20/64"), "{ipv6}");
        let features = command_output("ethtool", &["-k", "m06d0"]);
        assert!(
            features.contains("generic-receive-offload: on"),
            "{features}"
        );
        assert!(
            features.contains("generic-segmentation-offload: on"),
            "{features}"
        );
        let ReplyPayload::DesiredConfiguration {
            configuration_yaml: Some(saved_yaml),
            ..
        } = execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        )
        else {
            panic!("unexpected show config reply");
        };
        let saved = NetworkState::from_yaml(saved_yaml.as_bytes())
            .expect("parse saved dummy");
        let saved = saved.profile("m06d0").expect("saved dummy profile");
        assert_eq!(saved.base().description.as_deref(), Some("updated dummy"));
        assert_eq!(saved.base().mtu, Some(1500));
        assert_eq!(
            saved.base().auto_connect,
            Some(zyri::InterfaceAutoConnect::Bool(false))
        );

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06d0
  type: dummy
  state: down
"#,
        )
        .expect("bring dummy down");
        let state = running_state(&mut client);
        assert_eq!(
            state
                .interface_by_name("m06d0")
                .expect("running dummy")
                .base()
                .state,
            zyri::InterfaceState::Down
        );
        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06d0
  type: dummy
  state: up
"#,
        )
        .expect("bring dummy up");
        let state = running_state(&mut client);
        assert_eq!(
            state
                .interface_by_name("m06d0")
                .expect("running dummy")
                .base()
                .state,
            zyri::InterfaceState::Up
        );

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06d0
  type: dummy
  state: absent
"#,
        )
        .expect("remove dummy");
        assert!(!ip_show("m06d0"), "dummy survived removal");

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn veth_properties_apply_update_peer_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("veth_properties_apply_update_peer_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = r#"version: 1
interfaces:
- name: m06v0
  type: veth
  state: up
  description: initial veth
  mtu: 1400
  mac-address: 02:00:00:00:06:20
  veth:
    peer: m06v1
"#;
        apply_yaml(&mut client, initial).expect("create veth");
        assert!(ip_show("m06v0"), "missing veth local end");
        assert!(ip_show("m06v1"), "missing veth peer");
        let original_ifindex = ifindex("m06v0");
        let details = ip_json("m06v0");
        assert_eq!(details["mtu"], 1400);
        assert_eq!(
            details["address"]
                .as_str()
                .expect("veth MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:06:20"
        );

        let updated = r#"version: 1
interfaces:
- name: m06v0
  type: veth
  state: up
  description: updated veth
  mtu: 1500
  mac-address: 02:00:00:00:06:21
  veth:
    peer: m06v1
"#;
        apply_yaml(&mut client, updated).expect("update veth base properties");
        assert_eq!(
            ifindex("m06v0"),
            original_ifindex,
            "base property update recreated veth"
        );
        assert!(ip_show("m06v1"), "base update removed veth peer");
        let details = ip_json("m06v0");
        assert_eq!(details["mtu"], 1500);
        assert_eq!(
            details["address"]
                .as_str()
                .expect("veth MAC")
                .to_ascii_lowercase(),
            "02:00:00:00:06:21"
        );

        let new_peer = r#"version: 1
interfaces:
- name: m06v0
  type: veth
  state: up
  description: updated veth
  mtu: 1500
  mac-address: 02:00:00:00:06:21
  veth:
    peer: m06v2
"#;
        apply_yaml(&mut client, new_peer).expect("change veth peer");
        assert!(ip_show("m06v0"), "veth local end missing after peer change");
        assert!(!ip_show("m06v1"), "old veth peer survived peer change");
        assert!(ip_show("m06v2"), "new veth peer missing after peer change");
        let ReplyPayload::DesiredConfiguration {
            configuration_yaml: Some(saved_yaml),
            ..
        } = execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        )
        else {
            panic!("unexpected show config reply");
        };
        let saved = NetworkState::from_yaml(saved_yaml.as_bytes())
            .expect("parse saved veth");
        let Interface::Veth(veth) =
            saved.profile("m06v0").expect("saved veth profile")
        else {
            panic!("saved profile is not veth");
        };
        assert_eq!(
            veth.veth.as_ref().map(|config| config.peer.as_str()),
            Some("m06v2")
        );

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06v0
  type: veth
  state: absent
  veth:
    peer: m06v2
"#,
        )
        .expect("remove veth");
        assert!(!ip_show("m06v0"), "veth local end survived removal");
        assert!(!ip_show("m06v2"), "veth peer survived removal");

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn execute(client: &mut Client, command: Command) -> ReplyPayload {
    client.execute(command, 30_000).expect("ipc command")
}

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = ProcessCommand::new(program)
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
        assert!(ip_show("m06bp2"));
        let config = observed_bond_config(&mut client, "m06bond");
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
    options:
      miimon: 200
      updelay: 400
      downdelay: 200
      peer_notif_delay: 600
      arp_interval: 0
      arp_all_targets: all
      arp_validate: none
      arp_missed_max: 5
      fail_over_mac: follow
      primary: m06bp2
      primary_reselect: always
      all_slaves_active: dropped
      min_links: 2
      lp_interval: 5
      resend_igmp: 8
      num_grat_arp: 4
      num_unsol_na: 4
    ports:
    - name: m06bp0
      priority: 20
      queue-id: 3
    - name: m06bp2
      priority: 5
      queue-id: 4
"#,
        )
        .expect("update bond options and ports");
        assert!(
            ip_json("m06bp1").get("master").is_none(),
            "removed bond port kept its controller"
        );
        assert_eq!(ip_json("m06bp2")["master"], "m06bond");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::ActiveBackup));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.miimon, Some(200));
        assert_eq!(options.updelay, Some(400));
        assert_eq!(options.downdelay, Some(200));
        assert_eq!(options.peer_notif_delay, Some(600));
        assert_eq!(options.use_carrier, Some(true));
        assert_eq!(options.arp_interval, Some(0));
        assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::All));
        assert_eq!(options.arp_validate, Some(zyri::BondArpValidate::None));
        assert_eq!(options.arp_missed_max, Some(5));
        assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::Follow));
        assert_eq!(options.primary.as_deref(), Some("m06bp2"));
        assert_eq!(
            options.primary_reselect,
            Some(zyri::BondPrimaryReselect::Always)
        );
        assert_eq!(
            options.all_ports_active,
            Some(zyri::BondAllPortActive::Dropped)
        );
        assert_eq!(options.min_links, Some(2));
        assert_eq!(options.lp_interval, Some(5));
        assert_eq!(options.resend_igmp, Some(8));
        assert_eq!(options.num_grat_arp, Some(4));
        assert_eq!(options.num_unsol_na, Some(4));
        let ports = config.ports.as_ref().expect("bond ports");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].name, "m06bp0");
        assert_eq!(ports[0].priority, Some(20));
        assert_eq!(ports[0].queue_id, Some(3));
        assert_eq!(ports[1].name, "m06bp2");
        assert_eq!(ports[1].priority, Some(5));
        assert_eq!(ports[1].queue_id, Some(4));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "active-backup");
        assert_eq!(details["miimon"], 200);
        assert_eq!(details["updelay"], 400);
        assert_eq!(details["downdelay"], 200);
        assert_eq!(details["peer_notify_delay"], 600);
        assert_eq!(details["use_carrier"], 1);
        assert_eq!(details["arp_all_targets"], "all");
        assert_eq!(
            details
                .get("arp_validate")
                .and_then(|value| value.as_str())
                .unwrap_or("none"),
            "none"
        );
        assert_eq!(details["arp_missed_max"], 5);
        assert_eq!(details["fail_over_mac"], "follow");
        assert_eq!(details["primary_reselect"], "always");
        assert_eq!(details["all_slaves_active"], 0);
        assert_eq!(details["min_links"], 2);
        assert_eq!(details["lp_interval"], 5);
        assert_eq!(details["resend_igmp"], 8);
        assert_eq!(details["num_peer_notif"], 4);
        assert_eq!(revision(&mut client), 2);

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
      priority: 25
      queue-id: 5
    - name: m06bp2
      priority: 7
      queue-id: 6
"#,
        )
        .expect("update bond ports");
        let config = observed_bond_config(&mut client, "m06bond");
        let ports = config.ports.as_ref().expect("bond ports");
        assert_eq!(ports[0].priority, Some(25));
        assert_eq!(ports[0].queue_id, Some(5));
        assert_eq!(ports[1].priority, Some(7));
        assert_eq!(ports[1].queue_id, Some(6));
        let slave = ip_json("m06bp0")["linkinfo"]["info_slave_data"].clone();
        assert_eq!(slave["prio"], 25);
        assert_eq!(slave["queue_id"], 5);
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
      priority: 25
      queue-id: 5
    - name: m06bp2
      priority: 7
      queue-id: 6
"#,
        )
        .expect("reapply bond ports");
        assert_eq!(revision(&mut client), 3);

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
        .expect("change bond mode to balance-rr");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::BalanceRr));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.packets_per_port, Some(4));
        let ports = config.ports.as_ref().expect("bond ports");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].name, "m06bp0");
        assert_eq!(ports[0].priority, None);
        assert_eq!(ports[1].name, "m06bp2");
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "balance-rr");
        assert_eq!(details["packets_per_slave"], 4);
        assert_eq!(revision(&mut client), 4);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: active-backup
    options:
      arp_interval: 100
      arp_ip_target: 192.0.2.1,192.0.2.2
      ns_ip6_target:
      - fd00::1
      - fd00::2
      arp_validate: filter_active
      arp_all_targets: all
      arp_missed_max: 5
      fail_over_mac: follow
      primary: m06bp0
      primary_reselect: failure
      use_carrier: true
      all_slaves_active: delivered
      min_links: 1
      lp_interval: 2
      resend_igmp: 4
      num_grat_arp: 2
      num_unsol_na: 2
    ports:
    - name: m06bp0
    - name: m06bp2
"#,
        )
        .expect("change bond to ARP active-backup");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::ActiveBackup));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.arp_interval, Some(100));
        assert_eq!(
            options.arp_ip_target.as_deref(),
            Some("192.0.2.1,192.0.2.2")
        );
        assert_eq!(
            options.ns_ip6_target.as_deref(),
            Some(
                [
                    "fd00::1".parse().expect("IPv6 target"),
                    "fd00::2".parse().expect("IPv6 target"),
                ]
                .as_slice()
            )
        );
        assert_eq!(
            options.arp_validate,
            Some(zyri::BondArpValidate::FilterActive)
        );
        assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::All));
        assert_eq!(options.arp_missed_max, Some(5));
        assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::Follow));
        assert_eq!(options.primary.as_deref(), Some("m06bp0"));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["arp_interval"], 100);
        assert_eq!(details["arp_ip_target"][0], "192.0.2.1");
        assert_eq!(details["ns_ip6_target"][0], "fd00::1");
        assert_eq!(details["arp_validate"], "filter_active");
        assert_eq!(details["arp_all_targets"], "all");
        assert_eq!(details["arp_missed_max"], 5);
        assert_eq!(details["fail_over_mac"], "follow");
        assert_eq!(revision(&mut client), 5);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: active-backup
    options:
      arp_interval: 200
      arp_ip_target: 192.0.2.10
      ns_ip6_target:
      - fd00::3
      arp_validate: all
      arp_all_targets: any
      arp_missed_max: 7
      fail_over_mac: none
      primary: m06bp2
      primary_reselect: always
      all_slaves_active: dropped
      min_links: 2
      lp_interval: 6
      resend_igmp: 9
      num_grat_arp: 5
      num_unsol_na: 5
"#,
        )
        .expect("update ARP bond options");
        let config = observed_bond_config(&mut client, "m06bond");
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.arp_interval, Some(200));
        assert_eq!(options.arp_ip_target.as_deref(), Some("192.0.2.10"));
        assert_eq!(
            options.ns_ip6_target.as_deref(),
            Some(["fd00::3".parse().expect("IPv6 target")].as_slice())
        );
        assert_eq!(options.arp_validate, Some(zyri::BondArpValidate::All));
        assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::Any));
        assert_eq!(options.arp_missed_max, Some(7));
        assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::None));
        assert_eq!(options.primary.as_deref(), Some("m06bp2"));
        assert_eq!(
            options.primary_reselect,
            Some(zyri::BondPrimaryReselect::Always)
        );
        assert_eq!(options.use_carrier, Some(true));
        assert_eq!(
            options.all_ports_active,
            Some(zyri::BondAllPortActive::Dropped)
        );
        assert_eq!(options.min_links, Some(2));
        assert_eq!(options.lp_interval, Some(6));
        assert_eq!(options.resend_igmp, Some(9));
        assert_eq!(options.num_grat_arp, Some(5));
        assert_eq!(options.num_unsol_na, Some(5));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["arp_interval"], 200);
        assert_eq!(details["arp_ip_target"][0], "192.0.2.10");
        assert_eq!(details["ns_ip6_target"][0], "fd00::3");
        assert_eq!(details["arp_validate"], "all");
        assert_eq!(details["arp_all_targets"], "any");
        assert_eq!(details["arp_missed_max"], 7);
        assert_eq!(details["fail_over_mac"], "none");
        assert_eq!(details["primary_reselect"], "always");
        assert_eq!(details["use_carrier"], 1);
        assert_eq!(details["all_slaves_active"], 0);
        assert_eq!(details["min_links"], 2);
        assert_eq!(details["lp_interval"], 6);
        assert_eq!(details["resend_igmp"], 9);
        assert_eq!(details["num_peer_notif"], 5);
        assert_eq!(revision(&mut client), 6);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: 802.3ad
    options:
      miimon: 100
      updelay: 100
      downdelay: 100
      peer_notif_delay: 100
      use_carrier: true
      lacp_rate: fast
      lacp_active: true
      xmit_hash_policy: layer3+4
      ad_select: actor_port_prio
      ad_actor_sys_prio: 100
      ad_actor_system: 02:00:00:00:00:01
      ad_user_port_key: 5
      all_slaves_active: delivered
      min_links: 1
      lp_interval: 2
      resend_igmp: 3
      num_grat_arp: 2
      num_unsol_na: 2
"#,
        )
        .expect("change bond to 802.3ad");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::Lacp));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.lacp_rate, Some(zyri::BondLacpRate::Fast));
        assert_eq!(options.lacp_active, Some(true));
        assert_eq!(
            options.xmit_hash_policy,
            Some(zyri::BondXmitHashPolicy::Layer34)
        );
        assert_eq!(options.ad_select, Some(zyri::BondAdSelect::ActorPortPrio));
        assert_eq!(options.ad_actor_sys_prio, Some(100));
        assert_eq!(
            options.ad_actor_system.as_deref(),
            Some("02:00:00:00:00:01")
        );
        assert_eq!(options.ad_user_port_key, Some(5));
        assert_eq!(
            options.all_ports_active,
            Some(zyri::BondAllPortActive::Delivered)
        );
        assert_eq!(options.min_links, Some(1));
        assert_eq!(options.lp_interval, Some(2));
        assert_eq!(options.resend_igmp, Some(3));
        assert_eq!(options.num_grat_arp, Some(2));
        assert_eq!(options.num_unsol_na, Some(2));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "802.3ad");
        assert_eq!(details["ad_lacp_rate"], "fast");
        assert_eq!(details["ad_lacp_active"], "on");
        assert_eq!(details["xmit_hash_policy"], "layer3+4");
        assert_eq!(details["ad_select"], "actor_port_prio");
        assert_eq!(details["ad_actor_sys_prio"], 100);
        assert_eq!(details["ad_actor_system"], "02:00:00:00:00:01");
        assert_eq!(details["ad_user_port_key"], 5);
        assert_eq!(revision(&mut client), 7);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: 802.3ad
    options:
      miimon: 200
      updelay: 400
      downdelay: 200
      peer_notif_delay: 600
      lacp_rate: slow
      lacp_active: false
      xmit_hash_policy: layer2
      ad_select: bandwidth
      ad_actor_sys_prio: 200
      ad_actor_system: 02:00:00:00:00:02
      ad_user_port_key: 7
      all_slaves_active: dropped
      min_links: 2
      lp_interval: 6
      resend_igmp: 5
      num_grat_arp: 4
      num_unsol_na: 4
"#,
        )
        .expect("update 802.3ad options");
        let config = observed_bond_config(&mut client, "m06bond");
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.miimon, Some(200));
        assert_eq!(options.updelay, Some(400));
        assert_eq!(options.downdelay, Some(200));
        assert_eq!(options.peer_notif_delay, Some(600));
        assert_eq!(options.use_carrier, Some(true));
        assert_eq!(options.lacp_rate, Some(zyri::BondLacpRate::Slow));
        assert_eq!(options.lacp_active, Some(false));
        assert_eq!(
            options.xmit_hash_policy,
            Some(zyri::BondXmitHashPolicy::Layer2)
        );
        assert_eq!(options.ad_select, Some(zyri::BondAdSelect::Bandwidth));
        assert_eq!(options.ad_actor_sys_prio, Some(200));
        assert_eq!(
            options.ad_actor_system.as_deref(),
            Some("02:00:00:00:00:02")
        );
        assert_eq!(options.ad_user_port_key, Some(7));
        assert_eq!(
            options.all_ports_active,
            Some(zyri::BondAllPortActive::Dropped)
        );
        assert_eq!(options.min_links, Some(2));
        assert_eq!(options.lp_interval, Some(6));
        assert_eq!(options.resend_igmp, Some(5));
        assert_eq!(options.num_grat_arp, Some(4));
        assert_eq!(options.num_unsol_na, Some(4));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["miimon"], 200);
        assert_eq!(details["updelay"], 400);
        assert_eq!(details["downdelay"], 200);
        assert_eq!(details["peer_notify_delay"], 600);
        assert_eq!(details["use_carrier"], 1);
        assert_eq!(details["ad_lacp_rate"], "slow");
        assert_eq!(details["ad_lacp_active"], "off");
        assert_eq!(details["xmit_hash_policy"], "layer2");
        assert_eq!(details["ad_select"], "bandwidth");
        assert_eq!(details["ad_actor_sys_prio"], 200);
        assert_eq!(details["ad_actor_system"], "02:00:00:00:00:02");
        assert_eq!(details["ad_user_port_key"], 7);
        assert_eq!(details["all_slaves_active"], 0);
        assert_eq!(details["min_links"], 2);
        assert_eq!(details["lp_interval"], 6);
        assert_eq!(details["resend_igmp"], 5);
        assert_eq!(details["num_peer_notif"], 4);
        assert_eq!(revision(&mut client), 8);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: balance-tlb
    options:
      tlb_dynamic_lb: false
      xmit_hash_policy: layer2+3
      min_links: 1
      lp_interval: 2
"#,
        )
        .expect("change bond to balance-tlb");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::BalanceTlb));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.tlb_dynamic_lb, Some(false));
        assert_eq!(
            options.xmit_hash_policy,
            Some(zyri::BondXmitHashPolicy::Layer23)
        );
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "balance-tlb");
        assert_eq!(details["tlb_dynamic_lb"], 0);
        assert_eq!(details["xmit_hash_policy"], "layer2+3");
        assert_eq!(revision(&mut client), 9);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: balance-alb
    options:
      tlb_dynamic_lb: true
      lp_interval: 3
"#,
        )
        .expect("change bond to balance-alb");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::BalanceAlb));
        let options = config.options.as_ref().expect("bond options");
        assert_eq!(options.tlb_dynamic_lb, Some(true));
        assert_eq!(options.lp_interval, Some(3));
        let details = ip_json("m06bond")["linkinfo"]["info_data"].clone();
        assert_eq!(details["mode"], "balance-alb");
        assert_eq!(details["tlb_dynamic_lb"], 1);
        assert_eq!(details["lp_interval"], 3);
        assert_eq!(revision(&mut client), 10);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: balance-xor
    options:
      xmit_hash_policy: encap3+4
"#,
        )
        .expect("change bond to balance-xor");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::BalanceXor));
        assert_eq!(
            config
                .options
                .as_ref()
                .and_then(|options| options.xmit_hash_policy),
            Some(zyri::BondXmitHashPolicy::Encap34)
        );
        assert_eq!(revision(&mut client), 11);

        apply_yaml(
            &mut client,
            r#"version: 1
interfaces:
- name: m06bond
  type: bond
  state: up
  bond:
    mode: broadcast
"#,
        )
        .expect("change bond to broadcast");
        let config = observed_bond_config(&mut client, "m06bond");
        assert_eq!(config.mode, Some(zyri::BondMode::Broadcast));
        assert_eq!(
            ip_json("m06bond")["linkinfo"]["info_data"]["mode"],
            "broadcast"
        );
        assert_eq!(revision(&mut client), 12);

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
- name: m06bp2
  type: dummy
  state: absent
"#,
        )
        .expect("remove bond");
        assert!(!ip_show("m06bond"));
        assert!(!ip_show("m06bp0"));
        assert!(!ip_show("m06bp1"));
        assert!(!ip_show("m06bp2"));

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
      group-addr: 01:80:C2:00:00:04
      group-fwd-mask: 16
      hash-max: 512
      mac-ageing-time: 600
      multicast-last-member-count: 12
      multicast-last-member-interval: 250
      multicast-membership-interval: 25000
      multicast-querier: false
      multicast-querier-interval: 26000
      multicast-query-interval: 12000
      multicast-query-response-interval: 1500
      multicast-query-use-ifaddr: false
      multicast-router: disabled
      multicast-snooping: false
      multicast-startup-query-count: 5
      multicast-startup-query-interval: 3500
      stp:
        enabled: true
        forward-delay: 25
        hello-time: 5
        max-age: 30
        priority: 20000
      vlan-filtering: true
      vlan-default-pvid: 3
      vlan-protocol: 802.1q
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
            let options = config.options.as_ref().expect("bridge options");
            assert_eq!(
                options.group_addr.as_deref(),
                Some("01:80:C2:00:00:04")
            );
            assert_eq!(options.group_fwd_mask, Some(16));
            assert_eq!(options.hash_max, Some(512));
            assert_eq!(options.mac_ageing_time, Some(600));
            assert_eq!(options.multicast_last_member_count, Some(12));
            assert_eq!(options.multicast_last_member_interval, Some(250));
            assert_eq!(options.multicast_membership_interval, Some(25000));
            assert_eq!(options.multicast_querier, Some(false));
            assert_eq!(options.multicast_querier_interval, Some(26000));
            assert_eq!(options.multicast_query_interval, Some(12000));
            assert_eq!(options.multicast_query_response_interval, Some(1500));
            assert_eq!(options.multicast_query_use_ifaddr, Some(false));
            assert_eq!(
                options.multicast_router,
                Some(zyri::LinuxBridgeMulticastRouterType::Disabled)
            );
            assert_eq!(options.multicast_snooping, Some(false));
            assert_eq!(options.multicast_startup_query_count, Some(5));
            assert_eq!(options.multicast_startup_query_interval, Some(3500));
            assert_eq!(options.vlan_filtering, Some(true));
            assert_eq!(options.vlan_default_pvid, Some(3));
            assert_eq!(
                options.vlan_protocol,
                Some(zyri::VlanProtocol::Ieee8021Q)
            );
            let stp = options.stp.as_ref().expect("stp options");
            assert_eq!(stp.enabled, Some(true));
            assert_eq!(stp.forward_delay, Some(25));
            assert_eq!(stp.hello_time, Some(5));
            assert_eq!(stp.max_age, Some(30));
            assert_eq!(stp.priority, Some(20000));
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
            assert_eq!(details["group_addr"], "01:80:c2:00:00:04");
            assert_eq!(details["group_fwd_mask"], "0x10");
            assert_eq!(details["mcast_hash_max"], 512);
            assert_eq!(details["ageing_time"], 60000);
            assert_eq!(details["mcast_last_member_cnt"], 12);
            assert_eq!(details["mcast_last_member_intvl"], 250);
            assert_eq!(details["mcast_membership_intvl"], 25000);
            assert_eq!(details["mcast_querier"], 0);
            assert_eq!(details["mcast_querier_intvl"], 26000);
            assert_eq!(details["mcast_query_intvl"], 12000);
            assert_eq!(details["mcast_query_response_intvl"], 1500);
            assert_eq!(details["mcast_query_use_ifaddr"], 0);
            assert_eq!(details["mcast_router"], 0);
            assert_eq!(details["mcast_snooping"], 0);
            assert_eq!(details["mcast_startup_query_cnt"], 5);
            assert_eq!(details["mcast_startup_query_intvl"], 3500);
            assert_eq!(details["vlan_filtering"], 1);
            assert_eq!(details["vlan_default_pvid"], 3);
            assert_eq!(details["vlan_protocol"], "802.1Q");
            assert_eq!(details["stp_state"], 1);
            assert_eq!(details["forward_delay"], 2500);
            assert_eq!(details["hello_time"], 500);
            assert_eq!(details["max_age"], 3000);
            assert_eq!(details["priority"], 20000);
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
      stp-hairpin-mode: false
      stp-path-cost: 300
      stp-priority: 20
      vlan:
        mode: trunk
        enable-native: true
        tag: 310
        trunk-tags:
        - id: 150
        - id-range:
            min: 220
            max: 230
    - name: m06br0p1
      stp-hairpin-mode: true
      stp-path-cost: 50
      stp-priority: 40
      vlan:
        mode: access
        tag: 315
    - name: m06br0p2
      stp-hairpin-mode: true
      stp-path-cost: 400
      stp-priority: 30
      vlan:
        mode: trunk
        enable-native: true
        tag: 350
        trunk-tags:
        - id: 160
- name: m06br0p2
  type: dummy
  state: up
"#,
            )
            .expect("update bridge port parameters and VLANs");
            assert_eq!(ifindex("m06br0"), updated_ifindex);
            assert!(ip_show("m06br0p2"), "added bridge port was not created");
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
            assert_eq!(ports.len(), 3);
            assert_eq!(ports[0].name, "m06br0p0");
            assert_eq!(ports[0].stp_hairpin_mode, Some(false));
            assert_eq!(ports[0].stp_path_cost, Some(300));
            assert_eq!(ports[0].stp_priority, Some(20));
            let p0_vlan = ports[0].vlan.as_ref().expect("p0 trunk vlan");
            assert_eq!(p0_vlan.mode, Some(zyri::LinuxBridgeVlanMode::Trunk));
            assert_eq!(p0_vlan.enable_native, Some(true));
            assert_eq!(p0_vlan.tag, Some(310));
            assert_eq!(
                p0_vlan.trunk_tags.as_deref(),
                Some(
                    [
                        zyri::LinuxBridgeVlanTrunkTag::Id(150),
                        zyri::LinuxBridgeVlanTrunkTag::IdRange(
                            zyri::LinuxBridgeVlanRange { min: 220, max: 230 }
                        ),
                    ]
                    .as_slice()
                )
            );
            assert_eq!(ports[1].name, "m06br0p1");
            assert_eq!(ports[1].stp_hairpin_mode, Some(true));
            assert_eq!(ports[1].stp_path_cost, Some(50));
            assert_eq!(ports[1].stp_priority, Some(40));
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(315));
            assert_eq!(ports[2].name, "m06br0p2");
            assert_eq!(ports[2].stp_hairpin_mode, Some(true));
            assert_eq!(ports[2].stp_path_cost, Some(400));
            assert_eq!(ports[2].stp_priority, Some(30));
            let p2_vlan = ports[2].vlan.as_ref().expect("p2 trunk vlan");
            assert_eq!(p2_vlan.mode, Some(zyri::LinuxBridgeVlanMode::Trunk));
            assert_eq!(p2_vlan.enable_native, Some(true));
            assert_eq!(p2_vlan.tag, Some(350));
            assert_eq!(
                p2_vlan.trunk_tags.as_deref(),
                Some([zyri::LinuxBridgeVlanTrunkTag::Id(160)].as_slice())
            );
            let p0_slave =
                ip_json("m06br0p0")["linkinfo"]["info_slave_data"].clone();
            assert_eq!(p0_slave["hairpin"], false);
            assert_eq!(p0_slave["cost"], 300);
            assert_eq!(p0_slave["priority"], 20);
            let p0_vlans = bridge_vlan_map("m06br0p0");
            assert!(p0_vlans.contains_key(&150), "{p0_vlans:?}");
            assert!(p0_vlans.contains_key(&220), "{p0_vlans:?}");
            assert!(p0_vlans.contains_key(&230), "{p0_vlans:?}");
            assert!(p0_vlans[&310].contains(&"PVID".to_owned()));
            assert!(!p0_vlans.contains_key(&100), "{p0_vlans:?}");
            let p1_vlans = bridge_vlan_map("m06br0p1");
            assert!(p1_vlans[&315].contains(&"PVID".to_owned()));
            let p2_vlans = bridge_vlan_map("m06br0p2");
            assert!(p2_vlans.contains_key(&160), "{p2_vlans:?}");
            assert!(p2_vlans[&350].contains(&"PVID".to_owned()));
            assert_eq!(revision(&mut client), 3);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    vlan:
      mode: trunk
      enable-native: true
      tag: 410
      trunk-tags:
      - id: 420
      - id-range:
          min: 430
          max: 440
"#,
            )
            .expect("update bridge self VLAN");
            assert_eq!(ifindex("m06br0"), updated_ifindex);
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let self_vlan = bridge
                .bridge
                .as_ref()
                .expect("bridge config")
                .vlan
                .as_ref()
                .expect("bridge self vlan");
            assert_eq!(self_vlan.mode, Some(zyri::LinuxBridgeVlanMode::Trunk));
            assert_eq!(self_vlan.enable_native, Some(true));
            assert_eq!(self_vlan.tag, Some(410));
            assert_eq!(
                self_vlan.trunk_tags.as_deref(),
                Some(
                    [
                        zyri::LinuxBridgeVlanTrunkTag::Id(420),
                        zyri::LinuxBridgeVlanTrunkTag::IdRange(
                            zyri::LinuxBridgeVlanRange { min: 430, max: 440 }
                        ),
                    ]
                    .as_slice()
                )
            );
            let self_vlans = bridge_vlan_map("m06br0");
            assert!(self_vlans.contains_key(&420), "{self_vlans:?}");
            assert!(self_vlans[&410].contains(&"PVID".to_owned()));
            assert_eq!(revision(&mut client), 4);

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
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(315));
            assert_eq!(ports[2].vlan.as_ref().and_then(|v| v.tag), Some(350));
            assert_eq!(revision(&mut client), 5);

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
            assert_eq!(ports.len(), 3);
            assert_eq!(ports[0].vlan.as_ref().and_then(|v| v.tag), Some(310));
            assert_eq!(ports[1].vlan.as_ref().and_then(|v| v.tag), Some(315));
            assert_eq!(ports[2].vlan.as_ref().and_then(|v| v.tag), Some(350));
            let details = ip_json("m06br0")["linkinfo"]["info_data"].clone();
            assert_eq!(details["stp_state"], 0);
            assert_eq!(details["forward_delay"], 1500);
            assert_eq!(revision(&mut client), 6);

            apply_yaml(
                &mut client,
                r#"version: 1
interfaces:
- name: m06br0
  type: linux-bridge
  state: up
  bridge:
    options:
      vlan-filtering: false
      vlan-default-pvid: 1
    vlan: {}
    ports:
    - name: m06br0p0
      stp-hairpin-mode: false
      stp-path-cost: 300
      stp-priority: 20
      vlan: {}
    - name: m06br0p1
      stp-hairpin-mode: true
      stp-path-cost: 50
      stp-priority: 40
      vlan: {}
    - name: m06br0p2
      stp-hairpin-mode: true
      stp-path-cost: 400
      stp-priority: 30
      vlan: {}
"#,
            )
            .expect("disable bridge VLAN filtering and clear VLANs");
            let state = running_state(&mut client);
            let Interface::LinuxBridge(bridge) =
                state.interface_by_name("m06br0").expect("observed bridge")
            else {
                panic!("m06br0 is not observed as a bridge");
            };
            let config = bridge.bridge.as_ref().expect("bridge config");
            let options = config.options.as_ref().expect("bridge options");
            assert_eq!(options.vlan_filtering, Some(false));
            assert_eq!(options.vlan_default_pvid, Some(1));
            assert!(config.vlan.is_none());
            let ports = config.ports.as_ref().expect("bridge ports");
            assert!(ports.iter().all(|port| port.vlan.is_none()));
            let details = ip_json("m06br0")["linkinfo"]["info_data"].clone();
            assert_eq!(details["vlan_filtering"], 0);
            assert_eq!(details["vlan_default_pvid"], 1);
            assert_eq!(revision(&mut client), 7);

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
- name: m06br0p2
  type: dummy
  state: absent
"#,
            )
            .expect("remove bridge");
            assert!(!ip_show("m06br0"));
            assert!(!ip_show("m06br0p0"));
            assert!(!ip_show("m06br0p1"));
            assert!(!ip_show("m06br0p2"));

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
- name: m06bp2
  type: dummy
  state: up
"#;
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse bond configuration")
}

fn observed_bond_config(client: &mut Client, name: &str) -> zyri::BondConfig {
    let state = running_state(client);
    let Interface::Bond(bond) =
        state.interface_by_name(name).expect("observed bond")
    else {
        panic!("{name} is not observed as a bond");
    };
    bond.bond.clone().expect("bond config")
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

fn bridge_vlan_map(name: &str) -> std::collections::BTreeMap<u16, Vec<String>> {
    let output = command_output("bridge", &["-j", "vlan", "show", "dev", name]);
    let value: serde_json::Value =
        serde_json::from_str(&output).expect("parse bridge vlan JSON");
    let Some(entries) = value.as_array().and_then(|entries| {
        entries
            .iter()
            .find(|entry| entry["ifname"] == name)
            .and_then(|entry| entry["vlans"].as_array())
    }) else {
        return std::collections::BTreeMap::new();
    };
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        let vid = entry["vlan"].as_u64().expect("VLAN id") as u16;
        let flags = entry["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|flag| flag.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        map.insert(vid, flags);
    }
    map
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
