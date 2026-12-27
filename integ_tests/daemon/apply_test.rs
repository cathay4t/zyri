// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command as ProcessCommand,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    AddressFamily, Interface, InterfaceState, IpPrefix, MAIN_ROUTE_TABLE,
    NetworkState, RouteEntry, RouteRuleEntry, RouteRuleState, RouteRules,
    RouteState, Routes,
};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, activate_profile, apply_configuration,
    deactivate_profile, netns, test_directory,
};
use zyri_ipc::{
    Client, Command, PersistenceSource, ReplyPayload, RestorePolicy,
};
use zyrid::{Daemon, DaemonConfig};

#[rstest]
fn apply_is_transactional_and_idempotent(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("apply_is_transactional_and_idempotent", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);

        let desired = configuration();
        let mut client = Client::connect(&socket).expect("connect client");
        let error = apply_configuration(&mut client, &missing_configuration())
            .expect_err("missing-link apply");
        assert_eq!(error.code(), zyri::ErrorCode::DependencyUnavailable);
        assert_eq!(
            execute(
                &mut client,
                Command::ShowConfig {
                    include_secrets: false,
                },
            ),
            ReplyPayload::DesiredConfiguration {
                revision: 0,
                configuration_yaml: None,
            }
        );

        apply_configuration(&mut client, &desired.clone()).expect("apply");

        let shown = execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        );
        let ReplyPayload::DesiredConfiguration {
            revision,
            configuration_yaml: Some(shown_yaml),
        } = shown
        else {
            panic!("unexpected configuration reply");
        };
        let shown: NetworkState =
            NetworkState::from_yaml(shown_yaml.as_bytes())
                .expect("parse shown configuration");
        assert_eq!(revision, 1);
        assert_eq!(shown, desired);

        apply_configuration(&mut client, &desired.clone()).expect("apply");
        let (revision, _) = match execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        ) {
            ReplyPayload::DesiredConfiguration {
                revision,
                configuration_yaml,
            } => (revision, configuration_yaml),
            _ => panic!("unexpected configuration reply"),
        };
        assert_eq!(revision, 1, "unchanged apply must not change revision");

        let status = match execute(
            &mut client,
            Command::Status {
                include_secrets: false,
            },
        ) {
            ReplyPayload::Status { status } => status,
            _ => panic!("unexpected status reply"),
        };
        let observed = status.observed.expect("fresh observation");
        assert!(has_address(&observed, "198.51.100.10", 32));
        assert!(has_route(&observed, 100, "203.0.113.0/24"));
        assert!(has_rule(&observed, 4242, 100));
        assert_eq!(status.persistence.source, PersistenceSource::Primary);
        assert!(status.persistence.quarantined_files.is_empty());
        assert_eq!(status.secret_material.serialized(), "[redacted]");

        drop(client);
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");

        let mut interrupted = desired.clone();
        let stale =
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 32)
                .expect("stale address");
        let interface = interrupted.interfaces.get_mut("loopback").unwrap();
        let ipv4 = interface.base_mut().ipv4.as_mut().expect("ipv4");
        ipv4.addresses.get_or_insert_with(Vec::new).push(
            zyri::InterfaceIpAddr {
                ip: stale.address,
                prefix_length: stale.prefix_len,
                valid_life_time: None,
                preferred_life_time: None,
            },
        );
        let runtime_directory = socket.parent().expect("socket parent");
        write_pending_transaction(runtime_directory, &interrupted);
        remove_managed_kernel_state();
        add_stale_transaction_state();
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("reconnect client");
        let ReplyPayload::DesiredConfiguration {
            revision,
            configuration_yaml: Some(restored_yaml),
        } = execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        )
        else {
            panic!("restarted daemon did not load configured state");
        };
        let restored: NetworkState =
            NetworkState::from_yaml(restored_yaml.as_bytes())
                .expect("parse restored configuration");
        assert_eq!(revision, 1);
        assert_eq!(restored, desired);
        wait_for_restored_state(&mut client);
        assert!(
            !runtime_directory
                .join("pending/transaction-99.yml")
                .exists(),
            "completed recovery journal was not removed"
        );

        let empty = cleanup_configuration();
        apply_configuration(&mut client, &empty.clone()).expect("apply");

        let status = match execute(
            &mut client,
            Command::Status {
                include_secrets: false,
            },
        ) {
            ReplyPayload::Status { status } => status,
            _ => panic!("unexpected status reply"),
        };
        let observed = status.observed.expect("fresh observation");
        assert!(!has_address(&observed, "198.51.100.10", 32));
        assert!(!has_route(&observed, 100, "203.0.113.0/24"));
        assert!(!has_rule(&observed, 4242, 100));

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn partial_route_apply_preserves_interface_configuration(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "partial_route_apply_preserves_interface_configuration",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect client");

            let initial: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
interfaces:
- name: papply0
  type: dummy
  state: up
  mtu: 1400
routes:
  config:
  - destination: 198.51.100.0/24
    next-hop-interface: papply0
    table-id: 100
"#,
            )
            .expect("initial partial-apply configuration");
            apply_configuration(&mut client, &initial).expect("apply");

            let fragment: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    next-hop-interface: papply0
    table-id: 100
"#,
            )
            .expect("route-only fragment");
            apply_configuration(&mut client, &fragment).expect("apply");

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
                panic!("unexpected saved configuration reply");
            };
            let saved: NetworkState =
                NetworkState::from_yaml(saved_yaml.as_bytes())
                    .expect("parse saved configuration");
            let saved_interface =
                saved.profile("papply0").expect("saved dummy");
            assert_eq!(saved_interface.mtu().expect("saved MTU"), Some(1400));
            let saved_routes = saved.configured_routes().expect("saved routes");
            assert!(saved_routes.iter().any(|route| {
                route.destination.is_some_and(|destination| {
                    destination.to_string() == "198.51.100.0/24"
                })
            }));
            assert!(saved_routes.iter().any(|route| {
                route.destination.is_some_and(|destination| {
                    destination.to_string() == "203.0.113.0/24"
                })
            }));
            assert!(
                saved_interface.base().ipv4.is_none()
                    && saved_interface.base().ipv6.is_none(),
                "route-only apply changed unrelated IP configuration"
            );

            let status = match execute(
                &mut client,
                Command::Status {
                    include_secrets: false,
                },
            ) {
                ReplyPayload::Status { status } => status,
                _ => panic!("unexpected status reply"),
            };
            let observed = status.observed.expect("fresh observation");
            let observed_dummy = observed
                .interface_by_name("papply0")
                .expect("running dummy");
            assert_eq!(observed_dummy.base().mtu, Some(1400));
            assert!(has_route(&observed, 100, "203.0.113.0/24"));

            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

#[rstest]
fn up_activates_a_saved_auto_connect_false_profile(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("up_activates_a_saved_auto_connect_false_profile", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: zup0
  profile-name: zup-office
  type: dummy
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.77
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 198.51.100.0/24
    next-hop-interface: zup0
"#,
        )
        .expect("auto-connect false configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        // Simulate the link being administratively down after the initial
        // apply. An explicit `up` must restore it even though auto-connect is
        // false.
        for arguments in [
            ["link", "set", "zup0", "down"],
            ["address", "flush", "dev", "zup0"],
        ] {
            let status = ProcessCommand::new("ip")
                .args(arguments)
                .status()
                .expect("run ip");
            assert!(status.success(), "failed to run ip {arguments:?}");
        }

        activate_profile(&mut client, "zup-office").expect("up");

        let status = match execute(
            &mut client,
            Command::Status {
                include_secrets: false,
            },
        ) {
            ReplyPayload::Status { status } => status,
            _ => panic!("unexpected status reply"),
        };
        let observed = status.observed.expect("fresh observation");
        let link = observed
            .interface_by_name("zup0")
            .expect("running dummy link");
        assert!(
            link.base().state.is_up(),
            "explicit up did not bring the link up"
        );
        assert!(has_address(&observed, "192.0.2.77", 24));
        assert!(has_route(&observed, MAIN_ROUTE_TABLE, "198.51.100.0/24"));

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
            panic!("unexpected saved configuration reply");
        };
        let saved: NetworkState =
            NetworkState::from_yaml(saved_yaml.as_bytes())
                .expect("parse saved configuration");
        let saved_profile = saved.profile("zup-office").expect("saved profile");
        assert_eq!(
            saved_profile.base().auto_connect,
            Some(zyri::InterfaceAutoConnect::Bool(false)),
            "up must not persist an auto-connect change"
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn down_deactivates_a_saved_profile_without_persisting(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "down_deactivates_a_saved_profile_without_persisting",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect client");

            let desired: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
interfaces:
- name: zdn0
  profile-name: zdn-office
  type: dummy
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.78
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 198.51.100.0/24
    next-hop-interface: zdn0
"#,
            )
            .expect("down configuration");
            apply_configuration(&mut client, &desired).expect("apply");

            deactivate_profile(&mut client, "zdn-office").expect("down");

            let status = match execute(
                &mut client,
                Command::Status {
                    include_secrets: false,
                },
            ) {
                ReplyPayload::Status { status } => status,
                _ => panic!("unexpected status reply"),
            };
            let observed = status.observed.expect("fresh observation");
            assert!(
                observed.interface_by_name("zdn0").is_none(),
                "virtual profile was not removed from the runtime state"
            );
            assert!(!has_address(&observed, "192.0.2.78", 24));
            assert!(!has_route(&observed, MAIN_ROUTE_TABLE, "198.51.100.0/24"));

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
                panic!("unexpected saved configuration reply");
            };
            let saved: NetworkState =
                NetworkState::from_yaml(saved_yaml.as_bytes())
                    .expect("parse saved configuration");
            assert_eq!(
                saved
                    .profile("zdn-office")
                    .expect("saved profile")
                    .base()
                    .state,
                InterfaceState::Up,
                "down must not persist a state change"
            );

            activate_profile(&mut client, "zdn-office").expect("up");
            let status = match execute(
                &mut client,
                Command::Status {
                    include_secrets: false,
                },
            ) {
                ReplyPayload::Status { status } => status,
                _ => panic!("unexpected status reply"),
            };
            let observed = status.observed.expect("fresh observation");
            assert!(observed.interface_by_name("zdn0").is_some());
            assert!(has_address(&observed, "192.0.2.78", 24));

            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

#[rstest]
fn route_rules_documented_properties_apply_observe_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "route_rules_documented_properties_apply_observe_and_remove",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect client");

            let desired: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
interfaces:
- name: rr0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
- name: rr1
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.10
      prefix-length: 24
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: rr0
    next-hop-address: 192.0.2.1
    table-id: 254
  - destination: 0.0.0.0/0
    next-hop-interface: rr1
    next-hop-address: 198.51.100.1
    table-id: 100
route-rules:
  config:
  - ip-from: 198.51.100.10/32
    priority: 100
    route-table: 100
  - family: ipv4
    fwmark: 16
    fwmask: 255
    priority: 101
    route-table: 100
  - family: ipv4
    fwmark: 32
    priority: 102
    route-table: 100
  - family: ipv4
    iif: rr1
    priority: 103
    route-table: 100
    suppress-prefix-length: 24
  - family: ipv4
    ip-from: 192.0.2.0/24
    priority: 104
    action: blackhole
  - family: ipv4
    priority: 105
    action: unreachable
  - family: ipv6
    priority: 106
    action: prohibit
"#,
            )
            .expect("documented route-rule configuration");
            apply_configuration(&mut client, &desired).expect("apply");

            let observed = observe(&mut client);
            assert!(has_route(&observed, 100, "0.0.0.0/0"));
            let rules = observed
                .route_rules
                .as_ref()
                .and_then(|rules| rules.running.as_deref())
                .expect("running route rules");
            let find = |priority: i64| {
                rules
                    .iter()
                    .find(|rule| rule.priority == Some(priority))
                    .unwrap_or_else(|| {
                        panic!(
                            "missing route rule priority {priority}: {rules:?}"
                        )
                    })
            };

            let source = find(100);
            assert_eq!(source.family, Some(AddressFamily::Ipv4));
            assert_eq!(source.source.as_deref(), Some("198.51.100.10/32"));
            assert_eq!(source.table_id, Some(100));

            let marked = find(101);
            assert_eq!(marked.fwmark, Some(16));
            assert_eq!(marked.fwmask, Some(255));
            assert_eq!(marked.table_id, Some(100));

            let mark_only = find(102);
            assert_eq!(mark_only.fwmark, Some(32));
            assert_eq!(mark_only.fwmask, None);
            assert_eq!(mark_only.table_id, Some(100));

            let suppressed = find(103);
            assert_eq!(suppressed.iif.as_deref(), Some("rr1"));
            assert_eq!(suppressed.suppress_prefix_length, Some(24));
            assert_eq!(suppressed.table_id, Some(100));

            let blackhole = find(104);
            assert_eq!(blackhole.source.as_deref(), Some("192.0.2.0/24"));
            assert_eq!(
                blackhole.action,
                Some(zyri::RouteRuleAction::Blackhole)
            );
            assert_eq!(blackhole.table_id, None);

            let unreachable = find(105);
            assert_eq!(
                unreachable.action,
                Some(zyri::RouteRuleAction::Unreachable)
            );
            assert_eq!(unreachable.table_id, None);

            let prohibit = find(106);
            assert_eq!(prohibit.family, Some(AddressFamily::Ipv6));
            assert_eq!(prohibit.action, Some(zyri::RouteRuleAction::Prohibit));
            assert_eq!(prohibit.table_id, None);

            let remove: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
route-rules:
  config:
  - family: ipv4
    ip-from: 198.51.100.10/32
    route-table: 100
    state: absent
  - family: ipv4
    action: blackhole
    priority: 104
    state: absent
"#,
            )
            .expect("route-rule removal configuration");
            apply_configuration(&mut client, &remove).expect("remove rules");

            let observed = observe(&mut client);
            assert!(
                has_route(&observed, 100, "0.0.0.0/0"),
                "removing a rule must keep its target route"
            );
            let rules = observed
                .route_rules
                .as_ref()
                .and_then(|rules| rules.running.as_deref())
                .expect("running route rules");
            assert!(
                !rules.iter().any(|rule| {
                    rule.priority == Some(100) || rule.priority == Some(104)
                }),
                "absent route rules were not removed: {rules:?}"
            );
            for priority in [101, 102, 103, 105, 106] {
                assert!(
                    rules.iter().any(|rule| rule.priority == Some(priority)),
                    "unrelated rule priority {priority} was removed: {rules:?}"
                );
            }

            let ignore: NetworkState = NetworkState::from_yaml(
                br#"
version: 1
route-rules:
  config:
  - family: ipv4
    action: unreachable
    priority: 105
    state: ignore
"#,
            )
            .expect("route-rule ignore configuration");
            apply_configuration(&mut client, &ignore).expect("ignore rule");
            let observed = observe(&mut client);
            assert!(
                observed
                    .route_rules
                    .as_ref()
                    .and_then(|rules| rules.running.as_deref())
                    .unwrap_or_default()
                    .iter()
                    .any(|rule| rule.priority == Some(105)),
                "ignoring a rule must leave the kernel rule intact"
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
                panic!("unexpected saved configuration reply");
            };
            let saved: NetworkState =
                NetworkState::from_yaml(saved_yaml.as_bytes())
                    .expect("parse saved configuration");
            let saved_rules = saved
                .route_rules
                .as_ref()
                .and_then(|rules| rules.config.as_deref())
                .unwrap_or_default();
            assert!(
                !saved_rules.iter().any(|rule| rule.priority == Some(105)),
                "ignored rule stayed in saved configuration: {saved_rules:?}"
            );
            assert!(
                saved_rules.iter().any(|rule| rule.priority == Some(101)),
                "ignoring one rule removed unrelated saved rules: \
                 {saved_rules:?}"
            );

            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
        },
    );
}

fn has_address(state: &NetworkState, address: &str, prefix_len: u8) -> bool {
    let address = address.parse::<IpAddr>().expect("test address");
    state.interfaces.iter().any(|interface| {
        interface
            .base()
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_deref())
            .into_iter()
            .flatten()
            .chain(
                interface
                    .base()
                    .ipv6
                    .as_ref()
                    .and_then(|ipv6| ipv6.addresses.as_deref())
                    .into_iter()
                    .flatten(),
            )
            .any(|item| item.ip == address && item.prefix_length == prefix_len)
    })
}

fn has_route(state: &NetworkState, table: u32, destination: &str) -> bool {
    state
        .routes
        .running
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|route| {
            route.table_id == Some(table)
                && route.destination.as_deref() == Some(destination)
        })
}

fn has_rule(state: &NetworkState, priority: i64, table: u32) -> bool {
    state
        .route_rules
        .as_ref()
        .and_then(|rules| rules.running.as_deref())
        .unwrap_or_default()
        .iter()
        .any(|rule| {
            rule.priority == Some(priority) && rule.table_id == Some(table)
        })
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
    let daemon_thread = thread::spawn(move || daemon.run().expect("daemon"));
    (stop, daemon_thread)
}

fn remove_managed_kernel_state() {
    for arguments in [
        vec!["address", "del", "198.51.100.10/32", "dev", "lo"],
        vec![
            "route",
            "del",
            "203.0.113.0/24",
            "table",
            "100",
            "dev",
            "lo",
        ],
        vec!["rule", "del", "priority", "4242", "table", "100"],
    ] {
        let status = ProcessCommand::new("ip")
            .args(arguments)
            .status()
            .expect("run ip");
        assert!(status.success(), "failed to remove managed kernel state");
    }
}

fn add_stale_transaction_state() {
    let status = ProcessCommand::new("ip")
        .args(["address", "add", "198.51.100.11/32", "dev", "lo"])
        .status()
        .expect("run ip");
    assert!(
        status.success(),
        "failed to add simulated interrupted state"
    );
}

fn write_pending_transaction(runtime_directory: &Path, target: &NetworkState) {
    let pending_directory = runtime_directory.join("pending");
    fs::create_dir_all(&pending_directory).expect("create pending directory");
    fs::set_permissions(&pending_directory, fs::Permissions::from_mode(0o700))
        .expect("set pending permissions");
    let path = pending_directory.join("transaction-99.yml");
    #[derive(serde::Serialize)]
    struct Pending<'a> {
        format_version: u16,
        transaction_id: u64,
        base_revision: u64,
        target: &'a NetworkState,
    }
    let pending = Pending {
        format_version: 2,
        transaction_id: 99,
        base_revision: 1,
        target,
    };
    fs::write(&path, rmsd_yaml::to_string(&pending).expect("pending YAML"))
        .expect("write pending transaction");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("set pending transaction permissions");
}

fn wait_for_restored_state(client: &mut Client) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let ReplyPayload::Status { status } = execute(
            client,
            Command::Status {
                include_secrets: false,
            },
        ) else {
            panic!("unexpected status reply");
        };
        let observed = status.observed.expect("fresh observation");
        if has_address(&observed, "198.51.100.10", 32)
            && has_route(&observed, 100, "203.0.113.0/24")
            && has_rule(&observed, 4242, 100)
            && !has_address(&observed, "198.51.100.11", 32)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for persisted state restore"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn cleanup_configuration() -> NetworkState {
    let mut state = NetworkState::from_interfaces(vec![Interface::Loopback(
        zyri::LoopbackInterface {
            base: zyri::BaseInterface {
                name: "lo".to_owned(),
                kernel_iface_name: "lo".to_owned(),
                profile_name: Some("loopback".to_owned()),
                state: InterfaceState::Absent,
                ..zyri::BaseInterface::default()
            },
        },
    )]);
    state.routes = Routes {
        running: None,
        config: Some(vec![RouteEntry {
            state: Some(RouteState::Absent),
            destination: None,
            next_hop_interface: Some("loopback".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: None,
            route_type: None,
            source: None,

            ..Default::default()
        }]),
    };
    state.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![RouteRuleEntry {
            state: Some(RouteRuleState::Absent),
            family: Some(zyri::AddressFamily::Ipv4),
            source: None,
            destination: None,
            priority: Some(4242),
            table_id: Some(100),
            fwmark: None,
            fwmask: None,
            action: None,
            iif: None,
            suppress_prefix_length: None,
        }]),
    });
    state
}

fn missing_configuration() -> NetworkState {
    let mut desired = configuration();
    let interface = desired.interfaces.get_mut("loopback").expect("loopback");
    interface.base_mut().name = "m04missing".to_owned();
    interface.base_mut().kernel_iface_name = "m04missing".to_owned();
    desired
}

fn configuration() -> NetworkState {
    let address =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 32)
            .expect("address");
    let destination =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
            .expect("destination");
    let mut state = NetworkState::from_interfaces(vec![Interface::Loopback(
        zyri::LoopbackInterface {
            base: zyri::BaseInterface {
                name: "lo".to_owned(),
                kernel_iface_name: "lo".to_owned(),
                profile_name: Some("loopback".to_owned()),
                state: InterfaceState::Up,
                ipv4: Some(zyri::InterfaceIpv4 {
                    enabled: Some(true),
                    addresses: Some(vec![zyri::InterfaceIpAddr {
                        ip: address.address,
                        prefix_length: address.prefix_len,
                        valid_life_time: None,
                        preferred_life_time: None,
                    }]),
                    ..zyri::InterfaceIpv4::default()
                }),
                ipv6: Some(zyri::InterfaceIpv6 {
                    enabled: Some(false),
                    ..zyri::InterfaceIpv6::default()
                }),
                ..zyri::BaseInterface::default()
            },
        },
    )]);
    state.routes.config = Some(vec![RouteEntry {
        state: None,
        destination: Some(destination.to_string()),
        next_hop_interface: Some("loopback".to_owned()),
        next_hop_address: None,
        metric: Some(42),
        table_id: Some(100),
        route_type: None,
        source: None,

        ..Default::default()
    }]);
    state.route_rules = Some(RouteRules {
        running: None,
        config: Some(vec![RouteRuleEntry {
            state: None,
            family: Some(AddressFamily::Ipv4),
            source: Some(destination.to_string()),
            destination: None,
            priority: Some(4242),
            table_id: Some(100),
            fwmark: None,
            fwmask: None,
            action: None,
            iif: None,
            suppress_prefix_length: None,
        }]),
    });
    state
}

fn execute(client: &mut Client, command: Command) -> ReplyPayload {
    client.execute(command, 30_000).expect("client command")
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

#[rstest]
fn extended_route_properties_apply_and_observe(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("extended_route_properties_apply_and_observe", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: rprop0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 198.51.100.0/24
    next-hop-interface: rprop0
    next-hop-address: 192.0.2.1
    table-id: 100
    metric: 50
    source: 192.0.2.10
    cwnd: 20
    initcwnd: 10
    initrwnd: 30
    mtu: 1400
    quickack: true
    advmss: 1360
"#,
        )
        .expect("route properties configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        let observed = observe(&mut client);
        let route = observed
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("198.51.100.0/24")
                    && route.table_id == Some(100)
            })
            .expect("running extended route");
        assert_eq!(route.next_hop_interface.as_deref(), Some("rprop0"));
        assert_eq!(route.next_hop_address.as_deref(), Some("192.0.2.1"));
        assert_eq!(route.metric, Some(50));
        assert_eq!(route.source.as_deref(), Some("192.0.2.10"));
        assert_eq!(route.cwnd, Some(20));
        assert_eq!(route.initcwnd, Some(10));
        assert_eq!(route.initrwnd, Some(30));
        assert_eq!(route.mtu, Some(1400));
        assert_eq!(route.quickack, Some(true));
        assert_eq!(route.advmss, Some(1360));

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
            panic!("unexpected saved configuration reply");
        };
        let saved: NetworkState =
            NetworkState::from_yaml(saved_yaml.as_bytes())
                .expect("parse saved configuration");
        let saved_route = &saved.routes.config.expect("saved routes")[0];
        assert_eq!(saved_route.cwnd, Some(20));
        assert_eq!(saved_route.initcwnd, Some(10));
        assert_eq!(saved_route.initrwnd, Some(30));
        assert_eq!(saved_route.mtu, Some(1400));
        assert_eq!(saved_route.quickack, Some(true));
        assert_eq!(saved_route.advmss, Some(1360));

        let remove: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 198.51.100.0/24
    table-id: 100
    state: absent
"#,
        )
        .expect("remove route configuration");
        apply_configuration(&mut client, &remove).expect("remove route");
        let observed = observe(&mut client);
        assert!(
            !observed
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| {
                    route.destination.as_deref() == Some("198.51.100.0/24")
                        && route.table_id == Some(100)
                })
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn non_unicast_routes_apply_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("non_unicast_routes_apply_and_remove", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    route-type: blackhole
    table-id: 100
    metric: 77
  - destination: 198.51.100.0/24
    route-type: unreachable
    table-id: 100
  - destination: 192.0.2.128/25
    route-type: prohibit
    table-id: 100
"#,
        )
        .expect("non-unicast configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        let observed = observe(&mut client);
        let routes = observed.routes.running.as_deref().unwrap_or_default();
        let find = |destination: &str| {
            routes
                .iter()
                .find(|route| {
                    route.destination.as_deref() == Some(destination)
                        && route.table_id == Some(100)
                })
                .expect("running non-unicast route")
        };
        assert_eq!(
            find("203.0.113.0/24").route_type,
            Some(zyri::RouteType::Blackhole)
        );
        assert_eq!(find("203.0.113.0/24").metric, Some(77));
        assert_eq!(
            find("198.51.100.0/24").route_type,
            Some(zyri::RouteType::Unreachable)
        );
        assert_eq!(
            find("192.0.2.128/25").route_type,
            Some(zyri::RouteType::Prohibit)
        );

        let remove: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    table-id: 100
    state: absent
  - destination: 198.51.100.0/24
    table-id: 100
    state: absent
  - destination: 192.0.2.128/25
    table-id: 100
    state: absent
"#,
        )
        .expect("remove non-unicast routes");
        apply_configuration(&mut client, &remove).expect("remove routes");
        let observed = observe(&mut client);
        assert!(
            !observed
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| {
                    route.table_id == Some(100)
                        && matches!(
                            route.destination.as_deref(),
                            Some(
                                "203.0.113.0/24"
                                    | "198.51.100.0/24"
                                    | "192.0.2.128/25"
                            )
                        )
                })
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn ecmp_routes_apply_with_weights(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("ecmp_routes_apply_with_weights", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: recmp0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: false
- name: recmp1
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.10
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 203.0.113.0/24
    next-hop-interface: recmp0
    next-hop-address: 192.0.2.1
    table-id: 100
    metric: 100
    weight: 2
  - destination: 203.0.113.0/24
    next-hop-interface: recmp1
    next-hop-address: 198.51.100.1
    table-id: 100
    metric: 100
    weight: 4
"#,
        )
        .expect("ECMP configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        let observed = observe(&mut client);
        let routes = observed
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|route| {
                route.destination.as_deref() == Some("203.0.113.0/24")
                    && route.table_id == Some(100)
            })
            .collect::<Vec<_>>();
        assert_eq!(routes.len(), 2, "ECMP hops should be flattened");
        assert!(
            routes.iter().any(|route| {
                route.next_hop_interface.as_deref() == Some("recmp0")
                    && route.next_hop_address.as_deref() == Some("192.0.2.1")
                    && route.weight == Some(2)
            }),
            "{routes:?}"
        );
        assert!(
            routes.iter().any(|route| {
                route.next_hop_interface.as_deref() == Some("recmp1")
                    && route.next_hop_address.as_deref() == Some("198.51.100.1")
                    && route.weight == Some(4)
            }),
            "{routes:?}"
        );
        let output = zyri_integ_tests::support::command_output(
            "ip",
            &["route", "show", "table", "100"],
        );
        assert!(output.contains("weight 2"), "{output}");
        assert!(output.contains("weight 4"), "{output}");

        apply_configuration(&mut client, &desired).expect("reapply");
        let ReplyPayload::DesiredConfiguration { revision, .. } = execute(
            &mut client,
            Command::ShowConfig {
                include_secrets: false,
            },
        ) else {
            panic!("unexpected saved configuration reply");
        };
        assert_eq!(revision, 1, "unchanged ECMP apply must be idempotent");

        let remove: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    table-id: 100
    state: absent
"#,
        )
        .expect("remove ECMP routes");
        apply_configuration(&mut client, &remove).expect("remove routes");
        let observed = observe(&mut client);
        assert!(
            !observed
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| {
                    route.destination.as_deref() == Some("203.0.113.0/24")
                        && route.table_id == Some(100)
                })
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

fn observe(client: &mut Client) -> NetworkState {
    let ReplyPayload::Status { status } = execute(
        client,
        Command::Status {
            include_secrets: false,
        },
    ) else {
        panic!("unexpected status reply");
    };
    status.observed.expect("fresh observation")
}

#[rstest]
fn ipv6_route_properties_and_blackhole_apply(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("ipv6_route_properties_and_blackhole_apply", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: r6prop0
  type: dummy
  state: up
  ipv4:
    enabled: false
  ipv6:
    enabled: true
    dhcp: false
    autoconf: false
    address:
    - ip: 2001:db8::10
      prefix-length: 64
routes:
  config:
  - destination: 2001:db8:1::/64
    next-hop-interface: r6prop0
    next-hop-address: 2001:db8::1
    table-id: 100
    metric: 50
    source: 2001:db8::10
    cwnd: 20
    initcwnd: 10
    initrwnd: 30
    mtu: 1400
    quickack: true
    advmss: 1360
  - destination: 2001:db8:dead::/48
    route-type: blackhole
    table-id: 100
    metric: 77
"#,
        )
        .expect("IPv6 route configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        let observed = observe(&mut client);
        let routes = observed.routes.running.as_deref().unwrap_or_default();
        let route = routes
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("2001:db8:1::/64")
                    && route.table_id == Some(100)
            })
            .expect("running IPv6 route");
        assert_eq!(route.metric, Some(50));
        assert_eq!(route.source.as_deref(), Some("2001:db8::10"));
        assert_eq!(route.cwnd, Some(20));
        assert_eq!(route.initcwnd, Some(10));
        assert_eq!(route.initrwnd, Some(30));
        assert_eq!(route.mtu, Some(1400));
        assert_eq!(route.quickack, Some(true));
        assert_eq!(route.advmss, Some(1360));

        let blackhole = routes
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("2001:db8:dead::/48")
                    && route.table_id == Some(100)
            })
            .expect("running IPv6 blackhole route");
        assert_eq!(blackhole.route_type, Some(zyri::RouteType::Blackhole));
        assert_eq!(blackhole.metric, Some(77));

        let remove: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 2001:db8:1::/64
    table-id: 100
    state: absent
  - destination: 2001:db8:dead::/48
    table-id: 100
    state: absent
"#,
        )
        .expect("remove IPv6 routes");
        apply_configuration(&mut client, &remove).expect("remove routes");
        let observed = observe(&mut client);
        assert!(
            !observed
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| route.table_id == Some(100) && {
                    matches!(
                        route.destination.as_deref(),
                        Some("2001:db8:1::/64" | "2001:db8:dead::/48")
                    )
                })
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn special_route_type_change_and_loopback_target(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("special_route_type_change_and_loopback_target", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    route-type: blackhole
    table-id: 100
    metric: 77
  - destination: 198.18.0.0/24
    route-type: blackhole
    next-hop-interface: lo
    table-id: 100
"#,
        )
        .expect("non-unicast configuration");
        apply_configuration(&mut client, &desired).expect("apply");

        let observed = observe(&mut client);
        let routes = observed.routes.running.as_deref().unwrap_or_default();
        let route = routes
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("203.0.113.0/24")
                    && route.table_id == Some(100)
            })
            .expect("blackhole route");
        assert_eq!(route.route_type, Some(zyri::RouteType::Blackhole));
        let loopback_route = routes
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("198.18.0.0/24")
                    && route.table_id == Some(100)
            })
            .expect("loopback-targeted blackhole route");
        assert_eq!(loopback_route.route_type, Some(zyri::RouteType::Blackhole));
        assert_eq!(loopback_route.next_hop_interface, None);

        let replace: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    route-type: prohibit
    table-id: 100
    metric: 77
"#,
        )
        .expect("replace special route type");
        apply_configuration(&mut client, &replace).expect("replace type");
        let observed = observe(&mut client);
        let routes = observed.routes.running.as_deref().unwrap_or_default();
        let route = routes
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("203.0.113.0/24")
                    && route.table_id == Some(100)
            })
            .expect("replaced prohibit route");
        assert_eq!(route.route_type, Some(zyri::RouteType::Prohibit));

        let remove: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    table-id: 100
    state: absent
  - destination: 198.18.0.0/24
    table-id: 100
    state: absent
"#,
        )
        .expect("remove special routes");
        apply_configuration(&mut client, &remove).expect("remove routes");

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn route_quickack_false_is_applied(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("route_quickack_false_is_applied", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: rqa0
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 203.0.113.0/24
    next-hop-interface: rqa0
    next-hop-address: 192.0.2.1
    table-id: 100
    quickack: false
"#,
        )
        .expect("quickack false configuration");
        apply_configuration(&mut client, &desired).expect("apply");
        let observed = observe(&mut client);
        let route = observed
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|route| {
                route.destination.as_deref() == Some("203.0.113.0/24")
            })
            .expect("quickack route");
        assert!(
            route.quickack.is_none() || route.quickack == Some(false),
            "unexpected quickack state: {route:?}"
        );

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}

#[rstest]
fn non_unicast_route_is_restored_after_daemon_restart(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("non_unicast_route_is_restored_after_daemon_restart", || {
        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        let desired: NetworkState = NetworkState::from_yaml(
            br#"
version: 1
routes:
  config:
  - destination: 203.0.113.0/24
    route-type: blackhole
    table-id: 100
    metric: 77
"#,
        )
        .expect("blackhole configuration");
        apply_configuration(&mut client, &desired).expect("apply");
        assert!(
            observe(&mut client)
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| {
                    route.destination.as_deref() == Some("203.0.113.0/24")
                        && route.route_type == Some(zyri::RouteType::Blackhole)
                })
        );

        drop(client);
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");

        let status = ProcessCommand::new("ip")
            .args([
                "route",
                "del",
                "blackhole",
                "203.0.113.0/24",
                "table",
                "100",
            ])
            .status()
            .expect("run ip route del");
        assert!(status.success());

        let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let observed = observe(&mut client);
            let restored = observed
                .routes
                .running
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|route| {
                    route.destination.as_deref() == Some("203.0.113.0/24")
                        && route.table_id == Some(100)
                        && route.route_type == Some(zyri::RouteType::Blackhole)
                });
            if restored {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for blackhole route restore"
            );
            thread::sleep(Duration::from_millis(20));
        }

        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
    });
}
