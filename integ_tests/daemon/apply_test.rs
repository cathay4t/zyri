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
    NetworkNamespace, TestDirectory, netns, test_directory,
};
use zyri_ipc::{
    Client, Command, JobId, JobState, PersistenceSource, ReplyPayload,
    RestorePolicy,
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
        let missing = start_apply(&mut client, missing_configuration());
        let missing = wait_for_job(&mut client, missing);
        assert_eq!(missing.state, JobState::Failed);
        assert_eq!(
            missing.error.expect("missing-link error").code(),
            zyri::ErrorCode::DependencyUnavailable
        );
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

        let job = start_apply(&mut client, desired.clone());
        let job = wait_for_job(&mut client, job);
        assert_eq!(
            job.state,
            JobState::Succeeded,
            "apply failed: {:?}",
            job.error
        );
        assert_eq!(
            job.stages,
            [
                "queued", "prepare", "execute", "verify", "rollback",
                "finalize", "complete"
            ]
        );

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

        let repeated = start_apply(&mut client, desired.clone());
        let repeated = wait_for_job(&mut client, repeated);
        assert_eq!(
            repeated.state,
            JobState::Succeeded,
            "idempotent apply failed: {:?}",
            repeated.error
        );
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
                fresh: true,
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
        let cleanup = start_apply(&mut client, empty.clone());
        let cleanup = wait_for_job(&mut client, cleanup);
        assert_eq!(
            cleanup.state,
            JobState::Succeeded,
            "cleanup apply failed: {:?}",
            cleanup.error
        );

        let status = match execute(
            &mut client,
            Command::Status {
                include_secrets: false,
                fresh: true,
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
            let job = start_apply(&mut client, initial);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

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
            let job = start_apply(&mut client, fragment);
            let job = wait_for_job(&mut client, job);
            assert_eq!(
                job.state,
                JobState::Succeeded,
                "partial route apply failed: {:?}",
                job.error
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
                    fresh: true,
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
        let job = start_apply(&mut client, desired);
        let job = wait_for_job(&mut client, job);
        assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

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

        let job = start_up(&mut client, "zup-office");
        let job = wait_for_job(&mut client, job);
        assert_eq!(
            job.state,
            JobState::Succeeded,
            "up failed: {:?}",
            job.error
        );

        let status = match execute(
            &mut client,
            Command::Status {
                include_secrets: false,
                fresh: true,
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
            let job = start_apply(&mut client, desired);
            let job = wait_for_job(&mut client, job);
            assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

            let job = start_down(&mut client, "zdn-office");
            let job = wait_for_job(&mut client, job);
            assert_eq!(
                job.state,
                JobState::Succeeded,
                "down failed: {:?}",
                job.error
            );

            let status = match execute(
                &mut client,
                Command::Status {
                    include_secrets: false,
                    fresh: true,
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

            let job = start_up(&mut client, "zdn-office");
            let job = wait_for_job(&mut client, job);
            assert_eq!(
                job.state,
                JobState::Succeeded,
                "up after down failed: {:?}",
                job.error
            );
            let status = match execute(
                &mut client,
                Command::Status {
                    include_secrets: false,
                    fresh: true,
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
                fresh: true,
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

fn start_apply(client: &mut Client, configuration: NetworkState) -> JobId {
    match execute(
        client,
        Command::Apply {
            configuration_yaml: configuration
                .to_yaml()
                .expect("configuration YAML"),
            job_deadline_ms: 30_000,
            options: zyri_ipc::ApplyOptions::default(),
        },
    ) {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("apply did not return a job"),
    }
}

fn start_up(client: &mut Client, name: &str) -> JobId {
    match execute(
        client,
        Command::Up {
            name: name.to_owned(),
            job_deadline_ms: 30_000,
        },
    ) {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("up did not return a job"),
    }
}

fn start_down(client: &mut Client, name: &str) -> JobId {
    match execute(
        client,
        Command::Down {
            name: name.to_owned(),
            job_deadline_ms: 30_000,
        },
    ) {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("down did not return a job"),
    }
}

fn wait_for_job(client: &mut Client, job_id: JobId) -> zyri_ipc::JobDetails {
    match execute(client, Command::WaitForJob { job_id }) {
        ReplyPayload::Job { job } => job,
        _ => panic!("wait did not return a job"),
    }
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
