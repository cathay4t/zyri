// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use zyri::{
    InterfaceKind, InterfaceProfile, IpFamily, IpPrefix, LinkSelector,
    NETWORK_STATE_VERSION, NetworkState, StaticRoute, StaticRule,
};
use zyri_ipc::{
    Client, Command, JobId, JobState, NetworkState as NipartNetworkState,
    PersistenceSource, ReplyPayload, RestorePolicy,
};
use zyrid::{Daemon, DaemonConfig};

const CHILD_ENV: &str = "ZYRI_M04_APPLY_CHILD";
const TEST_NAME: &str = "apply_is_transactional_and_idempotent";

#[test]
fn apply_is_transactional_and_idempotent() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }

    let directory =
        PathBuf::from(format!("/tmp/zyri-m04-{}", std::process::id()));
    fs::create_dir(&directory).expect("create control directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("set control directory permissions");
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
        execute(&mut client, Command::ShowConfig),
        ReplyPayload::DesiredConfiguration {
            revision: 0,
            configuration: None,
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
            "queued", "prepare", "execute", "verify", "rollback", "finalize",
            "complete"
        ]
    );

    let shown = execute(&mut client, Command::ShowConfig);
    let ReplyPayload::DesiredConfiguration {
        revision,
        configuration: Some(shown),
    } = shown
    else {
        panic!("unexpected configuration reply");
    };
    assert_eq!(revision, 1);
    assert_eq!(
        shown,
        Box::new(NipartNetworkState::from_network_state(&desired))
    );

    let repeated = start_apply(&mut client, desired.clone());
    let repeated = wait_for_job(&mut client, repeated);
    assert_eq!(
        repeated.state,
        JobState::Succeeded,
        "idempotent apply failed: {:?}",
        repeated.error
    );
    let (revision, _) = match execute(&mut client, Command::ShowConfig) {
        ReplyPayload::DesiredConfiguration {
            revision,
            configuration,
        } => (revision, configuration),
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
    assert!(observed.addresses.iter().any(|address| {
        address.address == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
            && address.prefix_len == 32
    }));
    assert!(observed.routes.iter().any(|route| {
        route.id.table == 100
            && route.id.family == IpFamily::Ipv4
            && route.destination.is_some_and(|destination| {
                destination.address == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0))
                    && destination.prefix_len == 24
            })
    }));
    assert!(observed.rules.iter().any(|rule| {
        rule.id.priority == Some(4242)
            && rule.id.table == 100
            && rule.action == "to_table"
    }));
    assert_eq!(status.persistence.source, PersistenceSource::Primary);
    assert!(status.persistence.quarantined_files.is_empty());
    assert_eq!(status.secret_material.serialized(), "[redacted]");

    drop(client);
    stop.store(true, Ordering::Release);
    daemon_thread.join().expect("daemon lifecycle");

    let mut interrupted = desired.clone();
    interrupted.profiles[0].addresses.push(
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 32)
            .expect("stale address"),
    );
    write_pending_transaction(&state_directory, &interrupted);
    remove_managed_kernel_state();
    add_stale_transaction_state();
    let (stop, daemon_thread) = start_daemon(&socket, &state_directory);
    wait_for_socket(&socket);
    let mut client = Client::connect(&socket).expect("reconnect client");
    let ReplyPayload::DesiredConfiguration {
        revision,
        configuration: Some(restored),
    } = execute(&mut client, Command::ShowConfig)
    else {
        panic!("restarted daemon did not load configured state");
    };
    assert_eq!(revision, 1);
    assert_eq!(
        restored,
        Box::new(NipartNetworkState::from_network_state(&desired))
    );
    wait_for_restored_state(&mut client);
    assert!(
        !state_directory.join("pending/transaction-99.yml").exists(),
        "completed recovery journal was not removed"
    );

    let empty = NetworkState::empty();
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
    assert!(!observed.addresses.iter().any(|address| {
        address.address == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
            && address.prefix_len == 32
    }));
    assert!(!observed.routes.iter().any(|route| {
        route.id.table == 100
            && route.destination.is_some_and(|destination| {
                destination.address == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0))
                    && destination.prefix_len == 24
            })
    }));
    assert!(!observed.rules.iter().any(|rule| {
        rule.id.priority == Some(4242) && rule.id.table == 100
    }));

    stop.store(true, Ordering::Release);
    daemon_thread.join().expect("daemon lifecycle");
    let _ = fs::remove_dir_all(directory);
}

fn start_daemon(
    socket: &Path,
    state_directory: &Path,
) -> (
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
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

fn write_pending_transaction(state_directory: &Path, target: &NetworkState) {
    let path = state_directory.join("pending/transaction-99.yml");
    #[derive(serde::Serialize)]
    struct Pending<'a> {
        format_version: u16,
        transaction_id: u64,
        base_revision: u64,
        target: &'a NetworkState,
    }
    let pending = Pending {
        format_version: 1,
        transaction_id: 99,
        base_revision: 1,
        target,
    };
    fs::write(&path, zyri_ipc::to_yaml(&pending).expect("pending YAML"))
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
        if observed.addresses.iter().any(|address| {
            address.address == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
                && address.prefix_len == 32
        }) && observed.routes.iter().any(|route| {
            route.id.table == 100
                && route.destination.is_some_and(|destination| {
                    destination.address
                        == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0))
                        && destination.prefix_len == 24
                })
        }) && observed
            .rules
            .iter()
            .any(|rule| rule.id.priority == Some(4242) && rule.id.table == 100)
            && !observed.addresses.iter().any(|address| {
                address.address == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))
                    && address.prefix_len == 32
            })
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

fn missing_configuration() -> NetworkState {
    let mut desired = configuration();
    desired.profiles[0].selector = LinkSelector::Name("m04missing".to_owned());
    desired
}

fn configuration() -> NetworkState {
    let address =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 32)
            .expect("address");
    let destination =
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
            .expect("destination");
    NetworkState {
        version: NETWORK_STATE_VERSION,
        virtual_links: Vec::new(),
        wifi: Vec::new(),
        profiles: vec![InterfaceProfile {
            id: "loopback".to_owned(),
            selector: LinkSelector::Name("lo".to_owned()),
            kind: InterfaceKind::Loopback,
            up: true,
            auto_connect: false,
            mtu: None,
            mac_address: None,
            addresses: vec![address],
            dhcp4: None,
            ipv6: None,
        }],
        routes: vec![StaticRoute {
            profile: "loopback".to_owned(),
            destination: Some(destination),
            gateway: None,
            preferred_source: None,
            table: 100,
            metric: Some(42),
        }],
        rules: vec![StaticRule {
            profile: Some("loopback".to_owned()),
            family: IpFamily::Ipv4,
            priority: Some(4242),
            table: 100,
            source: Some(destination),
            destination: None,
            iifname: None,
            oifname: None,
            fwmark: None,
            fwmask: None,
        }],
        resolver: None,
        cache: None,
    }
}

fn start_apply(client: &mut Client, configuration: NetworkState) -> JobId {
    match execute(
        client,
        Command::Apply {
            configuration: zyri_ipc::to_yaml(
                &NipartNetworkState::from_network_state(&configuration),
            )
            .expect("configuration YAML"),
            job_deadline_ms: 30_000,
        },
    ) {
        ReplyPayload::Job { job } => job.id,
        _ => panic!("apply did not return a job"),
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

fn run_in_network_namespace() {
    let executable = env::current_exe().expect("current test executable");
    let mut command = if effective_uid() == 0 {
        let mut command = ProcessCommand::new("unshare");
        command.env(CHILD_ENV, "1");
        command.args([
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    } else {
        let mut command = ProcessCommand::new("sudo");
        command.args([
            "-n",
            "env",
            "ZYRI_M04_APPLY_CHILD=1",
            "unshare",
            "--net",
            "--fork",
            executable.to_str().expect("UTF-8 test executable"),
            "--exact",
            TEST_NAME,
            "--nocapture",
        ]);
        command
    };
    let status = command.status().expect("launch network-namespace test");
    assert!(
        status.success(),
        "network-namespace child failed with {status}"
    );
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}
