// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "dns-cache", feature = "core-network"))]

use std::{
    env, fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use zyri::{
    DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, InterfaceKind,
    InterfaceProfile, LinkSelector, NETWORK_STATE_VERSION, NetworkState,
    ResolverDesired,
};
use zyri_ipc::{
    Client, Command, JobState, NetworkState as NipartNetworkState, ReplyPayload,
};
use zyrid::{Daemon, DaemonConfig};

const CHILD_ENV: &str = "ZYRI_M12_DNS_CHILD";
const TEST_NAME: &str = "resolver_and_cache_lifecycle";

#[test]
fn resolver_and_cache_lifecycle() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }
    let directory =
        PathBuf::from(format!("/tmp/zyri-m12-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).expect("create test directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("set test directory permissions");
    let socket = directory.join("control.sock");
    let state_directory = directory.join("state");
    let resolver = directory.join("resolv.conf");
    let original = directory.join("original-resolv.conf");
    fs::write(&original, "nameserver 203.0.113.53\n")
        .expect("write original resolver");
    symlink(&original, &resolver).expect("create resolver symlink");

    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.clone(),
            state_directory,
            resolver_path: resolver.clone(),
            restore_policy: zyri_ipc::RestorePolicy::Degraded,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )
    .expect("bind daemon");
    let stop = daemon.stop_handle();
    let daemon_thread = thread::spawn(move || daemon.run().expect("daemon"));
    wait_for_socket(&socket);
    let mut client = Client::connect(&socket).expect("connect client");

    // Static resolver ownership replaces the symlink.
    let mut desired = NetworkState {
        version: NETWORK_STATE_VERSION,
        profiles: vec![loopback_profile()],
        wifi: Vec::new(),
        virtual_links: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        resolver: Some(ResolverDesired {
            servers: vec!["192.0.2.53".parse().expect("server")],
            search_domains: vec!["example.test".to_owned()],
            options: vec!["ndots:2".to_owned()],
        }),
        cache: None,
    };
    apply(&mut client, desired.clone());
    assert!(!resolver.is_symlink(), "resolver symlink was not replaced");
    let content = fs::read_to_string(&resolver).expect("read resolver");
    assert!(content.contains("nameserver 192.0.2.53\n"));
    assert!(content.contains("search example.test\n"));
    assert!(content.contains("options ndots:2\n"));
    let status = status_of(&mut client);
    assert!(status.resolver_file.managed);
    assert!(status.dns_cache.groups.is_empty());
    assert!(!status.dns_cache.enabled);

    // Disabling resolver management restores the captured symlink.
    let mut disabled = desired.clone();
    disabled.resolver = None;
    apply(&mut client, disabled);
    assert!(resolver.is_symlink(), "restored resolver is not a symlink");
    assert_eq!(fs::read_link(&resolver).expect("resolver target"), original);

    // The cache binds locally and the resolver file points only at it.
    let upstream = TestDnsUpstream::start();
    desired.resolver = Some(ResolverDesired {
        servers: vec!["192.0.2.53".parse().expect("server")],
        search_domains: Vec::new(),
        options: Vec::new(),
    });
    desired.cache = Some(cache_config(upstream.address));
    apply(&mut client, desired.clone());
    let content = fs::read_to_string(&resolver).expect("read resolver");
    assert_eq!(
        content
            .lines()
            .filter(|line| line.starts_with("nameserver "))
            .collect::<Vec<_>>(),
        ["nameserver 127.0.0.1"]
    );
    let status = status_of(&mut client);
    assert!(status.dns_cache.enabled);
    assert_eq!(status.dns_cache.groups.len(), 1);
    assert!(!status.dns_cache.groups[0].dirty);
    assert!(status.dns_cache.groups[0].path_generation >= 2);
    assert!(status.dns_cache.groups[0].upstreams[0].path.is_some());

    let query = query_packet("example.test", 1);
    let response = udp_query((Ipv4Addr::LOCALHOST, 53).into(), &query);
    assert_eq!(zyri_dns_response_rcode(&response), 0);
    assert_eq!(upstream.queries(), 1);
    let _ = udp_query(
        (Ipv4Addr::LOCALHOST, 53).into(),
        &query_packet("example.test", 2),
    );
    assert_eq!(upstream.queries(), 1, "second query must hit the cache");
    let status = status_of(&mut client);
    assert!(status.dns_cache.hits >= 1);

    // Disabling the cache restores the configured resolver servers while
    // resolver ownership remains enabled.
    let mut without_cache = desired.clone();
    without_cache.cache = None;
    apply(&mut client, without_cache);
    let content = fs::read_to_string(&resolver).expect("read resolver");
    assert!(content.contains("nameserver 192.0.2.53\n"));
    assert!(!content.contains("nameserver 127.0.0.1\n"));
    let status = status_of(&mut client);
    assert!(!status.dns_cache.enabled);

    drop(client);
    stop.store(true, Ordering::Release);
    daemon_thread.join().expect("daemon lifecycle");
    // Graceful shutdown restores the original symlink.
    assert!(resolver.is_symlink(), "shutdown did not restore symlink");
    assert_eq!(fs::read_link(&resolver).expect("resolver target"), original);
    let _ = fs::remove_dir_all(directory);
}

fn loopback_profile() -> InterfaceProfile {
    InterfaceProfile {
        id: "loopback".to_owned(),
        selector: LinkSelector::Name("lo".to_owned()),
        kind: InterfaceKind::Loopback,
        up: true,
        auto_connect: false,
        mtu: None,
        mac_address: None,
        addresses: Vec::new(),
        dhcp4: None,
        ipv6: None,
    }
}

fn cache_config(upstream: SocketAddr) -> DnsCacheDesired {
    DnsCacheDesired {
        udp_bind: (Ipv4Addr::LOCALHOST, 53).into(),
        tcp_bind: Some((Ipv4Addr::LOCALHOST, 53).into()),
        max_entries: 64,
        max_bytes: 1024 * 1024,
        bind_resolver: true,
        default_group: "default".to_owned(),
        groups: vec![DnsGroupDesired {
            id: "default".to_owned(),
            domains: Vec::new(),
            upstreams: vec![DnsUpstreamDesired {
                address: upstream.ip(),
                port: upstream.port(),
                interface: None,
                mark: None,
            }],
        }],
    }
}

fn apply(client: &mut Client, desired: NetworkState) {
    let job = match client
        .execute(
            Command::Apply {
                configuration: zyri_ipc::to_yaml(
                    &NipartNetworkState::from_network_state(&desired),
                )
                .expect("configuration YAML"),
                job_deadline_ms: 30_000,
            },
            30_000,
        )
        .expect("start apply")
    {
        ReplyPayload::Job { job } => job,
        _ => panic!("apply did not return a job"),
    };
    let job = match client
        .execute(Command::WaitForJob { job_id: job.id }, 30_000)
        .expect("wait for apply")
    {
        ReplyPayload::Job { job } => job,
        _ => panic!("wait did not return a job"),
    };
    assert_eq!(
        job.state,
        JobState::Succeeded,
        "apply failed: {:?}",
        job.error
    );
}

fn status_of(client: &mut Client) -> zyri_ipc::Status {
    match client
        .execute(
            Command::Status {
                include_secrets: false,
                fresh: false,
            },
            5_000,
        )
        .expect("status")
    {
        ReplyPayload::Status { status } => *status,
        _ => panic!("unexpected status reply"),
    }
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
            "ZYRI_M12_DNS_CHILD=1",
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

fn query_packet(name: &str, id: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    for label in name.split('.') {
        packet.push(u8::try_from(label.len()).expect("label"));
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet
}

fn zyri_dns_response_rcode(packet: &[u8]) -> u8 {
    assert!(packet.len() >= 12);
    (u16::from_be_bytes([packet[2], packet[3]]) & 0x000f) as u8
}

fn udp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let socket =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    socket.send_to(packet, address).expect("send query");
    let mut buffer = vec![0_u8; 65_535];
    let length = socket.recv(&mut buffer).expect("receive reply");
    buffer.truncate(length);
    buffer
}

struct TestDnsUpstream {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl TestDnsUpstream {
    fn start() -> Self {
        let udp =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("upstream UDP");
        udp.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("upstream UDP timeout");
        let address = udp.local_addr().expect("upstream address");
        let tcp = TcpListener::bind(address).expect("upstream TCP");
        tcp.set_nonblocking(true).expect("upstream TCP nonblocking");
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let udp_queries = Arc::clone(&queries);
        let udp_stop = Arc::clone(&stop);
        let udp_handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            while !udp_stop.load(Ordering::Acquire) {
                match udp.recv_from(&mut buffer) {
                    Ok((length, peer)) => {
                        udp_queries.fetch_add(1, Ordering::AcqRel);
                        let response = upstream_response(&buffer[..length]);
                        let _ = udp.send_to(&response, peer);
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        let tcp_queries = Arc::clone(&queries);
        let tcp_stop = Arc::clone(&stop);
        let tcp_handle = thread::spawn(move || {
            while !tcp_stop.load(Ordering::Acquire) {
                let (mut stream, _) = match tcp.accept() {
                    Ok(connection) => connection,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut length = [0_u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut packet =
                    vec![0_u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut packet).is_err() {
                    continue;
                }
                tcp_queries.fetch_add(1, Ordering::AcqRel);
                let response = upstream_response(&packet);
                if stream
                    .write_all(
                        &u16::try_from(response.len())
                            .expect("response length")
                            .to_be_bytes(),
                    )
                    .is_ok()
                {
                    let _ = stream.write_all(&response);
                }
            }
        });
        Self {
            address,
            queries,
            stop,
            handles: vec![udp_handle, tcp_handle],
        }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::Acquire)
    }
}

impl Drop for TestDnsUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

fn upstream_response(query: &[u8]) -> Vec<u8> {
    assert!(query.len() >= 12);
    let mut response = query.to_vec();
    let flags = 0x8180_u16; // QR, RD, RA, NOERROR
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    // Echo the question and add one A answer with a compression pointer.
    let question_end = question_end(query);
    response.truncate(question_end);
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response[8..10].copy_from_slice(&0_u16.to_be_bytes());
    response[10..12].copy_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&300_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&[192, 0, 2, 1]);
    response
}

fn question_end(packet: &[u8]) -> usize {
    let mut offset = 12;
    loop {
        let length = packet[offset];
        offset += 1;
        if length == 0 {
            break;
        }
        offset += usize::from(length);
    }
    offset + 4
}
