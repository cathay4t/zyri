// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::symlink,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    BaseInterface, DnsCacheConfig, DnsResolver, DnsResolverClient, Interface,
    InterfaceState, LoopbackInterface, NetworkState, NipartDnsFallback,
    NipartDnsUpstreamGroup,
};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_configuration, netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload};
use zyrid::{Daemon, DaemonConfig};

#[rstest]
fn resolver_and_cache_lifecycle(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("resolver_and_cache_lifecycle", || {
        let directory = test_directory.path();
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
                config_directory: Some(
                    state_directory.with_file_name("config"),
                ),
                state_directory,
                resolver_path: resolver.clone(),
                restore_policy: zyri_ipc::RestorePolicy::Degraded,
                ..DaemonConfig::default()
            },
            zyrid::enabled_features(),
        )
        .expect("bind daemon");
        let stop = daemon.stop_handle();
        let daemon_thread =
            thread::spawn(move || daemon.run().expect("daemon"));
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect client");

        // Static resolver ownership replaces the symlink.
        let mut desired =
            NetworkState::from_interfaces(vec![loopback_profile()]);
        desired.dns_resolver = Some(DnsResolver {
            running: None,
            config: Some(DnsResolverClient {
                server: Some(vec!["192.0.2.53".to_owned()]),
                search: Some(vec!["example.test".to_owned()]),
                options: Some(vec!["ndots:2".to_owned()]),
            }),
            cache: None,
        });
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
        disabled.dns_resolver = Some(DnsResolver::default());
        apply(&mut client, disabled);
        assert!(resolver.is_symlink(), "restored resolver is not a symlink");
        assert_eq!(
            fs::read_link(&resolver).expect("resolver target"),
            original
        );

        // The cache binds locally and the resolver file points only at it.
        let upstream = TestDnsUpstream::start();
        desired.dns_resolver.as_mut().expect("dns resolver").config =
            Some(DnsResolverClient {
                server: Some(vec!["127.0.0.1".to_owned()]),
                search: None,
                options: None,
            });
        desired.dns_resolver.as_mut().expect("dns resolver").cache =
            Some(cache_config(upstream.address));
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

        // Disabling the cache restores the configured resolver servers while
        // resolver ownership remains enabled.
        let mut without_cache = desired.clone();
        without_cache
            .dns_resolver
            .as_mut()
            .expect("dns resolver")
            .cache = Some(DnsCacheConfig {
            enabled: false,
            ..DnsCacheConfig::default()
        });
        apply(&mut client, without_cache);
        let content = fs::read_to_string(&resolver).expect("read resolver");
        assert!(content.contains("nameserver 127.0.0.1\n"));
        let status = status_of(&mut client);
        assert!(!status.dns_cache.enabled);

        drop(client);
        stop.store(true, Ordering::Release);
        daemon_thread.join().expect("daemon lifecycle");
        // Graceful shutdown restores the original symlink.
        assert!(resolver.is_symlink(), "shutdown did not restore symlink");
        assert_eq!(
            fs::read_link(&resolver).expect("resolver target"),
            original
        );
    });
}

fn loopback_profile() -> Interface {
    Interface::Loopback(LoopbackInterface {
        base: BaseInterface {
            name: "lo".to_owned(),
            kernel_iface_name: "lo".to_owned(),
            profile_name: Some("loopback".to_owned()),
            state: InterfaceState::Up,
            ipv4: Some(zyri::InterfaceIpv4 {
                enabled: Some(false),
                ..zyri::InterfaceIpv4::default()
            }),
            ipv6: Some(zyri::InterfaceIpv6 {
                enabled: Some(false),
                ..zyri::InterfaceIpv6::default()
            }),
            ..BaseInterface::default()
        },
    })
}

fn cache_config(upstream: SocketAddr) -> DnsCacheConfig {
    DnsCacheConfig {
        enabled: true,
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)).to_string(),
        max_cache_size: Some(64),
        load_etc_hosts: true,
        fallback: NipartDnsFallback {
            auto_dns: false,
            nameservers: Vec::new(),
            disable_ipv6: false,
        },
        groups: vec![NipartDnsUpstreamGroup {
            name: "default".to_owned(),
            domains: Vec::new(),
            nameservers: vec![upstream.to_string()],
            disable_ipv6: false,
            from_dhcp: false,
        }],
    }
}

fn apply(client: &mut Client, desired: NetworkState) {
    apply_configuration(client, &desired).expect("apply");
}

fn status_of(client: &mut Client) -> zyri_ipc::Status {
    match client
        .execute(
            Command::Status {
                include_secrets: false,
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

#[rstest]
fn cache_bind_mismatch_is_rejected_and_preserves_resolver(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run(
        "cache_bind_mismatch_is_rejected_and_preserves_resolver",
        || {
            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            fs::write(&resolver, "nameserver 203.0.113.53\n")
                .expect("write original resolver");

            let daemon = Daemon::bind(
                DaemonConfig {
                    socket_path: socket.clone(),
                    config_directory: Some(
                        state_directory.with_file_name("config"),
                    ),
                    state_directory,
                    resolver_path: resolver.clone(),
                    restore_policy: zyri_ipc::RestorePolicy::Degraded,
                    ..DaemonConfig::default()
                },
                zyrid::enabled_features(),
            )
            .expect("bind daemon");
            let stop = daemon.stop_handle();
            let daemon_thread =
                thread::spawn(move || daemon.run().expect("daemon"));
            wait_for_socket(&socket);
            let mut client = Client::connect(&socket).expect("connect client");

            let mut desired =
                NetworkState::from_interfaces(vec![loopback_profile()]);
            desired.dns_resolver = Some(DnsResolver {
                running: None,
                config: Some(DnsResolverClient {
                    server: Some(vec!["192.0.2.53".to_owned()]),
                    search: Some(vec!["example.test".to_owned()]),
                    options: None,
                }),
                cache: None,
            });
            apply(&mut client, desired.clone());
            let previous =
                fs::read_to_string(&resolver).expect("read resolver");

            let mut invalid = desired.clone();
            invalid.dns_resolver.as_mut().expect("dns resolver").cache = Some(
                cache_config("127.0.0.1:53".parse().expect("cache address")),
            );
            let error = apply_configuration(&mut client, &invalid)
                .expect_err("cache bind not first server must be rejected");
            assert_eq!(error.code(), zyri::ErrorCode::InvalidRequest);
            assert_eq!(
                fs::read_to_string(&resolver).expect("read resolver"),
                previous,
                "failed apply must preserve the resolver file"
            );
            let status = status_of(&mut client);
            assert!(status.resolver_file.managed);
            assert!(!status.dns_cache.enabled);

            drop(client);
            stop.store(true, Ordering::Release);
            daemon_thread.join().expect("daemon lifecycle");
            assert_eq!(
                fs::read_to_string(&resolver).expect("read restored resolver"),
                "nameserver 203.0.113.53\n"
            );
        },
    );
}
