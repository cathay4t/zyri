// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use zyri_model::{
    DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, Error, IpFamily,
    ObservedSnapshot, RoutePathStatus,
};

use super::{
    DEFAULT_QUERY_TIMEOUT, DNS_RCODE_SERVFAIL, DnsServer, DnsServerOptions,
    RoutePath,
};
use crate::{
    codec::{FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, parse_query, parse_response},
    route::DnsEnvironment,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    Udp,
    Tcp,
}

type Handler = Arc<dyn Fn(&[u8], Wire) -> Vec<u8> + Send + Sync>;

struct TestUpstream {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl TestUpstream {
    fn start(handler: Handler) -> Self {
        Self::start_on(Ipv4Addr::LOCALHOST, handler)
    }

    fn start_on(ip: Ipv4Addr, handler: Handler) -> Self {
        let (udp, tcp) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind((ip, 0)).expect("bind upstream UDP");
                let address = udp.local_addr().expect("upstream address");
                match TcpListener::bind(address) {
                    Ok(tcp) => Some((udp, tcp)),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AddrInUse =>
                    {
                        None
                    }
                    Err(error) => panic!("bind upstream TCP: {error}"),
                }
            })
            .expect("find a shared upstream UDP/TCP port");
        udp.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set upstream UDP timeout");
        let address = udp.local_addr().expect("upstream address");
        tcp.set_nonblocking(true).expect("nonblocking upstream TCP");
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let udp_queries = Arc::clone(&queries);
        let udp_stop = Arc::clone(&stop);
        let udp_handler = Arc::clone(&handler);
        let udp_handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            while !udp_stop.load(Ordering::Acquire) {
                match udp.recv_from(&mut buffer) {
                    Ok((length, peer)) => {
                        udp_queries.fetch_add(1, Ordering::AcqRel);
                        let response =
                            udp_handler(&buffer[..length], Wire::Udp);
                        if !response.is_empty() {
                            let _ = udp.send_to(&response, peer);
                        }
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
        let tcp_handler = Arc::clone(&handler);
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
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let mut length = [0_u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut packet =
                    vec![0_u8; usize::from(u16::from_be_bytes(length))];
                if packet.is_empty() || stream.read_exact(&mut packet).is_err()
                {
                    continue;
                }
                tcp_queries.fetch_add(1, Ordering::AcqRel);
                let response = tcp_handler(&packet, Wire::Tcp);
                if let Ok(length) = u16::try_from(response.len())
                    && stream.write_all(&length.to_be_bytes()).is_ok()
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

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

struct FakeEnvironment {
    paths: Mutex<HashMap<IpAddr, RoutePath>>,
    default_path: RoutePath,
    interface: Mutex<Option<String>>,
}

impl FakeEnvironment {
    fn new() -> Self {
        Self {
            paths: Mutex::new(HashMap::new()),
            default_path: unicast_path(None),
            interface: Mutex::new(Some("eth0".to_owned())),
        }
    }

    fn set_path(&self, address: IpAddr, path: RoutePath) {
        self.paths.lock().expect("paths").insert(address, path);
    }
}

impl DnsEnvironment for FakeEnvironment {
    fn resolve_interface(
        &self,
        _profile: &str,
        _observed: Option<&ObservedSnapshot>,
    ) -> Option<String> {
        self.interface.lock().expect("interface").clone()
    }

    fn route_path(
        &self,
        address: IpAddr,
        _interface: Option<&str>,
        _mark: Option<u32>,
        _observed: Option<&ObservedSnapshot>,
    ) -> Result<RoutePath, Error> {
        Ok(self
            .paths
            .lock()
            .expect("paths")
            .get(&address)
            .cloned()
            .unwrap_or_else(|| self.default_path.clone()))
    }
}

fn unicast_path(gateway: Option<Ipv4Addr>) -> RoutePath {
    RoutePath::Unicast {
        family: IpFamily::Ipv4,
        table: 254,
        output_interface: None,
        source: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        gateway: gateway.map(IpAddr::V4),
        metric: Some(100),
        kind: "unicast".to_owned(),
    }
}

fn group(id: &str, domains: &[&str], upstream: SocketAddr) -> DnsGroupDesired {
    DnsGroupDesired {
        id: id.to_owned(),
        domains: domains.iter().map(|value| (*value).to_owned()).collect(),
        upstreams: vec![DnsUpstreamDesired {
            address: upstream.ip(),
            port: upstream.port(),
            interface: None,
            mark: None,
        }],
    }
}

fn desired(
    default_group: &str,
    groups: Vec<DnsGroupDesired>,
    max_entries: usize,
) -> DnsCacheDesired {
    DnsCacheDesired {
        default_group: default_group.to_owned(),
        groups,
        max_entries,
        ..DnsCacheDesired::default()
    }
}

fn start_server(
    desired: &DnsCacheDesired,
    environment: Arc<FakeEnvironment>,
    options: DnsServerOptions,
) -> DnsServer {
    DnsServer::start_with_options(
        desired,
        environment,
        None,
        DnsServerOptions {
            udp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
            tcp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
            upstream_timeout: Duration::from_millis(200),
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            ..options
        },
    )
    .expect("start DNS server")
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        encoded.push(u8::try_from(label.len()).expect("label"));
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

fn query(name: &str, id: u16, edns: bool) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&FLAG_RD.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&u16::from(edns).to_be_bytes());
    packet.extend_from_slice(&encode_name(name));
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    if edns {
        packet.push(0);
        packet.extend_from_slice(&41_u16.to_be_bytes());
        packet.extend_from_slice(&512_u16.to_be_bytes());
        packet.extend_from_slice(&0_u32.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
    }
    packet
}

fn answer_response(query: &[u8], ttl: u32, answers: u16) -> Vec<u8> {
    let parsed = parse_query(query).expect("query");
    let mut response = Vec::new();
    response.extend_from_slice(&parsed.id.to_be_bytes());
    response.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&answers.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..parsed.question_end]);
    for index in 0..answers {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&[
            192,
            0,
            2,
            u8::try_from(index % 250).expect("octet"),
        ]);
    }
    response
}

fn negative_response(query: &[u8], soa_minimum: u32) -> Vec<u8> {
    let parsed = parse_query(query).expect("query");
    let mut response = Vec::new();
    response.extend_from_slice(&parsed.id.to_be_bytes());
    response
        .extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA | 3).to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..parsed.question_end]);
    // SOA owner, type, class, TTL, RDLENGTH
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&6_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&300_u32.to_be_bytes());
    response.extend_from_slice(&22_u16.to_be_bytes());
    response.push(0);
    response.push(0);
    response.extend_from_slice(&1_u32.to_be_bytes());
    response.extend_from_slice(&3600_u32.to_be_bytes());
    response.extend_from_slice(&600_u32.to_be_bytes());
    response.extend_from_slice(&86_400_u32.to_be_bytes());
    response.extend_from_slice(&soa_minimum.to_be_bytes());
    response
}

fn truncated_response(query: &[u8]) -> Vec<u8> {
    let parsed = parse_query(query).expect("query");
    let mut response = query[..parsed.question_end].to_vec();
    response[2..4].copy_from_slice(
        &(FLAG_QR | FLAG_RD | FLAG_RA | FLAG_TC).to_be_bytes(),
    );
    response
}

fn udp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let socket =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client UDP");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    socket.send_to(packet, address).expect("send query");
    let mut buffer = vec![0_u8; 65_535];
    let length = socket.recv(&mut buffer).expect("receive reply");
    buffer.truncate(length);
    buffer
}

fn tcp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("connect TCP");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("TCP timeout");
    stream
        .write_all(
            &u16::try_from(packet.len())
                .expect("query length")
                .to_be_bytes(),
        )
        .expect("write length");
    stream.write_all(packet).expect("write query");
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).expect("read length");
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut response).expect("read reply");
    response
}

fn answer_handler(ttl: u32) -> Handler {
    Arc::new(move |query: &[u8], _wire: Wire| answer_response(query, ttl, 1))
}

#[test]
fn cache_hits_group_matching_and_only_changed_group_flushes() {
    let default = TestUpstream::start(answer_handler(300));
    let corp = TestUpstream::start_on(
        Ipv4Addr::new(127, 0, 0, 2),
        answer_handler(300),
    );
    let environment = Arc::new(FakeEnvironment::new());
    let server = start_server(
        &desired(
            "default",
            vec![
                group("default", &[], default.address),
                group("corp", &["example.test"], corp.address),
            ],
            64,
        ),
        Arc::clone(&environment),
        DnsServerOptions {
            udp_workers: 2,
            max_tcp_connections: 8,
            ..DnsServerOptions::default()
        },
    );
    let (udp, _tcp) = server.bound_addresses();

    let first = udp_query(udp, &query("host.example.test", 1, false));
    assert_eq!(parse_response(&first).expect("response").rcode, 0);
    assert_eq!(corp.queries(), 1);
    assert_eq!(default.queries(), 0);

    let _ = udp_query(udp, &query("host.example.test", 2, false));
    assert_eq!(corp.queries(), 1, "cache hit must not reach upstream");
    let _ = udp_query(udp, &query("other.test", 3, false));
    assert_eq!(default.queries(), 1);
    let _ = udp_query(udp, &query("host.example.test.evil", 4, false));
    assert_eq!(default.queries(), 2, "suffix must be label-aligned");

    // Unchanged paths do not flush.
    server.reconcile(None);
    let _ = udp_query(udp, &query("host.example.test", 5, false));
    assert_eq!(corp.queries(), 1);

    // A changed corp path flushes only corp.
    environment.set_path(
        corp.address.ip(),
        unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
    );
    server.reconcile(None);
    let _ = udp_query(udp, &query("host.example.test", 6, false));
    assert_eq!(corp.queries(), 2);
    let _ = udp_query(udp, &query("other.test", 7, false));
    assert_eq!(default.queries(), 2, "default cache must survive");

    let status = server.status();
    assert!(status.enabled);
    assert_eq!(status.groups.len(), 2);
    assert!(status.groups[1].path_generation >= 3);
    assert!(!status.groups[1].dirty);
    assert!(status.hits >= 2);
}

#[test]
fn negative_and_ttl_zero_caching() {
    let negative =
        TestUpstream::start(Arc::new(|query: &[u8], _wire: Wire| {
            negative_response(query, 60)
        }));
    let environment = Arc::new(FakeEnvironment::new());
    let server = start_server(
        &desired("default", vec![group("default", &[], negative.address)], 64),
        environment,
        DnsServerOptions::default(),
    );
    let (udp, _tcp) = server.bound_addresses();
    let first = udp_query(udp, &query("missing.test", 1, false));
    assert_eq!(parse_response(&first).expect("response").rcode, 3);
    let _ = udp_query(udp, &query("missing.test", 2, false));
    assert_eq!(negative.queries(), 1, "negative response was not cached");

    let zero = TestUpstream::start(answer_handler(0));
    let server = start_server(
        &desired("default", vec![group("default", &[], zero.address)], 64),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions::default(),
    );
    let (udp, _tcp) = server.bound_addresses();
    let _ = udp_query(udp, &query("zero.test", 1, false));
    let _ = udp_query(udp, &query("zero.test", 2, false));
    assert_eq!(zero.queries(), 2, "TTL zero must not be cached");
}

#[test]
fn truncated_udp_uses_tcp_and_respects_client_payload_size() {
    let upstream = TestUpstream::start(Arc::new(|query: &[u8], wire: Wire| {
        if wire == Wire::Udp {
            truncated_response(query)
        } else {
            answer_response(query, 300, 40)
        }
    }));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions::default(),
    );
    let (udp, tcp) = server.bound_addresses();

    let response = tcp_query(tcp, &query("large.test", 1, true));
    let parsed = parse_response(&response).expect("TCP response");
    assert!(!parsed.truncated);
    assert_eq!(parsed.records.len(), 40);

    let response = udp_query(udp, &query("large.test", 2, true));
    let parsed = parse_response(&response).expect("UDP response");
    assert!(parsed.truncated);
    assert!(parsed.flags & FLAG_TC != 0);
}

#[test]
fn malformed_packets_do_not_terminate_the_server() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions::default(),
    );
    let (udp, _tcp) = server.bound_addresses();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    socket.send_to(&[0xff; 3], udp).expect("malformed send");
    socket
        .send_to(&[0xc0, 0x0c, 0, 0], udp)
        .expect("second malformed send");
    let response = udp_query(udp, &query("example.test", 1, false));
    assert_eq!(parse_response(&response).expect("response").rcode, 0);
}

#[test]
fn disabled_cache_forwards_every_query() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 0),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions::default(),
    );
    let (udp, _tcp) = server.bound_addresses();
    let _ = udp_query(udp, &query("example.test", 1, false));
    let _ = udp_query(udp, &query("example.test", 2, false));
    assert_eq!(upstream.queries(), 2);
    assert_eq!(server.status().max_entries, 0);
}

#[test]
fn bind_conflict_returns_actionable_error() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions::default(),
    );
    let (udp, _tcp) = server.bound_addresses();
    let error = DnsServer::start_with_options(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
        None,
        DnsServerOptions {
            udp_bind: Some(udp),
            tcp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
            ..DnsServerOptions::default()
        },
    )
    .expect_err("bind conflict");
    assert_eq!(error.code(), zyri_model::ErrorCode::AlreadyExists);
    assert!(error.message().contains(&udp.to_string()));
}

#[test]
fn upstream_failure_backoff_recovers_after_expiry() {
    let respond = Arc::new(AtomicBool::new(false));
    let handler_respond = Arc::clone(&respond);
    let upstream = TestUpstream::start(Arc::new(move |query, _wire| {
        if handler_respond.load(Ordering::Acquire) {
            answer_response(query, 300, 1)
        } else {
            Vec::new()
        }
    }));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
        DnsServerOptions {
            upstream_timeout: Duration::from_millis(50),
            ..DnsServerOptions::default()
        },
    );
    let (udp, _tcp) = server.bound_addresses();
    let response = udp_query(udp, &query("example.test", 1, false));
    assert_eq!(
        parse_response(&response).expect("response").rcode,
        DNS_RCODE_SERVFAIL
    );
    let status = server.status();
    assert_eq!(status.upstream_failures, 1);
    assert_eq!(status.groups[0].upstreams[0].failure_count, 1);

    respond.store(true, Ordering::Release);
    thread::sleep(Duration::from_millis(1_100));
    let response = udp_query(udp, &query("example.test", 2, false));
    assert_eq!(parse_response(&response).expect("response").rcode, 0);
    assert_eq!(server.status().groups[0].upstreams[0].failure_count, 0);
}

#[test]
fn in_flight_response_spanning_generation_change_is_not_cached() {
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let arrived_handler = Arc::clone(&arrived);
    let release_handler = Arc::clone(&release);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_handler = Arc::clone(&calls);
    let upstream = TestUpstream::start(Arc::new(move |query, _wire| {
        if calls_handler.fetch_add(1, Ordering::AcqRel) == 0 {
            arrived_handler.wait();
            release_handler.wait();
        }
        answer_response(query, 300, 1)
    }));
    let environment = Arc::new(FakeEnvironment::new());
    let server = Arc::new(start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::clone(&environment),
        DnsServerOptions {
            upstream_timeout: Duration::from_secs(2),
            ..DnsServerOptions::default()
        },
    ));
    let (udp, _tcp) = server.bound_addresses();
    let packet = query("race.test", 1, false);
    let handle = thread::spawn(move || udp_query(udp, &packet));
    arrived.wait();
    environment.set_path(
        upstream.address.ip(),
        unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
    );
    server.reconcile(None);
    release.wait();
    let response = handle.join().expect("query thread");
    assert_eq!(parse_response(&response).expect("response").rcode, 0);
    assert_eq!(upstream.queries(), 1);

    let response = udp_query(udp, &query("race.test", 2, false));
    assert_eq!(parse_response(&response).expect("response").rcode, 0);
    assert_eq!(
        upstream.queries(),
        2,
        "in-flight old-generation response must not be cached"
    );
}

#[test]
fn status_exposes_route_paths_and_interface_failures() {
    let upstream = TestUpstream::start(answer_handler(300));
    let environment = Arc::new(FakeEnvironment::new());
    *environment.interface.lock().expect("interface") = None;
    let mut group = group("default", &[], upstream.address);
    group.upstreams[0].interface = Some("wan".to_owned());
    let server = start_server(
        &desired("default", vec![group], 64),
        Arc::clone(&environment),
        DnsServerOptions::default(),
    );
    let status = server.status();
    let path = status.groups[0].upstreams[0]
        .path
        .as_ref()
        .expect("path status");
    assert!(matches!(path, RoutePathStatus::Unreachable { .. }));
    assert!(!status.groups[0].dirty);

    *environment.interface.lock().expect("interface") = Some("eth0".to_owned());
    server.reconcile(None);
    let status = server.status();
    assert!(matches!(
        status.groups[0].upstreams[0].path,
        Some(RoutePathStatus::Unicast { .. })
    ));
}
