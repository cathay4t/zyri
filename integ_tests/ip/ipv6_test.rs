// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv6Addr},
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    BaseInterface, Dhcp4Config, EthernetInterface, Interface,
    InterfaceAutoConnect, InterfaceIpv4, InterfaceIpv6, InterfaceLinkState,
    InterfaceState, IpPrefix, RouterAdvertisementFacts,
};
use zyri_integ_tests::support::{NetworkNamespace, TestRuntime, netns};
use zyri_netconf::{
    Dhcp4Client, Dhcp4ExchangeRequest, Dhcp6Client, Dhcp6ExchangeRequest,
    Ipv6Host, NetworkExecutor, ObserverConfig, ObserverHandle, RaClient,
    RaSolicitRequest,
};
use zyrid::{plan_ipv6_kernel_state, ra_kernel_state};

const CLIENT: &str = "m09c0";
const SERVER: &str = "m09s0";
const RA_NAMESPACE: &str = "zyri-m09-ra";
const DHCP6_NAMESPACE: &str = "zyri-m09-dhcp6";
const DUAL_NAMESPACE: &str = "zyri-m09-dual";
const DAD_NAMESPACE: &str = "zyri-m09-dad";

#[rstest]
fn live_router_advertisement_slaac_and_router_lifetime(
    netns: NetworkNamespace,
) {
    netns.run(
        "live_router_advertisement_slaac_and_router_lifetime",
        || {
            let (_server, mut dnsmasq) = setup_network(
                RA_NAMESPACE,
                "2001:db8:6::1/64",
                None,
                Some(&[
                    "--dhcp-range=::,constructor:m09s0,ra-stateless",
                    "--dhcp-option=option6:dns-server,[2001:db8:6::53]",
                    "--dhcp-option=option6:domain-search,example.test",
                ]),
                Some("2,3"),
            );
            let source = wait_link_local(CLIENT);
            let profile = ipv6_profile();
            let runtime = TestRuntime::new();
            let observer = runtime
                .run(ObserverHandle::start(ObserverConfig::default()))
                .expect("observer");
            let initial_observed = observer
                .fresh(Duration::from_secs(3))
                .expect("initial observation");
            let link = initial_observed
                .interfaces
                .iter()
                .find(|link| link.name() == CLIENT)
                .cloned()
                .map(|mut link| {
                    if link.base().mtu.is_none() {
                        link.base_mut().mtu = Some(1500);
                    }
                    link
                })
                .unwrap_or_else(observed_link);
            Ipv6Host::new()
                .disable_kernel_autoconf(&link)
                .expect("disable kernel autoconf");
            let advertisements = RaClient::new()
                .solicit(
                    RaSolicitRequest {
                        profile: "lan",
                        link: &link,
                        network_key: "wired:mac:020000000901",
                        profile_generation: 1,
                        source: Some(source),
                    },
                    Instant::now() + Duration::from_secs(8),
                    || false,
                )
                .expect("router advertisements");
            let facts = merge_facts(advertisements);
            assert!(facts.has_active_router(unix_time_ms()));
            assert_eq!(facts.prefixes[0].prefix.prefix_len, 64);
            assert!(facts.prefixes[0].autonomous);
            assert_eq!(
                facts.dns_servers[0].address,
                "2001:db8:6::53".parse::<Ipv6Addr>().expect("DNS")
            );
            assert_eq!(facts.search_domains[0].domain, "example.test");

            let state = ra_kernel_state(
                &profile,
                &link,
                Some(&facts),
                0,
                unix_time_ms(),
            );
            let plan = plan_ipv6_kernel_state(
                &profile,
                None,
                Some(&state),
                &initial_observed,
            )
            .expect("RA plan");
            execute_operations(&plan);
            wait_address_not_tentative(
                &state.addresses[0].id.address.to_string(),
            );
            let observed = observer
                .fresh(Duration::from_secs(3))
                .expect("observation after SLAAC");
            let interface = observed
                .interface_by_id(state.addresses[0].id.link)
                .expect("observed link");
            let slaac = interface
                .base()
                .ipv6
                .as_ref()
                .and_then(|ipv6| ipv6.addresses.as_deref())
                .into_iter()
                .flatten()
                .find(|address| address.ip == state.addresses[0].id.address)
                .expect("observed SLAAC address");
            assert!(slaac.valid_life_time.is_some());
            assert!(slaac.preferred_life_time.is_some());
            assert!(
                command_output("ip", &["-6", "route", "show", "default"])
                    .contains("fe80::")
            );

            dnsmasq.as_mut().expect("dnsmasq").stop();
            thread::sleep(Duration::from_secs(5));
            let mut expired = facts;
            expired.prune(unix_time_ms());
            assert!(expired.routers.is_empty());
            let expired_state = ra_kernel_state(
                &profile,
                &link,
                Some(&expired),
                0,
                unix_time_ms(),
            );
            let observed = observer
                .fresh(Duration::from_secs(3))
                .expect("observation before withdrawal");
            let withdraw = plan_ipv6_kernel_state(
                &profile,
                Some(&state),
                Some(&expired_state),
                &observed,
            )
            .expect("withdraw router");
            execute_operations(&withdraw);
            assert!(
                command_output("ip", &["-6", "route", "show", "default"])
                    .is_empty()
            );

            let _restart = start_dnsmasq(
                RA_NAMESPACE,
                "2001:db8:6::1/64",
                Some(&[
                    "--dhcp-range=::,constructor:m09s0,ra-stateless",
                    "--dhcp-option=option6:dns-server,[2001:db8:6::53]",
                    "--dhcp-option=option6:domain-search,example.test",
                ]),
                Some("2,3"),
            );
            thread::sleep(Duration::from_millis(300));
            let advertisements = RaClient::new()
                .solicit(
                    RaSolicitRequest {
                        profile: "lan",
                        link: &link,
                        network_key: "wired:mac:020000000901",
                        profile_generation: 1,
                        source: Some(source),
                    },
                    Instant::now() + Duration::from_secs(8),
                    || false,
                )
                .expect("router reappearance");
            let mut reappeared = expired;
            for advertisement in advertisements {
                reappeared
                    .merge(advertisement, unix_time_ms())
                    .expect("merge reappearance");
            }
            assert!(reappeared.has_active_router(unix_time_ms()));
            let state = ra_kernel_state(
                &profile,
                &link,
                Some(&reappeared),
                0,
                unix_time_ms(),
            );
            let observed = observer
                .fresh(Duration::from_secs(3))
                .expect("observation before reappearance");
            let plan = plan_ipv6_kernel_state(
                &profile,
                Some(&expired_state),
                Some(&state),
                &observed,
            )
            .expect("restore router");
            execute_operations(&plan);
            assert!(
                command_output("ip", &["-6", "route", "show", "default"])
                    .contains("fe80::")
            );
        },
    );
}

#[rstest]
fn live_dhcpv6_address_prefix_and_dns(netns: NetworkNamespace) {
    netns.run("live_dhcpv6_address_prefix_and_dns", || {
        let (_server, _dnsmasq) = setup_network(
            DHCP6_NAMESPACE,
            "2001:db8:7::1/64",
            None,
            Some(&[
                "--dhcp-range=2001:db8:7::100,2001:db8:7::1ff,2m",
                "--dhcp-option=option6:dns-server,[2001:db8:7::53]",
                "--dhcp-option=option6:domain-search,example.test",
            ]),
            None,
        );
        wait_link_local(CLIENT);
        let link = observed_link();
        let onlink = vec![
            IpPrefix::new(
                IpAddr::V6("2001:db8:7::".parse().expect("prefix")),
                64,
            )
            .expect("prefix"),
        ];
        let lease = Dhcp6Client::new()
            .exchange(
                Dhcp6ExchangeRequest {
                    profile: "lan",
                    link: &link,
                    network_key: "wired:mac:020000000901",
                    profile_generation: 1,
                    iaid: 77,
                    stateless: false,
                    request_prefix_delegation: false,
                    onlink_prefixes: &onlink,
                    previous: None,
                },
                Instant::now() + Duration::from_secs(10),
                || false,
            )
            .expect("DHCPv6 lease");
        assert_eq!(lease.addresses.len(), 1);
        assert_eq!(lease.addresses[0].address.prefix_len, 64);
        let IpAddr::V6(address) = lease.addresses[0].address.address else {
            panic!("DHCPv6 returned a non-IPv6 address");
        };
        assert!(
            u128::from(address)
                >= u128::from("2001:db8:7::100".parse::<Ipv6Addr>().unwrap())
                && u128::from(address)
                    <= u128::from(
                        "2001:db8:7::1ff".parse::<Ipv6Addr>().unwrap()
                    )
        );
        assert_eq!(
            lease.dns_servers,
            ["2001:db8:7::53".parse::<Ipv6Addr>().expect("DNS")]
        );
        assert_eq!(lease.search_domains, ["example.test"]);
        assert!(!lease.server_duid.is_empty());

        let renewed = Dhcp6Client::new()
            .exchange(
                Dhcp6ExchangeRequest {
                    profile: "lan",
                    link: &link,
                    network_key: "wired:mac:020000000901",
                    profile_generation: 1,
                    iaid: lease.iaid,
                    stateless: false,
                    request_prefix_delegation: false,
                    onlink_prefixes: &onlink,
                    previous: Some(&lease),
                },
                Instant::now() + Duration::from_secs(10),
                || false,
            )
            .expect("DHCPv6 renewal");
        assert_eq!(renewed.addresses[0].address, lease.addresses[0].address);
        Dhcp6Client::new()
            .release(
                &link,
                &renewed,
                Instant::now() + Duration::from_secs(2),
                || false,
            )
            .expect("DHCPv6 release");
    });
}

#[rstest]
fn live_dhcpv4_and_dhcpv6_run_together(netns: NetworkNamespace) {
    netns.run("live_dhcpv4_and_dhcpv6_run_together", || {
        let (_server, _dnsmasq) = setup_network(
            DUAL_NAMESPACE,
            "2001:db8:8::1/64",
            Some("192.0.2.1/24"),
            Some(&[
                "--dhcp-range=192.0.2.100,192.0.2.110,1h",
                "--dhcp-range=2001:db8:8::100,2001:db8:8::1ff,2m",
                "--dhcp-option=option6:dns-server,[2001:db8:8::53]",
            ]),
            None,
        );
        wait_link_local(CLIENT);
        let link = observed_link();
        let ipv4_link = link.clone();
        let ipv6_link = link.clone();
        let ipv4 = thread::spawn(move || {
            let config = Dhcp4Config::default();
            Dhcp4Client::new().exchange(
                Dhcp4ExchangeRequest {
                    profile: "lan",
                    link: &ipv4_link,
                    config: &config,
                    network_key: "wired:mac:020000000901",
                    profile_generation: 1,
                    previous: None,
                },
                Instant::now() + Duration::from_secs(12),
                || false,
            )
        });
        let ipv6 = thread::spawn(move || {
            let onlink = vec![
                IpPrefix::new(
                    IpAddr::V6("2001:db8:8::".parse().expect("prefix")),
                    64,
                )
                .expect("prefix"),
            ];
            Dhcp6Client::new().exchange(
                Dhcp6ExchangeRequest {
                    profile: "lan",
                    link: &ipv6_link,
                    network_key: "wired:mac:020000000901",
                    profile_generation: 1,
                    iaid: 88,
                    stateless: false,
                    request_prefix_delegation: false,
                    onlink_prefixes: &onlink,
                    previous: None,
                },
                Instant::now() + Duration::from_secs(12),
                || false,
            )
        });
        let ipv4 = ipv4.join().expect("IPv4 worker").expect("IPv4 lease");
        let ipv6 = ipv6.join().expect("IPv6 worker").expect("IPv6 lease");
        assert!(matches!(ipv4.address.address, IpAddr::V4(_)));
        assert!(matches!(ipv6.addresses[0].address.address, IpAddr::V6(_)));
    });
}

#[rstest]
fn live_duplicate_address_detection(netns: NetworkNamespace) {
    netns.run("live_duplicate_address_detection", || {
        let (_server, _dnsmasq) =
            setup_network(DAD_NAMESPACE, "2001:db8:9::1/64", None, None, None);
        wait_link_local(CLIENT);
        wait_server_address_ready(DAD_NAMESPACE, SERVER, "2001:db8:9::1");
        let duplicate = "2001:db8:9::1/64";
        run_ip(&["-6", "addr", "add", duplicate, "dev", CLIENT]);
        thread::sleep(Duration::from_secs(2));

        let runtime = TestRuntime::new();
        let observer = runtime
            .run(ObserverHandle::start(ObserverConfig::default()))
            .expect("observer");
        let snapshot = observer
            .fresh(Duration::from_secs(3))
            .expect("fresh observation");
        let interface = snapshot
            .interface_by_name(CLIENT)
            .expect("observed client link");
        let duplicate = "2001:db8:9::1".parse::<Ipv6Addr>().expect("DAD");
        assert!(
            interface
                .base()
                .ipv6
                .as_ref()
                .and_then(|ipv6| ipv6.addresses.as_deref())
                .into_iter()
                .flatten()
                .all(|address| address.ip != IpAddr::V6(duplicate)),
            "DAD-failed addresses must not be exposed"
        );
    });
}

fn setup_network(
    namespace: &'static str,
    server_prefix: &str,
    server_ipv4: Option<&str>,
    extra_args: Option<&[&str]>,
    ra_param: Option<&str>,
) -> (NamespaceGuard, Option<ChildGuard>) {
    let server = NamespaceGuard::create(namespace);
    run_ip(&[
        "link",
        "add",
        CLIENT,
        "address",
        "02:00:00:00:09:01",
        "type",
        "veth",
        "peer",
        "name",
        SERVER,
        "netns",
        namespace,
    ]);
    run_ip(&["link", "set", CLIENT, "up"]);
    disable_kernel_autoconf(CLIENT);
    run_ip(&["-n", namespace, "link", "set", "lo", "up"]);
    run_ip(&["-n", namespace, "link", "set", SERVER, "up"]);
    run_ip(&[
        "-n",
        namespace,
        "-6",
        "addr",
        "add",
        server_prefix,
        "dev",
        SERVER,
    ]);
    if let Some(address) = server_ipv4 {
        run_ip(&["-n", namespace, "addr", "add", address, "dev", SERVER]);
    }
    let dnsmasq = extra_args
        .map(|_| start_dnsmasq(namespace, server_prefix, extra_args, ra_param));
    thread::sleep(Duration::from_millis(500));
    (server, dnsmasq)
}

fn start_dnsmasq(
    namespace: &'static str,
    _server_prefix: &str,
    extra_args: Option<&[&str]>,
    ra_param: Option<&str>,
) -> ChildGuard {
    let mut command = Command::new("ip");
    command.args(["netns", "exec", namespace, "dnsmasq"]);
    command.args([
        "--no-daemon",
        "--no-resolv",
        "--port=0",
        "--interface=m09s0",
        "--bind-interfaces",
        "--enable-ra",
    ]);
    if let Some(extra) = extra_args {
        command.args(extra);
    }
    if let Some(param) = ra_param {
        command.arg(format!("--ra-param=m09s0,{param}"));
    }
    ChildGuard::new(command.spawn().expect("start dnsmasq"))
}

fn merge_facts(
    advertisements: Vec<RouterAdvertisementFacts>,
) -> RouterAdvertisementFacts {
    let mut merged = advertisements
        .first()
        .cloned()
        .expect("at least one advertisement");
    for advertisement in advertisements.into_iter().skip(1) {
        merged
            .merge(advertisement, unix_time_ms())
            .expect("merge advertisement");
    }
    merged
}

fn execute_operations(plan: &zyri::Plan) {
    let executor = NetworkExecutor::new();
    for resource in &plan.resources {
        for operation in &resource.operations {
            executor
                .execute(
                    &operation.operation,
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap_or_else(|error| {
                    panic!("execute {:?}: {error}", operation.operation)
                });
        }
    }
}

fn wait_address_not_tentative(address: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let output = command_output("ip", &["-6", "-o", "addr", "show"]);
        if output.contains(address) && !output.contains("tentative") {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("address {address} did not leave tentative state");
}

fn wait_server_address_ready(namespace: &str, link: &str, address: &str) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let output = command_output(
            "ip",
            &["-n", namespace, "-6", "-o", "addr", "show", "dev", link],
        );
        if output.contains(address) && !output.contains("tentative") {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("server address {address} did not become ready");
}

fn wait_link_local(link: &str) -> Ipv6Addr {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let output =
            command_output("ip", &["-6", "-o", "addr", "show", "dev", link]);
        for line in output.lines() {
            if !line.contains("scope link") || line.contains("tentative") {
                continue;
            }
            for token in line.split_whitespace() {
                if let Some((address, _)) = token.split_once('/')
                    && let Ok(address) = address.parse::<Ipv6Addr>()
                    && address.segments()[0] & 0xffc0 == 0xfe80
                {
                    return address;
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("link {link} has no usable link-local address");
}

fn observed_link() -> Interface {
    let base = BaseInterface {
        name: CLIENT.to_owned(),
        kernel_iface_name: CLIENT.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Up),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:09:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:09:01".to_owned()),
        ifindex: ifindex(CLIENT),
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn ipv6_profile() -> Interface {
    Interface::Ethernet(EthernetInterface {
        base: BaseInterface {
            name: CLIENT.to_owned(),
            kernel_iface_name: CLIENT.to_owned(),
            profile_name: Some("lan".to_owned()),
            state: InterfaceState::Up,
            auto_connect: Some(InterfaceAutoConnect::Bool(true)),
            ipv4: Some(InterfaceIpv4 {
                enabled: Some(false),
                ..InterfaceIpv4::default()
            }),
            ipv6: Some(InterfaceIpv6 {
                enabled: Some(true),
                dhcp: Some(false),
                autoconf: Some(true),
                auto_route_metric: Some(1024),
                ..InterfaceIpv6::default()
            }),
            ..BaseInterface::default()
        },
    })
}

fn disable_kernel_autoconf(link: &str) {
    for setting in ["accept_ra", "autoconf"] {
        let path = format!("/proc/sys/net/ipv6/conf/{link}/{setting}");
        fs::write(&path, b"0")
            .unwrap_or_else(|error| panic!("write {path}: {error}"));
    }
}

fn run_ip(arguments: &[&str]) {
    let status = Command::new("ip")
        .args(arguments)
        .status()
        .unwrap_or_else(|error| panic!("run ip {arguments:?}: {error}"));
    assert_ip_success(status, arguments);
}

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run {program} {arguments:?}: {error}"));
    assert_output_success(output.status, program, arguments);
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn assert_ip_success(status: ExitStatus, arguments: &[&str]) {
    assert!(status.success(), "ip {arguments:?} failed with {status}");
}

fn assert_output_success(
    status: ExitStatus,
    program: &str,
    arguments: &[&str],
) {
    assert!(
        status.success(),
        "{program} {arguments:?} failed with {status}"
    );
}

fn ifindex(name: &str) -> u32 {
    let output = command_output("ip", &["-o", "link", "show", "dev", name]);
    output
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

struct NamespaceGuard {
    name: &'static str,
}

impl NamespaceGuard {
    fn create(name: &'static str) -> Self {
        run_ip(&["netns", "add", name]);
        Self { name }
    }
}

impl Drop for NamespaceGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "delete", self.name])
            .status();
    }
}
