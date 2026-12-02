// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::MetadataExt,
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use zyri::{
    Dhcp4Config, ErrorCode, LinkId, LinkIncarnation, LinkUdevState,
    NetworkNamespaceId, ObservedLink, UdevState,
};
use zyri_netconf::linux::{Dhcp4Client, Dhcp4ExchangeRequest};

const CHILD_ENV: &str = "ZYRI_M08_DHCP_CHILD";
const TEST_NAME: &str = "live_dhcpv4_exchange_with_dnsmasq";
const CLIENT: &str = "m08c0";
const SERVER: &str = "m08s0";
const SERVER_NAMESPACE: &str = "zyri-m08-dhcp";
const DNSMASQ_ARGS: &[&str] = &[
    "--no-daemon",
    "--no-resolv",
    "--port=0",
    "--interface=m08s0",
    "--bind-interfaces",
    "--dhcp-range=192.0.2.100,192.0.2.110,1h",
    "--dhcp-option=option:router,192.0.2.1",
    "--dhcp-option=option:dns-server,192.0.2.53",
    "--dhcp-option=option:mtu,1400",
    "--dhcp-option=option:domain-search,example.test",
];

#[test]
#[ignore = "requires root, a private network namespace, and dnsmasq"]
fn live_dhcpv4_exchange_with_dnsmasq() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }

    let _server_namespace = NamespaceGuard::create(SERVER_NAMESPACE);
    run_ip(&[
        "link",
        "add",
        CLIENT,
        "address",
        "02:00:00:00:08:01",
        "type",
        "veth",
        "peer",
        "name",
        SERVER,
        "netns",
        SERVER_NAMESPACE,
    ]);
    run_ip(&["link", "set", CLIENT, "up"]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", "lo", "up"]);
    run_ip(&["-n", SERVER_NAMESPACE, "link", "set", SERVER, "up"]);
    run_ip(&[
        "-n",
        SERVER_NAMESPACE,
        "address",
        "add",
        "192.0.2.1/24",
        "dev",
        SERVER,
    ]);
    let mut dnsmasq = start_dnsmasq();
    thread::sleep(Duration::from_millis(300));

    let link = observed_link();
    let config = Dhcp4Config::default();
    let lease = Dhcp4Client::new()
        .exchange(
            Dhcp4ExchangeRequest {
                profile: "live",
                link: &link,
                config: &config,
                network_key: "wired:mac:020000000801",
                profile_generation: 1,
                previous: None,
            },
            Instant::now() + Duration::from_secs(10),
            || false,
        )
        .expect("acquire live DHCPv4 lease");
    assert!(match lease.address.address {
        IpAddr::V4(address) => {
            u32::from(address) >= u32::from(Ipv4Addr::new(192, 0, 2, 100))
                && u32::from(address)
                    <= u32::from(Ipv4Addr::new(192, 0, 2, 110))
        }
        IpAddr::V6(_) => false,
    });
    assert_eq!(lease.address.prefix_len, 24);
    assert_eq!(lease.server, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(lease.routes[0].gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(lease.dns_servers, [Ipv4Addr::new(192, 0, 2, 53)]);
    assert_eq!(lease.search_domains, ["example.test"]);
    assert_eq!(lease.mtu, Some(1400));

    let lease_address = match lease.address.address {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => panic!("DHCPv4 returned an IPv6 address"),
    };
    run_ip(&[
        "address",
        "add",
        &format!("{lease_address}/{}", lease.address.prefix_len),
        "dev",
        CLIENT,
    ]);
    let renewed = Dhcp4Client::new()
        .exchange(
            Dhcp4ExchangeRequest {
                profile: "live",
                link: &link,
                config: &config,
                network_key: "wired:mac:020000000801",
                profile_generation: 1,
                previous: Some(&lease),
            },
            Instant::now() + Duration::from_secs(8),
            || false,
        )
        .expect("renew live DHCPv4 lease");
    assert_eq!(renewed.address, lease.address);
    assert!(renewed.renewed_at_unix_ms >= lease.renewed_at_unix_ms);

    Dhcp4Client::new()
        .release(
            &link,
            &renewed,
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .expect("release live DHCPv4 lease");
    dnsmasq.stop();
    run_ip(&[
        "address",
        "del",
        &format!("{lease_address}/{}", lease.address.prefix_len),
        "dev",
        CLIENT,
    ]);

    let unavailable = Dhcp4Client::new()
        .exchange(
            Dhcp4ExchangeRequest {
                profile: "live",
                link: &link,
                config: &config,
                network_key: "wired:mac:020000000801",
                profile_generation: 1,
                previous: None,
            },
            Instant::now() + Duration::from_millis(500),
            || false,
        )
        .expect_err("server-unavailable exchange must time out");
    assert_eq!(unavailable.code(), ErrorCode::Timeout);

    let delayed_command = format!(
        "sleep 0.3; exec ip netns exec {SERVER_NAMESPACE} dnsmasq {}",
        DNSMASQ_ARGS.join(" ")
    );
    let mut delayed = ChildGuard::new(
        Command::new("sh")
            .args(["-c", &delayed_command])
            .spawn()
            .expect("start delayed dnsmasq"),
    );
    let delayed_lease = Dhcp4Client::new()
        .exchange(
            Dhcp4ExchangeRequest {
                profile: "live",
                link: &link,
                config: &config,
                network_key: "wired:mac:020000000801",
                profile_generation: 1,
                previous: None,
            },
            Instant::now() + Duration::from_secs(8),
            || false,
        )
        .expect("delayed server lease");
    let delayed_address = match delayed_lease.address.address {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => panic!("DHCPv4 returned an IPv6 address"),
    };
    run_ip(&[
        "address",
        "add",
        &format!("{delayed_address}/{}", delayed_lease.address.prefix_len),
        "dev",
        CLIENT,
    ]);
    Dhcp4Client::new()
        .release(
            &link,
            &delayed_lease,
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .expect("release delayed-server lease");
    delayed.stop();
}

fn start_dnsmasq() -> ChildGuard {
    let mut command = Command::new("ip");
    command.args(["netns", "exec", SERVER_NAMESPACE, "dnsmasq"]);
    command.args(DNSMASQ_ARGS);
    ChildGuard::new(command.spawn().expect("start dnsmasq"))
}

fn run_in_network_namespace() {
    let executable = env::current_exe().expect("current test executable");
    let status = if effective_uid() == 0 {
        Command::new("unshare")
            .env(CHILD_ENV, "1")
            .args([
                "--net",
                "--fork",
                executable.to_str().expect("UTF-8 test executable"),
                "--exact",
                TEST_NAME,
                "--ignored",
                "--nocapture",
            ])
            .status()
            .expect("launch network-namespace DHCP test")
    } else {
        Command::new("sudo")
            .args([
                "-n",
                "env",
                "ZYRI_M08_DHCP_CHILD=1",
                "unshare",
                "--net",
                "--fork",
                executable.to_str().expect("UTF-8 test executable"),
                "--exact",
                TEST_NAME,
                "--ignored",
                "--nocapture",
            ])
            .status()
            .expect("launch privileged network-namespace DHCP test")
    };
    assert!(
        status.success(),
        "network-namespace DHCP child failed with {status}"
    );
}

fn observed_link() -> ObservedLink {
    ObservedLink {
        id: LinkId::new(
            current_namespace(),
            ifindex(CLIENT),
            LinkIncarnation::new(1),
        ),
        name: CLIENT.to_owned(),
        alternative_names: Vec::new(),
        kind: Some("ethernet".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some("02:00:00:00:08:01".to_owned()),
        permanent_mac: Some("02:00:00:00:08:01".to_owned()),
        sysfs_path: None,
        admin_up: true,
        carrier: true,
        running: true,
        oper_state: "UP".to_owned(),
        udev: LinkUdevState {
            state: UdevState::Ready,
            identity: None,
            initialized_usec: None,
        },
        wifi_phy: None,
        address_network_key: None,
        phy_authorized: true,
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

fn current_namespace() -> NetworkNamespaceId {
    let metadata =
        fs::metadata("/proc/self/ns/net").expect("network namespace");
    NetworkNamespaceId::new(metadata.dev(), metadata.ino())
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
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
