// SPDX-License-Identifier: Apache-2.0

use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use zyri::{
    BondMode, BondOptions, BridgeOptions, InterfaceKind, LinkId,
    LinkIncarnation, NetworkNamespaceId, VirtualLinkConfig,
    engine::{ManagedVirtualLink, NetworkOperation},
};
use zyri_netconf::linux::NetworkExecutor;

const CHILD_ENV: &str = "ZYRI_M06_NETNS_CHILD";
const TEST_NAME: &str = "virtual_l2_links_are_created_attached_and_deleted";

fn link(
    name: &str,
    kind: InterfaceKind,
    config: VirtualLinkConfig,
) -> ManagedVirtualLink {
    ManagedVirtualLink {
        network_namespace: current_namespace(),
        profile: name.to_owned(),
        name: name.to_owned(),
        kind,
        parent: None,
        config,
    }
}

#[test]
fn virtual_l2_links_are_created_attached_and_deleted() {
    if env::var_os(CHILD_ENV).is_none() {
        run_in_network_namespace();
        return;
    }
    let executor = NetworkExecutor::new();
    let deadline = || Instant::now() + Duration::from_secs(3);
    let dummy = link("m06d0", InterfaceKind::Dummy, VirtualLinkConfig::Dummy);
    let veth = link(
        "m06v0",
        InterfaceKind::Veth,
        VirtualLinkConfig::Veth {
            peer: "m06v1".to_owned(),
        },
    );
    let bridge = link(
        "m06br0",
        InterfaceKind::Bridge,
        VirtualLinkConfig::Bridge {
            ports: Vec::new(),
            options: BridgeOptions {
                stp: true,
                ..BridgeOptions::default()
            },
        },
    );
    let bond = link(
        "m06b0",
        InterfaceKind::Bond,
        VirtualLinkConfig::Bond {
            ports: Vec::new(),
            mode: BondMode::ActiveBackup,
            options: BondOptions {
                miimon: Some(100),
                ..BondOptions::default()
            },
        },
    );
    for link in [&dummy, &veth, &bridge, &bond] {
        executor
            .execute(
                &NetworkOperation::CreateVirtualLink(link.clone()),
                deadline(),
            )
            .unwrap_or_else(|error| panic!("create {}: {error}", link.name));
        assert!(
            command_output("ip", &["link", "show", "dev", &link.name])
                .contains(&link.name),
            "missing created link {}",
            link.name
        );
    }
    assert!(
        command_output("ip", &["link", "show", "dev", "m06v1"])
            .contains("m06v1")
    );

    let dummy_id = LinkId::new(
        current_namespace(),
        ifindex("m06d0"),
        LinkIncarnation::new(1),
    );
    let veth_id = LinkId::new(
        current_namespace(),
        ifindex("m06v0"),
        LinkIncarnation::new(1),
    );
    let bridge_id = LinkId::new(
        current_namespace(),
        ifindex("m06br0"),
        LinkIncarnation::new(1),
    );
    let bond_id = LinkId::new(
        current_namespace(),
        ifindex("m06b0"),
        LinkIncarnation::new(1),
    );
    executor
        .execute(
            &NetworkOperation::SetController {
                port: dummy_id,
                controller: Some(bridge_id),
            },
            deadline(),
        )
        .expect("attach bridge port");
    executor
        .execute(
            &NetworkOperation::SetController {
                port: veth_id,
                controller: Some(bond_id),
            },
            deadline(),
        )
        .expect("attach bond port");
    assert!(
        command_output("ip", &["-d", "link", "show", "dev", "m06d0"])
            .contains("master m06br0")
    );
    assert!(
        command_output("ip", &["-d", "link", "show", "dev", "m06v0"])
            .contains("master m06b0")
    );
    executor
        .execute(
            &NetworkOperation::SetController {
                port: dummy_id,
                controller: None,
            },
            deadline(),
        )
        .expect("detach bridge port");

    for link in [&bond, &bridge, &veth, &dummy] {
        executor
            .execute(
                &NetworkOperation::DeleteVirtualLink(link.clone()),
                deadline(),
            )
            .unwrap_or_else(|error| panic!("delete {}: {error}", link.name));
    }
    assert!(
        !Command::new("ip")
            .args(["link", "show", "dev", "m06v1"])
            .status()
            .expect("show veth peer")
            .success()
    );
}

fn run_in_network_namespace() {
    let executable = env::current_exe().expect("current test executable");
    let mut command = if effective_uid() == 0 {
        let mut command = Command::new("unshare");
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
        let mut command = Command::new("sudo");
        command.args([
            "-n",
            "env",
            "ZYRI_M06_NETNS_CHILD=1",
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

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run {program} {arguments:?}: {error}"));
    assert_output_success(output.status, program, arguments);
    String::from_utf8_lossy(&output.stdout).into_owned()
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
