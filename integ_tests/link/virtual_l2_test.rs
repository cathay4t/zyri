// SPDX-License-Identifier: Apache-2.0

use std::{
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    BaseInterface, BondConfig, BondInterface, BondMode, BondOptions,
    DummyInterface, Interface, InterfaceState, LinkId, LinuxBridgeConfig,
    LinuxBridgeInterface, LinuxBridgeOptions, LinuxBridgeStpOptions,
    ManagedVirtualLink, NetworkOperation, VethConfig, VethInterface,
};
use zyri_integ_tests::support::{NetworkNamespace, netns};
use zyri_netconf::NetworkExecutor;

fn base(name: &str) -> BaseInterface {
    BaseInterface {
        name: name.to_owned(),
        state: InterfaceState::Up,
        ..BaseInterface::default()
    }
}

fn link(name: &str, interface: Interface) -> ManagedVirtualLink {
    ManagedVirtualLink {
        profile: name.to_owned(),
        name: name.to_owned(),
        parent: None,
        interface,
    }
}

#[rstest]
fn virtual_l2_links_are_created_attached_and_deleted(netns: NetworkNamespace) {
    netns.run("virtual_l2_links_are_created_attached_and_deleted", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let dummy = link(
            "m06d0",
            Interface::Dummy(DummyInterface {
                base: base("m06d0"),
            }),
        );
        let veth = link(
            "m06v0",
            Interface::Veth(VethInterface {
                base: base("m06v0"),
                veth: Some(VethConfig {
                    peer: "m06v1".to_owned(),
                }),
            }),
        );
        let bridge = link(
            "m06br0",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06br0"),
                bridge: Some(LinuxBridgeConfig {
                    ports: None,
                    options: Some(LinuxBridgeOptions {
                        stp: Some(LinuxBridgeStpOptions {
                            enabled: Some(true),
                            ..LinuxBridgeStpOptions::default()
                        }),
                        ..LinuxBridgeOptions::default()
                    }),
                }),
            }),
        );
        let bond = link(
            "m06b0",
            Interface::Bond(BondInterface {
                base: base("m06b0"),
                bond: Some(BondConfig {
                    mode: Some(BondMode::ActiveBackup),
                    ports: None,
                    options: Some(BondOptions {
                        miimon: Some(100),
                        ..BondOptions::default()
                    }),
                }),
            }),
        );
        for link in [&dummy, &veth, &bridge, &bond] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", link.name)
                });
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

        let dummy_id = LinkId::new(ifindex("m06d0"));
        let veth_id = LinkId::new(ifindex("m06v0"));
        let bridge_id = LinkId::new(ifindex("m06br0"));
        let bond_id = LinkId::new(ifindex("m06b0"));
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
                .unwrap_or_else(|error| {
                    panic!("delete {}: {error}", link.name)
                });
        }
        assert!(
            !Command::new("ip")
                .args(["link", "show", "dev", "m06v1"])
                .status()
                .expect("show veth peer")
                .success()
        );
    });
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
