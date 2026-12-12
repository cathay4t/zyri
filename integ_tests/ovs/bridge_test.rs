// SPDX-License-Identifier: Apache-2.0

use std::{process::Command, thread, time::Duration};

use rstest::rstest;
use zyri::{
    BaseInterface, Interface, InterfaceState, ManagedVirtualLink,
    OvsBridgeConfig, OvsBridgeInterface, OvsBridgePortConfig,
};
use zyri_integ_tests::support::{Root, root};
use zyri_netconf::OvsClient;

#[rstest]
fn ovs_bridge_and_port_lifecycle(root: Root) {
    root.run("ovs_bridge_and_port_lifecycle", || {
        let bridge = format!("zyrib{}", std::process::id());
        let port = format!("zyrip{}", std::process::id());
        assert!(
            Command::new("ip")
                .args(["link", "add", &port, "type", "dummy"])
                .status()
                .expect("add dummy")
                .success()
        );
        let mut client = OvsClient::connect(std::path::Path::new(
            zyri_netconf::DEFAULT_OVSDB_SOCKET,
        ))
        .expect("connect OVSDB");
        let link = ManagedVirtualLink {
            profile: bridge.clone(),
            name: bridge.clone(),
            parent: None,
            interface: Interface::OvsBridge(OvsBridgeInterface {
                base: BaseInterface {
                    name: bridge.clone(),
                    state: InterfaceState::Up,
                    ..BaseInterface::default()
                },
                bridge: Some(OvsBridgeConfig {
                    ports: Some(vec![OvsBridgePortConfig {
                        name: port.clone(),
                        vlan: None,
                        link_aggregation: None,
                        external_ids: Some(
                            [("test".to_owned(), "yes".to_owned())]
                                .into_iter()
                                .collect(),
                        ),
                    }]),
                    external_ids: Some(
                        [("bridge".to_owned(), "test".to_owned())]
                            .into_iter()
                            .collect(),
                    ),
                    fail_mode: Some("secure".to_owned()),
                    datapath_type: None,
                }),
            }),
        };
        client.create_bridge(&link).expect("create OVS bridge");
        let bridges = client.bridges().expect("query OVS bridges");
        let found = bridges
            .iter()
            .find(|item| item.name == bridge)
            .expect("created bridge");
        assert_eq!(found.ports.len(), 2);
        assert_eq!(
            found.external_ids.get("bridge").map(String::as_str),
            Some("test")
        );
        client.delete_bridge(&bridge).expect("delete OVS bridge");
        let _ = Command::new("ip").args(["link", "del", &port]).status();
        thread::sleep(Duration::from_millis(20));
    });
}
