// SPDX-License-Identifier: Apache-2.0

use std::{
    os::unix::fs::MetadataExt, process::Command, thread, time::Duration,
};

use rstest::rstest;
use zyri::{
    InterfaceKind, NetworkNamespaceId, OvsPort, VirtualLinkConfig,
    engine::ManagedVirtualLink,
};
use zyri_integ_tests::support::{Root, root};
use zyri_netconf::ovs::OvsClient;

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
            zyri_netconf::ovs::DEFAULT_OVSDB_SOCKET,
        ))
        .expect("connect OVSDB");
        let link = ManagedVirtualLink {
            network_namespace: NetworkNamespaceId::new(0, 0),
            profile: bridge.clone(),
            name: bridge.clone(),
            kind: InterfaceKind::OvsBridge,
            parent: None,
            config: VirtualLinkConfig::OvsBridge {
                ports: vec![OvsPort {
                    name: port.clone(),
                    interface: Some(port.clone()),
                    vlan: None,
                    external_ids: [("test".to_owned(), "yes".to_owned())]
                        .into_iter()
                        .collect(),
                    bond: None,
                }],
                external_ids: [("bridge".to_owned(), "test".to_owned())]
                    .into_iter()
                    .collect(),
                fail_mode: Some("secure".to_owned()),
                datapath_type: None,
            },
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

fn _namespace() -> NetworkNamespaceId {
    let metadata = std::fs::metadata("/proc/self/ns/net").expect("ns");
    NetworkNamespaceId::new(metadata.dev(), metadata.ino())
}
