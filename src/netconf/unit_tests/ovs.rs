// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    thread,
};

use serde_json::{Value, json};
use zyri::{
    BaseInterface, Interface, InterfaceState, ManagedVirtualLink, OvsBond,
    OvsBridgeConfig, OvsBridgeInterface, OvsBridgePortConfig, OvsVlan,
};

use super::OvsClient;

struct TestSocket {
    path: PathBuf,
}

impl TestSocket {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir()
            .join(format!("zyri-ovs-{}-{name}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TestSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_server(
    socket: &TestSocket,
    replies: Vec<Value>,
) -> thread::JoinHandle<Vec<Value>> {
    let listener = UnixListener::bind(&socket.path).expect("bind OVS socket");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept OVS client");
        let mut requests = Vec::new();
        for reply in replies {
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let count = stream.read(&mut chunk).expect("read request");
                assert!(count > 0, "client closed before request");
                bytes.extend_from_slice(&chunk[..count]);
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    let id = value["id"].clone();
                    let mut reply = reply;
                    reply["id"] = id;
                    stream
                        .write_all(reply.to_string().as_bytes())
                        .expect("write reply");
                    requests.push(value);
                    break;
                }
            }
        }
        requests
    })
}

fn port() -> OvsBridgePortConfig {
    OvsBridgePortConfig {
        name: "eth0".to_owned(),
        vlan: Some(OvsVlan {
            tag: Some(100),
            mode: Some("access".to_owned()),
            trunks: Vec::new(),
        }),
        external_ids: Some(
            [("port-id".to_owned(), "1".to_owned())]
                .into_iter()
                .collect(),
        ),
        link_aggregation: Some(OvsBond {
            mode: Some("balance-slb".to_owned()),
            ports: vec![OvsBridgePortConfig {
                name: "eth1".to_owned(),
                ..OvsBridgePortConfig::default()
            }],
            updelay: Some(10),
            downdelay: Some(20),
        }),
    }
}

fn bridge_link() -> ManagedVirtualLink {
    ManagedVirtualLink {
        profile: "br0".to_owned(),
        name: "br0".to_owned(),
        parent: None,
        interface: Interface::OvsBridge(OvsBridgeInterface {
            base: BaseInterface {
                name: "br0".to_owned(),
                state: InterfaceState::Up,
                ..BaseInterface::default()
            },
            bridge: Some(OvsBridgeConfig {
                ports: Some(vec![port()]),
                external_ids: Some(
                    [("bridge-id".to_owned(), "1".to_owned())]
                        .into_iter()
                        .collect(),
                ),
                fail_mode: Some("secure".to_owned()),
                datapath_type: Some("netdev".to_owned()),
            }),
        }),
    }
}

#[test]
fn create_bridge_sends_one_transaction_with_rows_and_mutation() {
    let socket = TestSocket::new("create");
    let server = run_server(&socket, vec![json!({"result": [{"count": 1}]})]);
    let mut client = OvsClient::connect(&socket.path).expect("connect");
    client.create_bridge(&bridge_link()).expect("create bridge");
    let requests = server.join().expect("join server");
    assert_eq!(requests.len(), 1);
    let params = requests[0]["params"].as_array().expect("params");
    assert_eq!(params[0], "Open_vSwitch");
    assert!(params.iter().any(|operation| {
        operation["op"] == "insert"
            && operation["table"] == "Bridge"
            && operation["row"]["name"] == "br0"
    }));
    assert!(params.iter().any(|operation| {
        operation["op"] == "insert"
            && operation["table"] == "Port"
            && operation["row"]["name"] == "eth0"
    }));
    assert!(params.iter().any(|operation| {
        operation["op"] == "insert"
            && operation["table"] == "Interface"
            && operation["row"]["name"] == "eth1"
    }));
    assert!(params.iter().any(|operation| {
        operation["op"] == "mutate" && operation["table"] == "Open_vSwitch"
    }));
}

#[test]
fn ovsdb_error_reply_is_typed() {
    let socket = TestSocket::new("error");
    let server = run_server(
        &socket,
        vec![json!({
            "error": {"error": "constraint violation", "details": "bad row"}
        })],
    );
    let mut client = OvsClient::connect(&socket.path).expect("connect");
    let error = client
        .create_bridge(&bridge_link())
        .expect_err("error reply");
    assert_eq!(error.code(), zyri::ErrorCode::Io);
    assert!(error.to_string().contains("constraint violation"));
    server.join().expect("join server");
}

#[test]
fn missing_ovsdb_server_is_a_dependency_error() {
    let socket = TestSocket::new("missing");
    let error = OvsClient::connect(&socket.path).expect_err("missing server");
    assert_eq!(error.code(), zyri::ErrorCode::DependencyUnavailable);
}
