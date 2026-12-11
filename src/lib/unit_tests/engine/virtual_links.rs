// SPDX-License-Identifier: Apache-2.0

use super::plan_wireguard_phase;
use crate::{
    ApplyDelta, InterfaceKind, NetworkState,
    engine::NetworkOperation,
    tests::support::{live_interface, running_state},
};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";

#[test]
fn wireguard_phase_applies_every_received_configuration() {
    let desired = NetworkState::from_interfaces(vec![
        serde_json::from_value(serde_json::json!({
            "name": "wg0",
            "profile-name": "wg-manual",
            "type": "wireguard",
            "state": "up",
            "wireguard": {
                "private-key": PRIVATE_KEY,
                "listen-port": 51820,
                "peers": [{
                    "public-key": PEER_KEY,
                    "endpoint": "192.0.2.1:51820",
                    "allowed-ips": [{
                        "ip": "10.200.0.0",
                        "prefix-length": 24
                    }]
                }]
            }
        }))
        .expect("desired WireGuard interface"),
    ]);
    let observed = running_state(vec![live_interface(
        42,
        "wg0",
        InterfaceKind::WireGuard,
        true,
    )]);

    let plan = plan_wireguard_phase(
        &desired,
        &ApplyDelta::new(desired.clone()),
        Some(&desired),
        &observed,
    )
    .expect("plan WireGuard phase");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    assert!(matches!(
        operations[0].operation,
        NetworkOperation::SetWireguard { .. }
    ));
}
