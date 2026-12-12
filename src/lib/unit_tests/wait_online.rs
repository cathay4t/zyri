// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{NetworkState, NipartWaitOnline, NipartWaitOnlineCondition};

fn state(link_state: &str, destination: &str) -> NetworkState {
    serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "type": "ethernet",
            "state": "up",
            "link-state": link_state
        }],
        "routes": {
            "running": [{
                "destination": destination,
                "next-hop-interface": "eth0",
                "next-hop-address": "192.0.2.1"
            }]
        }
    }))
    .expect("valid running state")
}

#[test]
fn gateway_conditions_match_default_routes_on_usable_links() {
    let ipv4 = state("up", "0.0.0.0/0");
    let ipv6 = state("unknown", "::/0");

    assert!(NipartWaitOnlineCondition::Gateway.is_met(&ipv4));
    assert!(NipartWaitOnlineCondition::Gateway.is_met(&ipv6));
    assert!(NipartWaitOnlineCondition::Gateway4.is_met(&ipv4));
    assert!(!NipartWaitOnlineCondition::Gateway4.is_met(&ipv6));
    assert!(!NipartWaitOnlineCondition::Gateway6.is_met(&ipv4));
    assert!(NipartWaitOnlineCondition::Gateway6.is_met(&ipv6));
}

#[test]
fn gateway_conditions_require_a_usable_link() {
    let down = state("down", "0.0.0.0/0");
    assert!(!NipartWaitOnlineCondition::Gateway.is_met(&down));
    assert!(!NipartWaitOnlineCondition::Gateway4.is_met(&down));
    assert!(!NipartWaitOnlineCondition::Gateway6.is_met(&down));

    let no_routes: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": []
    }))
    .expect("valid empty state");
    assert!(!NipartWaitOnlineCondition::Gateway.is_met(&no_routes));
}

#[test]
fn all_conditions_must_match_and_empty_conditions_are_online() {
    let ipv4 = state("up", "0.0.0.0/0");
    let both = NipartWaitOnline {
        conditions: vec![
            NipartWaitOnlineCondition::Gateway4,
            NipartWaitOnlineCondition::Gateway6,
        ],
        ..NipartWaitOnline::default()
    };
    assert!(!both.is_met(&ipv4));

    let immediate = NipartWaitOnline {
        conditions: Vec::new(),
        ..NipartWaitOnline::default()
    };
    assert!(immediate.is_met(&ipv4));
}
