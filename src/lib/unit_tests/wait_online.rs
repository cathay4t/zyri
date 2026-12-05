// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{NetworkState, WaitOnline, WaitOnlineCondition};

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

    assert!(WaitOnlineCondition::Gateway.is_met(&ipv4));
    assert!(WaitOnlineCondition::Gateway.is_met(&ipv6));
    assert!(WaitOnlineCondition::Gateway4.is_met(&ipv4));
    assert!(!WaitOnlineCondition::Gateway4.is_met(&ipv6));
    assert!(!WaitOnlineCondition::Gateway6.is_met(&ipv4));
    assert!(WaitOnlineCondition::Gateway6.is_met(&ipv6));
}

#[test]
fn gateway_conditions_require_a_usable_link() {
    let down = state("down", "0.0.0.0/0");
    assert!(!WaitOnlineCondition::Gateway.is_met(&down));
    assert!(!WaitOnlineCondition::Gateway4.is_met(&down));
    assert!(!WaitOnlineCondition::Gateway6.is_met(&down));

    let no_routes: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": []
    }))
    .expect("valid empty state");
    assert!(!WaitOnlineCondition::Gateway.is_met(&no_routes));
}

#[test]
fn all_conditions_must_match_and_empty_conditions_are_online() {
    let ipv4 = state("up", "0.0.0.0/0");
    let both = WaitOnline {
        conditions: vec![
            WaitOnlineCondition::Gateway4,
            WaitOnlineCondition::Gateway6,
        ],
        ..WaitOnline::default()
    };
    assert!(!both.is_met(&ipv4));

    let immediate = WaitOnline {
        conditions: Vec::new(),
        ..WaitOnline::default()
    };
    assert!(immediate.is_met(&ipv4));
}
