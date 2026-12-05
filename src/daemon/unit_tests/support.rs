// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures for daemon unit tests.

#![allow(dead_code)]

use serde_json::{Value, json};
use zyri::NetworkState;

pub(crate) fn state(value: Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

pub(crate) fn empty() -> NetworkState {
    NetworkState::empty()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wifi_state(
    profile: &str,
    interface: &str,
    ssid: &str,
    password: Option<&str>,
    auth_type: &str,
    up: bool,
) -> NetworkState {
    state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": interface,
                "profile-name": profile,
                "type": "wifi-phy",
                "state": if up { "up" } else { "down" },
                "auto-connect": true,
                "ipv4": {"enabled": false},
                "ipv6": {"enabled": false}
            },
            {
                "name": ssid,
                "profile-name": ssid,
                "type": "wifi-cfg",
                "state": if up { "up" } else { "down" },
                "auto-connect": true,
                "wifi": {
                    "ssid": ssid,
                    "auth-type": auth_type,
                    "password": password,
                    "hidden": false,
                    "base-iface": profile
                }
            }
        ]
    }))
}

pub(crate) fn ethernet_state(profile: &str, interface: &str) -> NetworkState {
    state(json!({
        "version": 1,
        "interfaces": [{
            "name": interface,
            "profile-name": profile,
            "type": "ethernet",
            "state": "up",
            "auto-connect": true,
            "ipv4": {"enabled": false},
            "ipv6": {"enabled": false}
        }]
    }))
}
