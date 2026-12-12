// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::{
    REDACTED_WIFI_SECRET, WifiDesired, WifiProfile, WifiSecurity,
    wifi_network_key,
};
use crate::WifiConfig;

fn wpa2() -> WifiProfile {
    WifiProfile {
        ssid: "Home".to_owned(),
        security: WifiSecurity::Wpa2Psk,
        password: Some("correct horse".to_owned()),
        priority: 10,
        bssid: Some("02:00:00:00:00:01".to_owned()),
        hidden: false,
        roaming: true,
        roaming_threshold_dbm: -70,
    }
}

#[test]
fn profile_defaults_and_round_trip_are_stable() {
    let profile: WifiProfile = serde_json::from_value(json!({
        "ssid": "Guest",
        "security": "open"
    }))
    .expect("deserialize profile");
    assert_eq!(profile.security, WifiSecurity::Open);
    assert!(profile.roaming);
    assert_eq!(profile.roaming_threshold_dbm, -70);
    assert!(!profile.hidden);

    let desired = WifiDesired {
        profile: "wlan".to_owned(),
        enabled: true,
        networks: vec![wpa2()],
    };
    desired.validate().expect("valid Wi-Fi desired state");
    let encoded = serde_json::to_string(&desired).expect("serialize");
    let decoded: WifiDesired =
        serde_json::from_str(&encoded).expect("deserialize");
    assert_eq!(decoded, desired);
}

#[test]
fn debug_and_redaction_never_expose_the_passphrase() {
    let profile = wpa2();
    let debug = format!("{profile:?}");
    assert!(!debug.contains("correct horse"));
    assert!(debug.contains(REDACTED_WIFI_SECRET));

    let redacted = profile.redacted();
    assert_eq!(redacted.password.as_deref(), Some(REDACTED_WIFI_SECRET));
}

#[test]
fn security_and_passphrase_rules_are_enforced() {
    let mut profile = wpa2();
    profile.password = None;
    assert!(profile.validate().is_err());

    profile.password = Some("short".to_owned());
    profile.validate().expect("shuli validates the credentials");

    profile.security = WifiSecurity::Open;
    profile.password = Some("unexpected".to_owned());
    assert!(profile.validate().is_err());

    profile.password = None;
    profile.validate().expect("open profile");
}

#[test]
fn duplicate_ssids_and_empty_enabled_networks_are_rejected() {
    let duplicate = WifiDesired {
        profile: "wlan".to_owned(),
        enabled: true,
        networks: vec![wpa2(), wpa2()],
    };
    assert!(duplicate.validate().is_err());

    let empty = WifiDesired {
        profile: "wlan".to_owned(),
        enabled: true,
        networks: Vec::new(),
    };
    assert!(empty.validate().is_err());
}

#[test]
fn network_key_tracks_ssid_not_bssid_or_signal() {
    assert_eq!(wifi_network_key("Home"), "ssid:486f6d65");
    assert_eq!(wifi_network_key("Home"), wpa2().address_network_key());
    assert_ne!(wifi_network_key("Home"), wifi_network_key("Office"));
}

#[test]
fn signal_dbm_to_percent_clamps_and_scales() {
    assert_eq!(WifiConfig::signal_dbm_to_percent(-100), 0);
    assert_eq!(WifiConfig::signal_dbm_to_percent(-75), 50);
    assert_eq!(WifiConfig::signal_dbm_to_percent(-50), 100);
    assert_eq!(WifiConfig::signal_dbm_to_percent(-40), 100);
}
