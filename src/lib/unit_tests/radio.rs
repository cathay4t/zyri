// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use crate::{RadioConfig, RadioPower, RadioSubsystem, merge_radio_config};

#[test]
fn radio_yaml_round_trips_all_supported_subsystems() {
    let state: crate::NetworkState = crate::NetworkState::from_yaml(
        br#"version: 1
radio:
  all: off
  wifi: on
  bluetooth: on
  wwan: off
  gps: off
  fm: off
  nfc: off
  uwb: off
"#,
    )
    .expect("parse radio state");
    let radio = state.radio.as_ref().expect("radio");
    assert_eq!(radio.all, Some(RadioPower::Off));
    assert_eq!(radio.wifi, Some(RadioPower::On));
    assert_eq!(radio.bluetooth, Some(RadioPower::On));
    assert_eq!(radio.uwb, Some(RadioPower::Off));

    let encoded = state.to_yaml().expect("serialize radio state");
    assert!(encoded.contains("radio:\n"), "{encoded}");
    assert!(encoded.contains("  all: off\n"), "{encoded}");
    assert!(encoded.contains("  wifi: on\n"), "{encoded}");
    assert!(encoded.contains("  uwb: off\n"), "{encoded}");
}

#[test]
fn deprecated_wimax_is_rejected() {
    let result =
        crate::NetworkState::from_yaml(b"version: 1\nradio:\n  wimax: on\n");
    assert!(result.is_err());
}

#[test]
fn explicit_all_resets_saved_overrides() {
    let saved = RadioConfig {
        all: Some(RadioPower::Off),
        wifi: Some(RadioPower::On),
        ..RadioConfig::default()
    };
    let desired = RadioConfig::with_all(RadioPower::On);
    let merged =
        merge_radio_config(Some(&saved), Some(&desired)).expect("merged");
    assert_eq!(merged, RadioConfig::with_all(RadioPower::On));
}

#[test]
fn subsystem_request_preserves_saved_all_baseline() {
    let saved = RadioConfig::with_all(RadioPower::Off);
    let desired =
        RadioConfig::with_subsystem(RadioSubsystem::Wifi, RadioPower::On);
    let merged =
        merge_radio_config(Some(&saved), Some(&desired)).expect("merged");
    assert_eq!(merged.all, Some(RadioPower::Off));
    assert_eq!(merged.wifi, Some(RadioPower::On));
    assert_eq!(merged.wifi_power(), Some(RadioPower::On));
    assert_eq!(
        merged.power_for(RadioSubsystem::Bluetooth),
        Some(RadioPower::Off)
    );
}

#[test]
fn explicit_missing_subsystem_is_reported() {
    let present = BTreeSet::from([RadioSubsystem::Wifi]);
    let desired =
        RadioConfig::with_subsystem(RadioSubsystem::Bluetooth, RadioPower::On);
    let error = desired
        .resolve_targets(&present)
        .expect_err("missing bluetooth must fail");
    assert_eq!(error.code(), crate::ErrorCode::UnsupportedCapability);
    assert!(error.message().contains("bluetooth"), "{error}");
}

#[test]
fn all_targets_only_present_subsystems() {
    let present =
        BTreeSet::from([RadioSubsystem::Wifi, RadioSubsystem::Bluetooth]);
    let targets = RadioConfig::with_all(RadioPower::On)
        .resolve_targets(&present)
        .expect("targets");
    assert_eq!(targets.len(), 2);
    assert_eq!(targets.get(&RadioSubsystem::Wifi), Some(&RadioPower::On));
    assert_eq!(
        targets.get(&RadioSubsystem::Bluetooth),
        Some(&RadioPower::On)
    );
}

#[test]
fn radio_section_serializes_as_top_level_apply_fragment() {
    let mut state = crate::NetworkState::empty();
    state.radio = Some(RadioConfig {
        all: Some(RadioPower::On),
        wifi: Some(RadioPower::On),
        bluetooth: Some(RadioPower::On),
        ..RadioConfig::default()
    });
    let yaml = state
        .section_to_yaml(crate::NetworkStateSection::Radio)
        .expect("radio section");
    assert_eq!(yaml, "radio:\n  all: on\n  wifi: on\n  bluetooth: on\n");
}

#[test]
fn radio_state_marks_network_state_non_empty() {
    let mut state = crate::NetworkState::empty();
    assert!(state.is_empty());
    state.radio = Some(RadioConfig::with_all(RadioPower::Off));
    assert!(!state.is_empty());
    assert!(!state.is_diff_empty());
}
