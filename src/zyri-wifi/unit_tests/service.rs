// SPDX-License-Identifier: Apache-2.0

use shuli_wifi::{ErrorKind, WifiError};
use zyri_model::ErrorCode;

use super::{map_shuli_error, parse_signal_dbm, resume_detected};

#[test]
fn credential_failures_are_typed_and_do_not_repeat_secret_material() {
    let error = map_shuli_error(
        "wlan0",
        WifiError::new(ErrorKind::WrongPassword, "wrong password"),
    );
    assert_eq!(error.code(), ErrorCode::AuthenticationFailed);
    assert_eq!(error.context().interface(), Some("wlan0"));
    assert!(!error.message().contains("correct horse"));

    let scan = map_shuli_error(
        "wlan0",
        WifiError::new(ErrorKind::SsidNotFound, "missing SSID"),
    );
    assert_eq!(scan.code(), ErrorCode::DependencyUnavailable);

    let unsupported = map_shuli_error(
        "wlan0",
        WifiError::new(ErrorKind::NoSupport, "enterprise-only BSS"),
    );
    assert_eq!(unsupported.code(), ErrorCode::UnsupportedCapability);
}

#[test]
fn proc_wireless_signal_parser_ignores_other_interfaces() {
    let values = "\
Inter-| sta-|   Quality        |   Discarded packets
 face | tus | link level noise |  nwid  crypt   frag  retry
 wlan0: 0000   67.  -43.  -256        0      0      0      0
";
    assert_eq!(parse_signal_dbm(values, "wlan0"), Some(-43));
    assert_eq!(parse_signal_dbm(values, "wlan1"), None);
}

#[test]
fn resume_detection_requires_a_monotonic_clock_gap() {
    assert!(!resume_detected(250, 250));
    assert!(!resume_detected(250, 1_000));
    assert!(resume_detected(250, 10_000));
    assert!(resume_detected(0, 5_000));
}
