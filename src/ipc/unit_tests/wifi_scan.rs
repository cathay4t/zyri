// SPDX-License-Identifier: Apache-2.0

use super::{
    WifiAuthType, WifiAuthTypeDetailed, WifiScanResult, format_wifi_scan_table,
    signal_dbm_to_percent,
};

fn scan_result(
    ssid: &str,
    bssid: &str,
    frequency_mhz: u32,
    signal_percent: u8,
    auth_type: WifiAuthType,
) -> WifiScanResult {
    WifiScanResult::new(
        ssid.to_owned(),
        Some("wlan0".to_owned()),
        Some(bssid.to_owned()),
        Some(frequency_mhz),
        Some(-50),
        Some(signal_percent),
        None,
        vec![WifiAuthTypeDetailed::new(auth_type, Vec::new(), Vec::new())],
    )
}

#[test]
fn table_has_nmcli_style_columns() {
    let results = vec![
        scan_result(
            "Home",
            "02:00:00:00:00:03",
            2437,
            78,
            WifiAuthType::Wpa2Psk,
        ),
        scan_result(
            "Office",
            "02:00:00:00:00:0c",
            5180,
            42,
            WifiAuthType::Wpa3Psk,
        ),
    ];
    let table = format_wifi_scan_table(&results, &["Home".to_owned()]);
    let lines = table.lines().collect::<Vec<_>>();
    assert_eq!(
        lines[0],
        "IN-USE  BSSID              SSID              CHAN  BAND     SIGNAL  \
         BARS  SECURITY"
    );
    assert_eq!(
        lines[1],
        "*       02:00:00:00:00:03  Home              6     2.4 GHz  78      \
         ▂▄▆_  WPA2"
    );
    assert_eq!(
        lines[2],
        "        02:00:00:00:00:0C  Office            36    5 GHz    42      \
         ▂▄__  WPA3"
    );
}

#[test]
fn table_aligns_wide_ssid_characters() {
    let results = vec![scan_result(
        "网网网网网",
        "02:00:00:00:00:03",
        2437,
        78,
        WifiAuthType::Wpa2Psk,
    )];
    let table = format_wifi_scan_table(&results, &[]);
    assert_eq!(
        table.lines().nth(1).unwrap(),
        "        02:00:00:00:00:03  网网网网网        6     2.4 GHz  78      \
         ▂▄▆_  WPA2"
    );
}

#[test]
fn signal_percent_matches_nipart() {
    assert_eq!(signal_dbm_to_percent(-100), 0);
    assert_eq!(signal_dbm_to_percent(-75), 50);
    assert_eq!(signal_dbm_to_percent(-50), 100);
    assert_eq!(signal_dbm_to_percent(-40), 100);
}
