// SPDX-License-Identifier: Apache-2.0

//! Wi-Fi scan and kernel scan-dump support.

use std::collections::BTreeMap;

use shuli_wifi::{BssInfo, SecurityType, WifiClient};
use zyri_model::{Error, format_mac_address};
use zyri_proto::{
    WifiAuthType, WifiAuthTypeDetailed, WifiScanResult, signal_dbm_to_percent,
};

use crate::service::map_shuli_error;

/// Performs or dumps Wi-Fi scans on the requested interfaces.
pub fn scan(
    interfaces: &[String],
    hidden_ssids: &[String],
    dump: bool,
) -> Result<Vec<WifiScanResult>, Error> {
    if interfaces.is_empty() {
        return Ok(Vec::new());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::from_io("create Wi-Fi scan runtime", &error))?;
    runtime.block_on(async {
        let mut merged = BTreeMap::<String, WifiScanResult>::new();
        for interface in interfaces {
            let entries = if dump {
                WifiClient::get_scan_result(interface)
                    .await
                    .map_err(|error| map_shuli_error(interface, error))?
            } else {
                WifiClient::scan(interface, hidden_ssids.to_vec())
                    .await
                    .map_err(|error| map_shuli_error(interface, error))?
            };
            merge_scan_results(
                &mut merged,
                interface,
                &entries,
                (!dump).then_some(hidden_ssids),
            );
        }
        let mut results = merged.into_values().collect::<Vec<_>>();
        results.sort_by(|left, right| {
            right
                .signal_percent
                .cmp(&left.signal_percent)
                .then_with(|| left.ssid.cmp(&right.ssid))
        });
        Ok(results)
    })
}

fn merge_scan_results(
    results: &mut BTreeMap<String, WifiScanResult>,
    interface: &str,
    entries: &[(BssInfo, Vec<u8>)],
    hidden_ssids: Option<&[String]>,
) {
    for (bss, ies) in entries {
        let Some(ssid) = extract_ssid(ies) else {
            continue;
        };
        if ssid.is_empty() {
            continue;
        }
        if bss.hidden
            && hidden_ssids.is_some_and(|hidden| {
                !hidden.iter().any(|hidden_ssid| hidden_ssid == &ssid)
            })
        {
            continue;
        }
        let signal_dbm = i16::try_from(bss.signal_dbm).unwrap_or_else(|_| {
            if bss.signal_dbm.is_negative() {
                i16::MIN
            } else {
                i16::MAX
            }
        });
        let result = WifiScanResult::new(
            ssid.clone(),
            Some(interface.to_owned()),
            Some(format_mac_address(bss.bssid)),
            Some(bss.freq_mhz),
            Some(signal_dbm),
            Some(signal_dbm_to_percent(signal_dbm)),
            wifi_generation(bss),
            vec![auth_type(bss.security)],
        );
        if let Some(existing) = results.get_mut(&ssid) {
            if !existing.auth_types.contains(&result.auth_types[0]) {
                existing.auth_types.push(result.auth_types[0].clone());
            }
            if existing.signal_dbm < result.signal_dbm {
                existing.base_iface = result.base_iface;
                existing.bssid = result.bssid;
                existing.frequency_mhz = result.frequency_mhz;
                existing.signal_dbm = result.signal_dbm;
                existing.signal_percent = result.signal_percent;
                existing.generation = result.generation;
            }
        } else {
            results.insert(ssid, result);
        }
    }
}

fn extract_ssid(ies: &[u8]) -> Option<String> {
    let mut position = 0;
    while position + 2 <= ies.len() {
        let id = ies[position];
        let length = usize::from(ies[position + 1]);
        if id == 0 && position + 2 + length <= ies.len() {
            return String::from_utf8(
                ies[position + 2..position + 2 + length].to_vec(),
            )
            .ok();
        }
        position += 2 + length;
    }
    None
}

fn auth_type(security: SecurityType) -> WifiAuthTypeDetailed {
    match security {
        SecurityType::Open => WifiAuthTypeDetailed::new(
            WifiAuthType::Open,
            Vec::new(),
            Vec::new(),
        ),
        SecurityType::Wpa2Psk
        | SecurityType::Wpa2PskSha256
        | SecurityType::FtPsk => WifiAuthTypeDetailed::new(
            WifiAuthType::Wpa2Psk,
            Vec::new(),
            Vec::new(),
        ),
        SecurityType::Sae
        | SecurityType::SaeExtKey
        | SecurityType::FtSae
        | SecurityType::FtSaeExtKey => WifiAuthTypeDetailed::new(
            WifiAuthType::Wpa3Psk,
            Vec::new(),
            Vec::new(),
        ),
        SecurityType::Owe => WifiAuthTypeDetailed::new(
            WifiAuthType::Unknown,
            vec!["OWE".to_owned()],
            Vec::new(),
        ),
        SecurityType::Wpa2Ent | SecurityType::Wpa2EntSha256 => {
            WifiAuthTypeDetailed::new(
                WifiAuthType::Unknown,
                vec!["802.1X".to_owned()],
                Vec::new(),
            )
        }
        _ => WifiAuthTypeDetailed::new(
            WifiAuthType::Unknown,
            Vec::new(),
            Vec::new(),
        ),
    }
}

fn wifi_generation(bss: &BssInfo) -> Option<u32> {
    if bss.eht {
        Some(7)
    } else if bss.he {
        Some(6)
    } else if bss.vht {
        Some(5)
    } else if bss.ht {
        Some(4)
    } else {
        None
    }
}
