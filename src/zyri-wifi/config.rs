// SPDX-License-Identifier: Apache-2.0

use std::cmp::Reverse;

use shuli_wifi::{NetworkConfig, WifiConfig};
use zyri_model::{WifiProfile, parse_mac_address};

use crate::WifiInterfaceConfig;

/// Converts one Zyri Wi-Fi interface policy into shuli's runtime config.
///
/// Networks are ordered by descending configured priority. Every network in
/// the highest configured priority group is marked preferred so shuli chooses
/// it ahead of lower-priority SSIDs while still selecting the strongest BSS
/// within that group.
#[must_use]
pub fn shuli_config(config: &WifiInterfaceConfig) -> Option<WifiConfig> {
    if !config.active() {
        return None;
    }
    let highest_priority = config
        .networks
        .iter()
        .map(|network| network.priority)
        .max()
        .unwrap_or(0);
    let mut networks = config.networks.clone();
    networks.sort_by_key(|network| {
        (Reverse(network.priority), network.ssid.clone())
    });

    let mut wifi = WifiConfig::new(&config.interface);
    for profile in networks {
        let mut network = NetworkConfig::new(&profile.ssid);
        if let Some(password) = profile.password.as_deref() {
            network.set_password(password);
        }
        if let Some(bssid) = profile.bssid.as_deref() {
            network.set_bssid(parse_mac_address(bssid).ok());
        }
        network.set_hidden(profile.hidden);
        network.set_prefered(profile.priority == highest_priority);
        network.roaming = profile.roaming;
        network.roaming_threshold = profile.roaming_threshold_dbm;
        wifi.networks.push(network);
    }
    Some(wifi)
}

/// Returns the highest-priority network for diagnostics and status.
#[must_use]
pub fn highest_priority_network(
    networks: &[WifiProfile],
) -> Option<&WifiProfile> {
    networks.iter().max_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| right.ssid.cmp(&left.ssid))
    })
}

#[cfg(test)]
mod tests {
    use zyri_model::{WifiProfile, WifiSecurity};

    use super::{highest_priority_network, shuli_config};
    use crate::WifiInterfaceConfig;

    fn network(ssid: &str, priority: u32, hidden: bool) -> WifiProfile {
        WifiProfile {
            ssid: ssid.to_owned(),
            security: WifiSecurity::Wpa3Psk,
            password: Some("correct horse".to_owned()),
            priority,
            bssid: (ssid == "Pinned").then(|| "02:00:00:00:00:aa".to_owned()),
            hidden,
            roaming: true,
            roaming_threshold_dbm: -67,
        }
    }

    #[test]
    fn priority_order_hidden_and_pin_are_forwarded_to_shuli() {
        let config = WifiInterfaceConfig {
            profile: "wlan".to_owned(),
            interface: "wlan0".to_owned(),
            enabled: true,
            networks: vec![
                network("Guest", 1, false),
                network("Pinned", 10, true),
                network("Home", 10, false),
            ],
        };
        let wifi = shuli_config(&config).expect("active shuli config");
        assert_eq!(wifi.iface_name, "wlan0");
        assert_eq!(
            wifi.networks
                .iter()
                .map(|network| network.ssid.as_str())
                .collect::<Vec<_>>(),
            vec!["Home", "Pinned", "Guest"]
        );
        assert!(wifi.networks[0].prefered);
        assert!(wifi.networks[1].prefered);
        assert!(!wifi.networks[2].prefered);
        assert!(wifi.networks[1].hidden);
        assert_eq!(
            wifi.networks[1].bssid,
            Some([0x02, 0x00, 0x00, 0x00, 0x00, 0xaa])
        );
        assert_eq!(wifi.networks[0].roaming_threshold, -67);
        assert_eq!(
            highest_priority_network(&config.networks)
                .expect("highest priority")
                .ssid,
            "Home"
        );
    }

    #[test]
    fn disabled_or_empty_policy_does_not_create_a_shuli_client() {
        let mut config = WifiInterfaceConfig {
            profile: "wlan".to_owned(),
            interface: "wlan0".to_owned(),
            enabled: true,
            networks: vec![network("Home", 1, false)],
        };
        assert!(shuli_config(&config).is_some());
        config.enabled = false;
        assert!(shuli_config(&config).is_none());
        config.enabled = true;
        config.networks.clear();
        assert!(shuli_config(&config).is_none());
    }
}
