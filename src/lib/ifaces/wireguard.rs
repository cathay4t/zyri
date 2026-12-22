// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize};
use zyri_derive::{DebugHideSecrets, JsonDisplayHideSecrets};

use super::BaseInterface;

/// Redaction marker used for WireGuard secret values.
pub(crate) const REDACTED_WIREGUARD_SECRET: &str = crate::HIDE_SECRET_STR;

/// WireGuard interface.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireguardInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WireguardConfig>,
}

/// WireGuard device and peer configuration.
#[derive(
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    DebugHideSecrets,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireguardConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_secret",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub listen_port: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub fwmark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<WireguardPeerConfig>>,
}

/// One WireGuard peer in public schema form.
#[derive(
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    DebugHideSecrets,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireguardPeerConfig {
    pub public_key: String,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_secret",
        skip_serializing_if = "Option::is_none"
    )]
    pub preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<WireguardIpAddress>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub persistent_keepalive: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub rx_bytes: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub tx_bytes: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub protocol_version: Option<u32>,
}

/// One IP prefix allowed for a WireGuard peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireguardIpAddress {
    pub ip: IpAddr,
    #[serde(deserialize_with = "crate::deserializer::u8_or_string")]
    pub prefix_length: u8,
}

impl WireguardConfig {
    /// Replaces WireGuard secret material with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        if self.private_key.is_some() {
            self.private_key = Some(crate::HIDE_SECRET_STR.to_owned());
        }
        for peer in self.peers.as_mut().into_iter().flatten() {
            peer.hide_secrets();
        }
    }

    /// Removes query-only properties before applying or saving the state.
    pub(crate) fn clear_query_values(&mut self) {
        self.public_key = None;
        if let Some(peers) = self.peers.as_mut() {
            for peer in peers {
                peer.last_handshake = None;
                peer.rx_bytes = None;
                peer.tx_bytes = None;
                peer.protocol_version = None;
            }
        }
    }
}

impl WireguardPeerConfig {
    /// Replaces the preshared key with the public redaction marker.
    pub(crate) fn hide_secrets(&mut self) {
        if self.preshared_key.is_some() {
            self.preshared_key = Some(crate::HIDE_SECRET_STR.to_owned());
        }
    }
}

impl WireguardInterface {
    /// Replaces WireGuard secret material with the public redaction marker.
    pub(crate) fn hide_secrets(&mut self) {
        if let Some(config) = self.wireguard.as_mut() {
            config.hide_secrets();
        }
    }
}

fn deserialize_optional_secret<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|value| !is_hidden_secret(value)))
}

fn is_hidden_secret(value: &str) -> bool {
    crate::is_hide_secret_str(value)
}
