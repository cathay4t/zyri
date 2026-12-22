// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// MACsec interface secured through MKA.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MacsecInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macsec: Option<MacsecConfig>,
}

const fn default_encrypt() -> bool {
    true
}

/// MACsec configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MacsecConfig {
    pub cak: String,
    pub ckn: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub key_server_priority: Option<u8>,
    #[serde(default, deserialize_with = "crate::deserializer::bool_or_string")]
    pub can_be_key_server: bool,
    #[serde(default, deserialize_with = "crate::deserializer::u32_or_string")]
    pub replay_window: u32,
    #[serde(
        default = "default_encrypt",
        deserialize_with = "crate::deserializer::bool_or_string"
    )]
    pub encrypt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macsec_iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
}

impl std::fmt::Debug for MacsecConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MacsecConfig")
            .field("cak", &"[redacted]")
            .field("ckn", &"[redacted]")
            .field("key_server_priority", &self.key_server_priority)
            .field("can_be_key_server", &self.can_be_key_server)
            .field("replay_window", &self.replay_window)
            .field("encrypt", &self.encrypt)
            .field("macsec_iface", &self.macsec_iface)
            .field("base_iface", &self.base_iface)
            .finish()
    }
}
