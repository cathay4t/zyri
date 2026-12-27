// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// IPsec connection configured through the `ipsec` schema section.
///
/// Zyri implements the connection with the strongSwan userspace daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct IpsecInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsec: Option<IpsecConfig>,
}

/// One IPsec connection configuration using strongSwan-native names.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct IpsecConfig {
    #[serde(default)]
    pub remote: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cert: Option<String>,
    /// Pre-shared key. Defined uses PSK authentication; omitted uses X.509
    /// PKI or raw public-key authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    /// Name of the XFRM interface backing this connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsec_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ike_rekey_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_life_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_proposals: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub dpd_delay: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub dpd_timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ca: Option<String>,
}

impl IpsecConfig {
    /// Creates an empty connection configuration with schema defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces secret material with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        if self.psk.is_some() {
            self.psk = Some(crate::HIDE_SECRET_STR.to_owned());
        }
    }
}

impl std::fmt::Debug for IpsecConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IpsecConfig")
            .field("remote", &self.remote)
            .field("remote_id", &self.remote_id)
            .field("remote_pubkey", &self.remote_pubkey)
            .field("remote_cert", &self.remote_cert)
            .field("local", &self.local)
            .field("local_id", &self.local_id)
            .field("local_pubkey", &self.local_pubkey)
            .field("local_cert", &self.local_cert)
            .field("psk", &self.psk.as_ref().map(|_| crate::HIDE_SECRET_STR))
            .field("ike_rekey_time", &self.ike_rekey_time)
            .field("child_life_time", &self.child_life_time)
            .field("proposals", &self.proposals)
            .field("esp_proposals", &self.esp_proposals)
            .field("dpd_delay", &self.dpd_delay)
            .field("dpd_timeout", &self.dpd_timeout)
            .field("dpd_action", &self.dpd_action)
            .field("remote_ts", &self.remote_ts)
            .field("local_ts", &self.local_ts)
            .field("send_cert", &self.send_cert)
            .field("remote_ca", &self.remote_ca)
            .finish()
    }
}

impl IpsecInterface {
    /// Creates an empty IPsec interface profile.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the pre-shared key with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        if let Some(config) = self.ipsec.as_mut() {
            config.hide_secrets();
        }
    }

    /// Applies nmstate's sanitization for an IPsec profile whose IPv4 section
    /// asks for no DHCP and no static address.
    pub fn sanitize(&mut self, _is_desired: bool) {
        if let Some(ipv4) = self.base.ipv4.as_mut()
            && ipv4.enabled == Some(true)
            && ipv4.dhcp == Some(false)
            && ipv4.addresses.as_ref().is_none_or(Vec::is_empty)
        {
            ipv4.enabled = Some(false);
            ipv4.dhcp = None;
        }
    }
}

pub(crate) fn validate_ipsec_interface(
    interface: &IpsecInterface,
) -> Result<(), crate::Error> {
    let Some(config) = interface.ipsec.as_ref() else {
        return Err(crate::ifaces::base::invalid(format!(
            "IPsec interface {:?} has no ipsec section",
            interface.base.name
        )));
    };
    if config.remote.trim().is_empty() {
        return Err(crate::ifaces::base::invalid(format!(
            "IPsec interface {:?} has no remote endpoint",
            interface.base.name
        )));
    }
    validate_text("remote", &config.remote)?;
    for (name, value) in [
        ("remote-id", config.remote_id.as_deref()),
        ("remote-pubkey", config.remote_pubkey.as_deref()),
        ("remote-cert", config.remote_cert.as_deref()),
        ("local", config.local.as_deref()),
        ("local-id", config.local_id.as_deref()),
        ("local-pubkey", config.local_pubkey.as_deref()),
        ("local-cert", config.local_cert.as_deref()),
        ("ike-rekey-time", config.ike_rekey_time.as_deref()),
        ("child-life-time", config.child_life_time.as_deref()),
        ("proposals", config.proposals.as_deref()),
        ("esp-proposals", config.esp_proposals.as_deref()),
        ("dpd-action", config.dpd_action.as_deref()),
        ("send-cert", config.send_cert.as_deref()),
        ("remote-ca", config.remote_ca.as_deref()),
    ] {
        if let Some(value) = value {
            validate_text(name, value)?;
        }
    }
    if let Some(psk) = config.psk.as_deref() {
        validate_text("psk", psk)?;
        if psk.is_empty() && !crate::is_hide_secret_str(psk) {
            return Err(crate::ifaces::base::invalid(format!(
                "IPsec interface {:?} has an empty psk",
                interface.base.name
            )));
        }
    }
    if let Some(name) = config.ipsec_interface.as_deref() {
        validate_text("ipsec-interface", name)?;
        if name.is_empty()
            || name.len() > 15
            || name.chars().any(|character| {
                character.is_control() || character.is_whitespace()
            })
        {
            return Err(crate::ifaces::base::invalid(format!(
                "IPsec interface {:?} has invalid ipsec-interface name \
                 {name:?}",
                interface.base.name
            )));
        }
    }
    validate_selectors("local-ts", config.local_ts.as_deref())?;
    validate_selectors("remote-ts", config.remote_ts.as_deref())?;
    Ok(())
}

fn validate_text(field: &str, value: &str) -> Result<(), crate::Error> {
    if value.chars().any(char::is_control) {
        return Err(crate::ifaces::base::invalid(format!(
            "IPsec field {field} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_selectors(
    field: &str,
    selectors: Option<&[String]>,
) -> Result<(), crate::Error> {
    let Some(selectors) = selectors else {
        return Ok(());
    };
    for selector in selectors {
        validate_text(field, selector)?;
        let selector = selector.trim();
        if selector.is_empty() {
            return Err(crate::ifaces::base::invalid(format!(
                "IPsec field {field} must not contain an empty selector"
            )));
        }
        let (prefix, proto_port) = match selector.split_once('[') {
            Some((prefix, rest)) => {
                let Some(inner) = rest.strip_suffix(']') else {
                    return Err(crate::ifaces::base::invalid(format!(
                        "IPsec field {field} contains malformed selector \
                         {selector:?}"
                    )));
                };
                if inner.trim().is_empty() {
                    return Err(crate::ifaces::base::invalid(format!(
                        "IPsec field {field} contains an empty protocol/port \
                         selector"
                    )));
                }
                (prefix.trim(), Some(inner))
            }
            None => (selector, None),
        };
        if let Some(inner) = proto_port {
            validate_text(field, inner)?;
        }
        if prefix == "%dynamic" {
            continue;
        }
        let (address, prefix_len) = match prefix.split_once('/') {
            Some((address, prefix_len)) => (address, Some(prefix_len)),
            None => (prefix, None),
        };
        let address = address.parse::<std::net::IpAddr>().map_err(|_| {
            crate::ifaces::base::invalid(format!(
                "IPsec field {field} contains invalid selector {selector:?}"
            ))
        })?;
        let max = if address.is_ipv4() { 32u8 } else { 128u8 };
        if let Some(prefix_len) = prefix_len {
            let prefix_len = prefix_len.parse::<u8>().map_err(|_| {
                crate::ifaces::base::invalid(format!(
                    "IPsec field {field} contains invalid prefix length in \
                     {selector:?}"
                ))
            })?;
            if prefix_len > max {
                return Err(crate::ifaces::base::invalid(format!(
                    "IPsec field {field} contains invalid prefix length in \
                     {selector:?}"
                )));
            }
        }
    }
    Ok(())
}
