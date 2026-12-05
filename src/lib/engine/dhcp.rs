// SPDX-License-Identifier: Apache-2.0

use crate::{
    Error, ErrorCode, Interface, LinkSelector, ObservedLink, Retryability,
    engine::session::{
        SessionGenerationTracker, SessionIdentity, SessionSelection,
    },
};

/// Stable identity for one DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp4SessionIdentity {
    pub profile: String,
    pub link: crate::LinkId,
    pub network_key: String,
    pub profile_generation: u64,
}

impl SessionIdentity for Dhcp4SessionIdentity {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn can_release(&self, previous: &Self) -> bool {
        previous.link == self.link && previous.network_key == self.network_key
    }
}

/// Generation comparison for one selected DHCPv4 session.
pub type Dhcp4SessionSelection = SessionSelection<Dhcp4SessionIdentity>;

/// Monotonic generation assignment for DHCPv4 session results.
pub type Dhcp4GenerationTracker =
    SessionGenerationTracker<Dhcp4SessionIdentity>;

/// Builds the identity used to reject late DHCP worker results.
pub fn dhcp4_session_identity(
    profile: &Interface,
    link: &ObservedLink,
) -> Result<Dhcp4SessionIdentity, Error> {
    if profile.dhcp4().is_none() {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv4",
            profile.profile_id()
        )));
    }
    if !link.is_l3_authorized() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "PHY owner has not authorized DHCPv4 on link {:?}",
                link.name
            ),
            Retryability::AfterExternalChange,
        ));
    }
    Ok(Dhcp4SessionIdentity {
        profile: profile.profile_id().to_owned(),
        link: link.id,
        network_key: dhcp4_network_key(link)?,
        profile_generation: dhcp4_profile_generation(profile),
    })
}

/// Derives a durable DHCP network key that excludes volatile BSSID data.
pub fn dhcp4_network_key(link: &ObservedLink) -> Result<String, Error> {
    if link.wifi_phy.is_some() {
        return link
            .address_network_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .map(|key| format!("wifi:{key}"))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "Wi-Fi link {:?} has no authorized address-network key",
                        link.name
                    ),
                    Retryability::AfterDelay,
                )
            });
    }
    if let Some(mac) = link.permanent_mac.as_deref() {
        return Ok(format!("wired:mac:{}", normalize_hex(mac)));
    }
    if let Some(path) = link.sysfs_path.as_deref() {
        return Ok(format!("wired:sysfs:{path}"));
    }
    Ok(format!("wired:name:{}", link.name))
}

/// Returns a stable fingerprint for DHCP-relevant profile fields.
#[must_use]
pub fn dhcp4_profile_generation(profile: &Interface) -> u64 {
    let mut hash = FNV_OFFSET;
    feed(&mut hash, profile.profile_id().as_bytes());
    match profile
        .selector()
        .unwrap_or(LinkSelector::Name(String::new()))
    {
        LinkSelector::PermanentMac(value) => {
            feed(&mut hash, b"permanent-mac");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::SysfsPath(value) => {
            feed(&mut hash, b"sysfs-path");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::Name(value) => {
            feed(&mut hash, b"name");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::AlternativeName(value) => {
            feed(&mut hash, b"alternative-name");
            feed(&mut hash, value.as_bytes());
        }
    }
    feed(
        &mut hash,
        &[profile.up().into(), profile.auto_connect().into()],
    );
    if let Some(mtu) = profile.mtu().ok().flatten() {
        feed(&mut hash, &mtu.to_be_bytes());
    }
    if let Some(mac) = profile.mac_address() {
        feed(&mut hash, mac.to_ascii_lowercase().as_bytes());
    }
    if let Some(config) = profile.dhcp4().as_ref() {
        if let Some(value) = &config.client_identifier {
            feed(&mut hash, b"client-id");
            feed(&mut hash, value.as_bytes());
        }
        if let Some(value) = &config.hostname {
            feed(&mut hash, b"hostname");
            feed(&mut hash, value.as_bytes());
        }
        feed(&mut hash, &config.route_metric.to_be_bytes());
    }
    hash
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn feed(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn normalize_hex(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "../unit_tests/engine/dhcp.rs"]
mod tests;
