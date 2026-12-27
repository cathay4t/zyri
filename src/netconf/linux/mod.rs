// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]
//! Linux host integration boundary.

pub(crate) mod dhcp;
pub(crate) mod dns_probe;
pub(crate) mod ethtool;
pub(crate) mod executor;
pub(crate) mod ipv6;
pub(crate) mod observer;

/// Returns Linux `USER_HZ` (`CLK_TCK`), defaulting to 100.
pub(crate) fn user_hz() -> u32 {
    nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
        .ok()
        .flatten()
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .unwrap_or(100)
}
