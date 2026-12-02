// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]
//! Network observation and apply adapters for Zyri.

#[cfg(feature = "dns-cache")]
pub mod dns;
#[cfg(feature = "ipsec")]
pub mod ipsec;
#[cfg(feature = "core-network")]
pub mod linux;
#[cfg(feature = "macsec")]
pub mod macsec;
#[cfg(feature = "ovs")]
pub mod ovs;
#[cfg(feature = "wifi")]
pub mod wifi;
