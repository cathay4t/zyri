// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]
//! Network observation and apply adapters for Zyri.

pub mod dns;
pub mod ipsec;
pub mod linux;
pub mod macsec;
pub mod ovs;
pub mod wifi;
