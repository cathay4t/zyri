// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]
//! Network observation and apply adapters for Zyri.

mod dns;
mod ipsec;
mod linux;
mod macsec;
mod radio;
mod wifi;

pub use self::{
    dns::{
        resolver::{
            RESOLVER_MARKER, ResolverFile, ResolverFileCheckpoint,
            ResolverSnapshot,
        },
        route::{DnsEnvironment, RoutePath},
        server::{DnsServer, DnsServerOptions},
    },
    ipsec::{IpsecInterfaceConfig, IpsecRuntimeStatus, IpsecService},
    linux::{
        dhcp::{
            Dhcp4Client, Dhcp4ExchangeRequest, Dhcp4Session, Dhcp4SessionConfig,
        },
        dns_probe::lookup_route_path,
        executor::NetworkExecutor,
        ipv6::{
            dhcp6::{
                Dhcp6Client, Dhcp6ExchangeRequest, Dhcp6Session,
                Dhcp6SessionConfig, ipv6_link_local_address,
            },
            host::Ipv6Host,
            ra::{RaClient, RaSolicitRequest},
        },
        observer::lifecycle::{ObserverConfig, ObserverHandle},
    },
    macsec::{MacsecInterfaceConfig, MacsecRuntimeStatus, MacsecService},
    radio::{
        RadioApplyRecord, RadioSubsystemFacts, RadioSwitch, Rfkill,
        RfkillInventory, wifi_rfkill_state,
    },
    wifi::{
        config::{highest_priority_network, shuli_config},
        scan::scan,
        service::{
            WifiEventSink, WifiService, WifiSnapshot, WifiStateChange,
            map_shuli_error,
        },
        state::{WifiInterfaceConfig, WifiLinkFacts, apply_wifi_overlay},
    },
};
