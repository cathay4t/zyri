// SPDX-License-Identifier: Apache-2.0

//! Shared constructors for unit tests that exercise the public state model.

use crate::{
    BaseInterface, Dhcp4Config, EthernetInterface, Interface,
    InterfaceAutoConnect, InterfaceIdentifier, InterfaceIpv4, InterfaceIpv6,
    InterfaceKind, InterfaceState, IpPrefix, LinkSelector, NetworkState,
    StaticRoute, StaticRule, WifiCfgInterface, WifiConfig, WifiDesired,
    WifiPhyInterface, WifiSecurity,
};

/// Builds one running interface for planner and verifier tests.
pub(crate) fn live_interface(
    ifindex: u32,
    name: &str,
    kind: InterfaceKind,
    carrier: bool,
) -> Interface {
    let mut interface = interface(
        name,
        LinkSelector::Name(name.to_owned()),
        kind,
        true,
        false,
        Some(1500),
        Some("02:00:00:00:00:01".to_owned()),
        Vec::new(),
        None,
        None,
    );
    let base = interface.base_mut();
    base.ifindex = ifindex;
    base.carrier = carrier;
    base.link_state = Some(if carrier {
        crate::InterfaceLinkState::Up
    } else {
        crate::InterfaceLinkState::Down
    });
    interface
}

pub(crate) fn running_state(interfaces: Vec<Interface>) -> NetworkState {
    NetworkState::from_interfaces(interfaces)
}

/// Builds one interface from the fields commonly used by planner tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn interface(
    id: &str,
    selector: LinkSelector,
    kind: InterfaceKind,
    up: bool,
    auto_connect: bool,
    mtu: Option<u32>,
    mac_address: Option<String>,
    addresses: Vec<IpPrefix>,
    dhcp4: Option<Dhcp4Config>,
    ipv6: Option<crate::Ipv6Config>,
) -> Interface {
    let (name, kernel_iface_name, identifier, mac_address) = match selector {
        LinkSelector::Name(name) => (
            name.clone(),
            name,
            Some(InterfaceIdentifier::Name),
            mac_address,
        ),
        LinkSelector::PermanentMac(mac) => (
            id.to_owned(),
            String::new(),
            Some(InterfaceIdentifier::MacAddress),
            Some(mac),
        ),
        LinkSelector::SysfsPath(_) | LinkSelector::AlternativeName(_) => {
            (id.to_owned(), String::new(), None, mac_address)
        }
    };
    let ipv4 = addresses
        .iter()
        .filter(|address| address.family() == crate::IpFamily::Ipv4)
        .map(|address| crate::InterfaceIpAddr {
            ip: address.address,
            prefix_length: address.prefix_len,
            valid_life_time: None,
            preferred_life_time: None,
        })
        .collect::<Vec<_>>();
    let ipv6_addresses = addresses
        .iter()
        .filter(|address| address.family() == crate::IpFamily::Ipv6)
        .map(|address| crate::InterfaceIpAddr {
            ip: address.address,
            prefix_length: address.prefix_len,
            valid_life_time: None,
            preferred_life_time: None,
        })
        .collect::<Vec<_>>();
    let ipv4 = ipv4_config(ipv4, dhcp4);
    let ipv6 = ipv6_config(ipv6_addresses, ipv6);
    let base = BaseInterface {
        name,
        kernel_iface_name,
        profile_name: Some(id.to_owned()),
        identifier,
        state: if up {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        },
        auto_connect: Some(InterfaceAutoConnect::Bool(auto_connect)),
        mtu: mtu.map(u64::from),
        mac_address,
        ipv4,
        ipv6,
        ..BaseInterface::default()
    };
    match kind {
        InterfaceKind::Ethernet => {
            Interface::Ethernet(EthernetInterface { base })
        }
        InterfaceKind::Wifi => {
            Interface::WifiPhy(WifiPhyInterface { base, wifi: None })
        }
        InterfaceKind::Dummy => {
            Interface::Dummy(crate::DummyInterface { base })
        }
        InterfaceKind::Loopback => {
            Interface::Loopback(crate::LoopbackInterface { base })
        }
        InterfaceKind::Veth => {
            Interface::Veth(crate::VethInterface { base, veth: None })
        }
        InterfaceKind::Bridge => {
            Interface::LinuxBridge(crate::LinuxBridgeInterface {
                base,
                bridge: Some(crate::LinuxBridgeConfig::default()),
            })
        }
        InterfaceKind::Bond => Interface::Bond(crate::BondInterface {
            base,
            bond: Some(crate::BondConfig::default()),
        }),
        InterfaceKind::Vlan => {
            Interface::Vlan(crate::VlanInterface { base, vlan: None })
        }
        InterfaceKind::IpVlan => {
            Interface::IpVlan(crate::IpVlanInterface { base, ipvlan: None })
        }
        InterfaceKind::Vrf => {
            Interface::Vrf(crate::VrfInterface { base, vrf: None })
        }
        InterfaceKind::Vxlan => {
            Interface::Vxlan(crate::VxlanInterface { base, vxlan: None })
        }
        InterfaceKind::IpTunnel => {
            Interface::IpTunnel(crate::IpTunnelInterface {
                base,
                ip_tunnel: None,
            })
        }
        InterfaceKind::WireGuard => {
            Interface::Wireguard(crate::WireguardInterface {
                base,
                wireguard: None,
            })
        }
        InterfaceKind::Macsec => {
            Interface::Macsec(crate::MacsecInterface { base, macsec: None })
        }
        InterfaceKind::Hsr => {
            Interface::Hsr(crate::HsrInterface { base, hsr: None })
        }
        InterfaceKind::Ipsec => {
            Interface::Ipsec(Box::new(crate::IpsecInterface {
                base,
                ipsec: None,
            }))
        }
    }
}

fn ipv4_config(
    addresses: Vec<crate::InterfaceIpAddr>,
    dhcp4: Option<Dhcp4Config>,
) -> Option<InterfaceIpv4> {
    if addresses.is_empty() && dhcp4.is_none() {
        return Some(InterfaceIpv4 {
            enabled: Some(false),
            ..InterfaceIpv4::default()
        });
    }
    Some(InterfaceIpv4 {
        enabled: Some(true),
        dhcp: dhcp4.as_ref().map(|_| true),
        addresses: (!addresses.is_empty()).then_some(addresses),
        auto_route_metric: dhcp4
            .as_ref()
            .and_then(|config| config.route_metric)
            .map(i64::from),
        dhcp_client_id: dhcp4
            .as_ref()
            .and_then(|config| config.client_identifier.clone()),
        dhcp_hostname: dhcp4.and_then(|config| config.hostname),
        ..InterfaceIpv4::default()
    })
}

fn ipv6_config(
    addresses: Vec<crate::InterfaceIpAddr>,
    config: Option<crate::Ipv6Config>,
) -> Option<InterfaceIpv6> {
    if addresses.is_empty() && config.is_none() {
        return Some(InterfaceIpv6 {
            enabled: Some(false),
            ..InterfaceIpv6::default()
        });
    }
    Some(InterfaceIpv6 {
        enabled: Some(true),
        dhcp: config
            .as_ref()
            .map(|config| config.dhcp6 != crate::Dhcp6Mode::Off),
        autoconf: config.as_ref().map(|config| config.ra),
        addresses: (!addresses.is_empty()).then_some(addresses),
        auto_route_metric: config
            .as_ref()
            .map(|config| i64::from(config.route_metric)),
        dhcp_request_prefix_delegation: config
            .map(|config| config.request_prefix_delegation),
    })
}

/// Builds a full desired state with routes, rules, and Wi-Fi policy.
pub(crate) fn state(
    mut interfaces: Vec<Interface>,
    routes: Vec<StaticRoute>,
    rules: Vec<StaticRule>,
    wifi: Vec<WifiDesired>,
) -> NetworkState {
    for desired in wifi {
        for (priority, network) in desired.networks.into_iter().enumerate() {
            let base = BaseInterface {
                name: network.ssid.clone(),
                profile_name: Some(network.ssid.clone()),
                state: if desired.enabled && priority == 0 {
                    InterfaceState::Up
                } else {
                    InterfaceState::Down
                },
                auto_connect: Some(InterfaceAutoConnect::Bool(true)),
                ..BaseInterface::default()
            };
            interfaces.push(Interface::WifiCfg(WifiCfgInterface {
                base,
                wifi: Some(WifiConfig {
                    ssid: network.ssid,
                    state: None,
                    auth_type: Some(match network.security {
                        WifiSecurity::Open => crate::WifiAuthType::Open,
                        WifiSecurity::Wpa2Psk => crate::WifiAuthType::Wpa2Psk,
                        WifiSecurity::Wpa3Psk => crate::WifiAuthType::Wpa3Psk,
                    }),
                    bssid: network.bssid,
                    password: network.password,
                    hidden: network.hidden,
                    base_iface: Some(desired.profile.clone()),
                    generation: None,
                    frequency_mhz: None,
                    rx_bitrate_mb: None,
                    tx_bitrate_mb: None,
                    signal_dbm: None,
                    signal_percent: None,
                }),
            }));
        }
    }
    let mut state = NetworkState::from_interfaces(interfaces);
    state.set_configured_routes(routes).expect("routes");
    state.set_configured_rules(rules);
    state
}
