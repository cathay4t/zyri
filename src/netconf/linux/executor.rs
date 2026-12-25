// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Instant,
};

use futures_util::TryStreamExt;
use rtnetlink::{
    AddressMessageBuilder, LinkBond, LinkBridge, LinkDummy, LinkIpVlan,
    LinkUnspec, LinkVeth, LinkVlan, LinkVrf, LinkVxlan, LinkWireguard,
    RouteMessageBuilder, RouteNextHopBuilder, new_connection,
    packet_route::{
        AddressFamily,
        address::{AddressAttribute, AddressCacheInfo, AddressMessage},
        route::{
            RouteAttribute, RouteMetric, RouteMetricLock, RouteProtocol,
            RouteScope, RouteType,
        },
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
};
use zyri::{
    AddressId, Error, ErrorCause, ErrorCode, IpFamily, ManagedRoute,
    ManagedRouteProtocol, ManagedRule, ManagedVirtualLink, NetworkOperation,
    Retryability, RouteType as ZyriRouteType, parse_mac_address,
};

/// Direct rtnetlink executor for host network mutations.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkExecutor;

impl NetworkExecutor {
    /// Creates a stateless rtnetlink executor.
    pub const fn new() -> Self {
        Self
    }

    /// Executes one network operation before an absolute deadline.
    pub fn execute(
        &self,
        operation: &NetworkOperation,
        deadline: Instant,
    ) -> Result<(), Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                Error::from_io("create netlink executor runtime", &error)
            })?;
        runtime.block_on(async {
            let (connection, handle, _) =
                new_connection().map_err(|error| {
                    Error::from_io("open rtnetlink mutation socket", &error)
                })?;
            let driver = tokio::spawn(connection);
            let result = tokio::time::timeout(
                remaining,
                execute_with_handle(&handle, operation),
            )
            .await;
            driver.abort();
            match result {
                Ok(result) => result,
                Err(_) => Err(timeout_error()),
            }
        })
    }
}

async fn execute_with_handle(
    handle: &rtnetlink::Handle,
    operation: &NetworkOperation,
) -> Result<(), Error> {
    match operation {
        NetworkOperation::SetAdminState { link, up } => {
            let builder = LinkUnspec::new_with_ifindex(link.ifindex);
            let message = if *up {
                builder.up().build()
            } else {
                builder.down().build()
            };
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetMtu { link, mtu } => {
            let message =
                LinkUnspec::new_with_ifindex(link.ifindex).mtu(*mtu).build();
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetMacAddress { link, address } => {
            let octets = parse_mac_address(address)?;
            let message = LinkUnspec::new_with_ifindex(link.ifindex)
                .address(octets.to_vec())
                .build();
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetLinkName { link, name } => {
            let message = LinkUnspec::new_with_ifindex(link.ifindex)
                .name(name.clone())
                .build();
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::AddAddress(id) => {
            let message = address_message(id);
            handle
                .address()
                .replace(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::AddAddressWithLifetime(address) => {
            let mut message = address_message(&address.id);
            if address.preferred_lifetime_seconds.is_some()
                || address.valid_lifetime_seconds.is_some()
            {
                let mut info = AddressCacheInfo::default();
                info.ifa_preferred =
                    address.preferred_lifetime_seconds.unwrap_or(u32::MAX);
                info.ifa_valid =
                    address.valid_lifetime_seconds.unwrap_or(u32::MAX);
                message.attributes.push(AddressAttribute::CacheInfo(info));
            }
            handle
                .address()
                .replace(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::RemoveAddress(id) => {
            let message = address_message(id);
            handle
                .address()
                .del(message)
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_missing)
        }
        NetworkOperation::AddRoute(route) => {
            let message = route_message(route, route_protocol(route.protocol))?;
            // RA routes refresh their remaining lifetime on every
            // advertisement. Use replace semantics so a still-present kernel
            // route is updated instead of failing with EEXIST. Static and
            // DHCP routes keep add semantics so the planner's conflict checks
            // remain authoritative, while an existing identical route is
            // idempotent.
            let request = if route.protocol == ManagedRouteProtocol::Ra {
                handle.route().replace(message)
            } else {
                handle.route().add(message)
            };
            request
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_existing)
        }
        NetworkOperation::RemoveRoute(route) => {
            // The route may be owned by the kernel, RA, DHCP, or another
            // daemon. The kernel matches RTM_DELROUTE on the protocol field,
            // so a delete carrying this plan's assumed protocol can silently
            // miss the route. Leave the protocol unspecified to delete the
            // running route that the planner matched by its other attributes.
            let message = route_message(route, RouteProtocol::Unspec)?;
            handle
                .route()
                .del(message)
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_missing)
        }
        NetworkOperation::CreateVirtualLink(link) => {
            let message = virtual_link_message(handle, link).await?;
            handle
                .link()
                .add(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::DeleteVirtualLink(link) => {
            let index = match link_index_by_name(handle, &link.name).await {
                Ok(index) => index,
                Err(error) if error.code() == ErrorCode::NotFound => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            handle
                .link()
                .del_ifindex(index)
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_missing)
        }
        NetworkOperation::SetController { port, controller } => {
            let builder = LinkUnspec::new_with_ifindex(port.ifindex);
            let message = match controller {
                Some(controller) => {
                    builder.controller(controller.ifindex).build()
                }
                None => builder.nocontroller().build(),
            };
            handle
                .link()
                .change(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetWireguard { link, interface } => {
            set_wireguard(handle, link, interface).await
        }
        NetworkOperation::AddRule(rule) => {
            let message = rule_message(rule);
            handle
                .rule()
                .add(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::RemoveRule(rule) => {
            let message = rule_message(rule);
            handle
                .rule()
                .del(message)
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_missing)
        }
    }
}

async fn virtual_link_message(
    handle: &rtnetlink::Handle,
    link: &ManagedVirtualLink,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::{
        BondMode as KernelBondMode, BridgeStpState,
        IpVlanMode as KernelIpVlanMode,
    };
    use zyri::Interface;

    let message = match &link.interface {
        Interface::Dummy(_) => LinkDummy::new(&link.name).build(),
        Interface::Veth(iface) => {
            let peer = iface.veth.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("veth link {:?} has no peer", link.name),
                    Retryability::Never,
                )
            })?;
            LinkVeth::new(&link.name, &peer.peer).build()
        }
        Interface::LinuxBridge(iface) => {
            let options = iface
                .bridge
                .as_ref()
                .and_then(|bridge| bridge.options.as_ref());
            let stp = options.and_then(|options| options.stp.as_ref());
            let mut builder = LinkBridge::new(&link.name)
                .stp_state(
                    if stp.and_then(|stp| stp.enabled).unwrap_or(false) {
                        BridgeStpState::KernelStp
                    } else {
                        BridgeStpState::Disabled
                    },
                )
                .vlan_filtering(
                    options
                        .and_then(|options| options.vlan_filtering)
                        .unwrap_or(false),
                )
                .mcast_snooping(
                    options
                        .and_then(|options| options.multicast_snooping)
                        .unwrap_or(false),
                );
            if let Some(value) = stp.and_then(|stp| stp.forward_delay) {
                builder = builder.forward_delay(value);
            }
            if let Some(value) = stp.and_then(|stp| stp.hello_time) {
                builder = builder.hello_time(value);
            }
            if let Some(value) = stp.and_then(|stp| stp.max_age) {
                builder = builder.max_age(value);
            }
            if let Some(value) = stp.and_then(|stp| stp.priority) {
                builder = builder.priority(value);
            }
            if let Some(value) =
                options.and_then(|options| options.vlan_default_pvid)
            {
                builder = builder.vlan_default_pvid(value);
            }
            builder.build()
        }
        Interface::Bond(iface) => {
            let bond = iface.bond.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("bond link {:?} has no bond section", link.name),
                    Retryability::Never,
                )
            })?;
            let mode = bond.mode.ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("bond link {:?} has no mode", link.name),
                    Retryability::Never,
                )
            })?;
            let mode = match mode {
                zyri::BondMode::BalanceRr => KernelBondMode::BalanceRr,
                zyri::BondMode::ActiveBackup => KernelBondMode::ActiveBackup,
                zyri::BondMode::BalanceXor => KernelBondMode::BalanceXor,
                zyri::BondMode::Broadcast => KernelBondMode::Broadcast,
                zyri::BondMode::Lacp => KernelBondMode::Ieee8023Ad,
                zyri::BondMode::BalanceTlb => KernelBondMode::BalanceTlb,
                zyri::BondMode::BalanceAlb => KernelBondMode::BalanceAlb,
            };
            let options = bond.options.as_ref();
            let mut builder = LinkBond::new(&link.name).mode(mode);
            if options
                .and_then(|options| options.use_carrier)
                .unwrap_or(false)
            {
                builder = builder.use_carrier(true);
            }
            if let Some(value) = options.and_then(|options| options.miimon) {
                builder = builder.miimon(value);
            }
            if let Some(value) = options.and_then(|options| options.updelay) {
                builder = builder.updelay(value);
            }
            if let Some(value) = options.and_then(|options| options.downdelay) {
                builder = builder.downdelay(value);
            }
            if let Some(value) = options.and_then(|options| options.min_links) {
                builder = builder.min_links(value);
            }
            builder.build()
        }
        Interface::Vlan(iface) => {
            let vlan = iface.vlan.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("VLAN link {:?} has no vlan section", link.name),
                    Retryability::Never,
                )
            })?;
            let parent = parent_index(handle, link).await?;
            LinkVlan::new(&link.name, parent, vlan.id).build()
        }
        Interface::IpVlan(iface) => {
            let ipvlan = iface.ipvlan.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "IPVLAN link {:?} has no ipvlan section",
                        link.name
                    ),
                    Retryability::Never,
                )
            })?;
            let parent = parent_index(handle, link).await?;
            let mode = match ipvlan.mode {
                zyri::IpVlanMode::L2 => KernelIpVlanMode::L2,
                zyri::IpVlanMode::L3 => KernelIpVlanMode::L3,
                zyri::IpVlanMode::L3s => KernelIpVlanMode::L3S,
            };
            LinkIpVlan::new(&link.name, parent, mode).build()
        }
        Interface::Vrf(iface) => {
            let vrf = iface.vrf.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("VRF link {:?} has no vrf section", link.name),
                    Retryability::Never,
                )
            })?;
            LinkVrf::new(&link.name, vrf.table_id).build()
        }
        Interface::Vxlan(iface) => {
            let vxlan = iface.vxlan.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!("VXLAN link {:?} has no vxlan section", link.name),
                    Retryability::Never,
                )
            })?;
            let parent = parent_index(handle, link).await?;
            let mut builder = LinkVxlan::new(&link.name, vxlan.id)
                .dev(parent)
                .port(vxlan.dstport.unwrap_or(4789))
                .learning(vxlan.learning.unwrap_or(false));
            if let Some(local) = vxlan.local {
                builder = match local {
                    std::net::IpAddr::V4(address) => builder.local(address),
                    std::net::IpAddr::V6(address) => builder.local6(address),
                };
            }
            if let Some(remote) = vxlan.remote {
                builder = match remote {
                    std::net::IpAddr::V4(address) => builder.remote(address),
                    std::net::IpAddr::V6(address) => builder.remote6(address),
                };
            }
            builder.build()
        }
        Interface::Wireguard(_) => LinkWireguard::new(&link.name).build(),
        Interface::Macsec(_) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "MACsec links are managed by the MACsec worker",
                Retryability::Never,
            ));
        }
        Interface::Loopback(_)
        | Interface::Ethernet(_)
        | Interface::WifiPhy(_)
        | Interface::WifiCfg(_)
        | Interface::Tun(_)
        | Interface::Unknown(_) => {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!("link {:?} is not a virtual link", link.name),
                Retryability::Never,
            ));
        }
    };
    Ok(message)
}

async fn parent_index(
    handle: &rtnetlink::Handle,
    link: &ManagedVirtualLink,
) -> Result<u32, Error> {
    let parent = link.parent.as_deref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("virtual link {:?} requires a parent link", link.name),
            Retryability::Never,
        )
    })?;
    link_index_by_name(handle, parent).await
}

async fn link_index_by_name(
    handle: &rtnetlink::Handle,
    name: &str,
) -> Result<u32, Error> {
    let mut stream = handle.link().dump().match_name(name.to_owned()).execute();
    match stream.try_next().await {
        Ok(Some(message)) => Ok(message.header.index),
        Ok(None) => Err(Error::new(
            ErrorCode::NotFound,
            format!("link {name:?} does not exist"),
            Retryability::Never,
        )),
        Err(error) => Err(netlink_error(error)),
    }
}

async fn set_wireguard(
    handle: &rtnetlink::Handle,
    link: &zyri::LinkId,
    interface: &zyri::Interface,
) -> Result<(), Error> {
    use nl_wireguard::{
        WireguardIpAddress, WireguardParsed, WireguardParsedDeviceFlags,
        WireguardParsedPeerFlags, WireguardPeerParsed,
    };
    let zyri::Interface::Wireguard(iface) = interface else {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "WireGuard operation received a non-WireGuard interface",
            Retryability::Never,
        ));
    };
    let wireguard_config = iface.wireguard.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!(
                "WireGuard interface {:?} has no wireguard section",
                iface.base.name
            ),
            Retryability::Never,
        )
    })?;
    let name = link_name(handle, link.ifindex).await?;
    let (connection, wireguard, _) =
        nl_wireguard::new_connection().map_err(|error| {
            Error::from_io(
                "open WireGuard generic netlink socket",
                &io_error(error),
            )
        })?;
    tokio::spawn(connection);
    let current = wireguard.get_by_name(&name).await.map_err(|error| {
        Error::new(
            ErrorCode::Io,
            format!("query WireGuard configuration failed: {error}"),
            Retryability::AfterExternalChange,
        )
    })?;
    let private_key = match wireguard_config.private_key.as_deref() {
        Some(key) if !is_hidden_secret(key) => Some(key.to_owned()),
        _ => current.private_key.clone(),
    }
    .ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!(
                "WireGuard interface {name:?} has no private key; set \
                 `private-key` to create it"
            ),
            Retryability::Never,
        )
    })?;
    let peers = wireguard_config
        .peers
        .as_ref()
        .map(|peers| {
            peers
                .iter()
                .map(|peer| {
                    let mut parsed = WireguardPeerParsed::default();
                    parsed.public_key = Some(peer.public_key.clone());
                    parsed.preshared_key = match peer.preshared_key.as_deref() {
                        Some(key) if !is_hidden_secret(key) => {
                            Some(key.to_owned())
                        }
                        _ => current
                            .peers
                            .as_ref()
                            .and_then(|peers| {
                                peers.iter().find(|current| {
                                    current.public_key.as_deref()
                                        == Some(peer.public_key.as_str())
                                })
                            })
                            .and_then(|peer| peer.preshared_key.clone()),
                    };
                    parsed.endpoint = peer.endpoint;
                    parsed.persistent_keepalive = peer.persistent_keepalive;
                    parsed.allowed_ips = Some(
                        peer.allowed_ips
                            .as_deref()
                            .unwrap_or_default()
                            .iter()
                            .map(|prefix| WireguardIpAddress {
                                ip_addr: prefix.ip,
                                prefix_length: prefix.prefix_length,
                                flags: None,
                            })
                            .collect(),
                    );
                    parsed.flags =
                        Some(vec![WireguardParsedPeerFlags::ReplaceAllowedIps]);
                    Ok(parsed)
                })
                .collect::<Result<Vec<_>, Error>>()
        })
        .transpose()?;
    let mut parsed = WireguardParsed::default();
    parsed.iface_name = Some(name);
    parsed.private_key = Some(private_key);
    parsed.listen_port = wireguard_config.listen_port;
    parsed.fwmark = wireguard_config.fwmark;
    if peers.is_some() {
        parsed.flags = Some(vec![WireguardParsedDeviceFlags::ReplacePeers]);
    }
    parsed.peers = peers;
    wireguard.set(parsed).await.map_err(|error| {
        Error::new(
            ErrorCode::Io,
            format!("WireGuard configuration failed: {error}"),
            Retryability::AfterExternalChange,
        )
    })
}

fn is_hidden_secret(value: &str) -> bool {
    value == zyri::HIDE_SECRET_STR || value == "[redacted]"
}

async fn link_name(
    handle: &rtnetlink::Handle,
    ifindex: u32,
) -> Result<String, Error> {
    let mut stream = handle.link().dump().match_ifindex(ifindex).execute();
    match stream.try_next().await {
        Ok(Some(message)) => message
            .attributes
            .iter()
            .find_map(|attribute| {
                if let rtnetlink::packet_route::link::LinkAttribute::IfName(
                    name,
                ) = attribute
                {
                    Some(name.clone())
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    format!("link {ifindex} has no name"),
                    Retryability::Never,
                )
            }),
        Ok(None) => Err(Error::new(
            ErrorCode::NotFound,
            format!("link {ifindex} does not exist"),
            Retryability::Never,
        )),
        Err(error) => Err(netlink_error(error)),
    }
}

fn io_error(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

fn address_message(id: &AddressId) -> AddressMessage {
    match id.address {
        IpAddr::V4(address) => AddressMessageBuilder::<Ipv4Addr>::new()
            .ifindex(id.link.ifindex)
            .address(address, id.prefix_len)
            .build(),
        IpAddr::V6(address) => AddressMessageBuilder::<Ipv6Addr>::new()
            .ifindex(id.link.ifindex)
            .address(address, id.prefix_len)
            .build(),
    }
}

const fn route_protocol(protocol: ManagedRouteProtocol) -> RouteProtocol {
    match protocol {
        ManagedRouteProtocol::Static => RouteProtocol::Static,
        ManagedRouteProtocol::Dhcp => RouteProtocol::Dhcp,
        ManagedRouteProtocol::Ra => RouteProtocol::Ra,
    }
}

fn route_kind(route_type: Option<ZyriRouteType>) -> RouteType {
    match route_type {
        None => RouteType::Unicast,
        Some(ZyriRouteType::Blackhole) => RouteType::BlackHole,
        Some(ZyriRouteType::Unreachable) => RouteType::Unreachable,
        Some(ZyriRouteType::Prohibit) => RouteType::Prohibit,
    }
}

fn route_metrics(route: &ManagedRoute) -> Option<RouteAttribute> {
    let mut metrics = Vec::new();
    if let Some(cwnd) = route.cwnd {
        metrics.push(RouteMetric::Lock(RouteMetricLock::Cwnd));
        metrics.push(RouteMetric::Cwnd(cwnd));
    }
    if let Some(initcwnd) = route.initcwnd {
        metrics.push(RouteMetric::InitCwnd(initcwnd));
    }
    if let Some(initrwnd) = route.initrwnd {
        metrics.push(RouteMetric::InitRwnd(initrwnd));
    }
    if let Some(mtu) = route.mtu {
        metrics.push(RouteMetric::Mtu(mtu));
    }
    if let Some(quickack) = route.quickack {
        metrics.push(RouteMetric::QuickAck(u32::from(quickack)));
    }
    if let Some(advmss) = route.advmss {
        metrics.push(RouteMetric::AdvMss(advmss));
    }
    (!metrics.is_empty()).then_some(RouteAttribute::Metrics(metrics))
}

fn multipath_nexthops(
    route: &ManagedRoute,
) -> Result<Vec<rtnetlink::packet_route::route::RouteNextHop>, Error> {
    let mut next_hops = Vec::with_capacity(route.multipath.len());
    for hop in &route.multipath {
        if hop.link.ifindex == 0 {
            return Err(invalid("multipath route hop has no interface"));
        }
        let builder = match route.family {
            IpFamily::Ipv4 => RouteNextHopBuilder::new_ipv4(),
            IpFamily::Ipv6 => RouteNextHopBuilder::new_ipv6(),
        };
        let mut builder = builder.interface(hop.link.ifindex);
        if let Some(gateway) = hop.gateway {
            match (route.family, gateway) {
                (IpFamily::Ipv4, IpAddr::V4(_))
                | (IpFamily::Ipv6, IpAddr::V6(_)) => {
                    builder = builder.via(gateway);
                }
                (IpFamily::Ipv4, _) => {
                    return Err(invalid(
                        "IPv4 multipath route has an IPv6 gateway",
                    ));
                }
                (IpFamily::Ipv6, _) => {
                    return Err(invalid(
                        "IPv6 multipath route has an IPv4 gateway",
                    ));
                }
            }
        }
        if route.family == IpFamily::Ipv4
            && let Some(weight) = hop.weight
        {
            if !(1..=256).contains(&weight) {
                return Err(invalid(format!(
                    "invalid ECMP route weight {weight}"
                )));
            }
            builder = builder.weight((weight - 1) as u8);
        }
        next_hops.push(builder.build());
    }
    Ok(next_hops)
}

fn route_message(
    route: &ManagedRoute,
    protocol: RouteProtocol,
) -> Result<rtnetlink::packet_route::route::RouteMessage, Error> {
    let kind = route_kind(route.route_type);
    let remove = protocol == RouteProtocol::Unspec;
    let message = match (route.family, route.destination, route.gateway) {
        (IpFamily::Ipv4, destination, gateway) => {
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(route.table)
                .protocol(protocol)
                .scope(RouteScope::Universe)
                .kind(kind);
            if !route.multipath.is_empty() {
                if !remove {
                    builder = builder.multipath(multipath_nexthops(route)?);
                }
            } else {
                if route.route_type.is_none() && route.link.ifindex != 0 {
                    builder = builder.output_interface(route.link.ifindex);
                }
                if let Some(gateway) = gateway {
                    let IpAddr::V4(address) = gateway else {
                        return Err(invalid("IPv4 route has an IPv6 gateway"));
                    };
                    builder = builder.gateway(address);
                }
            }
            if let Some(destination) = destination {
                let IpAddr::V4(address) = destination.address else {
                    return Err(invalid("IPv4 route has an IPv6 destination"));
                };
                builder =
                    builder.destination_prefix(address, destination.prefix_len);
            }
            if let Some(source) = route.preferred_source {
                let IpAddr::V4(address) = source else {
                    return Err(invalid(
                        "IPv4 route has an IPv6 preferred source",
                    ));
                };
                builder = builder.pref_source(address);
            }
            if let Some(metric) = route.metric {
                builder = builder.priority(metric);
            }
            if let Some(lifetime) = route.lifetime_seconds {
                builder = builder.expires(lifetime);
            }
            if !remove && let Some(metrics) = route_metrics(route) {
                builder.get_mut().attributes.push(metrics);
            }
            builder.build()
        }
        (IpFamily::Ipv6, destination, gateway) => {
            let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                .table_id(route.table)
                .protocol(protocol)
                .scope(RouteScope::Universe)
                .kind(kind);
            if !route.multipath.is_empty() {
                if !remove {
                    builder = builder.multipath(multipath_nexthops(route)?);
                }
            } else {
                if route.route_type.is_none() && route.link.ifindex != 0 {
                    builder = builder.output_interface(route.link.ifindex);
                }
                if let Some(gateway) = gateway {
                    let IpAddr::V6(address) = gateway else {
                        return Err(invalid("IPv6 route has an IPv4 gateway"));
                    };
                    builder = builder.gateway(address);
                }
            }
            if let Some(destination) = destination {
                let IpAddr::V6(address) = destination.address else {
                    return Err(invalid("IPv6 route has an IPv4 destination"));
                };
                builder =
                    builder.destination_prefix(address, destination.prefix_len);
            }
            if let Some(source) = route.preferred_source {
                let IpAddr::V6(address) = source else {
                    return Err(invalid(
                        "IPv6 route has an IPv4 preferred source",
                    ));
                };
                builder = builder.pref_source(address);
            }
            if let Some(metric) = route.metric {
                builder = builder.priority(metric);
            }
            if let Some(lifetime) = route.lifetime_seconds {
                builder = builder.expires(lifetime);
            }
            if !remove && let Some(metrics) = route_metrics(route) {
                builder.get_mut().attributes.push(metrics);
            }
            builder.build()
        }
    };
    Ok(message)
}

fn rule_message(rule: &ManagedRule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = match rule.family {
        IpFamily::Ipv4 => AddressFamily::Inet,
        IpFamily::Ipv6 => AddressFamily::Inet6,
    };
    message.header.action = RuleAction::ToTable;
    if rule.table <= u32::from(u8::MAX) {
        message.header.table = rule.table as u8;
    } else {
        message.attributes.push(RuleAttribute::Table(rule.table));
    }
    if let Some(priority) = rule.priority {
        message.attributes.push(RuleAttribute::Priority(priority));
    }
    if let Some(source) = rule.source {
        message.header.src_len = source.prefix_len;
        message
            .attributes
            .push(RuleAttribute::Source(source.address));
    }
    if let Some(destination) = rule.destination {
        message.header.dst_len = destination.prefix_len;
        message
            .attributes
            .push(RuleAttribute::Destination(destination.address));
    }
    if let Some(name) = &rule.iifname {
        message
            .attributes
            .push(RuleAttribute::IifName(name.clone()));
    }
    if let Some(name) = &rule.oifname {
        message
            .attributes
            .push(RuleAttribute::OifName(name.clone()));
    }
    if let Some(mark) = rule.fwmark {
        message.attributes.push(RuleAttribute::FwMark(mark));
    }
    if let Some(mask) = rule.fwmask {
        message.attributes.push(RuleAttribute::FwMask(mask));
    }
    message
}

fn netlink_error(error: rtnetlink::Error) -> Error {
    let (code, retryability, classification) = match &error {
        rtnetlink::Error::NetlinkError(message) => {
            let errno = message.code.saturating_abs();
            match errno {
                1 => {
                    (ErrorCode::PermissionDenied, Retryability::Never, "eperm")
                }
                2 => (ErrorCode::NotFound, Retryability::Never, "enoent"),
                3 => (ErrorCode::Io, Retryability::AfterDelay, "esrch"),
                17 => (
                    ErrorCode::AlreadyExists,
                    Retryability::AfterExternalChange,
                    "eexist",
                ),
                22 => {
                    (ErrorCode::InvalidRequest, Retryability::Never, "einval")
                }
                110 => {
                    (ErrorCode::Timeout, Retryability::AfterDelay, "etimedout")
                }
                _ => (ErrorCode::Io, Retryability::AfterDelay, "netlink"),
            }
        }
        _ => (ErrorCode::Io, Retryability::AfterDelay, "netlink"),
    };
    Error::new(
        code,
        format!("rtnetlink mutation failed: {error}"),
        retryability,
    )
    .with_cause(
        ErrorCause::new(error.to_string())
            .with_code(format!("netlink.{classification}")),
    )
}

fn timeout_error() -> Error {
    Error::new(
        ErrorCode::Timeout,
        "network mutation exceeded its deadline",
        Retryability::AfterDelay,
    )
}

fn ignore_existing(error: Error) -> Result<(), Error> {
    if error.code() == ErrorCode::AlreadyExists
        || error.cause().and_then(ErrorCause::code) == Some("netlink.eexist")
    {
        Ok(())
    } else {
        Err(error)
    }
}

fn ignore_missing(error: Error) -> Result<(), Error> {
    if error.code() == ErrorCode::NotFound
        || error.cause().and_then(ErrorCause::code) == Some("netlink.esrch")
    {
        Ok(())
    } else {
        Err(error)
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "../unit_tests/linux/executor.rs"]
mod tests;
