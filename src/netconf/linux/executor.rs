// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    time::Instant,
};

use futures_util::TryStreamExt;
use rtnetlink::{
    AddressMessageBuilder, LinkBond, LinkBridge, LinkDummy, LinkIpVlan,
    LinkUnspec, LinkVeth, LinkVlan, LinkVrf, LinkVxlan, LinkWireguard,
    RouteMessageBuilder, new_connection,
    packet_route::{
        AddressFamily,
        address::{AddressAttribute, AddressMessage, CacheInfo},
        route::{
            RouteAttribute, RouteCacheInfo, RouteProtocol, RouteScope,
            RouteType,
        },
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
};
use zyri::{
    AddressId, Error, ErrorCause, ErrorCode, IpFamily, NetworkNamespaceId,
    Retryability,
    engine::{
        ManagedAddress, ManagedRoute, ManagedRouteProtocol, ManagedRule,
        ManagedVirtualLink, NetworkOperation,
    },
    parse_mac_address,
};

/// Direct rtnetlink executor for host network mutations.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkExecutor;

impl NetworkExecutor {
    /// Creates a stateless rtnetlink executor.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Executes one network operation before an absolute deadline.
    pub fn execute(
        &self,
        operation: &NetworkOperation,
        deadline: Instant,
    ) -> Result<(), Error> {
        validate_namespace(operation)?;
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
        NetworkOperation::AddAddress(id) => {
            let message = address_message(id);
            handle
                .address()
                .add(message)
                .replace()
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::AddAddressWithLifetime(address) => {
            let mut message = address_message(&address.id);
            if address.preferred_lifetime_seconds.is_some()
                || address.valid_lifetime_seconds.is_some()
            {
                let mut info = CacheInfo::default();
                info.ifa_preferred =
                    address.preferred_lifetime_seconds.unwrap_or(u32::MAX);
                info.ifa_valid =
                    address.valid_lifetime_seconds.unwrap_or(u32::MAX);
                message.attributes.push(AddressAttribute::CacheInfo(info));
            }
            handle
                .address()
                .add(message)
                .replace()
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
            let message = route_message(route)?;
            handle
                .route()
                .add(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::RemoveRoute(route) => {
            let message = route_message(route)?;
            handle
                .route()
                .del(message)
                .execute()
                .await
                .map_err(netlink_error)
                .or_else(ignore_missing)
        }
        NetworkOperation::CreateVirtualLink(link) => {
            if matches!(link.config, zyri::VirtualLinkConfig::OvsBridge { .. })
            {
                let mut client = crate::ovs::OvsClient::connect(
                    std::path::Path::new(crate::ovs::DEFAULT_OVSDB_SOCKET),
                )?;
                return client.create_bridge(link);
            }
            let message = virtual_link_message(handle, link).await?;
            handle
                .link()
                .add(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::DeleteVirtualLink(link) => {
            if matches!(link.config, zyri::VirtualLinkConfig::OvsBridge { .. })
            {
                let mut client = crate::ovs::OvsClient::connect(
                    std::path::Path::new(crate::ovs::DEFAULT_OVSDB_SOCKET),
                )?;
                return client.delete_bridge(&link.name);
            }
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
        NetworkOperation::SetWireguard { link, config } => {
            set_wireguard(handle, link, config).await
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
    use zyri::{BondMode, IpVlanMode, VirtualLinkConfig};

    let message = match &link.config {
        VirtualLinkConfig::Dummy => LinkDummy::new(&link.name).build(),
        VirtualLinkConfig::Veth { peer } => {
            LinkVeth::new(&link.name, peer).build()
        }
        VirtualLinkConfig::Bridge { options, .. } => {
            let mut builder = LinkBridge::new(&link.name)
                .stp_state(if options.stp {
                    BridgeStpState::KernelStp
                } else {
                    BridgeStpState::Disabled
                })
                .vlan_filtering(options.vlan_filtering)
                .mcast_snooping(options.multicast_snooping);
            if let Some(value) = options.forward_delay {
                builder = builder.forward_delay(value);
            }
            if let Some(value) = options.hello_time {
                builder = builder.hello_time(value);
            }
            if let Some(value) = options.max_age {
                builder = builder.max_age(value);
            }
            if let Some(value) = options.priority {
                builder = builder.priority(value);
            }
            if let Some(value) = options.vlan_default_pvid {
                builder = builder.vlan_default_pvid(value);
            }
            builder.build()
        }
        VirtualLinkConfig::Bond { mode, options, .. } => {
            let mode = match mode {
                BondMode::BalanceRr => KernelBondMode::BalanceRr,
                BondMode::ActiveBackup => KernelBondMode::ActiveBackup,
                BondMode::BalanceXor => KernelBondMode::BalanceXor,
                BondMode::Broadcast => KernelBondMode::Broadcast,
                BondMode::Lacp => KernelBondMode::Ieee8023Ad,
                BondMode::BalanceTlb => KernelBondMode::BalanceTlb,
                BondMode::BalanceAlb => KernelBondMode::BalanceAlb,
            };
            let mut builder = LinkBond::new(&link.name).mode(mode);
            if options.use_carrier {
                builder = builder.use_carrier(true);
            }
            if let Some(value) = options.miimon {
                builder = builder.miimon(value);
            }
            if let Some(value) = options.updelay {
                builder = builder.updelay(value);
            }
            if let Some(value) = options.downdelay {
                builder = builder.downdelay(value);
            }
            if let Some(value) = options.min_links {
                builder = builder.min_links(value);
            }
            builder.build()
        }
        VirtualLinkConfig::Vlan { id, .. } => {
            let parent = parent_index(handle, link).await?;
            LinkVlan::new(&link.name, parent, *id).build()
        }
        VirtualLinkConfig::IpVlan { mode, .. } => {
            let parent = parent_index(handle, link).await?;
            let mode = match mode {
                IpVlanMode::L2 => KernelIpVlanMode::L2,
                IpVlanMode::L3 => KernelIpVlanMode::L3,
                IpVlanMode::L3s => KernelIpVlanMode::L3S,
            };
            LinkIpVlan::new(&link.name, parent, mode).build()
        }
        VirtualLinkConfig::Vrf { table } => {
            LinkVrf::new(&link.name, *table).build()
        }
        VirtualLinkConfig::Vxlan {
            id,
            destination_port,
            local,
            remote,
            learning,
            ..
        } => {
            let parent = parent_index(handle, link).await?;
            let mut builder = LinkVxlan::new(&link.name, *id)
                .dev(parent)
                .port(*destination_port)
                .learning(*learning);
            if let Some(local) = local {
                builder = match local {
                    std::net::IpAddr::V4(address) => builder.local(*address),
                    std::net::IpAddr::V6(address) => builder.local6(*address),
                };
            }
            if let Some(remote) = remote {
                builder = match remote {
                    std::net::IpAddr::V4(address) => builder.remote(*address),
                    std::net::IpAddr::V6(address) => builder.remote6(*address),
                };
            }
            builder.build()
        }
        VirtualLinkConfig::WireGuard { .. } => {
            LinkWireguard::new(&link.name).build()
        }
        VirtualLinkConfig::Macsec { .. } => {
            return Err(Error::new(
                ErrorCode::Internal,
                "MACsec links are managed by the MACsec worker",
                Retryability::Never,
            ));
        }
        VirtualLinkConfig::OvsBridge { .. } => {
            return Err(Error::new(
                ErrorCode::Internal,
                "OVS bridge must be created through OVSDB",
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
    let mut stream = handle.link().get().match_name(name.to_owned()).execute();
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
    config: &zyri::VirtualLinkConfig,
) -> Result<(), Error> {
    use nl_wireguard::{
        WireguardIpAddress, WireguardParsed, WireguardParsedDeviceFlags,
        WireguardParsedPeerFlags, WireguardPeerParsed,
    };
    let zyri::VirtualLinkConfig::WireGuard {
        private_key,
        listen_port,
        fwmark,
        peers,
    } = config
    else {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "WireGuard operation received a non-WireGuard configuration",
            Retryability::Never,
        ));
    };
    let name = link_name(handle, link.ifindex).await?;
    let (connection, mut wireguard, _) = nl_wireguard::new_connection()
        .map_err(|error| {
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
    let private_key = match private_key {
        Some(key) if !key.is_redacted() => Some(key.expose().to_owned()),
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
    let peers = peers
        .as_ref()
        .map(|peers| {
            peers
                .iter()
                .map(|peer| {
                    let mut parsed = WireguardPeerParsed::default();
                    parsed.public_key = Some(peer.public_key.clone());
                    parsed.preshared_key = match peer.preshared_key.as_ref() {
                        Some(key) if !key.is_redacted() => {
                            Some(key.expose().to_owned())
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
                            .iter()
                            .map(|prefix| WireguardIpAddress {
                                ip_addr: prefix.address,
                                prefix_length: prefix.prefix_len,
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
    let mut config = WireguardParsed::default();
    config.iface_name = Some(name);
    config.private_key = Some(private_key);
    config.listen_port = *listen_port;
    config.fwmark = *fwmark;
    if peers.is_some() {
        config.flags = Some(vec![WireguardParsedDeviceFlags::ReplacePeers]);
    }
    config.peers = peers;
    wireguard.set(config).await.map_err(|error| {
        Error::new(
            ErrorCode::Io,
            format!("WireGuard configuration failed: {error}"),
            Retryability::AfterExternalChange,
        )
    })
}

async fn link_name(
    handle: &rtnetlink::Handle,
    ifindex: u32,
) -> Result<String, Error> {
    let mut stream = handle.link().get().match_ifindex(ifindex).execute();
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

fn route_message(
    route: &ManagedRoute,
) -> Result<rtnetlink::packet_route::route::RouteMessage, Error> {
    let message = match (route.family, route.destination, route.gateway) {
        (IpFamily::Ipv4, destination, gateway) => {
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .output_interface(route.link.ifindex)
                .table_id(route.table)
                .protocol(route_protocol(route.protocol))
                .scope(RouteScope::Universe)
                .kind(RouteType::Unicast);
            if let Some(destination) = destination {
                let IpAddr::V4(address) = destination.address else {
                    return Err(invalid("IPv4 route has an IPv6 destination"));
                };
                builder =
                    builder.destination_prefix(address, destination.prefix_len);
            }
            if let Some(gateway) = gateway {
                let IpAddr::V4(address) = gateway else {
                    return Err(invalid("IPv4 route has an IPv6 gateway"));
                };
                builder = builder.gateway(address);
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
            builder.build()
        }
        (IpFamily::Ipv6, destination, gateway) => {
            let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                .output_interface(route.link.ifindex)
                .table_id(route.table)
                .protocol(route_protocol(route.protocol))
                .scope(RouteScope::Universe)
                .kind(RouteType::Unicast);
            if let Some(destination) = destination {
                let IpAddr::V6(address) = destination.address else {
                    return Err(invalid("IPv6 route has an IPv4 destination"));
                };
                builder =
                    builder.destination_prefix(address, destination.prefix_len);
            }
            if let Some(gateway) = gateway {
                let IpAddr::V6(address) = gateway else {
                    return Err(invalid("IPv6 route has an IPv4 gateway"));
                };
                builder = builder.gateway(address);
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
            builder.build()
        }
    };
    let mut message = message;
    if let Some(lifetime) = route.lifetime_seconds {
        let mut info = RouteCacheInfo::parse(&[0_u8; 32]).map_err(|error| {
            invalid(format!("build route lifetime: {error}"))
        })?;
        info.expires = lifetime;
        message.attributes.push(RouteAttribute::CacheInfo(info));
    }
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
            .push(RuleAttribute::Iifname(name.clone()));
    }
    if let Some(name) = &rule.oifname {
        message
            .attributes
            .push(RuleAttribute::Oifname(name.clone()));
    }
    if let Some(mark) = rule.fwmark {
        message.attributes.push(RuleAttribute::FwMark(mark));
    }
    if let Some(mask) = rule.fwmask {
        message.attributes.push(RuleAttribute::FwMask(mask));
    }
    message
}

fn validate_namespace(operation: &NetworkOperation) -> Result<(), Error> {
    let expected = match operation {
        NetworkOperation::SetAdminState { link, .. }
        | NetworkOperation::SetMtu { link, .. }
        | NetworkOperation::SetMacAddress { link, .. } => {
            link.network_namespace
        }
        NetworkOperation::AddAddress(id)
        | NetworkOperation::AddAddressWithLifetime(ManagedAddress {
            id, ..
        })
        | NetworkOperation::RemoveAddress(id) => id.link.network_namespace,
        NetworkOperation::AddRoute(route)
        | NetworkOperation::RemoveRoute(route) => route.link.network_namespace,
        NetworkOperation::AddRule(rule)
        | NetworkOperation::RemoveRule(rule) => rule.network_namespace,
        NetworkOperation::CreateVirtualLink(link)
        | NetworkOperation::DeleteVirtualLink(link) => link.network_namespace,
        NetworkOperation::SetController { port, .. }
        | NetworkOperation::SetWireguard { link: port, .. } => {
            port.network_namespace
        }
    };
    let actual = current_namespace()?;
    if expected != actual {
        return Err(Error::new(
            ErrorCode::Conflict,
            format!(
                "operation targets network namespace {expected}, but current \
                 namespace is {actual}"
            ),
            Retryability::AfterExternalChange,
        ));
    }
    Ok(())
}

fn current_namespace() -> Result<NetworkNamespaceId, Error> {
    let metadata = fs::metadata("/proc/self/ns/net").map_err(|error| {
        Error::from_io("inspect executor network namespace", &error)
    })?;
    Ok(NetworkNamespaceId::new(metadata.dev(), metadata.ino()))
}

fn netlink_error(error: rtnetlink::Error) -> Error {
    let (code, retryability, classification) = match &error {
        rtnetlink::Error::NetlinkError(message) => {
            let errno = message.raw_code().abs();
            match errno {
                1 => {
                    (ErrorCode::PermissionDenied, Retryability::Never, "eperm")
                }
                2 => (ErrorCode::NotFound, Retryability::Never, "enoent"),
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

fn ignore_missing(error: Error) -> Result<(), Error> {
    if error.code() == ErrorCode::NotFound {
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
