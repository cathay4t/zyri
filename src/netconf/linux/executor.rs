// SPDX-License-Identifier: Apache-2.0

use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    time::Instant,
};

use futures_util::TryStreamExt;
use rtnetlink::{
    AddressMessageBuilder, LinkBond, LinkBondPort, LinkBridge, LinkBridgePort,
    LinkDummy, LinkHsr, LinkIp6Tnl, LinkIpIp, LinkIpVlan, LinkSit, LinkUnspec,
    LinkVeth, LinkVlan, LinkVrf, LinkVxlan, LinkWireguard, RouteMessageBuilder,
    RouteNextHopBuilder, new_connection,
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
    Retryability, RouteRuleAction as ZyriRouteRuleAction,
    RouteType as ZyriRouteType, parse_mac_address,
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
        if super::ethtool::is_ethtool_operation(operation) {
            return super::ethtool::execute(operation, deadline);
        }
        if let NetworkOperation::SetIpv4Forwarding {
            link_name,
            forwarding,
            ..
        } = operation
        {
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                return Err(timeout_error());
            }
            return write_ipv4_forwarding(link_name, *forwarding);
        }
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
        NetworkOperation::SetBondPort {
            port,
            priority,
            queue_id,
        } => {
            let message = bond_port_message(*port, *priority, *queue_id);
            handle
                .link()
                .set_port(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetBridgePort {
            port,
            hairpin_mode,
            path_cost,
            priority,
        } => {
            let message = bridge_port_message(
                *port,
                *hairpin_mode,
                *path_cost,
                *priority,
            );
            handle
                .link()
                .set_port(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetBridgeVlan {
            link,
            self_entry,
            vlan,
        } => set_bridge_vlan(handle, *link, *self_entry, vlan.as_ref()).await,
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
        NetworkOperation::SetEthtoolFeatures { .. }
        | NetworkOperation::SetEthtoolCoalesce { .. }
        | NetworkOperation::SetEthtoolRing { .. }
        | NetworkOperation::SetEthtoolFec { .. } => Err(Error::new(
            ErrorCode::Internal,
            "ethtool operation reached rtnetlink executor",
            Retryability::Never,
        )),
        NetworkOperation::SetIpv4Forwarding { .. } => Err(Error::new(
            ErrorCode::Internal,
            "IPv4 forwarding operation reached rtnetlink executor",
            Retryability::Never,
        )),
    }
}

fn write_ipv4_forwarding(
    link_name: &str,
    forwarding: bool,
) -> Result<(), Error> {
    write_ipv4_forwarding_in(
        Path::new("/proc/sys/net/ipv4/conf"),
        link_name,
        forwarding,
    )
}

fn write_ipv4_forwarding_in(
    root: &Path,
    link_name: &str,
    forwarding: bool,
) -> Result<(), Error> {
    let path = ipv4_forwarding_path(root, link_name);
    let value = if forwarding { "1" } else { "0" };
    match fs::write(&path, value.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "IPv4 forwarding is unavailable on link {link_name:?}: {} \
                     is missing",
                    path.display()
                ),
                Retryability::Never,
            )
            .with_cause(ErrorCause::new(error.to_string())))
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "writing {} requires root or CAP_NET_ADMIN",
                    path.display()
                ),
                Retryability::Never,
            )
            .with_cause(ErrorCause::new(error.to_string())))
        }
        Err(error) => Err(Error::from_io(
            format!("configure kernel IPv4 forwarding {}", path.display()),
            &error,
        )),
    }
}

fn ipv4_forwarding_path(root: &Path, link_name: &str) -> PathBuf {
    root.join(link_name).join("forwarding")
}

async fn virtual_link_message(
    handle: &rtnetlink::Handle,
    link: &ManagedVirtualLink,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::IpVlanMode as KernelIpVlanMode;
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
            bridge_link_message(iface, &link.name)?
        }
        Interface::Bond(_) => {
            bond_link_message(handle, link, &link.name).await?
        }
        Interface::Vlan(iface) => {
            let parent = parent_index(handle, link).await?;
            vlan_link_message(iface, &link.name, parent)?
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
            let parent = parent_index(handle, link).await?;
            vxlan_link_message(iface, &link.name, parent)?
        }
        Interface::IpTunnel(iface) => {
            let parent = if link.parent.is_some() {
                Some(parent_index(handle, link).await?)
            } else {
                None
            };
            ip_tunnel_link_message(iface, &link.name, parent)?
        }
        Interface::Wireguard(_) => LinkWireguard::new(&link.name).build(),
        Interface::Hsr(iface) => {
            hsr_link_message(handle, iface, &link.name).await?
        }
        Interface::Macsec(_) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "MACsec links are managed by the MACsec worker",
                Retryability::Never,
            ));
        }
        Interface::Ipsec(_) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "IPsec connections are managed by the IPsec worker",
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

fn vlan_link_message(
    iface: &zyri::VlanInterface,
    name: &str,
    parent: u32,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::{
        QosMapping,
        packet_route::link::{VlanFlags, VlanProtocol as KernelVlanProtocol},
    };

    let vlan = iface.vlan.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("VLAN link {name:?} has no vlan section"),
            Retryability::Never,
        )
    })?;
    let id = vlan.id.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("VLAN link {name:?} has no id"),
            Retryability::Never,
        )
    })?;
    let mut builder = LinkVlan::new(name, parent, id);
    if let Some(protocol) = vlan.protocol {
        builder = builder.protocol(match protocol {
            zyri::VlanProtocol::Ieee8021Q => KernelVlanProtocol::Ieee8021Q,
            zyri::VlanProtocol::Ieee8021Ad => KernelVlanProtocol::Ieee8021Ad,
        });
    }
    let mut flags = VlanFlags::empty();
    let mut mask = VlanFlags::empty();
    if let Some(value) = vlan.reorder_headers {
        mask |= VlanFlags::ReorderHdr;
        if value {
            flags |= VlanFlags::ReorderHdr;
        }
    }
    match vlan.registration_protocol {
        Some(zyri::VlanRegistrationProtocol::Gvrp) => {
            mask |= VlanFlags::Gvrp | VlanFlags::Mvrp;
            flags |= VlanFlags::Gvrp;
        }
        Some(zyri::VlanRegistrationProtocol::Mvrp) => {
            mask |= VlanFlags::Gvrp | VlanFlags::Mvrp;
            flags |= VlanFlags::Mvrp;
        }
        Some(zyri::VlanRegistrationProtocol::None) => {
            mask |= VlanFlags::Gvrp | VlanFlags::Mvrp;
        }
        None => {}
    }
    if let Some(value) = vlan.loose_binding {
        mask |= VlanFlags::LooseBinding;
        if value {
            flags |= VlanFlags::LooseBinding;
        }
    }
    if let Some(value) = vlan.bridge_binding {
        mask |= VlanFlags::BridgeBinding;
        if value {
            flags |= VlanFlags::BridgeBinding;
        }
    }
    if !mask.is_empty() {
        builder = builder.flags(flags, mask);
    }
    let ingress = vlan
        .ingress_qos_map
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|map| QosMapping::new(map.from, map.to));
    let egress = vlan
        .egress_qos_map
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|map| QosMapping::new(map.from, map.to));
    builder = builder.qos(ingress, egress);
    Ok(builder.build())
}

fn vxlan_link_message(
    iface: &zyri::VxlanInterface,
    name: &str,
    parent: u32,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::InfoVxlan;

    let vxlan = iface.vxlan.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("VXLAN link {name:?} has no vxlan section"),
            Retryability::Never,
        )
    })?;
    let id = vxlan.id.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("VXLAN link {name:?} has no id"),
            Retryability::Never,
        )
    })?;
    let mut builder = LinkVxlan::new(name, id)
        .dev(parent)
        .port(vxlan.destination_port.unwrap_or(4789))
        .learning(vxlan.learning.unwrap_or(true));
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
    if let Some(value) = vxlan.ttl {
        builder = builder.ttl(value);
    }
    if let Some(value) = vxlan.tos {
        builder = builder.tos(value);
    }
    if let Some(value) = vxlan.ageing {
        builder = builder.ageing(value);
    }
    if let Some(value) = vxlan.max_address {
        builder = builder.limit(value);
    }
    if let (Some(min), Some(max)) = (vxlan.src_port_min, vxlan.src_port_max) {
        builder = builder.port_range(min, max);
    }
    if let Some(value) = vxlan.proxy {
        builder = builder.proxy(value);
    }
    if let Some(value) = vxlan.rsc {
        builder = builder.rsc(value);
    }
    if let Some(value) = vxlan.l2miss {
        builder = builder.l2miss(value);
    }
    if let Some(value) = vxlan.l3miss {
        builder = builder.l3miss(value);
    }
    if let Some(value) = vxlan.udp_check_sum {
        builder = builder.udp_csum(value);
    }
    if let Some(value) = vxlan.udp6_zero_check_sum_tx {
        builder = builder.append_info_data(InfoVxlan::UdpZeroCsumTx(value));
    }
    if let Some(value) = vxlan.udp6_zero_check_sum_rx {
        builder = builder.append_info_data(InfoVxlan::UdpZeroCsumRx(value));
    }
    if let Some(value) = vxlan.remote_check_sum_tx {
        builder = builder.append_info_data(InfoVxlan::RemCsumTx(value));
    }
    if let Some(value) = vxlan.remote_check_sum_rx {
        builder = builder.append_info_data(InfoVxlan::RemCsumRx(value));
    }
    if vxlan.gbp == Some(true) {
        builder = builder.gbp();
    }
    if vxlan.remote_check_sum_no_partial == Some(true) {
        builder = builder.remcsum_no_partial();
    }
    if let Some(value) = vxlan.collect_metadata {
        builder = builder.collect_metadata(value);
    }
    if let Some(value) = vxlan.label {
        builder = builder.label(value);
    }
    if vxlan.gpe == Some(true) {
        builder = builder.gpe();
    }
    if vxlan.ttl_inherit == Some(true) {
        builder = builder.ttl_inherit();
    }
    Ok(builder.build())
}

fn ip_tunnel_link_message(
    iface: &zyri::IpTunnelInterface,
    name: &str,
    parent: Option<u32>,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::{IpProtocol, link::Ip6TunnelFlags};
    use zyri::IpTunnelMode;

    let config = iface.ip_tunnel.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("IP tunnel link {name:?} has no ip-tunnel section"),
            Retryability::Never,
        )
    })?;
    let mode = config.mode.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("IP tunnel link {name:?} has no mode"),
            Retryability::Never,
        )
    })?;
    let message = match mode {
        IpTunnelMode::Ipip | IpTunnelMode::Sit => {
            let local = optional_ipv4_address(config.local, "local", name)?;
            let remote = optional_ipv4_address(config.remote, "remote", name)?;
            match mode {
                IpTunnelMode::Ipip => {
                    let mut builder = LinkIpIp::new(name);
                    if let Some(local) = local {
                        builder = builder.local(local);
                    }
                    if let Some(remote) = remote {
                        builder = builder.remote(remote);
                    }
                    if let Some(ttl) = config.ttl {
                        builder = builder.ttl(ttl);
                    }
                    if let Some(tos) = config.tos {
                        builder = builder.tos(tos);
                    }
                    if let Some(pmtu_disc) = config.pmtu_disc {
                        builder = builder.pmtudisc(pmtu_disc);
                    }
                    if let Some(parent) = parent {
                        builder = builder.dev(parent);
                    }
                    if let Some(fwmark) = config.fwmark {
                        builder = builder.fwmark(fwmark);
                    }
                    builder.build()
                }
                IpTunnelMode::Sit => {
                    let mut builder = LinkSit::new(name);
                    if let Some(local) = local {
                        builder = builder.local(local);
                    }
                    if let Some(remote) = remote {
                        builder = builder.remote(remote);
                    }
                    if let Some(ttl) = config.ttl {
                        builder = builder.ttl(ttl);
                    }
                    if let Some(tos) = config.tos {
                        builder = builder.tos(tos);
                    }
                    if let Some(pmtu_disc) = config.pmtu_disc {
                        builder = builder.pmtudisc(pmtu_disc);
                    }
                    if let Some(parent) = parent {
                        builder = builder.dev(parent);
                    }
                    if let Some(fwmark) = config.fwmark {
                        builder = builder.fwmark(fwmark);
                    }
                    builder.build()
                }
                _ => unreachable!(),
            }
        }
        IpTunnelMode::Ip6ip6 | IpTunnelMode::Ipip6 => {
            let local = optional_ipv6_address(config.local, "local", name)?;
            let remote = optional_ipv6_address(config.remote, "remote", name)?;
            let mut builder = LinkIp6Tnl::new(name);
            if let Some(local) = local {
                builder = builder.local(local);
            }
            if let Some(remote) = remote {
                builder = builder.remote(remote);
            }
            if let Some(ttl) = config.ttl {
                builder = builder.ttl(ttl);
            }
            if let Some(encap_limit) = config.encap_limit {
                builder = builder.encap_limit(encap_limit);
            }
            if let Some(tos) = config.tos {
                builder = builder.tclass(Some(tos));
            }
            if let Some(flow_label) = config.flow_label {
                builder = builder.flowlabel(Some(flow_label));
            }
            if let Some(flags) = config.ip6tun_flags.as_deref() {
                let mut bits = Ip6TunnelFlags::empty();
                for flag in flags {
                    match flag {
                        zyri::Ip6TunnelFlag::IgnEncapLimit => {
                            bits |= Ip6TunnelFlags::IgnEncapLimit;
                        }
                        zyri::Ip6TunnelFlag::UseOrigTclass => {
                            bits |= Ip6TunnelFlags::UseOrigTclass;
                        }
                        zyri::Ip6TunnelFlag::UseOrigFlowlabel => {
                            bits |= Ip6TunnelFlags::UseOrigFlowLabel;
                        }
                        zyri::Ip6TunnelFlag::Mip6Dev => {
                            bits |= Ip6TunnelFlags::Mip6Dev;
                        }
                        zyri::Ip6TunnelFlag::RcvDscpCopy => {
                            bits |= Ip6TunnelFlags::RcvDscpCopy;
                        }
                        zyri::Ip6TunnelFlag::UseOrigFwMark => {
                            bits |= Ip6TunnelFlags::UseOrigFwMark;
                        }
                        zyri::Ip6TunnelFlag::AllowLocalRemote => {
                            bits |= Ip6TunnelFlags::AllowLocalRemote;
                        }
                        zyri::Ip6TunnelFlag::CapXmit
                        | zyri::Ip6TunnelFlag::CapRcv
                        | zyri::Ip6TunnelFlag::CapPerPacket => {}
                    }
                }
                if !bits.is_empty() {
                    builder = builder.ipv6_flags(bits);
                }
            }
            if let Some(pmtu_disc) = config.pmtu_disc {
                builder = builder.pmtudisc(pmtu_disc);
            }
            if let Some(parent) = parent {
                builder = builder.dev(parent);
            }
            if let Some(fwmark) = config.fwmark {
                builder = builder.fwmark(fwmark);
            }
            let protocol = match mode {
                IpTunnelMode::Ip6ip6 => IpProtocol::Ipv6,
                IpTunnelMode::Ipip6 => IpProtocol::Ipip,
                _ => unreachable!(),
            };
            builder.protocol(protocol).build()
        }
    };
    Ok(message)
}

fn optional_ipv4_address(
    address: Option<std::net::IpAddr>,
    field: &str,
    name: &str,
) -> Result<Option<std::net::Ipv4Addr>, Error> {
    match address {
        Some(std::net::IpAddr::V4(address)) => Ok(Some(address)),
        Some(address) => Err(invalid(format!(
            "IP tunnel link {name:?} {field} address {address} is not IPv4"
        ))),
        None => Ok(None),
    }
}

fn optional_ipv6_address(
    address: Option<std::net::IpAddr>,
    field: &str,
    name: &str,
) -> Result<Option<std::net::Ipv6Addr>, Error> {
    match address {
        Some(std::net::IpAddr::V6(address)) => Ok(Some(address)),
        Some(address) => Err(invalid(format!(
            "IP tunnel link {name:?} {field} address {address} is not IPv6"
        ))),
        None => Ok(None),
    }
}

async fn hsr_link_message(
    handle: &rtnetlink::Handle,
    iface: &zyri::HsrInterface,
    name: &str,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::{
        HsrProtocol as KernelHsrProtocol, HsrVersion as KernelHsrVersion,
    };

    let config = iface.hsr.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("HSR link {name:?} has no hsr section"),
            Retryability::Never,
        )
    })?;
    let port1_name = config.port1.as_deref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("HSR link {name:?} has no port1"),
            Retryability::Never,
        )
    })?;
    let port2_name = config.port2.as_deref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("HSR link {name:?} has no port2"),
            Retryability::Never,
        )
    })?;
    let port1 = link_index_by_name(handle, port1_name).await?;
    let port2 = link_index_by_name(handle, port2_name).await?;
    if let Some(address) = iface.base.mac_address.as_deref() {
        let octets = zyri::parse_mac_address(address)?;
        let message = LinkUnspec::new_with_ifindex(port1)
            .address(octets.to_vec())
            .build();
        handle
            .link()
            .set(message)
            .execute()
            .await
            .map_err(netlink_error)?;
    }
    let protocol = config.protocol.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("HSR link {name:?} has no protocol"),
            Retryability::Never,
        )
    })?;
    let mut builder = LinkHsr::new(name).port1(port1).port2(port2);
    builder = match protocol {
        zyri::HsrProtocol::Hsr => builder
            .protocol(KernelHsrProtocol::Hsr)
            .version(KernelHsrVersion::V0),
        zyri::HsrProtocol::Hsr2012 => builder
            .protocol(KernelHsrProtocol::Hsr)
            .version(KernelHsrVersion::V1),
        zyri::HsrProtocol::Prp => builder.protocol(KernelHsrProtocol::Prp),
    };
    if let Some(interlink) = config
        .interlink
        .as_deref()
        .filter(|interlink| !interlink.is_empty())
    {
        if protocol == zyri::HsrProtocol::Prp {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "HSR link {name:?} cannot use interlink with PRP protocol"
                ),
                Retryability::Never,
            ));
        }
        let interlink = link_index_by_name(handle, interlink).await?;
        builder = builder.interlink(interlink);
    }
    builder = builder.supervision(config.multicast_spec.unwrap_or(0));
    Ok(builder.build())
}

fn bridge_link_message(
    iface: &zyri::LinuxBridgeInterface,
    name: &str,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::{
        BridgeGroupFwdMask, BridgeMulticastRouterType as KernelBridgeRouter,
        BridgeStpState, VlanProtocol as KernelVlanProtocol,
    };
    let mut builder = LinkBridge::new(name);
    let bridge = iface.bridge.as_ref();
    let options = bridge.and_then(|bridge| bridge.options.as_ref());
    let user_hz = u64::from(super::user_hz());
    if let Some(options) = options {
        if let Some(stp) = options.stp.as_ref() {
            if let Some(enabled) = stp.enabled {
                builder = builder.stp_state(if enabled {
                    BridgeStpState::KernelStp
                } else {
                    BridgeStpState::Disabled
                });
            }
            if stp.enabled != Some(false) {
                if let Some(value) = stp.forward_delay {
                    builder = builder.forward_delay(scale_bridge_time(
                        value,
                        user_hz,
                        "forward-delay",
                    )?);
                }
                if let Some(value) = stp.hello_time {
                    builder = builder.hello_time(scale_bridge_time(
                        value,
                        user_hz,
                        "hello-time",
                    )?);
                }
                if let Some(value) = stp.max_age {
                    builder = builder
                        .max_age(scale_bridge_time(value, user_hz, "max-age")?);
                }
                if let Some(value) = stp.priority {
                    builder = builder.priority(value);
                }
            }
        }
        if let Some(value) = options.vlan_filtering {
            builder = builder.vlan_filtering(value);
        } else if iface.vlan_filtering_enabled() {
            builder = builder.vlan_filtering(true);
        }
        if let Some(value) = options.vlan_default_pvid {
            builder = builder.vlan_default_pvid(value);
        }
        if let Some(value) = options.group_addr.as_deref() {
            builder = builder.group_address(bridge_mac_address(value)?);
        }
        if let Some(value) = options.group_fwd_mask {
            builder = builder
                .group_fwd_mask(BridgeGroupFwdMask::from_bits_retain(value));
        }
        if let Some(value) = options.hash_max {
            builder = builder.mcast_hash_max(value);
        }
        if let Some(value) = options.mac_ageing_time {
            builder = builder.ageing_time(scale_bridge_time(
                value,
                user_hz,
                "mac-ageing-time",
            )?);
        }
        if let Some(value) = options.multicast_last_member_count {
            builder = builder.mcast_last_member_count(value);
        }
        if let Some(value) = options.multicast_last_member_interval {
            builder = builder.mcast_last_member_interval(value);
        }
        if let Some(value) = options.multicast_membership_interval {
            builder = builder.mcast_membership_interval(value);
        }
        if let Some(value) = options.multicast_querier {
            builder = builder.mcast_querier(value);
        }
        if let Some(value) = options.multicast_querier_interval {
            builder = builder.mcast_querier_interval(value);
        }
        if let Some(value) = options.multicast_query_interval {
            builder = builder.mcast_query_interval(value);
        }
        if let Some(value) = options.multicast_query_response_interval {
            builder = builder.mcast_query_response_interval(value);
        }
        if let Some(value) = options.multicast_query_use_ifaddr {
            builder = builder.mcast_query_use_ifaddr(value);
        }
        if let Some(value) = options.multicast_router {
            builder = builder.mcast_router(match value {
                zyri::LinuxBridgeMulticastRouterType::Auto => {
                    KernelBridgeRouter::TempQuery
                }
                zyri::LinuxBridgeMulticastRouterType::Disabled => {
                    KernelBridgeRouter::Disabled
                }
                zyri::LinuxBridgeMulticastRouterType::Enabled => {
                    KernelBridgeRouter::Permanent
                }
            });
        }
        if let Some(value) = options.multicast_snooping {
            builder = builder.mcast_snooping(value);
        }
        if let Some(value) = options.multicast_startup_query_count {
            builder = builder.mcast_startup_query_count(value);
        }
        if let Some(value) = options.multicast_startup_query_interval {
            builder = builder.mcast_startup_query_interval(value);
        }
        if let Some(value) = options.vlan_protocol {
            builder = builder.vlan_protocol(match value {
                zyri::VlanProtocol::Ieee8021Q => KernelVlanProtocol::Ieee8021Q,
                zyri::VlanProtocol::Ieee8021Ad => {
                    KernelVlanProtocol::Ieee8021Ad
                }
            });
        }
    }
    if options.is_none() && iface.vlan_filtering_enabled() {
        builder = builder.vlan_filtering(true);
    }
    Ok(builder.build())
}

fn scale_bridge_time(
    value: u32,
    user_hz: u64,
    field: &str,
) -> Result<u32, Error> {
    u32::try_from(u64::from(value).saturating_mul(user_hz)).map_err(|_| {
        invalid(format!(
            "bridge {field} value {value} overflows kernel time units"
        ))
    })
}

fn bridge_mac_address(value: &str) -> Result<[u8; 6], Error> {
    let components = value.split(':').collect::<Vec<_>>();
    if components.len() != 6
        || components.iter().any(|component| component.len() != 2)
    {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("invalid bridge group-addr {value:?}"),
            Retryability::Never,
        ));
    }
    let mut octets = [0_u8; 6];
    for (index, component) in components.into_iter().enumerate() {
        octets[index] = u8::from_str_radix(component, 16).map_err(|_| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("invalid bridge group-addr {value:?}"),
                Retryability::Never,
            )
        })?;
    }
    Ok(octets)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeVlanRequest {
    Single {
        vid: u16,
        flags: rtnetlink::packet_route::link::BridgeVlanInfoFlags,
    },
    Range {
        start: u16,
        end: u16,
        flags: rtnetlink::packet_route::link::BridgeVlanInfoFlags,
    },
}

fn bridge_vlan_add_entries(
    vlan: &zyri::LinuxBridgePortVlan,
) -> Vec<BridgeVlanRequest> {
    use rtnetlink::packet_route::link::BridgeVlanInfoFlags;
    let mode = vlan.mode.unwrap_or_else(|| {
        if vlan.trunk_tags.is_some() {
            zyri::LinuxBridgeVlanMode::Trunk
        } else {
            zyri::LinuxBridgeVlanMode::Access
        }
    });
    let mut entries = Vec::new();
    match mode {
        zyri::LinuxBridgeVlanMode::Access => {
            if let Some(tag) = vlan.tag {
                entries.push(BridgeVlanRequest::Single {
                    vid: tag,
                    flags: BridgeVlanInfoFlags::Pvid
                        | BridgeVlanInfoFlags::Untagged,
                });
            }
        }
        zyri::LinuxBridgeVlanMode::Trunk => {
            if let Some(tags) = vlan.trunk_tags.as_ref() {
                for tag in tags {
                    match tag {
                        zyri::LinuxBridgeVlanTrunkTag::Id(id) => {
                            entries.push(BridgeVlanRequest::Single {
                                vid: *id,
                                flags: BridgeVlanInfoFlags::empty(),
                            });
                        }
                        zyri::LinuxBridgeVlanTrunkTag::IdRange(range) => {
                            if range.min == range.max {
                                entries.push(BridgeVlanRequest::Single {
                                    vid: range.min,
                                    flags: BridgeVlanInfoFlags::empty(),
                                });
                            } else {
                                entries.push(BridgeVlanRequest::Range {
                                    start: range.min,
                                    end: range.max,
                                    flags: BridgeVlanInfoFlags::empty(),
                                });
                            }
                        }
                    }
                }
            }
            if vlan.enable_native == Some(true)
                && let Some(tag) = vlan.tag
            {
                entries.push(BridgeVlanRequest::Single {
                    vid: tag,
                    flags: BridgeVlanInfoFlags::Pvid
                        | BridgeVlanInfoFlags::Untagged,
                });
            }
        }
    }
    entries
}

fn parse_bridge_vlan_ranges(
    message: &rtnetlink::packet_route::link::LinkMessage,
) -> Vec<(u16, u16)> {
    use rtnetlink::packet_route::link::{
        AfSpecBridge, BridgeVlanInfoFlags, LinkAttribute,
    };
    let mut ranges = Vec::new();
    let mut range_start = None;
    for attribute in &message.attributes {
        let LinkAttribute::AfSpecBridge(specs) = attribute else {
            continue;
        };
        for spec in specs {
            let AfSpecBridge::VlanInfo(info) = spec else {
                continue;
            };
            if info.flags.contains(BridgeVlanInfoFlags::RangeBegin) {
                range_start = Some(info.vid);
            } else if info.flags.contains(BridgeVlanInfoFlags::RangeEnd) {
                if let Some(start) = range_start.take() {
                    if start <= info.vid {
                        ranges.push((start, info.vid));
                    }
                } else {
                    ranges.push((info.vid, info.vid));
                }
            } else if range_start.is_none() {
                ranges.push((info.vid, info.vid));
            }
        }
    }
    ranges
}

async fn set_bridge_vlan(
    handle: &rtnetlink::Handle,
    link: zyri::LinkId,
    self_entry: bool,
    vlan: Option<&zyri::LinuxBridgePortVlan>,
) -> Result<(), Error> {
    use rtnetlink::{
        LinkBridgeVlan,
        packet_route::link::{BridgeVlanInfoFlags, LinkExtMask},
    };
    let mut stream = handle
        .link()
        .dump()
        .set_filter_mask(
            AddressFamily::Bridge,
            LinkExtMask::BrVlanCompressed | LinkExtMask::SkipStats,
        )
        .execute();
    let mut ranges = Vec::new();
    while let Some(message) = stream.try_next().await.map_err(netlink_error)? {
        if message.header.index == link.ifindex {
            ranges.extend(parse_bridge_vlan_ranges(&message));
        }
    }
    for (start, end) in ranges {
        let builder = LinkBridgeVlan::new(link.ifindex);
        let builder = if self_entry {
            builder.bridge_self()
        } else {
            builder
        };
        let message = if start == end {
            builder.vlan(start, BridgeVlanInfoFlags::empty()).build()
        } else {
            builder
                .vlan_range_start(start, BridgeVlanInfoFlags::empty())
                .vlan_range_end(end, BridgeVlanInfoFlags::empty())
                .build()
        };
        handle
            .link()
            .del(message)
            .execute()
            .await
            .map_err(netlink_error)
            .or_else(ignore_missing)?;
    }
    if let Some(vlan) = vlan {
        for entry in bridge_vlan_add_entries(vlan) {
            let builder = LinkBridgeVlan::new(link.ifindex);
            let builder = if self_entry {
                builder.bridge_self()
            } else {
                builder
            };
            let message = match entry {
                BridgeVlanRequest::Single { vid, flags } => {
                    builder.vlan(vid, flags).build()
                }
                BridgeVlanRequest::Range { start, end, flags } => builder
                    .vlan_range_start(start, flags)
                    .vlan_range_end(end, flags)
                    .build(),
            };
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)?;
        }
    }
    Ok(())
}

fn bridge_port_message(
    port: zyri::LinkId,
    hairpin_mode: Option<bool>,
    path_cost: Option<u32>,
    priority: Option<u16>,
) -> rtnetlink::packet_route::link::LinkMessage {
    let mut builder = LinkBridgePort::new(port.ifindex);
    if let Some(hairpin_mode) = hairpin_mode {
        builder = builder.hairpin(hairpin_mode);
    }
    if let Some(path_cost) = path_cost {
        builder = builder.cost(path_cost);
    }
    if let Some(priority) = priority {
        builder = builder.priority(priority);
    }
    builder.build()
}

fn bond_port_message(
    port: zyri::LinkId,
    priority: Option<i32>,
    queue_id: Option<u16>,
) -> rtnetlink::packet_route::link::LinkMessage {
    let mut builder = LinkBondPort::new(port.ifindex);
    if let Some(priority) = priority {
        builder = builder.prio(priority);
    }
    if let Some(queue_id) = queue_id {
        builder = builder.queue_id(queue_id);
    }
    builder.build()
}

async fn bond_link_message(
    handle: &rtnetlink::Handle,
    link: &ManagedVirtualLink,
    name: &str,
) -> Result<rtnetlink::packet_route::link::LinkMessage, Error> {
    use rtnetlink::packet_route::link::{
        BondAdSelect as KernelBondAdSelect,
        BondAllPortActive as KernelBondAllPortActive,
        BondArpAllTargets as KernelBondArpAllTargets,
        BondArpValidate as KernelBondArpValidate,
        BondFailOverMac as KernelBondFailOverMac,
        BondLacpRate as KernelBondLacpRate, BondMode as KernelBondMode,
        BondPrimaryReselect as KernelBondPrimaryReselect,
        BondXmitHashPolicy as KernelBondXmitHashPolicy,
    };
    let zyri::Interface::Bond(iface) = &link.interface else {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("link {name:?} is not a bond"),
            Retryability::Never,
        ));
    };
    let bond = iface.bond.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("bond link {name:?} has no bond section"),
            Retryability::Never,
        )
    })?;
    let mode = bond.mode.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidRequest,
            format!("bond link {name:?} has no mode"),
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
    let mut builder = LinkBond::new(name).mode(mode);
    let Some(options) = bond.options.as_ref() else {
        return Ok(builder.build());
    };
    if options.use_carrier == Some(true) {
        builder = builder.use_carrier(true);
    }
    if let Some(value) = options.miimon {
        builder = builder.miimon(value);
    }
    if let Some(value) = options.updelay
        && value > 0
    {
        builder = builder.updelay(value);
    }
    if let Some(value) = options.downdelay
        && value > 0
    {
        builder = builder.downdelay(value);
    }
    if let Some(value) = options.arp_interval
        && value > 0
    {
        builder = builder.arp_interval(value);
    }
    if let Some(targets) = options.arp_ip_target.as_deref() {
        let targets = bond_arp_targets(targets)?;
        if !targets.is_empty() {
            builder = builder.arp_ip_target(targets);
        }
    }
    if let Some(value) = options.arp_validate {
        builder = builder.arp_validate(match value {
            zyri::BondArpValidate::None => KernelBondArpValidate::None,
            zyri::BondArpValidate::Active => KernelBondArpValidate::Active,
            zyri::BondArpValidate::Backup => KernelBondArpValidate::Backup,
            zyri::BondArpValidate::All => KernelBondArpValidate::All,
            zyri::BondArpValidate::Filter => KernelBondArpValidate::Filter,
            zyri::BondArpValidate::FilterActive => {
                KernelBondArpValidate::FilterActive
            }
            zyri::BondArpValidate::FilterBackup => {
                KernelBondArpValidate::FilterBackup
            }
        });
    }
    if let Some(value) = options.arp_all_targets {
        builder = builder.arp_all_targets(match value {
            zyri::BondArpAllTargets::Any => KernelBondArpAllTargets::Any,
            zyri::BondArpAllTargets::All => KernelBondArpAllTargets::All,
        });
    }
    if let Some(value) = options.arp_missed_max {
        builder = builder.missed_max(value);
    }
    if let Some(value) = options.fail_over_mac {
        builder = builder.fail_over_mac(match value {
            zyri::BondFailOverMac::None => KernelBondFailOverMac::None,
            zyri::BondFailOverMac::Active => KernelBondFailOverMac::Active,
            zyri::BondFailOverMac::Follow => KernelBondFailOverMac::Follow,
        });
    }
    if let Some(primary) = options.primary.as_deref() {
        let index = link_index_by_name(handle, primary).await?;
        builder = builder.primary(index);
    }
    if let Some(value) = options.primary_reselect {
        builder = builder.primary_reselect(match value {
            zyri::BondPrimaryReselect::Always => {
                KernelBondPrimaryReselect::Always
            }
            zyri::BondPrimaryReselect::Better => {
                KernelBondPrimaryReselect::Better
            }
            zyri::BondPrimaryReselect::Failure => {
                KernelBondPrimaryReselect::Failure
            }
        });
    }
    if let Some(value) = options.resend_igmp {
        builder = builder.resend_igmp(value);
    }
    if let Some(value) = options.num_grat_arp.or(options.num_unsol_na) {
        builder = builder.num_peer_notif(value);
    }
    if let Some(value) = options.all_ports_active {
        builder = builder.all_ports_active(match value {
            zyri::BondAllPortActive::Dropped => {
                KernelBondAllPortActive::Dropped
            }
            zyri::BondAllPortActive::Delivered => {
                KernelBondAllPortActive::Delivered
            }
        });
    }
    if let Some(value) = options.min_links {
        builder = builder.min_links(value);
    }
    if let Some(value) = options.lp_interval {
        builder = builder.lp_interval(value);
    }
    if let Some(value) = options.packets_per_port {
        builder = builder.packets_per_port(value);
    }
    if let Some(value) = options.lacp_rate {
        builder = builder.ad_lacp_rate(match value {
            zyri::BondLacpRate::Slow => KernelBondLacpRate::Slow,
            zyri::BondLacpRate::Fast => KernelBondLacpRate::Fast,
        });
    }
    if let Some(value) = options.lacp_active {
        builder = builder.ad_lacp_active(value);
    }
    if let Some(value) = options.ad_select {
        builder = builder.ad_select(match value {
            zyri::BondAdSelect::Stable => KernelBondAdSelect::Stable,
            zyri::BondAdSelect::Bandwidth => KernelBondAdSelect::Bandwidth,
            zyri::BondAdSelect::Count => KernelBondAdSelect::Count,
            zyri::BondAdSelect::ActorPortPrio => {
                KernelBondAdSelect::ActorPortPrio
            }
        });
    }
    if let Some(value) = options.ad_actor_sys_prio {
        builder = builder.ad_actor_sys_prio(value);
    }
    if let Some(value) = options.ad_actor_system.as_deref() {
        builder = builder.ad_actor_system(bond_actor_system_mac(value)?);
    }
    if let Some(value) = options.ad_user_port_key {
        builder = builder.ad_user_port_key(value);
    }
    if let Some(value) = options.tlb_dynamic_lb {
        builder = builder.tlb_dynamic_lb(value);
    }
    if let Some(value) = options.peer_notif_delay
        && value > 0
    {
        builder = builder.peer_notif_delay(value);
    }
    if let Some(value) = options.xmit_hash_policy {
        builder = builder.xmit_hash_policy(match value {
            zyri::BondXmitHashPolicy::Layer2 => {
                KernelBondXmitHashPolicy::Layer2
            }
            zyri::BondXmitHashPolicy::Layer34 => {
                KernelBondXmitHashPolicy::Layer34
            }
            zyri::BondXmitHashPolicy::Layer23 => {
                KernelBondXmitHashPolicy::Layer23
            }
            zyri::BondXmitHashPolicy::Encap23 => {
                KernelBondXmitHashPolicy::Encap23
            }
            zyri::BondXmitHashPolicy::Encap34 => {
                KernelBondXmitHashPolicy::Encap34
            }
            zyri::BondXmitHashPolicy::VlanSrcMac => {
                KernelBondXmitHashPolicy::VlanSrcMac
            }
        });
    }
    if let Some(targets) = options.ns_ip6_target.as_deref()
        && !targets.is_empty()
    {
        builder = builder.ns_ip6_target(targets.to_vec());
    }
    Ok(builder.build())
}

fn bond_arp_targets(value: &str) -> Result<Vec<std::net::Ipv4Addr>, Error> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|target| {
            target.trim().parse::<std::net::Ipv4Addr>().map_err(|_| {
                Error::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "invalid bond arp_ip_target IPv4 address {target:?}"
                    ),
                    Retryability::Never,
                )
            })
        })
        .collect()
}

fn bond_actor_system_mac(value: &str) -> Result<[u8; 6], Error> {
    let components = value.split(':').collect::<Vec<_>>();
    if components.len() != 6
        || components.iter().any(|component| component.len() != 2)
    {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("invalid bond ad_actor_system MAC address {value:?}"),
            Retryability::Never,
        ));
    }
    let mut octets = [0_u8; 6];
    for (index, component) in components.into_iter().enumerate() {
        octets[index] = u8::from_str_radix(component, 16).map_err(|_| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("invalid bond ad_actor_system MAC address {value:?}"),
                Retryability::Never,
            )
        })?;
    }
    if octets[0] & 1 != 0 {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("bond ad_actor_system MAC address {value:?} is multicast"),
            Retryability::Never,
        ));
    }
    Ok(octets)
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
    message.header.action = match rule.action {
        Some(ZyriRouteRuleAction::Blackhole) => RuleAction::BlackHole,
        Some(ZyriRouteRuleAction::Unreachable) => RuleAction::Unreachable,
        Some(ZyriRouteRuleAction::Prohibit) => RuleAction::Prohibit,
        None => RuleAction::ToTable,
    };
    if rule.action.is_none() {
        if rule.table <= u32::from(u8::MAX) {
            message.header.table = rule.table as u8;
        } else {
            message.attributes.push(RuleAttribute::Table(rule.table));
        }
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
    if let Some(length) = rule.suppress_prefix_length {
        message
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::from(length)));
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
