use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    time::Instant,
};

use rtnetlink::{
    AddressMessageBuilder, LinkUnspec, RouteMessageBuilder, new_connection,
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
use zyri_engine::{
    ManagedAddress, ManagedRoute, ManagedRouteProtocol, ManagedRule,
    NetworkOperation,
};
use zyri_model::{
    AddressId, Error, ErrorCause, ErrorCode, IpFamily, NetworkNamespaceId,
    Retryability, parse_mac_address,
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
            let builder = LinkUnspec::new_with_index(link.ifindex);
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
                LinkUnspec::new_with_index(link.ifindex).mtu(*mtu).build();
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::SetMacAddress { link, address } => {
            let octets = parse_mac_address(address)?;
            let message = LinkUnspec::new_with_index(link.ifindex)
                .address(octets.to_vec())
                .build();
            handle
                .link()
                .set(message)
                .execute()
                .await
                .map_err(netlink_error)
        }
        NetworkOperation::AddAddress(id) => handle
            .address()
            .add(id.link.ifindex, id.address, id.prefix_len)
            .replace()
            .execute()
            .await
            .map_err(netlink_error),
        NetworkOperation::AddAddressWithLifetime(address) => {
            let mut request = handle
                .address()
                .add(
                    address.id.link.ifindex,
                    address.id.address,
                    address.id.prefix_len,
                )
                .replace();
            if address.preferred_lifetime_seconds.is_some()
                || address.valid_lifetime_seconds.is_some()
            {
                let mut info = CacheInfo::default();
                info.ifa_preferred =
                    address.preferred_lifetime_seconds.unwrap_or(u32::MAX);
                info.ifa_valid =
                    address.valid_lifetime_seconds.unwrap_or(u32::MAX);
                request
                    .message_mut()
                    .attributes
                    .push(AddressAttribute::CacheInfo(info));
            }
            request.execute().await.map_err(netlink_error)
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
        NetworkOperation::AddRule(rule) => {
            let message = rule_message(rule);
            match rule.family {
                IpFamily::Ipv4 => {
                    let mut request = handle.rule().add().v4();
                    *request.message_mut() = message;
                    request.execute().await.map_err(netlink_error)
                }
                IpFamily::Ipv6 => {
                    let mut request = handle.rule().add().v6();
                    *request.message_mut() = message;
                    request.execute().await.map_err(netlink_error)
                }
            }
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

fn address_message(id: &AddressId) -> AddressMessage {
    match id.address {
        IpAddr::V4(address) => AddressMessageBuilder::<Ipv4Addr>::new()
            .index(id.link.ifindex)
            .address(address, id.prefix_len)
            .build(),
        IpAddr::V6(address) => AddressMessageBuilder::<Ipv6Addr>::new()
            .index(id.link.ifindex)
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
mod tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr},
        os::unix::fs::MetadataExt,
        time::{Duration, Instant},
    };

    use zyri_engine::{ManagedRule, NetworkOperation};
    use zyri_model::{
        AddressId, IpFamily, LinkId, LinkIncarnation, NetworkNamespaceId,
    };

    use super::{
        ManagedRouteProtocol, NetworkExecutor, address_message, route_message,
        rule_message,
    };

    fn link() -> LinkId {
        LinkId::new(NetworkNamespaceId::new(1, 1), 7, LinkIncarnation::new(1))
    }

    #[test]
    fn address_deletion_message_has_index_address_and_prefix() {
        let id = AddressId {
            link: link(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            prefix_len: 24,
        };
        let message = address_message(&id);
        assert_eq!(message.header.index, 7);
        assert_eq!(message.header.prefix_len, 24);
    }

    #[test]
    fn ipv4_default_route_message_has_gateway_table_and_metric() {
        let route = zyri_engine::ManagedRoute {
            link: link(),
            family: IpFamily::Ipv4,
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 100,
            metric: Some(20),
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
        };
        let message = route_message(&route).expect("route message");
        assert_eq!(message.header.table, 100);
        assert_eq!(
            message.header.protocol,
            rtnetlink::packet_route::route::RouteProtocol::Static
        );
        assert!(message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                rtnetlink::packet_route::route::RouteAttribute::Oif(7)
            )
        }));
    }

    #[test]
    fn dhcp_route_message_uses_the_dhcp_kernel_protocol() {
        let route = zyri_engine::ManagedRoute {
            link: link(),
            family: IpFamily::Ipv4,
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: Some(100),
            protocol: ManagedRouteProtocol::Dhcp,
            lifetime_seconds: None,
        };
        let message = route_message(&route).expect("DHCP route message");
        assert_eq!(
            message.header.protocol,
            rtnetlink::packet_route::route::RouteProtocol::Dhcp
        );
    }

    #[test]
    fn rule_message_contains_firewall_mask() {
        let rule = ManagedRule {
            network_namespace: NetworkNamespaceId::new(1, 1),
            family: IpFamily::Ipv4,
            priority: Some(1000),
            table: 100,
            source: None,
            destination: None,
            iifname: None,
            oifname: Some("eth0".to_owned()),
            fwmark: Some(7),
            fwmask: Some(7),
        };
        let message = rule_message(&rule);
        assert!(message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                rtnetlink::packet_route::rule::RuleAttribute::FwMask(7)
            )
        }));
    }

    #[test]
    fn expired_deadline_fails_before_opening_netlink() {
        let metadata = fs::metadata("/proc/self/ns/net").expect("namespace");
        let current_link = LinkId::new(
            NetworkNamespaceId::new(metadata.dev(), metadata.ino()),
            7,
            LinkIncarnation::new(1),
        );
        let error = NetworkExecutor::new()
            .execute(
                &NetworkOperation::SetAdminState {
                    link: current_link,
                    up: true,
                },
                Instant::now() - Duration::from_secs(1),
            )
            .expect_err("expired operation");
        assert_eq!(error.code(), zyri_model::ErrorCode::Timeout);
    }

    #[test]
    fn canonical_mac_bytes_are_six_octets() {
        assert_eq!(
            zyri_model::parse_mac_address("02:00:00:00:00:01").expect("MAC"),
            [2, 0, 0, 0, 0, 1]
        );
    }
}
