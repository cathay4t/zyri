// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use futures_util::TryStreamExt;
use rtnetlink::{
    RouteMessageBuilder, new_connection_with_strict_check,
    packet_route::route::{
        RouteAttribute, RouteFlags, RouteMessage, RouteType, RouteVia,
    },
};
use zyri::{Error, ErrorCode, ErrorContext, IpFamily, LinkId, Retryability};

use crate::dns::route::RoutePath;

const ROUTE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Performs one kernel route lookup for a DNS upstream.
pub fn lookup_route_path(
    address: IpAddr,
    output_ifindex: Option<u32>,
    mark: Option<u32>,
    links: &HashMap<u32, LinkId>,
) -> Result<RoutePath, Error> {
    let lookup = lookup(
        address,
        output_ifindex,
        mark,
        links,
        Instant::now() + ROUTE_LOOKUP_TIMEOUT,
    );
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        // The daemon calls this from its multi-thread runtime. Use the
        // current runtime without nesting another runtime.
        return tokio::task::block_in_place(|| handle.block_on(lookup));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            Error::from_io("create DNS route lookup runtime", &error)
        })?;
    runtime.block_on(lookup)
}

async fn lookup(
    address: IpAddr,
    output_ifindex: Option<u32>,
    mark: Option<u32>,
    links: &HashMap<u32, LinkId>,
    deadline: Instant,
) -> Result<RoutePath, Error> {
    let family = IpFamily::of(address);
    let mut builder = RouteMessageBuilder::<IpAddr>::new();
    let prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    builder = builder.destination_prefix(address, prefix);
    if let Some(ifindex) = output_ifindex {
        builder = builder.output_interface(ifindex);
    }
    if let Some(mark) = mark {
        builder = builder.mark(mark);
    }
    let mut message = builder.build();
    // Ask the kernel to resolve the route through policy rules and report the
    // selected table. The neutral builder leaves add-only fields unset.
    message.header.flags = RouteFlags::LookupTable;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_error(address));
    }
    let (connection, handle, _) =
        new_connection_with_strict_check().map_err(|error| {
            Error::from_io(
                format!("open rtnetlink route lookup for {address}"),
                &error,
            )
        })?;
    let request = handle.route().lookup(message).map_err(|error| {
        invalid(format!("DNS route lookup request is invalid: {error}"))
    })?;
    let driver = tokio::spawn(connection);
    let result =
        tokio::time::timeout(remaining, request.execute().try_next()).await;
    driver.abort();
    match result {
        Ok(Ok(Some(message))) => {
            Ok(parse_route(message, address, family, links))
        }
        Ok(Ok(None)) => Ok(RoutePath::Unreachable {
            family,
            reason: "no route to destination".to_owned(),
        }),
        Ok(Err(error)) => classify_error(address, family, &error),
        Err(_) => Err(timeout_error(address)),
    }
}

fn classify_error(
    address: IpAddr,
    family: IpFamily,
    error: &rtnetlink::Error,
) -> Result<RoutePath, Error> {
    if let rtnetlink::Error::NetlinkError(message) = error
        && (message.code == -libc::ENETUNREACH
            || message.code == -libc::EHOSTUNREACH)
    {
        return Ok(RoutePath::Unreachable {
            family,
            reason: format!("kernel reported no route to {address}"),
        });
    }
    Err(Error::new(
        ErrorCode::DependencyUnavailable,
        format!("route lookup for {address} failed: {error}"),
        Retryability::AfterDelay,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("dns_route_lookup")
            .with_resource_id(address.to_string()),
    ))
}

fn parse_route(
    message: RouteMessage,
    address: IpAddr,
    family: IpFamily,
    links: &HashMap<u32, LinkId>,
) -> RoutePath {
    let mut table = u32::from(message.header.table);
    let mut output_interface = None;
    let mut source = None;
    let mut gateway = None;
    let mut metric = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Oif(ifindex) => {
                output_interface = links.get(ifindex).copied();
            }
            RouteAttribute::PrefSource(value) => {
                source = route_address(value);
            }
            RouteAttribute::Gateway(value) => {
                gateway = route_address(value);
            }
            RouteAttribute::Via(RouteVia::Inet(value)) => {
                gateway = Some(IpAddr::V4(*value));
            }
            RouteAttribute::Via(RouteVia::Inet6(value)) => {
                gateway = Some(IpAddr::V6(*value));
            }
            RouteAttribute::Priority(value) => metric = Some(*value),
            _ => {}
        }
    }
    let kind = route_type_name(message.header.kind);
    if matches!(
        message.header.kind,
        RouteType::Unreachable | RouteType::BlackHole | RouteType::Prohibit
    ) {
        return RoutePath::Unreachable {
            family,
            reason: format!("route to {address} is {kind}"),
        };
    }
    RoutePath::Unicast {
        family,
        table,
        output_interface,
        source,
        gateway,
        metric,
        kind,
    }
}

fn route_address(
    value: &rtnetlink::packet_route::route::RouteAddress,
) -> Option<IpAddr> {
    match value {
        rtnetlink::packet_route::route::RouteAddress::Inet(address) => {
            Some(IpAddr::V4(*address))
        }
        rtnetlink::packet_route::route::RouteAddress::Inet6(address) => {
            Some(IpAddr::V6(*address))
        }
        _ => None,
    }
}

fn route_type_name(kind: RouteType) -> String {
    match kind {
        RouteType::Unspec => "unspec",
        RouteType::Unicast => "unicast",
        RouteType::Local => "local",
        RouteType::Broadcast => "broadcast",
        RouteType::Anycast => "anycast",
        RouteType::Multicast => "multicast",
        RouteType::BlackHole => "blackhole",
        RouteType::Unreachable => "unreachable",
        RouteType::Prohibit => "prohibit",
        RouteType::Throw => "throw",
        RouteType::Nat => "nat",
        RouteType::ExternalResolve => "external_resolve",
        RouteType::Other(_) => "other",
        _ => "other",
    }
    .to_owned()
}

fn timeout_error(address: IpAddr) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("route lookup for {address} exceeded its deadline"),
        Retryability::AfterDelay,
    )
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use rtnetlink::packet_core::ErrorMessage;
    use zyri::IpFamily;

    use super::classify_error;
    use crate::dns::route::RoutePath;

    #[test]
    fn kernel_unreachable_error_is_a_route_result() {
        for (address, family, code) in [
            (
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                IpFamily::Ipv4,
                libc::ENETUNREACH,
            ),
            (
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpFamily::Ipv6,
                libc::EHOSTUNREACH,
            ),
        ] {
            let error = rtnetlink::Error::NetlinkError(ErrorMessage::new(
                -code,
                Vec::new(),
                Vec::new(),
            ));
            assert!(matches!(
                classify_error(address, family, &error),
                Ok(RoutePath::Unreachable { family: actual, .. })
                    if actual == family
            ));
        }
    }
}
