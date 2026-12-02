// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use futures_util::TryStreamExt;
use rtnetlink::{
    Handle, IpVersion, RouteMessageBuilder, new_connection,
    packet_route::{
        AddressFamily,
        address::{AddressAttribute, AddressMessage, AddressScope},
        link::{LinkAttribute, LinkFlags, LinkInfo, LinkMessage, Prop, State},
        route::{
            RouteAddress, RouteAttribute, RouteMessage, RouteScope, RouteType,
            RouteVia,
        },
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
};
use zyri::{
    AddressId, Error, ErrorCause, ErrorCode, IpFamily, IpPrefix, LinkId,
    NetworkNamespaceId, ObservationCounts, ObservationFacet, ObservationSource,
    ObservationWarning, ObservedAddress, ObservedLink, ObservedResource,
    ObservedRoute, ObservedRule, ObservedSnapshot, RouteId, RuleId,
    WifiPhyObservation,
};

use super::{
    ALL_FACETS, FACET_ADDRESSES, FACET_LINKS, FACET_ROUTES, FACET_RULES,
    FACET_WIFI_PHYS, Shared, incarnation::IncarnationTracker, udev,
};

const MAX_LINKS: usize = 512;
const MAX_ADDRESSES: usize = 2048;
const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 512;
const MAX_WIFI_PHYS: usize = 128;
const MAX_WARNINGS: usize = 64;

pub(crate) async fn read_snapshot(
    shared: &Shared,
    tracker: &mut IncarnationTracker,
    udev_available: bool,
    facets: u8,
) -> Result<ObservedSnapshot, Error> {
    let previous = shared.cached_snapshot();
    let facets = if previous.is_some() {
        facets
    } else {
        ALL_FACETS
    };
    let (connection, handle, _) = new_connection()
        .map_err(|error| netlink_error("open rtnetlink query", error))?;
    let driver = tokio::spawn(connection);
    let result = read_with_handle(
        shared,
        tracker,
        udev_available,
        handle,
        facets,
        previous,
    )
    .await;
    driver.abort();
    result
}

async fn read_with_handle(
    shared: &Shared,
    tracker: &mut IncarnationTracker,
    udev_available: bool,
    handle: Handle,
    facets: u8,
    previous: Option<ObservedSnapshot>,
) -> Result<ObservedSnapshot, Error> {
    let mut warnings = Vec::new();
    let mut links = if facets & FACET_LINKS != 0 {
        read_links(&handle, shared, tracker, udev_available, &mut warnings)
            .await?
            .0
    } else {
        previous
            .as_ref()
            .map_or_else(Vec::new, |snapshot| snapshot.links.clone())
    };
    let link_ids = links
        .iter()
        .map(|link| (link.id.ifindex, link.id))
        .collect::<HashMap<_, _>>();
    let mut addresses = if facets & FACET_ADDRESSES != 0 {
        read_addresses(&handle, &link_ids, &mut warnings).await?
    } else {
        previous
            .as_ref()
            .map_or_else(Vec::new, |snapshot| snapshot.addresses.clone())
    };
    let mut routes = if facets & FACET_ROUTES != 0 {
        read_routes(&handle, &link_ids, shared.network_namespace, &mut warnings)
            .await?
    } else {
        previous
            .as_ref()
            .map_or_else(Vec::new, |snapshot| snapshot.routes.clone())
    };
    let mut rules = if facets & FACET_RULES != 0 {
        read_rules(&handle, shared.network_namespace, &mut warnings).await?
    } else {
        previous
            .as_ref()
            .map_or_else(Vec::new, |snapshot| snapshot.rules.clone())
    };

    let mut wifi_phys = if facets & (FACET_LINKS | FACET_WIFI_PHYS) != 0 {
        build_wifi_phys(&links)
    } else {
        previous
            .as_ref()
            .map_or_else(Vec::new, |snapshot| snapshot.wifi_phys.clone())
    };

    let counts = ObservationCounts {
        links: links.len(),
        addresses: addresses.len(),
        routes: routes.len(),
        rules: rules.len(),
        wifi_phys: wifi_phys.len(),
    };
    let mut truncated = previous.as_ref().map_or_else(Vec::new, |snapshot| {
        snapshot
            .truncated
            .iter()
            .copied()
            .filter(|facet| facet_bit(*facet) & facets == 0)
            .collect()
    });
    truncate(
        &mut links,
        MAX_LINKS,
        ObservationFacet::Links,
        &mut truncated,
        &mut warnings,
    );
    truncate(
        &mut addresses,
        MAX_ADDRESSES,
        ObservationFacet::Addresses,
        &mut truncated,
        &mut warnings,
    );
    truncate(
        &mut routes,
        MAX_ROUTES,
        ObservationFacet::Routes,
        &mut truncated,
        &mut warnings,
    );
    truncate(
        &mut rules,
        MAX_RULES,
        ObservationFacet::Rules,
        &mut truncated,
        &mut warnings,
    );
    truncate(
        &mut wifi_phys,
        MAX_WIFI_PHYS,
        ObservationFacet::WifiPhys,
        &mut truncated,
        &mut warnings,
    );

    Ok(ObservedSnapshot {
        generation: shared.next_snapshot_generation(),
        captured_at_unix_ms: unix_time_ms(),
        network_namespace: shared.network_namespace,
        links,
        addresses,
        routes,
        rules,
        wifi_phys,
        counts,
        truncated,
        warnings,
    })
}

async fn read_links(
    handle: &Handle,
    shared: &Shared,
    tracker: &mut IncarnationTracker,
    udev_available: bool,
    warnings: &mut Vec<ObservationWarning>,
) -> Result<(Vec<ObservedLink>, HashMap<u32, LinkId>), Error> {
    let mut stream = handle.link().get().execute();
    let mut links = Vec::new();
    let mut controller_indices = Vec::new();
    let mut ids = HashMap::new();
    let mut present = Vec::new();
    while let Some(message) = stream
        .try_next()
        .await
        .map_err(|error| netlink_error("dump rtnetlink links", error))?
    {
        let index = message.header.index;
        let Some(name) = link_name(&message) else {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Link(None)),
                format!("link {index} has no readable interface name"),
            );
            continue;
        };
        let sysfs_path = sysfs_link_path(&name);
        let mut hardware_address = link_address(&message);
        let mut permanent_mac = link_permanent_mac(&message);
        if hardware_address.is_none() {
            let address_path =
                Path::new("/sys/class/net").join(&name).join("address");
            hardware_address = read_trimmed(&address_path);
        }
        if permanent_mac.is_none() {
            permanent_mac = hardware_address.clone();
        }
        let identity = link_identity(
            sysfs_path.as_deref(),
            permanent_mac.as_deref(),
            &name,
        );
        let resolved = tracker.resolve(index, &identity);
        let id =
            LinkId::new(shared.network_namespace, index, resolved.incarnation);
        controller_indices.push(link_controller(&message));
        let udev_probe = udev::probe(&name, udev_available);
        if let Some(message) = udev_probe.warning {
            push_warning(
                warnings,
                ObservationSource::Udev,
                Some(ObservedResource::Link(Some(id))),
                message,
            );
        }
        let wifi_phy = wifi_phy(&name, hardware_address.as_deref(), warnings);
        links.push(ObservedLink {
            id,
            name: name.clone(),
            alternative_names: link_alternative_names(&message),
            kind: link_kind(&name, &message),
            controller: None,
            mtu: link_mtu(&message),
            hardware_address,
            permanent_mac,
            sysfs_path,
            admin_up: message.header.flags.contains(LinkFlags::Up),
            carrier: link_carrier(&message),
            running: message.header.flags.contains(LinkFlags::Running),
            oper_state: link_oper_state(&message),
            udev: udev_probe.state,
            phy_authorized: wifi_phy.is_none(),
            wifi_phy,
            address_network_key: None,
        });
        ids.insert(index, id);
        present.push(index);
        if message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::Other(_)))
        {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Link(Some(id))),
                "link contains unsupported attributes",
            );
        }
    }
    for (link, controller) in links.iter_mut().zip(controller_indices) {
        link.controller = controller.and_then(|index| ids.get(&index).copied());
    }
    tracker.finish_load(&present);
    Ok((links, ids))
}

fn build_wifi_phys(links: &[ObservedLink]) -> Vec<WifiPhyObservation> {
    let mut wifi_phys = Vec::new();
    let mut seen_phys = HashSet::new();
    for link in links {
        if let Some(phy) = &link.wifi_phy
            && seen_phys.insert(phy.name.clone())
        {
            wifi_phys.push(phy.clone());
        }
    }
    wifi_phys
}

async fn read_addresses(
    handle: &Handle,
    links: &HashMap<u32, LinkId>,
    warnings: &mut Vec<ObservationWarning>,
) -> Result<Vec<ObservedAddress>, Error> {
    let mut stream = handle.address().get().execute();
    let mut addresses = Vec::new();
    while let Some(message) = stream
        .try_next()
        .await
        .map_err(|error| netlink_error("dump rtnetlink addresses", error))?
    {
        let Some(link) = links.get(&message.header.index).copied() else {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Link(None)),
                format!(
                    "address {} references unknown link {}",
                    message.header.index, message.header.index
                ),
            );
            continue;
        };
        let Some(address) = address_value(&message) else {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Link(Some(link))),
                "address has no readable IP value",
            );
            continue;
        };
        let prefix_len = message.header.prefix_len;
        if IpPrefix::new(address, prefix_len).is_err() {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Link(Some(link))),
                format!(
                    "address {address} has invalid prefix length {prefix_len}"
                ),
            );
            continue;
        }
        let flags = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Flags(flags) => Some(flags.bits()),
                _ => None,
            })
            .unwrap_or_else(|| u32::from(message.header.flags.bits()));
        let label = message.attributes.iter().find_map(|attribute| {
            if let AddressAttribute::Label(label) = attribute {
                Some(label.clone())
            } else {
                None
            }
        });
        let (preferred_lifetime_seconds, valid_lifetime_seconds) = message
            .attributes
            .iter()
            .find_map(|attribute| {
                if let AddressAttribute::CacheInfo(info) = attribute {
                    Some((Some(info.ifa_preferred), Some(info.ifa_valid)))
                } else {
                    None
                }
            })
            .unwrap_or((None, None));
        let id = AddressId {
            link,
            address,
            prefix_len,
        };
        addresses.push(ObservedAddress {
            id: id.clone(),
            link,
            family: IpFamily::of(address),
            address,
            prefix_len,
            scope: address_scope_name(message.header.scope),
            flags,
            label,
            preferred_lifetime_seconds,
            valid_lifetime_seconds,
        });
        if message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, AddressAttribute::Other(_)))
        {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::Address(id)),
                "address contains unsupported attributes",
            );
        }
    }
    Ok(addresses)
}

async fn read_routes(
    handle: &Handle,
    links: &HashMap<u32, LinkId>,
    network_namespace: NetworkNamespaceId,
    warnings: &mut Vec<ObservationWarning>,
) -> Result<Vec<ObservedRoute>, Error> {
    let mut routes = Vec::new();
    for version in [IpVersion::V4, IpVersion::V6] {
        let request = match version {
            IpVersion::V4 => RouteMessageBuilder::<Ipv4Addr>::new().build(),
            IpVersion::V6 => RouteMessageBuilder::<Ipv6Addr>::new().build(),
        };
        let mut stream = handle.route().get(request).execute();
        while let Some(message) = stream
            .try_next()
            .await
            .map_err(|error| netlink_error("dump rtnetlink routes", error))?
        {
            let Some(route) =
                normalize_route(&message, links, network_namespace, warnings)
            else {
                continue;
            };
            routes.push(route);
        }
    }
    Ok(routes)
}

fn normalize_route(
    message: &RouteMessage,
    links: &HashMap<u32, LinkId>,
    network_namespace: NetworkNamespaceId,
    warnings: &mut Vec<ObservationWarning>,
) -> Option<ObservedRoute> {
    let family = match message.header.address_family {
        AddressFamily::Inet => IpFamily::Ipv4,
        AddressFamily::Inet6 => IpFamily::Ipv6,
        _ => return None,
    };
    let mut destination = None;
    let mut gateway = None;
    let mut source = None;
    let mut output_link = None;
    let mut table = u32::from(message.header.table);
    let mut priority = None;
    let mut lifetime_seconds = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(address) => {
                destination = route_address_value(address).and_then(|value| {
                    IpPrefix::new(
                        value,
                        message.header.destination_prefix_length,
                    )
                    .ok()
                });
            }
            RouteAttribute::Gateway(address) => {
                gateway = route_address_value(address);
            }
            RouteAttribute::Via(RouteVia::Inet(address)) => {
                gateway = Some(IpAddr::V4(*address));
            }
            RouteAttribute::Via(RouteVia::Inet6(address)) => {
                gateway = Some(IpAddr::V6(*address));
            }
            RouteAttribute::PrefSource(address) => {
                source = route_address_value(address);
            }
            RouteAttribute::Oif(ifindex) => {
                output_link = links.get(ifindex).copied();
            }
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Priority(value) => priority = Some(*value),
            RouteAttribute::CacheInfo(info) if info.expires > 0 => {
                lifetime_seconds = Some(info.expires);
            }
            _ => {}
        }
    }
    if message.header.destination_prefix_length > 0 && destination.is_none() {
        push_warning(
            warnings,
            ObservationSource::Rtnetlink,
            None,
            "route has an unreadable destination prefix",
        );
        return None;
    }
    let id = RouteId {
        network_namespace,
        family,
        destination,
        table,
        priority,
    };
    let route = ObservedRoute {
        id: id.clone(),
        destination,
        gateway,
        source,
        output_link,
        protocol: message.header.protocol.to_string().to_ascii_lowercase(),
        scope: route_scope_name(message.header.scope),
        kind: route_type_name(message.header.kind),
        flags: message.header.flags.bits(),
        lifetime_seconds,
    };
    if message
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, RouteAttribute::Other(_)))
    {
        push_warning(
            warnings,
            ObservationSource::Rtnetlink,
            Some(ObservedResource::Route(id)),
            "route contains unsupported attributes",
        );
    }
    Some(route)
}

async fn read_rules(
    handle: &Handle,
    network_namespace: NetworkNamespaceId,
    warnings: &mut Vec<ObservationWarning>,
) -> Result<Vec<ObservedRule>, Error> {
    let mut rules = Vec::new();
    for version in [IpVersion::V4, IpVersion::V6] {
        let mut stream = handle.rule().get(version).execute();
        while let Some(message) = stream
            .try_next()
            .await
            .map_err(|error| netlink_error("dump rtnetlink rules", error))?
        {
            let family = match message.header.family {
                AddressFamily::Inet => IpFamily::Ipv4,
                AddressFamily::Inet6 => IpFamily::Ipv6,
                _ => continue,
            };
            let source = rule_prefix(
                rule_address(&message, true),
                message.header.src_len,
            );
            let destination = rule_prefix(
                rule_address(&message, false),
                message.header.dst_len,
            );
            let mut table = u32::from(message.header.table);
            let mut priority = None;
            let mut iifname = None;
            let mut oifname = None;
            let mut fwmark = None;
            let mut fwmask = None;
            for attribute in &message.attributes {
                match attribute {
                    RuleAttribute::Table(value) => table = *value,
                    RuleAttribute::Priority(value) => {
                        priority = Some(*value);
                    }
                    RuleAttribute::Iifname(value) => {
                        iifname = Some(value.clone());
                    }
                    RuleAttribute::Oifname(value) => {
                        oifname = Some(value.clone());
                    }
                    RuleAttribute::FwMark(value) => fwmark = Some(*value),
                    RuleAttribute::FwMask(value) => fwmask = Some(*value),
                    _ => {}
                }
            }
            let id = RuleId {
                network_namespace,
                family,
                priority,
                table,
            };
            let rule = ObservedRule {
                id: id.clone(),
                source,
                destination,
                iifname,
                oifname,
                fwmark,
                fwmask,
                action: rule_action_name(message.header.action),
                flags: message.header.flags.bits(),
            };
            if message
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, RuleAttribute::Other(_)))
            {
                push_warning(
                    warnings,
                    ObservationSource::Rtnetlink,
                    Some(ObservedResource::Rule(id)),
                    "rule contains unsupported attributes",
                );
            }
            rules.push(rule);
        }
    }
    Ok(rules)
}

fn address_value(message: &AddressMessage) -> Option<IpAddr> {
    let mut address = None;
    let mut local = None;
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Address(value) => address = Some(*value),
            AddressAttribute::Local(value) => local = Some(*value),
            _ => {}
        }
    }
    local.or(address)
}

fn route_address_value(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(value) => Some(IpAddr::V4(*value)),
        RouteAddress::Inet6(value) => Some(IpAddr::V6(*value)),
        _ => None,
    }
}

fn rule_address(message: &RuleMessage, source: bool) -> Option<IpAddr> {
    message
        .attributes
        .iter()
        .find_map(|attribute| match (source, attribute) {
            (true, RuleAttribute::Source(value)) => Some(*value),
            (false, RuleAttribute::Destination(value)) => Some(*value),
            _ => None,
        })
}

fn rule_prefix(address: Option<IpAddr>, prefix_len: u8) -> Option<IpPrefix> {
    address.and_then(|address| IpPrefix::new(address, prefix_len).ok())
}

fn link_name(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::IfName(name) = attribute {
            Some(name.clone())
        } else {
            None
        }
    })
}

fn link_alternative_names(message: &LinkMessage) -> Vec<String> {
    let mut names = Vec::new();
    for attribute in &message.attributes {
        if let LinkAttribute::PropList(properties) = attribute {
            for property in properties {
                if let Prop::AltIfName(name) = property {
                    names.push(name.clone());
                }
            }
        }
    }
    names
}

fn link_address(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Address(address) = attribute {
            format_mac(address)
        } else {
            None
        }
    })
}

fn link_permanent_mac(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::PermAddress(address) = attribute {
            format_mac(address)
        } else {
            None
        }
    })
}

fn link_mtu(message: &LinkMessage) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Mtu(mtu) = attribute {
            Some(*mtu)
        } else {
            None
        }
    })
}

fn link_carrier(message: &LinkMessage) -> bool {
    message.header.flags.contains(LinkFlags::LowerUp)
        || message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::Carrier(true)))
}

fn link_controller(message: &LinkMessage) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Controller(index) = attribute {
            Some(*index)
        } else {
            None
        }
    })
}

fn link_oper_state(message: &LinkMessage) -> String {
    message
        .attributes
        .iter()
        .find_map(|attribute| {
            if let LinkAttribute::OperState(state) = attribute {
                Some(state_name(*state))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "UNKNOWN".to_owned())
}

fn link_identity(
    sysfs_path: Option<&str>,
    permanent_mac: Option<&str>,
    name: &str,
) -> String {
    if let Some(path) = sysfs_path {
        format!("sysfs:{path}")
    } else {
        let _ = permanent_mac;
        format!("name:{name}")
    }
}

fn sysfs_link_path(name: &str) -> Option<String> {
    let path = Path::new("/sys/class/net").join(name);
    fs::canonicalize(path)
        .ok()
        .map(|path| path.display().to_string())
}

fn link_kind(name: &str, message: &LinkMessage) -> Option<String> {
    if let Some(kind) = message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::LinkInfo(infos) = attribute
            && let Some(LinkInfo::Kind(kind)) =
                infos.iter().find(|info| matches!(info, LinkInfo::Kind(_)))
        {
            Some(kind.to_string())
        } else {
            None
        }
    }) {
        return Some(kind);
    }
    let uevent = fs::read_to_string(
        Path::new("/sys/class/net").join(name).join("uevent"),
    )
    .ok()?;
    let value = uevent.lines().find_map(|line| {
        line.strip_prefix("DEVTYPE=")
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })?;
    Some(match value {
        "wlan" => "wifi".to_owned(),
        other => other.to_owned(),
    })
}

fn wifi_phy(
    name: &str,
    mac_address: Option<&str>,
    warnings: &mut Vec<ObservationWarning>,
) -> Option<WifiPhyObservation> {
    let phy_link = Path::new("/sys/class/net").join(name).join("phy80211");
    let device_path = fs::canonicalize(&phy_link).ok()?;
    let phy_name = device_path.file_name()?.to_string_lossy().into_owned();
    let index_path = Path::new("/sys/class/ieee80211")
        .join(&phy_name)
        .join("index");
    let index = read_trimmed(&index_path).and_then(|value| {
        value.parse().ok().or_else(|| {
            push_warning(
                warnings,
                ObservationSource::Rtnetlink,
                Some(ObservedResource::WifiPhy(phy_name.clone())),
                format!("Wi-Fi PHY {phy_name} has an invalid index"),
            );
            None
        })
    });
    Some(WifiPhyObservation {
        name: phy_name,
        index,
        device_path: Some(device_path.display().to_string()),
        mac_address: mac_address.map(ToOwned::to_owned),
    })
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn state_name(state: State) -> String {
    state.to_string()
}

fn address_scope_name(scope: AddressScope) -> String {
    scope.to_string()
}

fn route_scope_name(scope: RouteScope) -> String {
    scope.to_string()
}

fn route_type_name(kind: RouteType) -> String {
    match u8::from(kind) {
        0 => "unspec",
        1 => "unicast",
        2 => "local",
        3 => "broadcast",
        4 => "anycast",
        5 => "multicast",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        9 => "throw",
        10 => "nat",
        11 => "external_resolve",
        _ => return format!("other_{}", u8::from(kind)),
    }
    .to_owned()
}

fn rule_action_name(action: RuleAction) -> String {
    match u8::from(action) {
        0 => "unspec",
        1 => "to_table",
        2 => "goto",
        3 => "nop",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        _ => return format!("other_{}", u8::from(action)),
    }
    .to_owned()
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn push_warning(
    warnings: &mut Vec<ObservationWarning>,
    source: ObservationSource,
    resource: Option<ObservedResource>,
    message: impl Into<String>,
) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(ObservationWarning {
            source,
            resource,
            message: message.into(),
        });
    }
}

fn truncate<T>(
    values: &mut Vec<T>,
    maximum: usize,
    facet: ObservationFacet,
    truncated: &mut Vec<ObservationFacet>,
    warnings: &mut Vec<ObservationWarning>,
) {
    if values.len() > maximum {
        values.truncate(maximum);
        truncated.push(facet);
        push_warning(
            warnings,
            ObservationSource::Rtnetlink,
            None,
            format!("{facet:?} observations were truncated at {maximum}"),
        );
    }
}

fn facet_bit(facet: ObservationFacet) -> u8 {
    match facet {
        ObservationFacet::Links => FACET_LINKS,
        ObservationFacet::Addresses => FACET_ADDRESSES,
        ObservationFacet::Routes => FACET_ROUTES,
        ObservationFacet::Rules => FACET_RULES,
        ObservationFacet::WifiPhys => FACET_WIFI_PHYS,
    }
}

fn netlink_error(operation: &str, error: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!("{operation} failed: {error}"),
        zyri::Retryability::AfterDelay,
    )
    .with_cause(ErrorCause::new(error.to_string()).with_code("netlink"))
}

#[cfg(test)]
#[path = "../unit_tests/observer_dump.rs"]
mod tests;
