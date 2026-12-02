// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol,
        SockType, SockaddrIn6, recvmsg, sendto, socket,
    },
};
use socket2::Socket;
use zyri_model::{
    Error, ErrorCode, IpPrefix, ObservedLink, RaDnsServer, RaMtu, RaPreference,
    RaPrefix, RaRoute, RaRouter, RaSearchDomain, Retryability,
    RouterAdvertisementFacts,
};

const ICMPV6_ROUTER_SOLICITATION: u8 = 133;
const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
const OPTION_SOURCE_LINK_LAYER: u8 = 1;
const OPTION_PREFIX_INFORMATION: u8 = 3;
const OPTION_MTU: u8 = 5;
const OPTION_ROUTE_INFORMATION: u8 = 24;
const OPTION_RDNSS: u8 = 25;
const OPTION_DNSSL: u8 = 31;
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const MAX_PACKET_BYTES: usize = 4096;
const RS_RETRANSMIT_INTERVAL: Duration = Duration::from_secs(2);
const RA_GATHER_AFTER_FIRST: Duration = Duration::from_millis(500);

/// Complete input for one router solicitation.
#[derive(Debug, Clone, Copy)]
pub struct RaSolicitRequest<'a> {
    pub profile: &'a str,
    pub link: &'a ObservedLink,
    pub network_key: &'a str,
    pub profile_generation: u64,
    pub source: Option<Ipv6Addr>,
}

/// Socket-level ICMPv6 router-discovery client.
#[derive(Debug, Clone, Copy, Default)]
pub struct RaClient;

impl RaClient {
    /// Creates a stateless router-discovery client.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Sends router solicitations and returns every advertisement received
    /// before the deadline.
    pub fn solicit<F>(
        &self,
        request: RaSolicitRequest<'_>,
        deadline: Instant,
        cancelled: F,
    ) -> Result<Vec<RouterAdvertisementFacts>, Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("router solicitation"));
        }
        check_cancelled(&cancelled)?;
        let socket = RaSocket::new(request.link, request.source)?;
        let rs = router_solicitation(request.link)?;
        let mut next_send = Instant::now();
        let mut first_received = None;
        let mut advertisements = Vec::new();
        let mut last_decode_error = None;
        loop {
            check_cancelled(&cancelled)?;
            let now = Instant::now();
            if now >= deadline
                || first_received.is_some_and(|first: Instant| {
                    now >= first + RA_GATHER_AFTER_FIRST
                })
            {
                break;
            }
            if now >= next_send {
                socket.send(&rs)?;
                next_send = now + RS_RETRANSMIT_INTERVAL;
            }
            let Some(packet) = socket.receive()? else {
                continue;
            };
            match parse_advertisement(&packet.payload, packet.source, &request)
            {
                Ok(facts) => {
                    first_received.get_or_insert(Instant::now());
                    advertisements.push(facts);
                }
                Err(error) => {
                    last_decode_error = Some(error);
                }
            }
        }
        if advertisements.is_empty()
            && let Some(error) = last_decode_error
        {
            return Err(error);
        }
        Ok(advertisements)
    }
}

struct ReceivedAdvertisement {
    source: Ipv6Addr,
    payload: Vec<u8>,
}

struct RaSocket {
    socket: Socket,
    ifindex: u32,
}

impl RaSocket {
    fn new(
        link: &ObservedLink,
        source: Option<Ipv6Addr>,
    ) -> Result<Self, Error> {
        let raw = socket(
            AddressFamily::Inet6,
            SockType::Raw,
            SockFlag::SOCK_NONBLOCK,
            SockProtocol::IcmpV6,
        )
        .map_err(|error| {
            Error::new(
                ErrorCode::PermissionDenied,
                "router discovery requires root or CAP_NET_RAW",
                Retryability::Never,
            )
            .with_cause(zyri_model::ErrorCause::new(error.to_string()))
        })?;
        let socket = Socket::from(raw);
        socket
            .bind_device(Some(link.name.as_bytes()))
            .map_err(|error| io_error("bind router socket to link", &error))?;
        socket.set_multicast_hops_v6(255).map_err(|error| {
            io_error("set router multicast hop limit", &error)
        })?;
        socket.set_unicast_hops_v6(255).map_err(|error| {
            io_error("set router unicast hop limit", &error)
        })?;
        socket.set_recv_hoplimit_v6(true).map_err(|error| {
            io_error("enable router hop-limit capture", &error)
        })?;
        socket
            .set_multicast_if_v6(link.id.ifindex)
            .map_err(|error| {
                io_error("select router multicast interface", &error)
            })?;
        socket
            .join_multicast_v6(&ALL_NODES, link.id.ifindex)
            .map_err(|error| io_error("join all-nodes multicast", &error))?;
        if let Some(source) = source {
            let address = sockaddr_in6(source, 0, link.id.ifindex);
            nix::sys::socket::bind(socket.as_raw_fd(), &address).map_err(
                |error| {
                    Error::new(
                        ErrorCode::Io,
                        format!("bind router socket source failed: {error}"),
                        Retryability::AfterDelay,
                    )
                },
            )?;
        }
        Ok(Self {
            socket,
            ifindex: link.id.ifindex,
        })
    }

    fn send(&self, payload: &[u8]) -> Result<(), Error> {
        let destination = sockaddr_in6(ALL_ROUTERS, 0, self.ifindex);
        sendto(
            self.socket.as_raw_fd(),
            payload,
            &destination,
            MsgFlags::empty(),
        )
        .map(|_| ())
        .map_err(|error| {
            Error::new(
                ErrorCode::Io,
                format!("send router solicitation failed: {error}"),
                Retryability::AfterDelay,
            )
        })
    }

    fn receive(&self) -> Result<Option<ReceivedAdvertisement>, Error> {
        let mut descriptors = [PollFd::new(
            self.socket.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLERR,
        )];
        match poll(&mut descriptors, PollTimeout::from(100_u16)) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(Errno::EINTR) => return Ok(None),
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!("poll router advertisements failed: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        }
        let mut buffer = [0_u8; MAX_PACKET_BYTES];
        let mut control = nix::cmsg_space!(libc::c_int);
        let mut iov = [IoSliceMut::new(&mut buffer)];
        let message = match recvmsg::<SockaddrIn6>(
            self.socket.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        ) {
            Ok(message) => message,
            Err(Errno::EAGAIN | Errno::EINTR) => return Ok(None),
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!("receive router advertisement failed: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        };
        let hop_limit = message.cmsgs().ok().and_then(|mut cmsgs| {
            cmsgs.find_map(|cmsg| match cmsg {
                ControlMessageOwned::Ipv6HopLimit(limit) => Some(limit),
                _ => None,
            })
        });
        if hop_limit != Some(255) {
            return Ok(None);
        }
        let Some(source) = message.address else {
            return Ok(None);
        };
        if source.scope_id() != 0 && source.scope_id() != self.ifindex {
            return Ok(None);
        }
        let length = message.bytes;
        Ok(Some(ReceivedAdvertisement {
            source: source.ip(),
            payload: buffer[..length].to_vec(),
        }))
    }
}

fn router_solicitation(link: &ObservedLink) -> Result<Vec<u8>, Error> {
    let mut packet = vec![ICMPV6_ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    if let Some(address) = link.hardware_address.as_deref() {
        let mac = zyri_model::parse_mac_address(address)?;
        packet.extend_from_slice(&[
            OPTION_SOURCE_LINK_LAYER,
            1,
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
        ]);
    }
    Ok(packet)
}

fn parse_advertisement(
    payload: &[u8],
    source: Ipv6Addr,
    request: &RaSolicitRequest<'_>,
) -> Result<RouterAdvertisementFacts, Error> {
    if payload.len() < 16
        || payload[0] != ICMPV6_ROUTER_ADVERTISEMENT
        || payload[1] != 0
    {
        return Err(protocol_error(
            "invalid ICMPv6 router advertisement header",
        ));
    }
    if !is_link_local(source) {
        return Err(protocol_error(
            "router advertisement source is not link-local",
        ));
    }
    let received_at = unix_time_ms();
    let lifetime = u16::from_be_bytes([payload[6], payload[7]]);
    let preference = RaPreference::from_bits(payload[5]);
    let mut facts = RouterAdvertisementFacts::empty(
        request.profile,
        request.link.id,
        request.network_key,
        request.profile_generation,
        received_at,
    );
    facts.routers.push(RaRouter {
        address: source,
        preference,
        expires_at_unix_ms: deadline_from_seconds(
            received_at,
            u32::from(lifetime),
        ),
    });
    let mut index = 16;
    while index < payload.len() {
        let Some(header) = payload.get(index..index + 2) else {
            return Err(protocol_error("truncated router option header"));
        };
        let kind = header[0];
        let units = header[1];
        if units == 0 {
            return Err(protocol_error("router option has zero length"));
        }
        let end = index + usize::from(units) * 8;
        let Some(value) = payload.get(index + 2..end) else {
            return Err(protocol_error("truncated router option value"));
        };
        match kind {
            OPTION_SOURCE_LINK_LAYER => {}
            OPTION_PREFIX_INFORMATION => {
                parse_prefix_option(value, received_at, &mut facts)?;
            }
            OPTION_MTU => {
                if value.len() >= 6 {
                    let mtu = u32::from_be_bytes(
                        value[2..6].try_into().expect("MTU"),
                    );
                    if mtu >= 1280 {
                        facts.mtu = Some(RaMtu {
                            mtu,
                            original_mtu: request.link.mtu,
                            expires_at_unix_ms: facts.routers[0]
                                .expires_at_unix_ms,
                        });
                    }
                }
            }
            OPTION_ROUTE_INFORMATION => {
                parse_route_option(value, source, received_at, &mut facts)?;
            }
            OPTION_RDNSS => {
                parse_rdnss_option(value, received_at, &mut facts)?;
            }
            OPTION_DNSSL => {
                parse_dnssl_option(value, received_at, &mut facts)?;
            }
            _ => {}
        }
        index = end;
    }
    deduplicate(&mut facts);
    facts.validate()?;
    Ok(facts)
}

fn parse_prefix_option(
    value: &[u8],
    received_at: u64,
    facts: &mut RouterAdvertisementFacts,
) -> Result<(), Error> {
    if value.len() < 30 {
        return Err(protocol_error("truncated prefix information option"));
    }
    let prefix_len = value[0];
    if prefix_len > 128 {
        return Err(protocol_error("prefix information length exceeds 128"));
    }
    let flags = value[1];
    let valid = u32::from_be_bytes(
        value[2..6].try_into().expect("prefix valid lifetime"),
    );
    let preferred = u32::from_be_bytes(
        value[6..10].try_into().expect("prefix preferred lifetime"),
    );
    let mut octets = [0_u8; 16];
    octets.copy_from_slice(&value[14..30]);
    let address = Ipv6Addr::from(octets);
    let prefix = IpPrefix::new(IpAddr::V6(address), prefix_len)?;
    facts.prefixes.push(RaPrefix {
        prefix,
        on_link: flags & 0x80 != 0,
        autonomous: flags & 0x40 != 0,
        preferred_until_unix_ms: deadline_from_seconds(received_at, preferred),
        valid_until_unix_ms: deadline_from_seconds(received_at, valid),
    });
    Ok(())
}

fn parse_route_option(
    value: &[u8],
    source: Ipv6Addr,
    received_at: u64,
    facts: &mut RouterAdvertisementFacts,
) -> Result<(), Error> {
    if value.len() < 6 {
        return Err(protocol_error("truncated route information option"));
    }
    let prefix_len = value[0];
    if prefix_len == 0 || prefix_len > 128 {
        return Ok(());
    }
    let flags = value[1];
    let lifetime =
        u32::from_be_bytes(value[2..6].try_into().expect("route lifetime"));
    let significant = usize::from(prefix_len).div_ceil(8);
    let Some(prefix_bytes) = value.get(6..6 + significant) else {
        return Err(protocol_error("truncated route information prefix"));
    };
    let mut octets = [0_u8; 16];
    octets[..significant].copy_from_slice(prefix_bytes);
    facts.routes.push(RaRoute {
        destination: IpPrefix::new(
            IpAddr::V6(Ipv6Addr::from(octets)),
            prefix_len,
        )?,
        gateway: source,
        preference: RaPreference::from_bits(flags),
        expires_at_unix_ms: deadline_from_seconds(received_at, lifetime),
    });
    Ok(())
}

fn parse_rdnss_option(
    value: &[u8],
    received_at: u64,
    facts: &mut RouterAdvertisementFacts,
) -> Result<(), Error> {
    if value.len() < 6 || !(value.len() - 6).is_multiple_of(16) {
        return Err(protocol_error("invalid RDNSS option length"));
    }
    let lifetime =
        u32::from_be_bytes(value[2..6].try_into().expect("RDNSS lifetime"));
    let expires = deadline_from_seconds(received_at, lifetime);
    for bytes in value[6..].as_chunks::<16>().0 {
        let address = Ipv6Addr::from(*bytes);
        if !address.is_unspecified() && !address.is_multicast() {
            facts.dns_servers.push(RaDnsServer {
                address,
                expires_at_unix_ms: expires,
            });
        }
    }
    Ok(())
}

fn parse_dnssl_option(
    value: &[u8],
    received_at: u64,
    facts: &mut RouterAdvertisementFacts,
) -> Result<(), Error> {
    if value.len() < 6 {
        return Err(protocol_error("truncated DNSSL option"));
    }
    let lifetime =
        u32::from_be_bytes(value[2..6].try_into().expect("DNSSL lifetime"));
    let expires = deadline_from_seconds(received_at, lifetime);
    let mut index = 6;
    while index < value.len() {
        let (domain, next) = decode_domain(value, index)?;
        if !domain.is_empty() {
            facts.search_domains.push(RaSearchDomain {
                domain,
                expires_at_unix_ms: expires,
            });
        }
        index = next;
    }
    Ok(())
}

fn decode_domain(value: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut labels = Vec::new();
    let mut index = start;
    loop {
        let Some(length) = value.get(index).copied() else {
            return Err(protocol_error("truncated DNSSL domain"));
        };
        if length & 0xc0 != 0 {
            return Err(protocol_error(
                "DNSSL compression pointers are not allowed",
            ));
        }
        index += 1;
        if length == 0 {
            break;
        }
        let end = index + usize::from(length);
        let Some(label) = value.get(index..end) else {
            return Err(protocol_error("truncated DNSSL label"));
        };
        let label = std::str::from_utf8(label)
            .map_err(|_| protocol_error("DNSSL label is not UTF-8"))?;
        labels.push(label.to_owned());
        index = end;
    }
    Ok((labels.join("."), index))
}

fn deduplicate(facts: &mut RouterAdvertisementFacts) {
    let mut prefixes = Vec::new();
    for prefix in facts.prefixes.drain(..).rev() {
        if !prefixes
            .iter()
            .any(|existing: &RaPrefix| existing.prefix == prefix.prefix)
        {
            prefixes.push(prefix);
        }
    }
    prefixes.reverse();
    facts.prefixes = prefixes;
    let mut dns = Vec::new();
    for server in facts.dns_servers.drain(..).rev() {
        if !dns
            .iter()
            .any(|existing: &RaDnsServer| existing.address == server.address)
        {
            dns.push(server);
        }
    }
    dns.reverse();
    facts.dns_servers = dns;
    let mut domains = Vec::new();
    for domain in facts.search_domains.drain(..).rev() {
        if !domains
            .iter()
            .any(|existing: &RaSearchDomain| existing.domain == domain.domain)
        {
            domains.push(domain);
        }
    }
    domains.reverse();
    facts.search_domains = domains;
    let mut routes = Vec::new();
    for route in facts.routes.drain(..).rev() {
        if !routes.iter().any(|existing: &RaRoute| {
            existing.destination == route.destination
                && existing.gateway == route.gateway
        }) {
            routes.push(route);
        }
    }
    routes.reverse();
    facts.routes = routes;
}

fn sockaddr_in6(address: Ipv6Addr, port: u16, ifindex: u32) -> SockaddrIn6 {
    SockaddrIn6::from(libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as u16,
        sin6_port: port.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: address.octets(),
        },
        sin6_scope_id: ifindex,
    })
}

fn is_link_local(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

fn deadline_from_seconds(now_unix_ms: u64, seconds: u32) -> u64 {
    if seconds == u32::MAX {
        now_unix_ms.saturating_add(100 * 365 * 24 * 60 * 60 * 1000)
    } else {
        now_unix_ms.saturating_add(u64::from(seconds).saturating_mul(1000))
    }
}

fn check_cancelled<F>(cancelled: &F) -> Result<(), Error>
where
    F: Fn() -> bool,
{
    if cancelled() {
        Err(Error::new(
            ErrorCode::Cancelled,
            "router-discovery worker was cancelled",
            Retryability::Never,
        ))
    } else {
        Ok(())
    }
}

fn timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} exceeded its deadline"),
        Retryability::AfterDelay,
    )
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Protocol, message, Retryability::AfterDelay)
}

fn io_error(operation: &str, error: &io::Error) -> Error {
    Error::from_io(operation, error)
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use zyri_model::{
        LinkId, LinkIncarnation, LinkUdevState, NetworkNamespaceId,
        ObservedLink, UdevState,
    };

    use super::{
        OPTION_DNSSL, OPTION_MTU, OPTION_PREFIX_INFORMATION, OPTION_RDNSS,
        OPTION_ROUTE_INFORMATION, RaSolicitRequest, parse_advertisement,
    };

    fn link() -> ObservedLink {
        ObservedLink {
            id: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(3),
            ),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:07".to_owned()),
            permanent_mac: Some("02:00:00:00:00:07".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }
    }

    fn advertisement(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut packet = vec![
            134, 0, 0, 0, // type, code, checksum
            64, 0x08, 0x07, 0x08, // hop limit, high preference, lifetime
            0, 0, 0, 0, // reachable
            0, 0, 0, 0, // retransmit
        ];
        for (kind, value) in options {
            let mut value = value.clone();
            while (value.len() + 2) % 8 != 0 {
                value.push(0);
            }
            packet.push(*kind);
            packet.push(((value.len() + 2) / 8) as u8);
            packet.extend_from_slice(&value);
        }
        packet
    }

    fn prefix_option(
        prefix: Ipv6Addr,
        length: u8,
        flags: u8,
        valid: u32,
        preferred: u32,
    ) -> Vec<u8> {
        let mut value = vec![length, flags];
        value.extend_from_slice(&valid.to_be_bytes());
        value.extend_from_slice(&preferred.to_be_bytes());
        value.extend_from_slice(&[0; 4]);
        value.extend_from_slice(&prefix.octets());
        value
    }

    #[test]
    fn advertisement_with_rdnss_and_dnssl_is_parsed() {
        let link = link();
        let request = RaSolicitRequest {
            profile: "lan",
            link: &link,
            network_key: "wired:mac:020000000007",
            profile_generation: 1,
            source: None,
        };
        let mut dnssl = vec![0, 0, 0x00, 0x01, 0x51, 0x80];
        dnssl.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's',
            b't', 0,
        ]);
        let mut rdnss = vec![0, 0, 0x00, 0x01, 0x51, 0x80];
        rdnss.extend_from_slice(
            &"2001:db8::53".parse::<Ipv6Addr>().expect("DNS").octets(),
        );
        let packet = advertisement(&[
            (
                OPTION_PREFIX_INFORMATION,
                prefix_option(
                    "2001:db8:1::".parse().expect("prefix"),
                    64,
                    0xc0,
                    3600,
                    1800,
                ),
            ),
            (OPTION_MTU, vec![0, 0, 0, 0, 0x05, 0x78]),
            (OPTION_RDNSS, rdnss),
            (OPTION_DNSSL, dnssl),
        ]);
        let facts = parse_advertisement(
            &packet,
            "fe80::1".parse().expect("router"),
            &request,
        )
        .expect("parse advertisement");
        assert_eq!(facts.routers.len(), 1);
        assert_eq!(facts.prefixes.len(), 1);
        assert_eq!(facts.prefixes[0].prefix.prefix_len, 64);
        assert!(facts.prefixes[0].autonomous);
        assert_eq!(facts.mtu.as_ref().expect("MTU").mtu, 1400);
        assert_eq!(
            facts.dns_servers[0].address,
            "2001:db8::53".parse::<Ipv6Addr>().expect("DNS")
        );
        assert_eq!(facts.search_domains[0].domain, "example.test");
    }

    #[test]
    fn advertisement_without_rdnss_or_dnssl_has_no_dns_facts() {
        let link = link();
        let request = RaSolicitRequest {
            profile: "lan",
            link: &link,
            network_key: "key",
            profile_generation: 1,
            source: None,
        };
        let packet = advertisement(&[(
            OPTION_PREFIX_INFORMATION,
            prefix_option(
                "2001:db8:1::".parse().expect("prefix"),
                64,
                0xc0,
                3600,
                1800,
            ),
        )]);
        let facts = parse_advertisement(
            &packet,
            "fe80::1".parse().expect("router"),
            &request,
        )
        .expect("parse");
        assert!(facts.dns_servers.is_empty());
        assert!(facts.search_domains.is_empty());
    }

    #[test]
    fn route_information_and_foreign_source_are_handled() {
        let link = link();
        let request = RaSolicitRequest {
            profile: "lan",
            link: &link,
            network_key: "key",
            profile_generation: 1,
            source: None,
        };
        let mut route = vec![56, 0x08, 0, 0, 0x0e, 0x10];
        route.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 2, 0]);
        let packet = advertisement(&[(OPTION_ROUTE_INFORMATION, route)]);
        let facts = parse_advertisement(
            &packet,
            "fe80::1".parse().expect("router"),
            &request,
        )
        .expect("route information");
        assert_eq!(facts.routes.len(), 1);
        assert_eq!(
            facts.routes[0].destination,
            zyri_model::IpPrefix::new(
                IpAddr::V6("2001:db8:2::".parse().expect("prefix")),
                56
            )
            .expect("prefix")
        );
        assert!(
            parse_advertisement(
                &packet,
                "2001:db8::1".parse().expect("global source"),
                &request
            )
            .is_err()
        );
    }
}
