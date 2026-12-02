// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    io::{self, IoSlice, Read},
    mem,
    net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{
        AddressFamily, ControlMessage, LinkAddr, MsgFlags, SockFlag,
        SockProtocol, SockType, SockaddrIn, recvfrom, sendmsg, socket,
    },
};
use socket2::{Domain, Protocol, Socket, Type};
use zyri_model::{
    Dhcp4Config, Dhcp4Route, DhcpLease4, Error, ErrorCode, IpPrefix,
    ObservedLink, Retryability, parse_mac_address,
};

const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BROADCAST_FLAG: u16 = 0x8000;
const MAX_PACKET_BYTES: usize = 1500;
const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(2);

const OPTION_PAD: u8 = 0;
const OPTION_SUBNET_MASK: u8 = 1;
const OPTION_ROUTER: u8 = 3;
const OPTION_DNS: u8 = 6;
const OPTION_HOSTNAME: u8 = 12;
const OPTION_DOMAIN_NAME: u8 = 15;
const OPTION_MTU: u8 = 26;
const OPTION_BROADCAST: u8 = 28;
const OPTION_REQUESTED_IP: u8 = 50;
const OPTION_LEASE_TIME: u8 = 51;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_SERVER_IDENTIFIER: u8 = 54;
const OPTION_PARAMETER_REQUEST_LIST: u8 = 55;
const OPTION_MAX_MESSAGE_SIZE: u8 = 57;
const OPTION_RENEWAL_TIME: u8 = 58;
const OPTION_REBINDING_TIME: u8 = 59;
const OPTION_CLIENT_IDENTIFIER: u8 = 61;
const OPTION_DOMAIN_SEARCH: u8 = 119;
const OPTION_CLASSLESS_ROUTES: u8 = 121;
const OPTION_END: u8 = 255;

const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;
const DHCPREQUEST: u8 = 3;
const DHCPACK: u8 = 5;
const DHCPNAK: u8 = 6;
const DHCPRELEASE: u8 = 7;

/// Complete input for one acquire or renew exchange.
#[derive(Debug, Clone, Copy)]
pub struct Dhcp4ExchangeRequest<'a> {
    pub profile: &'a str,
    pub link: &'a ObservedLink,
    pub config: &'a Dhcp4Config,
    pub network_key: &'a str,
    pub profile_generation: u64,
    pub previous: Option<&'a DhcpLease4>,
}

/// Socket-level DHCPv4 client.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcp4Client;

impl Dhcp4Client {
    /// Creates a stateless DHCPv4 client.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Acquires a lease or renews the supplied lease before the deadline.
    ///
    /// The client reports only protocol facts. It never configures addresses,
    /// routes, MTUs, or resolver state.
    pub fn exchange<F>(
        &self,
        request: Dhcp4ExchangeRequest<'_>,
        deadline: Instant,
        cancelled: F,
    ) -> Result<DhcpLease4, Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv4 exchange"));
        }
        check_cancelled(&cancelled)?;
        let mac = mac_bytes(request.link)?;
        let transaction_id = random_u32()?;
        let socket = RawDhcpSocket::new(request.link)?;
        let receiver = DhcpPacketReceiver::new(request.link)?;
        let previous = request.previous.filter(|lease| {
            !lease.is_expired_at(unix_time_ms())
                && lease.profile == request.profile
                && lease.profile_generation == request.profile_generation
                && lease.network_key == request.network_key
        });
        let source = previous
            .map(|lease| lease.address.address)
            .and_then(|address| match address {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut context = ExchangeContext {
            socket: &socket,
            receiver: &receiver,
            source,
            transaction_id,
            mac,
            deadline,
            cancelled: &cancelled,
        };

        if let Some(previous) = previous {
            match renew(&context, &request, previous)? {
                ExchangeReply::Ack(reply) => {
                    return lease_from_reply(&request, &reply, unix_time_ms());
                }
                ExchangeReply::Nak => {}
            }
        }
        context.source = Ipv4Addr::UNSPECIFIED;
        acquire(&context, &request)
    }

    /// Sends DHCPRELEASE for an active lease.
    pub fn release<F>(
        &self,
        link: &ObservedLink,
        lease: &DhcpLease4,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv4 release"));
        }
        check_cancelled(&cancelled)?;
        let socket = RawDhcpSocket::new(link)?;
        let packet = encode_request(&RequestPacket {
            transaction_id: random_u32()?,
            client_address: ipv4(lease.address.address)?,
            mac: mac_bytes(link)?,
            options: vec![
                (OPTION_MESSAGE_TYPE, vec![DHCPRELEASE]),
                (OPTION_SERVER_IDENTIFIER, lease.server.octets().to_vec()),
            ],
        });
        socket.send(&packet, ipv4(lease.address.address)?, lease.server)
    }
}

struct ExchangeContext<'a, F> {
    socket: &'a RawDhcpSocket,
    receiver: &'a DhcpPacketReceiver,
    source: Ipv4Addr,
    transaction_id: u32,
    mac: [u8; 6],
    deadline: Instant,
    cancelled: &'a F,
}

fn acquire<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp4ExchangeRequest<'_>,
) -> Result<DhcpLease4, Error>
where
    F: Fn() -> bool,
{
    for _ in 0..2 {
        let discover = encode_request(&RequestPacket {
            transaction_id: context.transaction_id,
            client_address: Ipv4Addr::UNSPECIFIED,
            mac: context.mac,
            options: common_request_options(request.config, false),
        });
        let offer = exchange_until(context, &discover, &[DHCPOFFER])?;
        let server = offer.server.ok_or_else(|| {
            protocol_error("DHCPOFFER is missing its server identifier")
        })?;
        let offered = offer.address.ok_or_else(|| {
            protocol_error("DHCPOFFER is missing the offered address")
        })?;
        let request_packet = encode_request(&RequestPacket {
            transaction_id: context.transaction_id,
            client_address: Ipv4Addr::UNSPECIFIED,
            mac: context.mac,
            options: {
                let mut options = common_request_options(request.config, true);
                options.push((OPTION_REQUESTED_IP, offered.octets().to_vec()));
                options
                    .push((OPTION_SERVER_IDENTIFIER, server.octets().to_vec()));
                options
            },
        });
        let reply =
            exchange_until(context, &request_packet, &[DHCPACK, DHCPNAK])?;
        if reply.message_type == DHCPNAK {
            continue;
        }
        return lease_from_reply(request, &reply, unix_time_ms());
    }
    Err(protocol_error("DHCPv4 server rejected repeated requests"))
}

fn renew<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp4ExchangeRequest<'_>,
    previous: &DhcpLease4,
) -> Result<ExchangeReply, Error>
where
    F: Fn() -> bool,
{
    let packet = encode_request(&RequestPacket {
        transaction_id: context.transaction_id,
        client_address: ipv4(previous.address.address)?,
        mac: context.mac,
        options: common_request_options(request.config, true),
    });
    match exchange_until(context, &packet, &[DHCPACK, DHCPNAK]) {
        Ok(reply) if reply.message_type == DHCPACK => {
            Ok(ExchangeReply::Ack(reply))
        }
        Ok(_) => Ok(ExchangeReply::Nak),
        Err(error) if error.code() == ErrorCode::Timeout => Err(error),
        Err(error) => Err(error),
    }
}

enum ExchangeReply {
    Ack(DhcpReply),
    Nak,
}

fn exchange_until<F>(
    context: &ExchangeContext<'_, F>,
    packet: &[u8],
    message_types: &[u8],
) -> Result<DhcpReply, Error>
where
    F: Fn() -> bool,
{
    let mut next_send = Instant::now();
    let mut last_decode_error = None;
    loop {
        check_cancelled(context.cancelled)?;
        let now = Instant::now();
        if now >= context.deadline {
            if let Some(error) = last_decode_error {
                return Err(error);
            }
            return Err(timeout("wait for DHCPv4 reply"));
        }
        if now >= next_send {
            context
                .socket
                .send(packet, context.source, Ipv4Addr::BROADCAST)?;
            next_send = now + RETRANSMIT_INTERVAL;
        }
        if let Some(payload) = context.receiver.receive()? {
            let reply = match decode_reply(
                &payload,
                context.transaction_id,
                context.mac,
            ) {
                Ok(reply) => reply,
                Err(error) => {
                    last_decode_error = Some(error);
                    continue;
                }
            };
            if !message_types.contains(&reply.message_type) {
                last_decode_error = Some(protocol_error(format!(
                    "unexpected DHCPv4 message type {}",
                    reply.message_type
                )));
                continue;
            }
            return Ok(reply);
        }
    }
}

struct DhcpPacketReceiver {
    socket: OwnedFd,
    ifindex: u32,
}

impl DhcpPacketReceiver {
    fn new(link: &ObservedLink) -> Result<Self, Error> {
        let socket = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::SOCK_NONBLOCK,
            SockProtocol::EthIp,
        )
        .map_err(|error| {
            Error::new(
                ErrorCode::PermissionDenied,
                "DHCPv4 reply capture requires root or CAP_NET_RAW",
                Retryability::Never,
            )
            .with_cause(zyri_model::ErrorCause::new(error.to_string()))
        })?;
        Ok(Self {
            socket,
            ifindex: link.id.ifindex,
        })
    }

    fn receive(&self) -> Result<Option<Vec<u8>>, Error> {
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
                    format!("poll DHCPv4 packet capture failed: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        }
        loop {
            let mut buffer = [0_u8; MAX_PACKET_BYTES + 64];
            let (length, address) = match recvfrom::<LinkAddr>(
                self.socket.as_raw_fd(),
                &mut buffer,
            ) {
                Ok(received) => received,
                Err(Errno::EAGAIN | Errno::EINTR) => return Ok(None),
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::Io,
                        format!(
                            "receive DHCPv4 packet capture failed: {error}"
                        ),
                        Retryability::AfterDelay,
                    ));
                }
            };
            if address.is_some_and(|address| {
                address.ifindex() != self.ifindex as usize
            }) {
                continue;
            }
            if let Some(payload) = dhcp_udp_payload(&buffer[..length]) {
                return Ok(Some(payload.to_vec()));
            }
        }
    }
}

fn dhcp_udp_payload(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 14 + 20 + 8
        || frame[12..14] != [0x08, 0x00]
        || frame[14] >> 4 != 4
    {
        return None;
    }
    let ip_header = usize::from(frame[14] & 0x0f).checked_mul(4)?;
    if ip_header < 20 || frame.len() < 14 + ip_header + 8 || frame[23] != 17 {
        return None;
    }
    let total_length = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let ip_end = 14_usize.checked_add(total_length)?;
    if ip_end > frame.len() || ip_end < 14 + ip_header + 8 {
        return None;
    }
    let udp = 14 + ip_header;
    let source = u16::from_be_bytes([frame[udp], frame[udp + 1]]);
    let destination = u16::from_be_bytes([frame[udp + 2], frame[udp + 3]]);
    let udp_length =
        usize::from(u16::from_be_bytes([frame[udp + 4], frame[udp + 5]]));
    if source != SERVER_PORT
        || destination != CLIENT_PORT
        || udp_length < 8
        || udp + udp_length > ip_end
    {
        return None;
    }
    Some(&frame[udp + 8..udp + udp_length])
}

struct RawDhcpSocket {
    udp: UdpSocket,
    packet: OwnedFd,
    ifindex: i32,
    mac: [u8; 6],
}

impl RawDhcpSocket {
    fn new(link: &ObservedLink) -> Result<Self, Error> {
        let udp_socket =
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|error| io_error("create DHCPv4 socket", &error))?;
        udp_socket
            .set_reuse_address(true)
            .map_err(|error| io_error("enable DHCPv4 address reuse", &error))?;
        udp_socket
            .set_broadcast(true)
            .map_err(|error| io_error("enable DHCPv4 broadcast", &error))?;
        udp_socket
            .bind_device(Some(link.name.as_bytes()))
            .map_err(|error| io_error("bind DHCPv4 socket to link", &error))?;
        udp_socket
            .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT).into())
            .map_err(|error| io_error("bind DHCPv4 client port", &error))?;
        let packet_socket = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::empty(),
            SockProtocol::EthIp,
        )
        .map_err(|error| {
            Error::new(
                ErrorCode::PermissionDenied,
                "DHCPv4 packet send requires root or CAP_NET_RAW",
                Retryability::Never,
            )
            .with_cause(zyri_model::ErrorCause::new(error.to_string()))
        })?;
        let ifindex = i32::try_from(link.id.ifindex).map_err(|_| {
            protocol_error("DHCPv4 interface index exceeds i32")
        })?;
        Ok(Self {
            udp: udp_socket.into(),
            packet: packet_socket,
            ifindex,
            mac: mac_bytes(link)?,
        })
    }

    fn send(
        &self,
        payload: &[u8],
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> Result<(), Error> {
        if source == Ipv4Addr::UNSPECIFIED {
            let network = ipv4_udp_packet(payload, source, destination)?;
            let mut frame = Vec::with_capacity(14 + network.len());
            frame.extend_from_slice(&[0xff; 6]);
            frame.extend_from_slice(&self.mac);
            frame.extend_from_slice(&[0x08, 0x00]);
            frame.extend_from_slice(&network);
            return send_packet_frame(
                self.packet.as_raw_fd(),
                &frame,
                self.ifindex,
            )
            .map(|_| ())
            .map_err(|error| io_error("send DHCPv4 packet", &error));
        }
        let packet_info = libc::in_pktinfo {
            ipi_ifindex: self.ifindex,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(source.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        };
        let control = [ControlMessage::Ipv4PacketInfo(&packet_info)];
        let destination =
            SockaddrIn::from(SocketAddrV4::new(destination, SERVER_PORT));
        let buffers = [IoSlice::new(payload)];
        sendmsg(
            self.udp.as_raw_fd(),
            &buffers,
            &control,
            MsgFlags::empty(),
            Some(&destination),
        )
        .map(|_| ())
        .map_err(|error| {
            Error::new(
                ErrorCode::Io,
                format!("send DHCPv4 packet failed: {error}"),
                Retryability::AfterDelay,
            )
        })
    }
}

fn ipv4_udp_packet(
    payload: &[u8],
    source: Ipv4Addr,
    destination: Ipv4Addr,
) -> Result<Vec<u8>, Error> {
    let udp_length = payload
        .len()
        .checked_add(8)
        .ok_or_else(|| protocol_error("DHCPv4 packet length overflow"))?;
    let total_length = udp_length
        .checked_add(20)
        .ok_or_else(|| protocol_error("DHCPv4 packet length overflow"))?;
    if total_length > usize::from(u16::MAX) {
        return Err(protocol_error("DHCPv4 packet exceeds the IPv4 limit"));
    }
    let mut packet = vec![0_u8; total_length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    packet[22..24].copy_from_slice(&SERVER_PORT.to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_length as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    Ok(packet)
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        let word = if pair.len() == 2 {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from(pair[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(unsafe_code)]
fn send_packet_frame(
    descriptor: std::os::fd::RawFd,
    frame: &[u8],
    ifindex: i32,
) -> io::Result<usize> {
    let mut link_address = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: (libc::ETH_P_IP as u16).to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 1,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: [0xff; 8],
    };
    // SAFETY: `frame` and `link_address` remain valid for the duration of the
    // system call, and the address length matches `sockaddr_ll`.
    let sent = unsafe {
        libc::sendto(
            descriptor,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&raw mut link_address).cast(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else if sent as usize != frame.len() {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "AF_PACKET send wrote a partial frame",
        ))
    } else {
        Ok(sent as usize)
    }
}

struct RequestPacket {
    transaction_id: u32,
    client_address: Ipv4Addr,
    mac: [u8; 6],
    options: Vec<(u8, Vec<u8>)>,
}

fn encode_request(request: &RequestPacket) -> Vec<u8> {
    let mut packet = vec![0_u8; 236];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[3] = 0;
    packet[4..8].copy_from_slice(&request.transaction_id.to_be_bytes());
    packet[10..12].copy_from_slice(&BROADCAST_FLAG.to_be_bytes());
    packet[12..16].copy_from_slice(&request.client_address.octets());
    packet[28..34].copy_from_slice(&request.mac);
    packet.extend_from_slice(&MAGIC_COOKIE);
    for (code, value) in &request.options {
        if *code == OPTION_PAD || *code == OPTION_END || value.len() > 255 {
            continue;
        }
        packet.push(*code);
        packet.push(value.len() as u8);
        packet.extend_from_slice(value);
    }
    packet.push(OPTION_END);
    packet
}

fn common_request_options(
    config: &Dhcp4Config,
    request_mode: bool,
) -> Vec<(u8, Vec<u8>)> {
    let mut options = vec![(
        OPTION_MESSAGE_TYPE,
        vec![if request_mode {
            DHCPREQUEST
        } else {
            DHCPDISCOVER
        }],
    )];
    if let Some(client_identifier) = &config.client_identifier {
        options.push((
            OPTION_CLIENT_IDENTIFIER,
            client_identifier.as_bytes().to_vec(),
        ));
    }
    if let Some(hostname) = &config.hostname {
        options.push((OPTION_HOSTNAME, hostname.as_bytes().to_vec()));
    }
    options.push((
        OPTION_MAX_MESSAGE_SIZE,
        (MAX_PACKET_BYTES as u16).to_be_bytes().to_vec(),
    ));
    options.push((
        OPTION_PARAMETER_REQUEST_LIST,
        vec![
            OPTION_SUBNET_MASK,
            OPTION_ROUTER,
            OPTION_DNS,
            OPTION_DOMAIN_NAME,
            OPTION_MTU,
            OPTION_BROADCAST,
            OPTION_LEASE_TIME,
            OPTION_RENEWAL_TIME,
            OPTION_REBINDING_TIME,
            OPTION_DOMAIN_SEARCH,
            OPTION_CLASSLESS_ROUTES,
        ],
    ));
    options
}

#[derive(Debug)]
struct DhcpReply {
    message_type: u8,
    address: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
    subnet_mask: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
    domain_name: Option<String>,
    search_domains: Vec<String>,
    mtu: Option<u32>,
    lease_seconds: Option<u32>,
    renewal_seconds: Option<u32>,
    rebinding_seconds: Option<u32>,
    classless_routes: Option<Vec<Dhcp4Route>>,
}

fn decode_reply(
    packet: &[u8],
    transaction_id: u32,
    mac: [u8; 6],
) -> Result<DhcpReply, Error> {
    if packet.len() < 240
        || packet[0] != 2
        || packet[1] != 1
        || packet[2] != 6
        || packet[236..240] != MAGIC_COOKIE
    {
        return Err(protocol_error("invalid DHCPv4 reply header"));
    }
    if u32::from_be_bytes(packet[4..8].try_into().expect("transaction ID"))
        != transaction_id
        || packet[28..34] != mac
    {
        return Err(protocol_error(
            "DHCPv4 reply belongs to another transaction",
        ));
    }
    let options = parse_options(&packet[240..])?;
    let message_type = single_option(&options, OPTION_MESSAGE_TYPE)
        .and_then(|value| value.first().copied())
        .ok_or_else(|| protocol_error("DHCPv4 reply has no message type"))?;
    let address = ipv4_from_bytes(&packet[16..20])
        .filter(|ip| *ip != Ipv4Addr::UNSPECIFIED);
    let search_domains = all_option_bytes(&options, OPTION_DOMAIN_SEARCH)
        .map(|value| parse_domain_search(&value))
        .transpose()?
        .unwrap_or_default();
    let domain_name = single_option(&options, OPTION_DOMAIN_NAME)
        .map(parse_text_option)
        .transpose()?;
    Ok(DhcpReply {
        message_type,
        address,
        server: single_option(&options, OPTION_SERVER_IDENTIFIER)
            .and_then(ipv4_from_bytes),
        subnet_mask: single_option(&options, OPTION_SUBNET_MASK)
            .and_then(ipv4_from_bytes),
        routers: single_option(&options, OPTION_ROUTER)
            .map(parse_ipv4_list)
            .transpose()?
            .unwrap_or_default(),
        dns_servers: single_option(&options, OPTION_DNS)
            .map(parse_ipv4_list)
            .transpose()?
            .unwrap_or_default(),
        domain_name,
        search_domains,
        mtu: single_option(&options, OPTION_MTU)
            .map(parse_u16)
            .transpose()?
            .map(u32::from),
        lease_seconds: single_option(&options, OPTION_LEASE_TIME)
            .map(parse_u32)
            .transpose()?,
        renewal_seconds: single_option(&options, OPTION_RENEWAL_TIME)
            .map(parse_u32)
            .transpose()?,
        rebinding_seconds: single_option(&options, OPTION_REBINDING_TIME)
            .map(parse_u32)
            .transpose()?,
        classless_routes: single_option(&options, OPTION_CLASSLESS_ROUTES)
            .map(parse_classless_routes)
            .transpose()?,
    })
}

fn lease_from_reply(
    request: &Dhcp4ExchangeRequest<'_>,
    reply: &DhcpReply,
    now_unix_ms: u64,
) -> Result<DhcpLease4, Error> {
    let address = reply
        .address
        .ok_or_else(|| protocol_error("DHCPACK has no assigned address"))?;
    let prefix_len = reply
        .subnet_mask
        .map(prefix_from_mask)
        .transpose()?
        .unwrap_or_else(|| classful_prefix(address));
    let server = reply
        .server
        .ok_or_else(|| protocol_error("DHCPACK has no server identifier"))?;
    let duration = reply
        .lease_seconds
        .filter(|duration| *duration > 0)
        .ok_or_else(|| protocol_error("DHCPACK has no valid lease time"))?;
    let renew = reply
        .renewal_seconds
        .unwrap_or(duration / 2)
        .clamp(1, duration);
    let rebind = reply
        .rebinding_seconds
        .unwrap_or_else(|| duration.saturating_mul(7) / 8)
        .clamp(renew, duration);
    let routes = reply.classless_routes.clone().unwrap_or_else(|| {
        reply
            .routers
            .first()
            .copied()
            .map(|gateway| {
                vec![Dhcp4Route {
                    destination: None,
                    gateway: Some(gateway),
                }]
            })
            .unwrap_or_default()
    });
    let search_domains = if reply.search_domains.is_empty() {
        reply.domain_name.iter().cloned().collect()
    } else {
        reply.search_domains.clone()
    };
    let mtu = reply.mtu;
    let original_mtu = if mtu.is_some() {
        request
            .previous
            .and_then(|lease| lease.original_mtu)
            .or(request.link.mtu)
    } else {
        None
    };
    let route_metric = request.config.route_metric;
    let lease = DhcpLease4 {
        profile: request.profile.to_owned(),
        link: request.link.id,
        network_key: request.network_key.to_owned(),
        profile_generation: request.profile_generation,
        address: IpPrefix::new(IpAddr::V4(address), prefix_len)?,
        server,
        routes,
        dns_servers: reply.dns_servers.clone(),
        search_domains,
        mtu,
        original_mtu,
        route_metric,
        lease_duration_seconds: duration,
        renewed_at_unix_ms: now_unix_ms,
        renew_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(renew).saturating_mul(1000)),
        rebind_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(rebind).saturating_mul(1000)),
        expires_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(duration).saturating_mul(1000)),
    };
    lease.validate()?;
    Ok(lease)
}

fn parse_options(bytes: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, Error> {
    let mut options = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            OPTION_PAD => index += 1,
            OPTION_END => return Ok(options),
            code => {
                let Some(length) = bytes.get(index + 1) else {
                    return Err(protocol_error(
                        "truncated DHCPv4 option length",
                    ));
                };
                let start = index + 2;
                let end = start + usize::from(*length);
                let Some(value) = bytes.get(start..end) else {
                    return Err(protocol_error(
                        "truncated DHCPv4 option value",
                    ));
                };
                options.push((code, value.to_vec()));
                index = end;
            }
        }
    }
    Err(protocol_error("DHCPv4 option list has no end marker"))
}

fn single_option(options: &[(u8, Vec<u8>)], code: u8) -> Option<&[u8]> {
    options
        .iter()
        .find(|(option, _)| *option == code)
        .map(|(_, value)| value.as_slice())
}

fn all_option_bytes(options: &[(u8, Vec<u8>)], code: u8) -> Option<Vec<u8>> {
    let values = options
        .iter()
        .filter(|(option, _)| *option == code)
        .flat_map(|(_, value)| value.iter().copied())
        .collect::<Vec<_>>();
    (!values.is_empty()).then_some(values)
}

fn parse_ipv4_list(value: &[u8]) -> Result<Vec<Ipv4Addr>, Error> {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(protocol_error(
            "DHCPv4 IPv4 option list has an invalid length",
        ));
    }
    Ok(value
        .as_chunks::<4>()
        .0
        .iter()
        .filter_map(|bytes| ipv4_from_bytes(bytes))
        .collect())
}

fn parse_u16(value: &[u8]) -> Result<u16, Error> {
    let bytes: [u8; 2] = value
        .try_into()
        .map_err(|_| protocol_error("DHCPv4 option must contain two bytes"))?;
    Ok(u16::from_be_bytes(bytes))
}

fn parse_u32(value: &[u8]) -> Result<u32, Error> {
    let bytes: [u8; 4] = value
        .try_into()
        .map_err(|_| protocol_error("DHCPv4 option must contain four bytes"))?;
    Ok(u32::from_be_bytes(bytes))
}

fn parse_text_option(value: &[u8]) -> Result<String, Error> {
    let value = std::str::from_utf8(value)
        .map_err(|_| protocol_error("DHCPv4 text option is not UTF-8"))?;
    Ok(value.trim_end_matches('.').to_owned())
}

fn parse_classless_routes(value: &[u8]) -> Result<Vec<Dhcp4Route>, Error> {
    let mut routes = Vec::new();
    let mut index = 0;
    while index < value.len() {
        let prefix_len = value[index];
        index += 1;
        if prefix_len > 32 {
            return Err(protocol_error(
                "DHCPv4 classless route prefix exceeds 32",
            ));
        }
        let significant = usize::from(prefix_len).div_ceil(8);
        let Some(destination_bytes) = value.get(index..index + significant)
        else {
            return Err(protocol_error(
                "truncated DHCPv4 classless route destination",
            ));
        };
        index += significant;
        let mut octets = [0_u8; 4];
        octets[..significant].copy_from_slice(destination_bytes);
        let Some(gateway_bytes) = value.get(index..index + 4) else {
            return Err(protocol_error(
                "truncated DHCPv4 classless route gateway",
            ));
        };
        index += 4;
        let destination = if prefix_len == 0 {
            None
        } else {
            Some(IpPrefix::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                prefix_len,
            )?)
        };
        routes.push(Dhcp4Route {
            destination,
            gateway: ipv4_from_bytes(gateway_bytes)
                .filter(|gateway| *gateway != Ipv4Addr::UNSPECIFIED),
        });
    }
    Ok(routes)
}

fn parse_domain_search(value: &[u8]) -> Result<Vec<String>, Error> {
    let mut domains = Vec::new();
    let mut index = 0;
    while index < value.len() {
        let (domain, next) = decode_domain(value, index)?;
        if domain.is_empty() {
            return Err(protocol_error(
                "DHCPv4 domain-search contains an empty name",
            ));
        }
        domains.push(domain);
        index = next;
    }
    Ok(domains)
}

fn decode_domain(value: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut labels = Vec::new();
    let mut index = start;
    let mut consumed_end = None;
    let mut jumps = 0;
    loop {
        let Some(length) = value.get(index).copied() else {
            return Err(protocol_error("truncated DHCPv4 domain name"));
        };
        match length & 0xc0 {
            0x00 => {
                index += 1;
                if length == 0 {
                    consumed_end.get_or_insert(index);
                    break;
                }
                let end = index + usize::from(length);
                let Some(label) = value.get(index..end) else {
                    return Err(protocol_error(
                        "truncated DHCPv4 domain label",
                    ));
                };
                let label = std::str::from_utf8(label).map_err(|_| {
                    protocol_error("DHCPv4 domain label is not UTF-8")
                })?;
                labels.push(label.to_owned());
                index = end;
            }
            0xc0 => {
                let Some(next) = value.get(index + 1).copied() else {
                    return Err(protocol_error(
                        "truncated DHCPv4 domain compression pointer",
                    ));
                };
                consumed_end.get_or_insert(index + 2);
                let pointer =
                    usize::from(u16::from_be_bytes([length & 0x3f, next]));
                if pointer >= start || pointer >= value.len() {
                    return Err(protocol_error(
                        "invalid DHCPv4 domain compression pointer",
                    ));
                }
                index = pointer;
                jumps += 1;
                if jumps > 128 {
                    return Err(protocol_error(
                        "DHCPv4 domain compression loop",
                    ));
                }
            }
            _ => {
                return Err(protocol_error(
                    "unsupported DHCPv4 domain label encoding",
                ));
            }
        }
    }
    let domain = labels.join(".");
    if domain.len() > 253 {
        return Err(protocol_error("DHCPv4 domain name exceeds 253 bytes"));
    }
    Ok((domain, consumed_end.unwrap_or(index)))
}

fn prefix_from_mask(mask: Ipv4Addr) -> Result<u8, Error> {
    let mask = u32::from(mask);
    let prefix = mask.leading_ones();
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    if mask != expected {
        return Err(protocol_error("DHCPv4 subnet mask is not contiguous"));
    }
    u8::try_from(prefix)
        .map_err(|_| protocol_error("DHCPv4 subnet prefix exceeds 32"))
}

fn classful_prefix(address: Ipv4Addr) -> u8 {
    let first = address.octets()[0];
    if first < 128 {
        8
    } else if first < 192 {
        16
    } else {
        24
    }
}

fn ipv4_from_bytes(bytes: &[u8]) -> Option<Ipv4Addr> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    Some(Ipv4Addr::from(bytes))
}

fn ipv4(address: IpAddr) -> Result<Ipv4Addr, Error> {
    match address {
        IpAddr::V4(address) => Ok(address),
        IpAddr::V6(_) => Err(protocol_error(
            "DHCPv4 lease unexpectedly contains an IPv6 address",
        )),
    }
}

fn mac_bytes(link: &ObservedLink) -> Result<[u8; 6], Error> {
    let address = link
        .hardware_address
        .as_deref()
        .ok_or_else(|| protocol_error("DHCPv4 link has no hardware address"))?;
    parse_mac_address(address)
}

fn random_u32() -> Result<u32, Error> {
    let mut bytes = [0_u8; 4];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| {
            io_error("read DHCPv4 transaction randomness", &error)
        })?;
    Ok(u32::from_be_bytes(bytes).max(1))
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn check_cancelled<F>(cancelled: &F) -> Result<(), Error>
where
    F: Fn() -> bool,
{
    if cancelled() {
        Err(Error::new(
            ErrorCode::Cancelled,
            "DHCPv4 worker was cancelled",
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri_model::{
        Dhcp4Config, Dhcp4Route, IpPrefix, LinkId, LinkIncarnation,
        LinkUdevState, NetworkNamespaceId, ObservedLink, UdevState,
    };

    use super::{
        DHCPACK, DHCPOFFER, Dhcp4ExchangeRequest, DhcpReply, MAGIC_COOKIE,
        OPTION_CLASSLESS_ROUTES, OPTION_DNS, OPTION_LEASE_TIME,
        OPTION_MESSAGE_TYPE, OPTION_MTU, OPTION_RENEWAL_TIME,
        OPTION_SERVER_IDENTIFIER, OPTION_SUBNET_MASK, RequestPacket,
        decode_reply, dhcp_udp_payload, encode_request, internet_checksum,
        ipv4_udp_packet, lease_from_reply, parse_domain_search,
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

    fn reply_packet(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut packet = vec![0_u8; 240];
        packet[0] = 2;
        packet[1] = 1;
        packet[2] = 6;
        packet[4..8].copy_from_slice(&42_u32.to_be_bytes());
        packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
        packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
        packet[236..240].copy_from_slice(&MAGIC_COOKIE);
        for (code, value) in options {
            packet.push(*code);
            packet.push(value.len() as u8);
            packet.extend_from_slice(value);
        }
        packet.push(255);
        packet
    }

    fn base_options(kind: u8) -> Vec<(u8, Vec<u8>)> {
        vec![
            (OPTION_MESSAGE_TYPE, vec![kind]),
            (
                OPTION_SERVER_IDENTIFIER,
                Ipv4Addr::new(192, 0, 2, 1).octets().to_vec(),
            ),
            (
                OPTION_SUBNET_MASK,
                Ipv4Addr::new(255, 255, 255, 0).octets().to_vec(),
            ),
            (OPTION_LEASE_TIME, 3600_u32.to_be_bytes().to_vec()),
            (OPTION_RENEWAL_TIME, 1800_u32.to_be_bytes().to_vec()),
            (OPTION_MTU, 1400_u16.to_be_bytes().to_vec()),
            (OPTION_DNS, vec![192, 0, 2, 53, 198, 51, 100, 53]),
        ]
    }

    #[test]
    fn offer_and_ack_parse_dns_mtu_and_lease_timers() {
        let options = base_options(DHCPACK);
        let packet = reply_packet(&options);
        let reply =
            decode_reply(&packet, 42, [2, 0, 0, 0, 0, 7]).expect("decode ACK");
        assert_eq!(reply.message_type, DHCPACK);
        assert_eq!(reply.dns_servers.len(), 2);
        assert_eq!(reply.mtu, Some(1400));
        assert_eq!(reply.lease_seconds, Some(3600));

        let link = link();
        let config = Dhcp4Config::default();
        let request = Dhcp4ExchangeRequest {
            profile: "lan",
            link: &link,
            config: &config,
            network_key: "wired:mac:020000000007",
            profile_generation: 9,
            previous: None,
        };
        let lease = lease_with_profile(&request, &reply, "lan");
        assert_eq!(lease.address.prefix_len, 24);
        assert_eq!(lease.dns_servers.len(), 2);
        assert_eq!(lease.search_domains, ["example.test"]);
        assert_eq!(
            lease.expires_at_unix_ms - lease.renewed_at_unix_ms,
            3_600_000
        );
    }

    #[test]
    fn renewal_preserves_the_mtu_that_preceded_dhcp_management() {
        let link = link();
        let config = Dhcp4Config::default();
        let mut request = Dhcp4ExchangeRequest {
            profile: "lan",
            link: &link,
            config: &config,
            network_key: "wired:mac:020000000007",
            profile_generation: 9,
            previous: None,
        };
        let reply = decode_reply(
            &reply_packet(&base_options(DHCPACK)),
            42,
            [2, 0, 0, 0, 0, 7],
        )
        .expect("ACK");
        let initial =
            lease_from_reply(&request, &reply, 1_000).expect("initial lease");
        assert_eq!(initial.original_mtu, Some(1500));

        let renewing_link = zyri_model::ObservedLink {
            mtu: Some(1400),
            ..link.clone()
        };
        request.link = &renewing_link;
        request.previous = Some(&initial);
        let renewed =
            lease_from_reply(&request, &reply, 2_000).expect("renewed lease");
        assert_eq!(renewed.original_mtu, Some(1500));
    }

    #[test]
    fn classless_routes_replace_router_option_defaults() {
        let mut options = base_options(DHCPOFFER);
        options.push((
            OPTION_CLASSLESS_ROUTES,
            vec![
                0, 192, 0, 2, 1, // default via .1
                24, 198, 51, 100, 192, 0, 2, 254, 25, 203, 0, 113, 128, 0, 0,
                0, 0,
            ],
        ));
        let reply =
            decode_reply(&reply_packet(&options), 42, [2, 0, 0, 0, 0, 7])
                .expect("classless routes");
        assert_eq!(
            reply.classless_routes.expect("routes"),
            [
                Dhcp4Route {
                    destination: None,
                    gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                },
                Dhcp4Route {
                    destination: Some(
                        IpPrefix::new(
                            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                            24,
                        )
                        .expect("prefix"),
                    ),
                    gateway: Some(Ipv4Addr::new(192, 0, 2, 254)),
                },
                Dhcp4Route {
                    destination: Some(
                        IpPrefix::new(
                            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 128)),
                            25,
                        )
                        .expect("prefix"),
                    ),
                    gateway: None,
                },
            ]
        );
    }

    #[test]
    fn domain_search_supports_rfc3397_compression() {
        let domains = parse_domain_search(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's',
            b't', 0, 3, b'w', b'w', b'w', 0xc0, 0,
        ])
        .expect("compressed domains");
        assert_eq!(domains, ["example.test", "www.example.test"]);
    }

    #[test]
    fn malformed_replies_and_foreign_transactions_are_rejected() {
        let packet = reply_packet(&base_options(DHCPACK));
        assert!(decode_reply(&packet, 41, [2, 0, 0, 0, 0, 7]).is_err());
        assert!(decode_reply(&packet, 42, [2, 0, 0, 0, 0, 8]).is_err());
        assert!(decode_reply(&packet[..200], 42, [2, 0, 0, 0, 0, 7]).is_err());
    }

    #[test]
    fn discover_frame_contains_cookie_client_identity_and_request_list() {
        let packet = encode_request(&RequestPacket {
            transaction_id: 42,
            client_address: Ipv4Addr::UNSPECIFIED,
            mac: [2, 0, 0, 0, 0, 7],
            options: vec![
                (OPTION_MESSAGE_TYPE, vec![1]),
                (61, vec![1, 2, 0, 0, 0, 0, 7]),
            ],
        });
        assert_eq!(&packet[236..240], &MAGIC_COOKIE);
        assert_eq!(&packet[28..34], &[2, 0, 0, 0, 0, 7]);
        assert_eq!(&packet[240..243], &[OPTION_MESSAGE_TYPE, 1, 1]);
        assert_eq!(packet.last(), Some(&255));
    }

    #[test]
    fn packet_capture_extracts_only_server_port_67_to_client_port_68() {
        let payload = b"dhcp";
        let mut frame = vec![0_u8; 14 + 20 + 8 + payload.len()];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        let total = frame.len() - 14;
        frame[16..18].copy_from_slice(&(total as u16).to_be_bytes());
        frame[23] = 17;
        let udp = 14 + 20;
        frame[udp..udp + 2].copy_from_slice(&67_u16.to_be_bytes());
        frame[udp + 2..udp + 4].copy_from_slice(&68_u16.to_be_bytes());
        frame[udp + 4..udp + 6]
            .copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame[udp + 8..].copy_from_slice(payload);
        assert_eq!(dhcp_udp_payload(&frame), Some(payload.as_slice()));

        frame[udp + 2..udp + 4].copy_from_slice(&69_u16.to_be_bytes());
        assert_eq!(dhcp_udp_payload(&frame), None);
    }

    #[test]
    fn af_packet_payload_keeps_zero_source_and_valid_ip_checksum() {
        let packet = ipv4_udp_packet(
            b"dhcp",
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
        )
        .expect("IPv4 DHCP packet");
        assert_eq!(&packet[12..16], &[0, 0, 0, 0]);
        assert_eq!(&packet[16..20], &[255, 255, 255, 255]);
        assert_eq!(internet_checksum(&packet[..20]), 0);
        assert_eq!(&packet[20..22], &68_u16.to_be_bytes());
        assert_eq!(&packet[22..24], &67_u16.to_be_bytes());
        assert_eq!(&packet[28..], b"dhcp");
    }

    fn lease_with_profile(
        request: &Dhcp4ExchangeRequest<'_>,
        reply: &DhcpReply,
        profile: &str,
    ) -> zyri_model::DhcpLease4 {
        let mut lease = lease_from_reply(request, reply, 1_000).expect("lease");
        assert_eq!(lease.profile, profile);
        lease.search_domains = vec!["example.test".to_owned()];
        lease
    }
}
