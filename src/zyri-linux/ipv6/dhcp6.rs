// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    io::{self, Read},
    net::{Ipv6Addr, SocketAddrV6, UdpSocket},
    os::fd::AsFd,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};
use socket2::{Domain, Protocol, Socket, Type};
use zyri_model::{
    Dhcp6Address, Dhcp6DelegatedPrefix, DhcpLease6, Error, ErrorCode, IpPrefix,
    ObservedLink, Retryability,
};

const CLIENT_PORT: u16 = 546;
const SERVER_PORT: u16 = 547;
const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr =
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const MAX_PACKET_BYTES: usize = 2048;
const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);
const ADVERTISE_GATHER: Duration = Duration::from_millis(300);

const OPTION_CLIENT_ID: u16 = 1;
const OPTION_SERVER_ID: u16 = 2;
const OPTION_IA_NA: u16 = 3;
const OPTION_IA_ADDRESS: u16 = 5;
const OPTION_ORO: u16 = 6;
const OPTION_PREFERENCE: u16 = 7;
const OPTION_ELAPSED_TIME: u16 = 8;
const OPTION_STATUS_CODE: u16 = 13;
const OPTION_DNS_SERVERS: u16 = 23;
const OPTION_DOMAIN_SEARCH: u16 = 24;
const OPTION_IA_PD: u16 = 25;
const OPTION_IA_PREFIX: u16 = 26;

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const RELEASE: u8 = 8;
const DECLINE: u8 = 9;
const INFORMATION_REQUEST: u8 = 11;

const STATUS_SUCCESS: u16 = 0;
const STATUS_NO_BINDING: u16 = 3;

/// Complete input for one DHCPv6 exchange.
#[derive(Debug, Clone, Copy)]
pub struct Dhcp6ExchangeRequest<'a> {
    pub profile: &'a str,
    pub link: &'a ObservedLink,
    pub network_key: &'a str,
    pub profile_generation: u64,
    pub iaid: u32,
    pub stateless: bool,
    pub request_prefix_delegation: bool,
    pub onlink_prefixes: &'a [IpPrefix],
    pub previous: Option<&'a DhcpLease6>,
}

/// Socket-level DHCPv6 client.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcp6Client;

impl Dhcp6Client {
    /// Creates a stateless DHCPv6 client.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Acquires, renews, or rebinds DHCPv6 configuration before the deadline.
    pub fn exchange<F>(
        &self,
        request: Dhcp6ExchangeRequest<'_>,
        deadline: Instant,
        cancelled: F,
    ) -> Result<DhcpLease6, Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 exchange"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(request.link)?;
        let client_duid = client_duid(request.link)?;
        let transaction_id = random_transaction_id()?;
        let context = ExchangeContext {
            socket: &socket,
            client_duid: client_duid.clone(),
            transaction_id,
            deadline,
            cancelled: &cancelled,
        };
        if request.stateless {
            return information_request(&context, &request);
        }
        let previous = request.previous.filter(|lease| {
            lease.profile == request.profile
                && lease.network_key == request.network_key
                && lease.profile_generation == request.profile_generation
                && !lease.is_expired_at(unix_time_ms())
        });
        if let Some(previous) = previous {
            let kind = if unix_time_ms() >= previous.rebind_at_unix_ms {
                REBIND
            } else {
                RENEW
            };
            match renew(&context, &request, previous, kind) {
                Ok(lease) => return Ok(lease),
                Err(error) if error.code() == ErrorCode::NotFound => {}
                Err(error) if error.code() == ErrorCode::Timeout => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }
        acquire(&context, &request)
    }

    /// Sends DHCPv6 Release for an active lease.
    pub fn release<F>(
        &self,
        link: &ObservedLink,
        lease: &DhcpLease6,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 release"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(link)?;
        let client_duid = client_duid(link)?;
        let transaction_id = random_transaction_id()?;
        let options = release_options(&client_duid, lease, RELEASE);
        let packet = encode_message(RELEASE, transaction_id, &options);
        socket.send(&packet)
    }

    /// Declines one DHCPv6 address that failed duplicate-address detection.
    pub fn decline<F>(
        &self,
        link: &ObservedLink,
        lease: &DhcpLease6,
        address: Ipv6Addr,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 decline"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(link)?;
        let client_duid = client_duid(link)?;
        let transaction_id = random_transaction_id()?;
        let mut options = release_options(&client_duid, lease, DECLINE);
        let ia = ia_na_value(lease.iaid, 0, 0, {
            vec![(OPTION_IA_ADDRESS, ia_address_value(address, 0, 0))]
        });
        for (code, value) in &mut options {
            if *code == OPTION_IA_NA {
                *value = ia.clone();
            }
        }
        let packet = encode_message(DECLINE, transaction_id, &options);
        socket.send(&packet)
    }
}

struct ExchangeContext<'a, F> {
    socket: &'a Dhcp6Socket,
    client_duid: Vec<u8>,
    transaction_id: [u8; 3],
    deadline: Instant,
    cancelled: &'a F,
}

fn acquire<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let solicit_options = stateful_options(
        &context.client_duid,
        None,
        request.iaid,
        request.request_prefix_delegation,
        &[],
        &[],
        SOLICIT,
    );
    let solicit =
        encode_message(SOLICIT, context.transaction_id, &solicit_options);
    let advertisements = collect_messages(context, &solicit, ADVERTISE, true)?;
    let offer = advertisements
        .into_iter()
        .filter(|message| message.ia_na.is_some() || message.ia_pd.is_some())
        .max_by_key(|message| {
            (
                message.preference.unwrap_or(0),
                std::cmp::Reverse(message.server_duid.clone()),
            )
        })
        .ok_or_else(|| protocol_error("DHCPv6 server did not advertise"))?;
    let server_duid = offer
        .server_duid
        .clone()
        .ok_or_else(|| protocol_error("DHCPv6 Advertise has no server DUID"))?;
    let ia_addresses = offer
        .ia_na
        .as_ref()
        .map(|ia| {
            ia.addresses
                .iter()
                .map(|address| (address.address, 0, 0))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let ia_prefixes: Vec<IpPrefix> = offer
        .ia_pd
        .as_ref()
        .map(|ia| ia.prefixes.iter().map(|prefix| prefix.prefix).collect())
        .unwrap_or_default();
    let request_options = stateful_options(
        &context.client_duid,
        Some(&server_duid),
        request.iaid,
        request.request_prefix_delegation,
        &ia_addresses,
        &ia_prefixes,
        REQUEST,
    );
    let packet =
        encode_message(REQUEST, context.transaction_id, &request_options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let reply = replies
        .into_iter()
        .find(|message| message.server_duid.as_deref() == Some(&server_duid))
        .ok_or_else(|| protocol_error("DHCPv6 server did not reply"))?;
    lease_from_message(request, &reply, unix_time_ms())
}

fn renew<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
    previous: &DhcpLease6,
    kind: u8,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let addresses = previous
        .addresses
        .iter()
        .filter_map(|address| match address.address.address {
            std::net::IpAddr::V6(address) => Some((address, 0, 0)),
            std::net::IpAddr::V4(_) => None,
        })
        .collect::<Vec<_>>();
    let prefixes = previous
        .delegated_prefixes
        .iter()
        .map(|prefix| prefix.prefix)
        .collect::<Vec<_>>();
    let server_duid = (kind == RENEW)
        .then(|| decode_duid(&previous.server_duid))
        .transpose()?;
    let options = stateful_options(
        &context.client_duid,
        server_duid.as_deref(),
        previous.iaid,
        request.request_prefix_delegation,
        &addresses,
        &prefixes,
        kind,
    );
    let packet = encode_message(kind, context.transaction_id, &options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let Some(reply) = replies.into_iter().next() else {
        return Err(timeout("wait for DHCPv6 renewal"));
    };
    if reply.status == Some(STATUS_NO_BINDING) {
        return Err(Error::new(
            ErrorCode::NotFound,
            "DHCPv6 server has no binding for this lease",
            Retryability::AfterExternalChange,
        ));
    }
    let Some(message_server) = reply.server_duid.as_deref() else {
        return Err(protocol_error("DHCPv6 Reply has no server DUID"));
    };
    if server_duid
        .as_deref()
        .is_some_and(|expected| expected != message_server)
    {
        return Err(protocol_error(
            "DHCPv6 renewal reply came from another server",
        ));
    }
    lease_from_message(request, &reply, unix_time_ms())
}

fn information_request<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let options = vec![
        (OPTION_CLIENT_ID, context.client_duid.clone()),
        (
            OPTION_ORO,
            [
                OPTION_DNS_SERVERS.to_be_bytes(),
                OPTION_DOMAIN_SEARCH.to_be_bytes(),
            ]
            .concat(),
        ),
        (OPTION_ELAPSED_TIME, 0_u16.to_be_bytes().to_vec()),
    ];
    let packet =
        encode_message(INFORMATION_REQUEST, context.transaction_id, &options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let reply = replies
        .into_iter()
        .next()
        .ok_or_else(|| protocol_error("DHCPv6 server did not reply"))?;
    let now = unix_time_ms();
    let mut lease = base_lease(request, &reply, now)?;
    lease.renew_at_unix_ms = now.saturating_add(30 * 60 * 1000);
    lease.rebind_at_unix_ms = now.saturating_add(40 * 60 * 1000);
    lease.expires_at_unix_ms = now.saturating_add(60 * 60 * 1000);
    lease.validate()?;
    Ok(lease)
}

fn collect_messages<F>(
    context: &ExchangeContext<'_, F>,
    packet: &[u8],
    message_type: u8,
    gather: bool,
) -> Result<Vec<Dhcp6Message>, Error>
where
    F: Fn() -> bool,
{
    let mut next_send = Instant::now();
    let mut first_received = None;
    let mut messages = Vec::new();
    let mut last_decode_error = None;
    loop {
        check_cancelled(context.cancelled)?;
        let now = Instant::now();
        if now >= context.deadline
            || first_received.is_some_and(|first: Instant| {
                !gather || now >= first + ADVERTISE_GATHER
            })
        {
            if messages.is_empty()
                && let Some(error) = last_decode_error
            {
                return Err(error);
            }
            return Ok(messages);
        }
        if now >= next_send {
            context.socket.send(packet)?;
            next_send = now + RETRANSMIT_INTERVAL;
        }
        let Some(payload) = context.socket.receive()? else {
            continue;
        };
        match decode_message(&payload, context.transaction_id, message_type) {
            Ok(message) => {
                if message.client_duid.as_deref()
                    != Some(context.client_duid.as_slice())
                {
                    last_decode_error = Some(protocol_error(
                        "DHCPv6 reply has another client DUID",
                    ));
                    continue;
                }
                first_received.get_or_insert(Instant::now());
                messages.push(message);
            }
            Err(error) => {
                last_decode_error = Some(error);
            }
        }
    }
}

fn base_lease(
    request: &Dhcp6ExchangeRequest<'_>,
    message: &Dhcp6Message,
    now: u64,
) -> Result<DhcpLease6, Error> {
    if let Some(status) =
        message.status.filter(|status| *status != STATUS_SUCCESS)
    {
        return Err(status_error(status));
    }
    let server_duid = message
        .server_duid
        .as_ref()
        .ok_or_else(|| protocol_error("DHCPv6 Reply has no server DUID"))?;
    let mut addresses = Vec::new();
    if let Some(ia) = message.ia_na.as_ref() {
        if let Some(status) =
            ia.status.filter(|status| *status != STATUS_SUCCESS)
        {
            return Err(status_error(status));
        }
        for address in &ia.addresses {
            let prefix = zyri_engine::dhcp6_address_prefix(
                address.address,
                request.onlink_prefixes,
            );
            addresses.push(Dhcp6Address {
                address: prefix,
                preferred_until_unix_ms: deadline_from_seconds(
                    now,
                    address.preferred,
                ),
                valid_until_unix_ms: deadline_from_seconds(now, address.valid),
            });
        }
    }
    let mut delegated_prefixes = Vec::new();
    if let Some(ia) = message.ia_pd.as_ref() {
        if let Some(status) =
            ia.status.filter(|status| *status != STATUS_SUCCESS)
        {
            return Err(status_error(status));
        }
        for prefix in &ia.prefixes {
            delegated_prefixes.push(Dhcp6DelegatedPrefix {
                prefix: prefix.prefix,
                preferred_until_unix_ms: prefix.preferred_until_unix_ms(now),
                valid_until_unix_ms: prefix.valid_until_unix_ms(now),
            });
        }
    }
    let min_valid = addresses
        .iter()
        .map(|address| address.valid_until_unix_ms)
        .min()
        .or_else(|| {
            delegated_prefixes
                .iter()
                .map(|prefix| prefix.valid_until_unix_ms)
                .min()
        });
    let now_plus_hour = now.saturating_add(60 * 60 * 1000);
    let expires = min_valid.unwrap_or(now_plus_hour);
    let ia_t1 = message.ia_na.as_ref().map(|ia| ia.t1).unwrap_or(0);
    let ia_t2 = message.ia_na.as_ref().map(|ia| ia.t2).unwrap_or(0);
    let lifetime = expires.saturating_sub(now);
    let renew = if ia_t1 == 0 {
        now.saturating_add(lifetime / 2)
    } else {
        now.saturating_add(u64::from(ia_t1).saturating_mul(1000))
            .min(expires)
    };
    let rebind = if ia_t2 == 0 {
        now.saturating_add(lifetime.saturating_mul(4) / 5)
    } else {
        now.saturating_add(u64::from(ia_t2).saturating_mul(1000))
            .min(expires)
    }
    .max(renew);
    let lease = DhcpLease6 {
        profile: request.profile.to_owned(),
        link: request.link.id,
        network_key: request.network_key.to_owned(),
        profile_generation: request.profile_generation,
        iaid: message
            .ia_na
            .as_ref()
            .map_or(request.iaid, |ia| ia.iaid)
            .max(1),
        server_duid: encode_hex(server_duid),
        addresses,
        delegated_prefixes,
        dns_servers: message.dns_servers.clone(),
        search_domains: message.search_domains.clone(),
        renewed_at_unix_ms: now,
        renew_at_unix_ms: renew.max(now),
        rebind_at_unix_ms: rebind,
        expires_at_unix_ms: expires.max(rebind),
    };
    lease.validate()?;
    Ok(lease)
}

fn lease_from_message(
    request: &Dhcp6ExchangeRequest<'_>,
    message: &Dhcp6Message,
    now: u64,
) -> Result<DhcpLease6, Error> {
    let lease = base_lease(request, message, now)?;
    if !request.stateless
        && lease.addresses.is_empty()
        && lease.delegated_prefixes.is_empty()
    {
        return Err(protocol_error(
            "DHCPv6 Reply assigned neither an address nor a prefix",
        ));
    }
    Ok(lease)
}

fn stateful_options(
    client_duid: &[u8],
    server_duid: Option<&[u8]>,
    iaid: u32,
    request_prefix_delegation: bool,
    addresses: &[(Ipv6Addr, u32, u32)],
    prefixes: &[IpPrefix],
    _message_type: u8,
) -> Vec<(u16, Vec<u8>)> {
    let mut options = vec![(OPTION_CLIENT_ID, client_duid.to_vec())];
    if let Some(server_duid) = server_duid {
        options.push((OPTION_SERVER_ID, server_duid.to_vec()));
    }
    let ia_addresses = addresses
        .iter()
        .map(|(address, preferred, valid)| {
            (
                OPTION_IA_ADDRESS,
                ia_address_value(*address, *preferred, *valid),
            )
        })
        .collect::<Vec<_>>();
    options.push((OPTION_IA_NA, ia_na_value(iaid, 0, 0, ia_addresses)));
    if request_prefix_delegation {
        let ia_prefixes = prefixes
            .iter()
            .map(|prefix| (OPTION_IA_PREFIX, ia_prefix_value(*prefix, 0, 0)))
            .collect::<Vec<_>>();
        options.push((OPTION_IA_PD, ia_pd_value(iaid, 0, 0, ia_prefixes)));
    }
    options.push((
        OPTION_ORO,
        [
            OPTION_DNS_SERVERS.to_be_bytes(),
            OPTION_DOMAIN_SEARCH.to_be_bytes(),
        ]
        .concat(),
    ));
    options.push((OPTION_ELAPSED_TIME, 0_u16.to_be_bytes().to_vec()));
    options
}

fn release_options(
    client_duid: &[u8],
    lease: &DhcpLease6,
    _message_type: u8,
) -> Vec<(u16, Vec<u8>)> {
    let server_duid = decode_duid(&lease.server_duid).unwrap_or_default();
    let addresses = lease
        .addresses
        .iter()
        .filter_map(|address| match address.address.address {
            std::net::IpAddr::V6(address) => Some((address, 0, 0)),
            std::net::IpAddr::V4(_) => None,
        })
        .collect::<Vec<_>>();
    let ia_addresses = addresses
        .iter()
        .map(|(address, preferred, valid)| {
            (
                OPTION_IA_ADDRESS,
                ia_address_value(*address, *preferred, *valid),
            )
        })
        .collect();
    vec![
        (OPTION_CLIENT_ID, client_duid.to_vec()),
        (OPTION_SERVER_ID, server_duid),
        (OPTION_IA_NA, ia_na_value(lease.iaid, 0, 0, ia_addresses)),
    ]
}

fn ia_na_value(
    iaid: u32,
    t1: u32,
    t2: u32,
    options: Vec<(u16, Vec<u8>)>,
) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&iaid.to_be_bytes());
    value.extend_from_slice(&t1.to_be_bytes());
    value.extend_from_slice(&t2.to_be_bytes());
    encode_options(&mut value, &options);
    value
}

fn ia_pd_value(
    iaid: u32,
    t1: u32,
    t2: u32,
    options: Vec<(u16, Vec<u8>)>,
) -> Vec<u8> {
    ia_na_value(iaid, t1, t2, options)
}

fn ia_address_value(address: Ipv6Addr, preferred: u32, valid: u32) -> Vec<u8> {
    let mut value = Vec::with_capacity(24);
    value.extend_from_slice(&address.octets());
    value.extend_from_slice(&preferred.to_be_bytes());
    value.extend_from_slice(&valid.to_be_bytes());
    value
}

fn ia_prefix_value(prefix: IpPrefix, preferred: u32, valid: u32) -> Vec<u8> {
    let mut value = Vec::with_capacity(25);
    value.extend_from_slice(&preferred.to_be_bytes());
    value.extend_from_slice(&valid.to_be_bytes());
    value.push(prefix.prefix_len);
    match prefix.address {
        std::net::IpAddr::V6(address) => {
            value.extend_from_slice(&address.octets())
        }
        std::net::IpAddr::V4(_) => value.extend_from_slice(&[0; 16]),
    }
    value
}

fn encode_message(
    message_type: u8,
    transaction_id: [u8; 3],
    options: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.push(message_type);
    packet.extend_from_slice(&transaction_id);
    encode_options(&mut packet, options);
    packet
}

fn encode_options(output: &mut Vec<u8>, options: &[(u16, Vec<u8>)]) {
    for (code, value) in options {
        output.extend_from_slice(&code.to_be_bytes());
        output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        output.extend_from_slice(value);
    }
}

fn parse_options(bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, Error> {
    let mut options = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let Some(header) = bytes.get(index..index + 4) else {
            return Err(protocol_error("truncated DHCPv6 option header"));
        };
        let code = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let start = index + 4;
        let end = start + length;
        let Some(value) = bytes.get(start..end) else {
            return Err(protocol_error("truncated DHCPv6 option value"));
        };
        options.push((code, value.to_vec()));
        index = end;
    }
    Ok(options)
}

fn decode_message(
    payload: &[u8],
    transaction_id: [u8; 3],
    expected_type: u8,
) -> Result<Dhcp6Message, Error> {
    if payload.len() < 4 {
        return Err(protocol_error("truncated DHCPv6 message"));
    }
    let message_type = payload[0];
    if message_type != expected_type {
        return Err(protocol_error("unexpected DHCPv6 message type"));
    }
    if payload[1..4] != transaction_id {
        return Err(protocol_error(
            "DHCPv6 message belongs to another transaction",
        ));
    }
    let options = parse_options(&payload[4..])?;
    let mut message = Dhcp6Message {
        server_duid: None,
        client_duid: None,
        preference: None,
        status: None,
        ia_na: None,
        ia_pd: None,
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
    };
    for (code, value) in options {
        match code {
            OPTION_CLIENT_ID => message.client_duid = Some(value),
            OPTION_SERVER_ID => message.server_duid = Some(value),
            OPTION_PREFERENCE => {
                message.preference = value.first().copied();
            }
            OPTION_STATUS_CODE => message.status = parse_status(&value)?,
            OPTION_IA_NA => message.ia_na = Some(parse_ia_na(&value)?),
            OPTION_IA_PD => message.ia_pd = Some(parse_ia_pd(&value)?),
            OPTION_DNS_SERVERS => {
                if !value.len().is_multiple_of(16) {
                    return Err(protocol_error(
                        "DHCPv6 DNS server option has an invalid length",
                    ));
                }
                for bytes in value.as_chunks::<16>().0 {
                    message.dns_servers.push(Ipv6Addr::from(*bytes));
                }
            }
            OPTION_DOMAIN_SEARCH => {
                message.search_domains = parse_domain_search(&value)?;
            }
            _ => {}
        }
    }
    Ok(message)
}

fn parse_ia_na(value: &[u8]) -> Result<IaReply, Error> {
    if value.len() < 12 {
        return Err(protocol_error("truncated DHCPv6 IA_NA"));
    }
    let mut reply = IaReply {
        iaid: u32::from_be_bytes(value[0..4].try_into().expect("IAID")),
        t1: u32::from_be_bytes(value[4..8].try_into().expect("T1")),
        t2: u32::from_be_bytes(value[8..12].try_into().expect("T2")),
        addresses: Vec::new(),
        prefixes: Vec::new(),
        status: None,
    };
    for (code, nested) in parse_options(&value[12..])? {
        match code {
            OPTION_IA_ADDRESS => {
                if nested.len() < 24 {
                    return Err(protocol_error("truncated DHCPv6 IA address"));
                }
                reply.addresses.push(IaAddress {
                    address: Ipv6Addr::from(
                        <[u8; 16]>::try_from(&nested[..16])
                            .expect("DHCPv6 address"),
                    ),
                    preferred: u32::from_be_bytes(
                        nested[16..20].try_into().expect("preferred"),
                    ),
                    valid: u32::from_be_bytes(
                        nested[20..24].try_into().expect("valid"),
                    ),
                });
            }
            OPTION_STATUS_CODE => reply.status = parse_status(&nested)?,
            _ => {}
        }
    }
    Ok(reply)
}

fn parse_ia_pd(value: &[u8]) -> Result<IaReply, Error> {
    if value.len() < 12 {
        return Err(protocol_error("truncated DHCPv6 IA_PD"));
    }
    let mut reply = IaReply {
        iaid: u32::from_be_bytes(value[0..4].try_into().expect("IAID")),
        t1: u32::from_be_bytes(value[4..8].try_into().expect("T1")),
        t2: u32::from_be_bytes(value[8..12].try_into().expect("T2")),
        addresses: Vec::new(),
        prefixes: Vec::new(),
        status: None,
    };
    for (code, nested) in parse_options(&value[12..])? {
        match code {
            OPTION_IA_PREFIX => {
                if nested.len() < 25 {
                    return Err(protocol_error("truncated DHCPv6 IA prefix"));
                }
                let preferred =
                    u32::from_be_bytes(nested[0..4].try_into().expect("pref"));
                let valid =
                    u32::from_be_bytes(nested[4..8].try_into().expect("valid"));
                let prefix_len = nested[8];
                let address = Ipv6Addr::from(
                    <[u8; 16]>::try_from(&nested[9..25])
                        .expect("DHCPv6 prefix"),
                );
                let prefix =
                    IpPrefix::new(std::net::IpAddr::V6(address), prefix_len)?;
                reply.prefixes.push(PrefixLifetime {
                    prefix,
                    preferred_seconds: preferred,
                    valid_seconds: valid,
                });
            }
            OPTION_STATUS_CODE => reply.status = parse_status(&nested)?,
            _ => {}
        }
    }
    Ok(reply)
}

fn parse_status(value: &[u8]) -> Result<Option<u16>, Error> {
    if value.len() < 2 {
        return Err(protocol_error("truncated DHCPv6 status option"));
    }
    Ok(Some(u16::from_be_bytes([value[0], value[1]])))
}

fn parse_domain_search(value: &[u8]) -> Result<Vec<String>, Error> {
    let mut domains = Vec::new();
    let mut index = 0;
    while index < value.len() {
        let (domain, next) = decode_domain(value, index)?;
        if !domain.is_empty() {
            domains.push(domain);
        }
        if next == index {
            break;
        }
        index = next;
    }
    Ok(domains)
}

fn decode_domain(value: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut labels = Vec::new();
    let mut index = start;
    loop {
        let Some(length) = value.get(index).copied() else {
            return Err(protocol_error("truncated DHCPv6 domain"));
        };
        if length & 0xc0 != 0 {
            return Err(protocol_error(
                "DHCPv6 domain compression is not allowed",
            ));
        }
        index += 1;
        if length == 0 {
            break;
        }
        let end = index + usize::from(length);
        let Some(label) = value.get(index..end) else {
            return Err(protocol_error("truncated DHCPv6 domain label"));
        };
        let label = std::str::from_utf8(label)
            .map_err(|_| protocol_error("DHCPv6 domain label is not UTF-8"))?;
        labels.push(label.to_owned());
        index = end;
    }
    Ok((labels.join("."), index))
}

fn status_error(status: u16) -> Error {
    let message = match status {
        0 => "success",
        2 => "no addresses available",
        3 => "no binding",
        4 => "address not on link",
        5 => "use multicast",
        6 => "no prefixes available",
        _ => "server rejected the request",
    };
    Error::new(
        if status == STATUS_NO_BINDING {
            ErrorCode::NotFound
        } else {
            ErrorCode::Protocol
        },
        format!("DHCPv6 status {status}: {message}"),
        Retryability::AfterDelay,
    )
}

struct Dhcp6Message {
    server_duid: Option<Vec<u8>>,
    client_duid: Option<Vec<u8>>,
    preference: Option<u8>,
    status: Option<u16>,
    ia_na: Option<IaReply>,
    ia_pd: Option<IaReply>,
    dns_servers: Vec<Ipv6Addr>,
    search_domains: Vec<String>,
}

struct IaReply {
    iaid: u32,
    t1: u32,
    t2: u32,
    addresses: Vec<IaAddress>,
    prefixes: Vec<PrefixLifetime>,
    status: Option<u16>,
}

struct IaAddress {
    address: Ipv6Addr,
    preferred: u32,
    valid: u32,
}

#[derive(Clone)]
struct PrefixLifetime {
    prefix: IpPrefix,
    preferred_seconds: u32,
    valid_seconds: u32,
}

impl PrefixLifetime {
    fn preferred_until_unix_ms(&self, now: u64) -> u64 {
        deadline_from_seconds(now, self.preferred_seconds)
    }

    fn valid_until_unix_ms(&self, now: u64) -> u64 {
        deadline_from_seconds(now, self.valid_seconds)
    }
}

struct Dhcp6Socket {
    udp: UdpSocket,
    ifindex: u32,
}

impl Dhcp6Socket {
    fn new(link: &ObservedLink) -> Result<Self, Error> {
        let socket =
            Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|error| io_error("create DHCPv6 socket", &error))?;
        socket.set_only_v6(true).map_err(|error| {
            io_error("enable IPv6-only DHCPv6 socket", &error)
        })?;
        socket
            .set_reuse_address(true)
            .map_err(|error| io_error("enable DHCPv6 address reuse", &error))?;
        socket
            .bind_device(Some(link.name.as_bytes()))
            .map_err(|error| io_error("bind DHCPv6 socket to link", &error))?;
        socket
            .set_multicast_if_v6(link.id.ifindex)
            .map_err(|error| {
                io_error("select DHCPv6 multicast interface", &error)
            })?;
        socket.set_multicast_hops_v6(1).map_err(|error| {
            io_error("set DHCPv6 multicast hop limit", &error)
        })?;
        socket.set_unicast_hops_v6(1).map_err(|error| {
            io_error("set DHCPv6 unicast hop limit", &error)
        })?;
        socket
            .bind(
                &SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    CLIENT_PORT,
                    0,
                    link.id.ifindex,
                )
                .into(),
            )
            .map_err(|error| io_error("bind DHCPv6 client port", &error))?;
        socket
            .join_multicast_v6(
                &ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                link.id.ifindex,
            )
            .map_err(|error| io_error("join DHCPv6 multicast group", &error))?;
        let udp: UdpSocket = socket.into();
        udp.set_nonblocking(true).map_err(|error| {
            io_error("make DHCPv6 socket non-blocking", &error)
        })?;
        Ok(Self {
            udp,
            ifindex: link.id.ifindex,
        })
    }

    fn send(&self, payload: &[u8]) -> Result<(), Error> {
        self.udp
            .send_to(
                payload,
                SocketAddrV6::new(
                    ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                    SERVER_PORT,
                    0,
                    self.ifindex,
                ),
            )
            .map(|_| ())
            .map_err(|error| io_error("send DHCPv6 message", &error))
    }

    fn receive(&self) -> Result<Option<Vec<u8>>, Error> {
        let mut descriptors = [PollFd::new(
            self.udp.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLERR,
        )];
        match poll(&mut descriptors, PollTimeout::from(100_u16)) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(Errno::EINTR) => return Ok(None),
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!("poll DHCPv6 socket failed: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        }
        let mut buffer = [0_u8; MAX_PACKET_BYTES];
        match self.udp.recv_from(&mut buffer) {
            Ok((length, _)) => Ok(Some(buffer[..length].to_vec())),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(io_error("receive DHCPv6 message", &error)),
        }
    }
}

fn client_duid(link: &ObservedLink) -> Result<Vec<u8>, Error> {
    let address = link
        .hardware_address
        .as_deref()
        .ok_or_else(|| protocol_error("DHCPv6 link has no hardware address"))?;
    let mac = zyri_model::parse_mac_address(address)?;
    let mut duid = vec![0, 3, 0, 1];
    duid.extend_from_slice(&mac);
    Ok(duid)
}

fn decode_duid(hex: &str) -> Result<Vec<u8>, Error> {
    if !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(protocol_error("invalid stored DHCPv6 server DUID"));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let text = std::str::from_utf8(pair)
            .map_err(|_| protocol_error("invalid DHCPv6 DUID text"))?;
        bytes.push(
            u8::from_str_radix(text, 16)
                .map_err(|_| protocol_error("invalid DHCPv6 DUID hex"))?,
        );
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn random_transaction_id() -> Result<[u8; 3], Error> {
    let mut bytes = [0_u8; 3];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| {
            io_error("read DHCPv6 transaction randomness", &error)
        })?;
    if bytes == [0, 0, 0] {
        bytes[2] = 1;
    }
    Ok(bytes)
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
            "DHCPv6 worker was cancelled",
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
        Dhcp6Mode, IpPrefix, LinkId, LinkIncarnation, LinkUdevState,
        NetworkNamespaceId, ObservedLink, UdevState,
    };

    use super::{
        ADVERTISE, Dhcp6ExchangeRequest, OPTION_CLIENT_ID, OPTION_DNS_SERVERS,
        OPTION_DOMAIN_SEARCH, OPTION_IA_ADDRESS, OPTION_IA_NA, OPTION_IA_PD,
        OPTION_IA_PREFIX, OPTION_SERVER_ID, REPLY, decode_message,
        encode_message, ia_address_value, ia_na_value, ia_pd_value,
        ia_prefix_value, lease_from_message,
    };

    const XID: [u8; 3] = [1, 2, 3];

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

    fn request<'a>(
        link: &'a ObservedLink,
        onlink_prefixes: &'a [IpPrefix],
    ) -> Dhcp6ExchangeRequest<'a> {
        Dhcp6ExchangeRequest {
            profile: "lan",
            link,
            network_key: "wired:mac:020000000007",
            profile_generation: 1,
            iaid: 7,
            stateless: false,
            request_prefix_delegation: true,
            onlink_prefixes,
            previous: None,
        }
    }

    fn domain_search(domains: &[&str]) -> Vec<u8> {
        let mut value = Vec::new();
        for domain in domains {
            for label in domain.split('.') {
                value.push(label.len() as u8);
                value.extend_from_slice(label.as_bytes());
            }
            value.push(0);
        }
        value
    }

    fn reply(options: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
        let mut all = vec![
            (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
            (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
        ];
        all.extend(options);
        encode_message(REPLY, XID, &all)
    }

    #[test]
    fn reply_parses_address_prefix_dns_and_domain_facts() {
        let address: Ipv6Addr = "2001:db8:1::100".parse().expect("address");
        let prefix = IpPrefix::new(
            IpAddr::V6("2001:db8:100::".parse().expect("prefix")),
            56,
        )
        .expect("prefix");
        let packet = reply(vec![
            (
                OPTION_IA_NA,
                ia_na_value(
                    7,
                    1_800,
                    2_800,
                    vec![(
                        OPTION_IA_ADDRESS,
                        ia_address_value(address, 1_800, 3_600),
                    )],
                ),
            ),
            (
                OPTION_IA_PD,
                ia_pd_value(
                    7,
                    1_800,
                    2_800,
                    vec![(
                        OPTION_IA_PREFIX,
                        ia_prefix_value(prefix, 1_800, 3_600),
                    )],
                ),
            ),
            (
                OPTION_DNS_SERVERS,
                "2001:db8::53"
                    .parse::<Ipv6Addr>()
                    .expect("DNS")
                    .octets()
                    .to_vec(),
            ),
            (OPTION_DOMAIN_SEARCH, domain_search(&["example.test"])),
        ]);
        let message =
            decode_message(&packet, XID, REPLY).expect("decode reply");
        assert_eq!(message.ia_na.as_ref().expect("IA_NA").addresses.len(), 1);
        assert_eq!(message.ia_pd.as_ref().expect("IA_PD").prefixes.len(), 1);
        let link = link();
        let onlink = vec![
            IpPrefix::new(
                IpAddr::V6("2001:db8:1::".parse().expect("on-link")),
                64,
            )
            .expect("prefix"),
        ];
        let lease =
            lease_from_message(&request(&link, &onlink), &message, 1_000)
                .expect("lease");
        assert_eq!(lease.addresses.len(), 1);
        assert_eq!(lease.addresses[0].address.prefix_len, 64);
        assert_eq!(lease.delegated_prefixes.len(), 1);
        assert_eq!(lease.delegated_prefixes[0].prefix, prefix);
        assert_eq!(lease.dns_servers.len(), 1);
        assert_eq!(lease.search_domains, ["example.test"]);
        assert_eq!(lease.iaid, 7);
        assert_eq!(lease.server_duid, "00030001020000000001");
        assert!(lease.renew_at_unix_ms > 1_000);
        assert!(lease.rebind_at_unix_ms >= lease.renew_at_unix_ms);
        assert!(lease.expires_at_unix_ms >= lease.rebind_at_unix_ms);
    }

    #[test]
    fn stateless_reply_without_ia_has_no_addresses() {
        let packet = reply(vec![(
            OPTION_DNS_SERVERS,
            "2001:db8::53"
                .parse::<Ipv6Addr>()
                .expect("DNS")
                .octets()
                .to_vec(),
        )]);
        let message =
            decode_message(&packet, XID, REPLY).expect("decode reply");
        let link = link();
        let mut request = request(&link, &[]);
        request.stateless = true;
        let lease =
            lease_from_message(&request, &message, 1_000).expect("lease");
        assert!(lease.addresses.is_empty());
        assert_eq!(lease.dns_servers.len(), 1);
        assert_eq!(lease.expires_at_unix_ms, 3_601_000);
    }

    #[test]
    fn malformed_and_foreign_replies_are_rejected() {
        let packet = reply(Vec::new());
        assert!(decode_message(&packet, [9, 9, 9], REPLY).is_err());
        assert!(decode_message(&packet, XID, ADVERTISE).is_err());
        assert!(decode_message(&packet[..3], XID, REPLY).is_err());
        let bad_domain = reply(vec![(OPTION_DOMAIN_SEARCH, vec![0xc0, 0x00])]);
        assert!(decode_message(&bad_domain, XID, REPLY).is_err());
        let _ = Dhcp6Mode::Stateful;
    }

    #[test]
    fn advertise_preference_and_ia_offer_are_parsed() {
        let packet = encode_message(
            ADVERTISE,
            XID,
            &[
                (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
                (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
                (7, vec![255]),
                (
                    OPTION_IA_NA,
                    ia_na_value(
                        7,
                        0,
                        0,
                        vec![(
                            OPTION_IA_ADDRESS,
                            ia_address_value(
                                "2001:db8:1::100".parse().expect("address"),
                                1_800,
                                3_600,
                            ),
                        )],
                    ),
                ),
            ],
        );
        let message =
            decode_message(&packet, XID, ADVERTISE).expect("advertise");
        assert_eq!(message.preference, Some(255));
        assert_eq!(message.ia_na.expect("IA_NA").addresses.len(), 1);
    }
}
