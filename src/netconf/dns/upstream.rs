// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use zyri::{Error, ErrorCode, Retryability};

use crate::dns::codec::{FLAG_TC, parse_response};

const MAX_DNS_MESSAGE_BYTES: usize = 65535;

/// Exchanges one query over UDP, retrying over TCP when the reply is
/// truncated.
pub(crate) fn exchange(
    query: &[u8],
    address: IpAddr,
    port: u16,
    interface: Option<&str>,
    mark: Option<u32>,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let upstream = SocketAddr::new(address, port);
    let udp = udp_exchange(query, upstream, interface, mark, deadline)?;
    if !is_truncated(&udp) {
        return Ok(udp);
    }
    tcp_exchange(query, upstream, interface, mark, deadline)
}

fn is_truncated(packet: &[u8]) -> bool {
    packet
        .get(2..4)
        .and_then(|flags| <[u8; 2]>::try_from(flags).ok())
        .is_some_and(|flags| u16::from_be_bytes(flags) & FLAG_TC != 0)
}

fn udp_exchange(
    query: &[u8],
    upstream: SocketAddr,
    interface: Option<&str>,
    mark: Option<u32>,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let socket = socket(
        Type::DGRAM,
        Protocol::UDP,
        upstream,
        interface,
        mark,
        deadline,
    )?;
    socket.connect(&SockAddr::from(upstream)).map_err(|error| {
        transport_error("connect DNS UDP upstream", upstream, &error)
    })?;
    let socket: UdpSocket = socket.into();
    socket.send(query).map_err(|error| {
        transport_error("send DNS UDP query", upstream, &error)
    })?;
    let mut buffer = vec![0_u8; MAX_DNS_MESSAGE_BYTES];
    let received = socket.recv(&mut buffer).map_err(|error| {
        transport_error("receive DNS UDP reply", upstream, &error)
    })?;
    buffer.truncate(received);
    if buffer.len() < 12 {
        return Err(protocol_error(format!(
            "DNS UDP upstream {upstream} returned a short reply"
        )));
    }
    Ok(buffer)
}

fn tcp_exchange(
    query: &[u8],
    upstream: SocketAddr,
    interface: Option<&str>,
    mark: Option<u32>,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let socket = socket(
        Type::STREAM,
        Protocol::TCP,
        upstream,
        interface,
        mark,
        deadline,
    )?;
    connect_with_deadline(&socket, upstream, deadline)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_error(upstream));
    }
    socket
        .set_nonblocking(false)
        .and_then(|()| socket.set_read_timeout(Some(remaining)))
        .and_then(|()| socket.set_write_timeout(Some(remaining)))
        .map_err(|error| {
            transport_error(
                "configure DNS TCP upstream socket",
                upstream,
                &error,
            )
        })?;
    let mut stream: TcpStream = socket.into();
    let length = u16::try_from(query.len()).map_err(|_| {
        Error::new(
            ErrorCode::InvalidRequest,
            "DNS query exceeds the 65535-byte TCP frame limit",
            Retryability::Never,
        )
    })?;
    write_all_until(
        &mut stream,
        &length.to_be_bytes(),
        upstream,
        deadline,
        "send DNS TCP length",
    )?;
    write_all_until(
        &mut stream,
        query,
        upstream,
        deadline,
        "send DNS TCP query",
    )?;
    let mut length = [0_u8; 2];
    read_exact_until(
        &mut stream,
        &mut length,
        upstream,
        deadline,
        "read DNS TCP length",
    )?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Err(protocol_error(format!(
            "DNS TCP upstream {upstream} returned an empty reply"
        )));
    }
    let mut response = vec![0_u8; length];
    read_exact_until(
        &mut stream,
        &mut response,
        upstream,
        deadline,
        "read DNS TCP reply",
    )?;
    parse_response(&response).map_err(|_| {
        protocol_error(format!(
            "DNS TCP upstream {upstream} returned a malformed reply"
        ))
    })?;
    Ok(response)
}

fn connect_with_deadline(
    socket: &Socket,
    upstream: SocketAddr,
    deadline: Instant,
) -> Result<(), Error> {
    socket.set_nonblocking(true).map_err(|error| {
        transport_error("set DNS TCP upstream nonblocking", upstream, &error)
    })?;
    let address = SockAddr::from(upstream);
    let mut connected = match socket.connect(&address) {
        Ok(()) => true,
        Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => false,
        Err(error) => {
            return Err(transport_error(
                "connect DNS TCP upstream",
                upstream,
                &error,
            ));
        }
    };
    while !connected {
        if Instant::now() >= deadline {
            return Err(timeout_error(upstream));
        }
        thread::sleep(Duration::from_millis(5));
        match socket.connect(&address) {
            Ok(()) => connected = true,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EALREADY | libc::EINPROGRESS)
                ) => {}
            Err(error) if error.raw_os_error() == Some(libc::EISCONN) => {
                connected = true;
            }
            Err(error) => {
                return Err(transport_error(
                    "connect DNS TCP upstream",
                    upstream,
                    &error,
                ));
            }
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut TcpStream,
    buffer: &[u8],
    upstream: SocketAddr,
    deadline: Instant,
    operation: &str,
) -> Result<(), Error> {
    let mut written = 0;
    while written < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error(upstream));
        }
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|error| transport_error(operation, upstream, &error))?;
        match stream.write(&buffer[written..]) {
            Ok(0) => {
                return Err(protocol_error(format!(
                    "DNS TCP upstream {upstream} closed while writing"
                )));
            }
            Ok(length) => written += length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(transport_error(operation, upstream, &error));
            }
        }
    }
    Ok(())
}

fn read_exact_until(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    upstream: SocketAddr,
    deadline: Instant,
    operation: &str,
) -> Result<(), Error> {
    let mut filled = 0;
    while filled < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error(upstream));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| transport_error(operation, upstream, &error))?;
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(protocol_error(format!(
                    "DNS TCP upstream {upstream} closed before the reply was \
                     complete"
                )));
            }
            Ok(length) => filled += length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(transport_error(operation, upstream, &error));
            }
        }
    }
    Ok(())
}

fn socket(
    kind: Type,
    protocol: Protocol,
    upstream: SocketAddr,
    interface: Option<&str>,
    mark: Option<u32>,
    deadline: Instant,
) -> Result<Socket, Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_error(upstream));
    }
    let socket =
        Socket::new(Domain::for_address(upstream), kind, Some(protocol))
            .map_err(|error| {
                transport_error("create DNS upstream socket", upstream, &error)
            })?;
    if let Some(interface) = interface {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|error| {
                transport_error(
                    "bind DNS upstream socket to interface",
                    upstream,
                    &error,
                )
            })?;
    }
    if let Some(mark) = mark {
        socket.set_mark(mark).map_err(|error| {
            transport_error("set DNS upstream socket mark", upstream, &error)
        })?;
    }
    socket
        .set_read_timeout(Some(remaining))
        .and_then(|()| socket.set_write_timeout(Some(remaining)))
        .map_err(|error| {
            transport_error("set DNS upstream socket timeout", upstream, &error)
        })?;
    Ok(socket)
}

fn transport_error(
    operation: impl Into<String>,
    upstream: SocketAddr,
    source: &std::io::Error,
) -> Error {
    let error =
        Error::from_io(format!("{} {upstream}", operation.into()), source);
    if matches!(
        source.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        return timeout_error(upstream);
    }
    error
}

fn timeout_error(upstream: SocketAddr) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("DNS upstream {upstream} timed out"),
        Retryability::AfterDelay,
    )
}

fn protocol_error(message: String) -> Error {
    Error::new(ErrorCode::Protocol, message, Retryability::AfterDelay)
}

#[cfg(test)]
#[path = "../unit_tests/dns/upstream.rs"]
mod tests;
