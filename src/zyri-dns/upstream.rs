// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use zyri_model::{Error, ErrorCode, Retryability};

use crate::codec::{FLAG_TC, parse_response};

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
mod tests {
    use std::{
        io::{Read, Write},
        net::{Ipv4Addr, TcpListener, UdpSocket},
        thread,
        time::{Duration, Instant},
    };

    use super::exchange;
    use crate::codec::{
        FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, error_response, parse_query,
    };

    fn query(name: &str, id: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&FLAG_RD.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        for label in name.split('.') {
            packet.push(u8::try_from(label.len()).expect("label"));
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet
    }

    fn reply(query: &[u8], truncated: bool) -> Vec<u8> {
        let parsed = parse_query(query).expect("query");
        if truncated {
            let mut reply = query[..parsed.question_end].to_vec();
            let flags = FLAG_QR | FLAG_RD | FLAG_RA | FLAG_TC;
            reply[2..4].copy_from_slice(&flags.to_be_bytes());
            return reply;
        }
        let mut reply = error_response(&parsed, 0);
        reply[2..4]
            .copy_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
        reply
    }

    #[test]
    fn udp_reply_is_returned() {
        let server =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP");
        let address = server.local_addr().expect("local address");
        let handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            let (length, peer) = server.recv_from(&mut buffer).expect("recv");
            buffer.truncate(length);
            let reply = reply(&buffer, false);
            server.send_to(&reply, peer).expect("send");
        });
        let query = query("example.test", 7);
        let response = exchange(
            &query,
            address.ip(),
            address.port(),
            None,
            None,
            Instant::now() + Duration::from_secs(2),
        )
        .expect("exchange");
        assert!(!super::is_truncated(&response));
        handle.join().expect("server");
    }

    #[test]
    fn truncated_udp_reply_retries_over_tcp() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP");
        let tcp =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP");
        let udp_address = udp.local_addr().expect("UDP address");
        let tcp_address = tcp.local_addr().expect("TCP address");
        assert_eq!(udp_address.ip(), tcp_address.ip());
        // The exchange connects the same port for both transports, so bind
        // the TCP listener to the UDP port after reserving it.
        drop(tcp);
        let tcp = TcpListener::bind(udp_address).expect("bind TCP on UDP port");
        // The UDP socket already owns the port for UDP; TCP may bind it too.
        let udp_handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            let (length, peer) = udp.recv_from(&mut buffer).expect("recv");
            buffer.truncate(length);
            let reply = reply(&buffer, true);
            udp.send_to(&reply, peer).expect("send");
        });
        let tcp_handle = thread::spawn(move || {
            let (mut stream, _) = tcp.accept().expect("accept");
            let mut length = [0_u8; 2];
            stream.read_exact(&mut length).expect("read length");
            let mut query = vec![0_u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut query).expect("read query");
            let reply = reply(&query, false);
            stream
                .write_all(
                    &u16::try_from(reply.len())
                        .expect("reply length")
                        .to_be_bytes(),
                )
                .expect("write length");
            stream.write_all(&reply).expect("write reply");
        });
        let query = query("example.test", 8);
        let response = exchange(
            &query,
            udp_address.ip(),
            udp_address.port(),
            None,
            None,
            Instant::now() + Duration::from_secs(2),
        )
        .expect("exchange");
        assert!(!super::is_truncated(&response));
        udp_handle.join().expect("UDP server");
        tcp_handle.join().expect("TCP server");
    }

    #[test]
    fn silent_upstream_times_out() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = server.local_addr().expect("address");
        let error = exchange(
            &query("example.test", 9),
            address.ip(),
            address.port(),
            None,
            None,
            Instant::now() + Duration::from_millis(100),
        )
        .expect_err("timeout");
        assert_eq!(error.code(), zyri_model::ErrorCode::Timeout);
    }
}
