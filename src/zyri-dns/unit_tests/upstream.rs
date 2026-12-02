// SPDX-License-Identifier: Apache-2.0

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
    reply[2..4].copy_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
    reply
}

#[test]
fn udp_reply_is_returned() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP");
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
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP");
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
