// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use rtnetlink::packet_route::link::{
    AfSpecInet6, AfSpecUnspec, Inet6IfaceFlags, LinkAttribute, LinkMessage,
};
use zyri::HIDE_SECRET_STR;

use super::{
    find_sysfs_link_in, is_wifi_phy, link_inet6_ra_flags,
    wireguard_observation_from_parsed,
};

#[test]
fn inet6_iface_flags_expose_ra_managed_and_otherconf() {
    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(
            Inet6IfaceFlags::RaManaged | Inet6IfaceFlags::Otherconf,
        )]),
    ]));

    assert_eq!(link_inet6_ra_flags(&message), (true, true));

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(Inet6IfaceFlags::Ready)]),
    ]));
    assert_eq!(link_inet6_ra_flags(&message), (false, false));
}

#[test]
fn wireguard_observation_reports_runtime_state_and_hides_keys() {
    let mut peer = nl_wireguard::WireguardPeerParsed::default();
    peer.endpoint = Some("198.51.100.20:51820".parse().expect("endpoint"));
    peer.public_key = Some("peer-public-key".to_owned());
    peer.preshared_key = Some("peer-preshared-key".to_owned());
    peer.persistent_keepalive = Some(25);
    peer.rx_bytes = Some(1024);
    peer.tx_bytes = Some(2048);
    peer.protocol_version = Some(1);
    peer.allowed_ips = Some(vec![
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
            flags: None,
        },
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
            flags: None,
        },
    ]);

    let mut parsed = nl_wireguard::WireguardParsed::default();
    parsed.public_key = Some("device-public-key".to_owned());
    parsed.private_key = Some("device-private-key".to_owned());
    parsed.listen_port = Some(51820);
    parsed.fwmark = Some(7);
    parsed.peers = Some(vec![peer]);

    let config =
        wireguard_observation_from_parsed(parsed).expect("WireGuard config");

    assert_eq!(config.public_key.as_deref(), Some("device-public-key"));
    assert_eq!(config.private_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(config.listen_port, Some(51820));
    assert_eq!(config.fwmark, Some(7));
    let peers = config.peers.expect("peers");
    assert_eq!(peers.len(), 1);
    let peer = &peers[0];
    assert_eq!(peer.public_key, "peer-public-key");
    assert_eq!(peer.preshared_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(
        peer.endpoint,
        Some("198.51.100.20:51820".parse().expect("endpoint"))
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(2048));
    assert_eq!(peer.protocol_version, Some(1));
    let allowed_ips = peer.allowed_ips.as_ref().expect("allowed IPs");
    assert_eq!(allowed_ips.len(), 2);
    assert_eq!(
        allowed_ips[0],
        zyri::WireguardIpAddress {
            ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
        }
    );
    assert_eq!(
        allowed_ips[1],
        zyri::WireguardIpAddress {
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
        }
    );
}

#[test]
fn sysfs_link_lookup_follows_the_ifindex_across_a_rename() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-observer-sysfs-{}-{nonce}",
        std::process::id()
    ));
    let old = root.join("wlp194s0");
    fs::create_dir_all(old.join("phy80211")).expect("create fake sysfs link");
    fs::write(old.join("ifindex"), "3\n").expect("write ifindex");

    let found = find_sysfs_link_in(&root, 3).expect("lookup by ifindex");
    assert_eq!(found.name, "wlp194s0");
    assert!(is_wifi_phy(Some(&found.path)));

    let renamed = root.join("wlan0");
    fs::rename(&old, &renamed).expect("rename fake sysfs link");
    let found = find_sysfs_link_in(&root, 3).expect("lookup after rename");
    assert_eq!(found.name, "wlan0");
    assert_eq!(
        found.path.file_name().and_then(|name| name.to_str()),
        Some("wlan0")
    );
    assert!(is_wifi_phy(Some(&found.path)));

    fs::remove_dir_all(&root).expect("remove fake sysfs root");
}
