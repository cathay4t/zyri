// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use zyri_model::{DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired};

use super::GroupTable;
use crate::codec::Name;

fn group(id: &str, domains: &[&str]) -> DnsGroupDesired {
    DnsGroupDesired {
        id: id.to_owned(),
        domains: domains.iter().map(|value| (*value).to_owned()).collect(),
        upstreams: vec![DnsUpstreamDesired {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            port: 53,
            interface: None,
            mark: None,
        }],
    }
}

fn table() -> GroupTable {
    GroupTable::new(&DnsCacheDesired {
        default_group: "default".to_owned(),
        groups: vec![
            group("default", &[]),
            group("example", &["example.test"]),
            group("corp", &["corp.example.test"]),
            group("other", &["other.test"]),
        ],
        ..DnsCacheDesired::default()
    })
}

fn name(value: &str) -> Name {
    Name::from_canonical(value)
}

#[test]
fn longest_suffix_wins() {
    let table = table();
    assert_eq!(table.select(&name("host.example.test")).id, "example");
    assert_eq!(table.select(&name("host.corp.example.test")).id, "corp");
    assert_eq!(table.select(&name("host.other.test")).id, "other");
}

#[test]
fn unmatched_and_root_names_use_default() {
    let table = table();
    assert_eq!(table.select(&name("unmatched.test")).id, "default");
    assert_eq!(table.select(&Name::default()).id, "default");
    assert_eq!(table.select(&name("test")).id, "default");
}

#[test]
fn suffix_matching_is_label_aligned() {
    let table = table();
    assert_eq!(table.select(&name("notexample.test")).id, "default");
    assert_eq!(table.select(&name("example.test.evil")).id, "default");
}

#[test]
fn config_values_are_normalized() {
    let table = GroupTable::new(&DnsCacheDesired {
        default_group: "default".to_owned(),
        groups: vec![
            group("default", &[]),
            group("corp", &["Corp.Example.Test."]),
        ],
        ..DnsCacheDesired::default()
    });
    assert_eq!(table.select(&name("host.corp.example.test")).id, "corp");
}
