// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{
    DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, canonical_dns_name,
};

use crate::dns::codec::Name;

/// One validated DNS group.
#[derive(Debug, Clone)]
pub(crate) struct Group {
    pub id: String,
    pub domains: Vec<Name>,
    pub upstreams: Vec<Upstream>,
}

/// One validated upstream nameserver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub address: std::net::IpAddr,
    pub port: u16,
    pub interface: Option<String>,
    pub mark: Option<u32>,
}

impl From<&DnsUpstreamDesired> for Upstream {
    fn from(value: &DnsUpstreamDesired) -> Self {
        Self {
            address: value.address,
            port: value.port,
            interface: value.interface.clone(),
            mark: value.mark,
        }
    }
}

/// Longest-suffix group selection table.
#[derive(Debug, Clone)]
pub(crate) struct GroupTable {
    groups: Vec<Group>,
    by_domain: BTreeMap<String, usize>,
    default: usize,
}

impl GroupTable {
    /// Builds a selection table from validated desired state.
    pub(crate) fn new(desired: &DnsCacheDesired) -> Self {
        let mut groups = Vec::with_capacity(desired.groups.len());
        let mut by_domain = BTreeMap::new();
        let mut default = 0;
        for (index, configured) in desired.groups.iter().enumerate() {
            if configured.id == desired.default_group {
                default = index;
            }
            let mut domains = Vec::new();
            for domain in &configured.domains {
                let canonical = canonical_dns_name(domain)
                    .expect("validated DNS group domain");
                by_domain.insert(canonical.clone(), index);
                domains.push(Name::from_canonical(&canonical));
            }
            groups.push(Group::from_config(configured, domains));
        }
        Self {
            groups,
            by_domain,
            default,
        }
    }

    pub(crate) fn groups(&self) -> &[Group] {
        &self.groups
    }

    /// Returns the most specific group index matching the query name.
    pub(crate) fn select_index(&self, name: &Name) -> usize {
        let mut best: Option<(usize, usize)> = None;
        for domain in name.suffixes() {
            if let Some(index) = self.by_domain.get(&domain) {
                let labels =
                    domain.split('.').filter(|label| !label.is_empty()).count();
                if best.is_none_or(|(_, best_labels)| labels > best_labels) {
                    best = Some((*index, labels));
                }
            }
        }
        best.map_or(self.default, |(index, _)| index)
    }

    /// Returns the most specific group matching the query name.
    #[cfg(test)]
    pub(crate) fn select(&self, name: &Name) -> &Group {
        &self.groups[self.select_index(name)]
    }
}

impl Group {
    fn from_config(configured: &DnsGroupDesired, domains: Vec<Name>) -> Self {
        Self {
            id: configured.id.clone(),
            domains,
            upstreams: configured
                .upstreams
                .iter()
                .map(Upstream::from)
                .collect(),
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/dns/group.rs"]
mod tests;
