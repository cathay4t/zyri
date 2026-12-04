// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use zyri::LinkIncarnation;

pub(crate) struct ResolvedLink {
    pub incarnation: LinkIncarnation,
}

struct TrackedLink {
    identity: String,
    incarnation: LinkIncarnation,
}

pub(crate) struct IncarnationTracker {
    next: u64,
    links: HashMap<u32, TrackedLink>,
}

impl IncarnationTracker {
    pub(crate) fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |duration| duration.as_nanos() as u64)
            ^ u64::from(process::id());
        Self {
            next: seed.max(1),
            links: HashMap::new(),
        }
    }

    pub(crate) fn resolve(
        &mut self,
        ifindex: u32,
        identity: &str,
    ) -> ResolvedLink {
        if let Some(current) = self.links.get(&ifindex)
            && current.identity == identity
        {
            return ResolvedLink {
                incarnation: current.incarnation,
            };
        }

        let incarnation = LinkIncarnation::new(self.next);
        self.next = self.next.wrapping_add(1).max(1);
        self.links.insert(
            ifindex,
            TrackedLink {
                identity: identity.to_owned(),
                incarnation,
            },
        );
        ResolvedLink { incarnation }
    }

    pub(crate) fn retire(&mut self, ifindex: u32) {
        self.links.remove(&ifindex);
    }

    pub(crate) fn finish_load(&mut self, present: &[u32]) {
        self.links.retain(|ifindex, _| present.contains(ifindex));
    }
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_incarnation.rs"]
mod tests;
