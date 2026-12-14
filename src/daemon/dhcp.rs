// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{DhcpLease4, Error, Interface};
use zyri_ipc::Dhcp4SessionState;

use crate::dhcp_session::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, Dhcp4SessionSelection,
};

/// Work requested from the DHCPv4 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Dhcp4LeaseAction {
    Restore,
    Acquire,
    Renew,
    Rebind,
    Replan,
    Expire,
    Release,
    Cleanup,
}

/// Lease application request used by the commander.
#[derive(Debug, Clone)]
pub(crate) struct Dhcp4LeaseRequest {
    pub identity: Dhcp4SessionIdentity,
    pub generation: u64,
    pub kind: Dhcp4LeaseAction,
    pub link: Interface,
    pub previous: Option<DhcpLease4>,
    pub cleanup: Option<DhcpLease4>,
    pub restore: Option<DhcpLease4>,
}

/// Current non-secret state for one configured DHCPv4 profile.
#[derive(Debug, Clone)]
pub(crate) struct ManagedDhcp4Session {
    pub identity: Dhcp4SessionIdentity,
    pub generation: u64,
    pub state: Dhcp4SessionState,
    pub lease: Option<DhcpLease4>,
    pub obsolete_lease: Option<DhcpLease4>,
    pub error: Option<Error>,
}

impl ManagedDhcp4Session {
    fn new(identity: Dhcp4SessionIdentity, generation: u64) -> Self {
        Self {
            identity,
            generation,
            state: Dhcp4SessionState::Discovering,
            lease: None,
            obsolete_lease: None,
            error: None,
        }
    }
}

/// In-memory DHCPv4 status plus durable lease recovery hints.
#[derive(Debug, Default)]
pub(crate) struct Dhcp4Runtime {
    pub loaded: bool,
    pub load_error: Option<Error>,
    pub tracker: Dhcp4GenerationTracker,
    pub sessions: BTreeMap<String, ManagedDhcp4Session>,
    pub persisted: BTreeMap<String, DhcpLease4>,
}

impl Dhcp4Runtime {
    pub(crate) fn select(
        &mut self,
        identity: Dhcp4SessionIdentity,
    ) -> Dhcp4SessionSelection {
        let selection = self.tracker.select(identity.clone());
        let current = self.sessions.get(&identity.profile);
        let should_replace = current.is_none_or(|session| {
            session.generation != selection.generation
                || session.identity != identity
        });
        if should_replace {
            let previous_lease =
                current.and_then(|session| session.lease.clone());
            let mut session = ManagedDhcp4Session::new(
                identity.clone(),
                selection.generation,
            );
            session.obsolete_lease = if selection.release_previous {
                None
            } else {
                previous_lease.clone()
            };
            session.lease = if selection.release_previous {
                previous_lease
            } else {
                None
            };
            session.state = if session.lease.is_some() {
                Dhcp4SessionState::Renewing
            } else {
                Dhcp4SessionState::Discovering
            };
            self.sessions.insert(identity.profile.clone(), session);
        }
        selection
    }
}

#[cfg(test)]
#[path = "unit_tests/dhcp.rs"]
mod tests;
