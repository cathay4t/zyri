// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{DhcpLease6, Error};
use zyri_ipc::Dhcp6SessionState;

use crate::ipv6_plan::{
    Dhcp6GenerationTracker, Ipv6KernelState, Ipv6SessionIdentity,
    Ipv6SessionSelection,
};

/// Work requested from the DHCPv6 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, clippy::enum_variant_names)]
pub(crate) enum Dhcp6LeaseAction {
    Dhcp6Restore,
    Dhcp6Acquire,
    Dhcp6Renew,
    Dhcp6Rebind,
    Dhcp6Expire,
    Dhcp6Replan,
    Dhcp6Release,
    Dhcp6Cleanup,
}

/// Lease application request used by the commander.
#[derive(Debug, Clone)]
pub(crate) struct Dhcp6LeaseRequest {
    pub identity: Ipv6SessionIdentity,
    pub generation: u64,
    pub kind: Dhcp6LeaseAction,
    pub previous_kernel: Option<Ipv6KernelState>,
    pub cleanup_lease: Option<DhcpLease6>,
    pub restore_lease: Option<DhcpLease6>,
}

/// Current non-secret state for one DHCPv6 session.
#[derive(Debug, Clone)]
pub(crate) struct ManagedDhcp6Session {
    pub identity: Ipv6SessionIdentity,
    pub generation: u64,
    pub state: Dhcp6SessionState,
    pub lease: Option<DhcpLease6>,
    pub kernel: Option<Ipv6KernelState>,
    pub obsolete_lease: Option<DhcpLease6>,
    pub obsolete_kernel: Option<Ipv6KernelState>,
    pub error: Option<Error>,
}

impl ManagedDhcp6Session {
    fn new(identity: Ipv6SessionIdentity, generation: u64) -> Self {
        Self {
            identity,
            generation,
            state: Dhcp6SessionState::Soliciting,
            lease: None,
            kernel: None,
            obsolete_lease: None,
            obsolete_kernel: None,
            error: None,
        }
    }
}

/// In-memory DHCPv6 status plus durable lease recovery hints.
#[derive(Debug, Default)]
pub(crate) struct Ipv6Runtime {
    pub loaded: bool,
    pub load_error: Option<Error>,
    pub dhcp6_tracker: Dhcp6GenerationTracker,
    pub dhcp6_sessions: BTreeMap<String, ManagedDhcp6Session>,
    pub persisted: BTreeMap<String, DhcpLease6>,
}

impl Ipv6Runtime {
    pub(crate) fn select_dhcp6(
        &mut self,
        identity: Ipv6SessionIdentity,
    ) -> Ipv6SessionSelection {
        let selection = self.dhcp6_tracker.select(identity.clone());
        let replace =
            self.dhcp6_sessions
                .get(&identity.profile)
                .is_none_or(|session| {
                    session.generation != selection.generation
                        || session.identity != identity
                });
        if replace {
            let current = self.dhcp6_sessions.get(&identity.profile);
            let previous_lease =
                current.and_then(|session| session.lease.clone());
            let previous_kernel =
                current.and_then(|session| session.kernel.clone());
            let mut session = ManagedDhcp6Session::new(
                identity.clone(),
                selection.generation,
            );
            if selection.release_previous {
                session.lease = previous_lease;
                session.kernel = previous_kernel;
                session.state = if session.lease.is_some() {
                    Dhcp6SessionState::Renewing
                } else {
                    Dhcp6SessionState::Soliciting
                };
            } else {
                session.obsolete_lease = previous_lease;
                session.obsolete_kernel = previous_kernel;
            }
            self.dhcp6_sessions
                .insert(identity.profile.clone(), session);
        }
        selection
    }

    pub(crate) fn dhcp6_leases(&self) -> Vec<DhcpLease6> {
        self.dhcp6_sessions
            .values()
            .filter_map(|session| session.lease.clone())
            .collect()
    }
}
