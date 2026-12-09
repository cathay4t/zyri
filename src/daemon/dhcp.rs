// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use zyri::{
    DhcpLease4, Error, Interface, LinkId,
    engine::{
        Dhcp4GenerationTracker, Dhcp4SessionIdentity, Dhcp4SessionSelection,
    },
};
use zyri_ipc::{Dhcp4SessionState, Dhcp4SessionStatus, Dhcp4Status, JobId};

/// Work requested from one detached DHCPv4 job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dhcp4JobKind {
    Restore,
    Acquire,
    Renew,
    Rebind,
    /// Reapply the current lease's address, routes, and MTU after the kernel
    /// lost them, without contacting the DHCP server.
    Replan,
    Expire,
    Release,
    Cleanup,
}

/// Immutable session identity and lease context passed to a worker job.
#[derive(Debug, Clone)]
pub(crate) struct Dhcp4JobRequest {
    pub identity: Dhcp4SessionIdentity,
    pub generation: u64,
    pub kind: Dhcp4JobKind,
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
    pub attempts: u32,
    pub next_retry_at_unix_ms: Option<u64>,
    pub error: Option<Error>,
    pub restore_attempted: bool,
}

impl ManagedDhcp4Session {
    fn new(identity: Dhcp4SessionIdentity, generation: u64) -> Self {
        Self {
            identity,
            generation,
            state: Dhcp4SessionState::Discovering,
            lease: None,
            obsolete_lease: None,
            attempts: 0,
            next_retry_at_unix_ms: None,
            error: None,
            restore_attempted: false,
        }
    }
}

/// An enqueued DHCP job. The token closes the race between enqueueing and
/// learning the manager-assigned job ID.
#[derive(Debug, Clone)]
pub(crate) struct ActiveDhcp4Job {
    pub profile: String,
    pub job_id: Option<JobId>,
}

/// A DHCPv4 session fenced because its link lost carrier.
#[derive(Debug, Clone)]
pub(crate) struct Dhcp4LinkFence {
    pub identity: Dhcp4SessionIdentity,
    pub generation: u64,
    pub lease: Option<DhcpLease4>,
    pub active_job: bool,
    pub active_job_id: Option<JobId>,
}

/// In-memory DHCPv4 state plus durable lease cache.
#[derive(Debug, Default)]
pub(crate) struct Dhcp4Runtime {
    pub loaded: bool,
    pub load_error: Option<Error>,
    pub shutting_down: bool,
    pub tracker: Dhcp4GenerationTracker,
    pub sessions: BTreeMap<String, ManagedDhcp4Session>,
    pub active: BTreeMap<u64, ActiveDhcp4Job>,
    pub persisted: BTreeMap<String, DhcpLease4>,
    next_token: u64,
}

impl Dhcp4Runtime {
    pub(crate) fn active_for_profile(
        &self,
        profile: &str,
    ) -> Option<&ActiveDhcp4Job> {
        self.active.values().find(|job| job.profile == profile)
    }

    pub(crate) fn begin_job(&mut self, profile: &str) -> u64 {
        self.next_token = self.next_token.wrapping_add(1).max(1);
        let token = self.next_token;
        self.active.insert(
            token,
            ActiveDhcp4Job {
                profile: profile.to_owned(),
                job_id: None,
            },
        );
        token
    }

    pub(crate) fn attach_job_id(&mut self, token: u64, job_id: JobId) {
        if let Some(job) = self.active.get_mut(&token) {
            job.job_id = Some(job_id);
        }
    }

    pub(crate) fn finish_job(&mut self, token: u64) -> Option<ActiveDhcp4Job> {
        self.active.remove(&token)
    }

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

    pub(crate) fn retire_profile(&mut self, profile: &str) {
        self.tracker.remove(profile);
        self.sessions.remove(profile);
        self.persisted.remove(profile);
    }

    pub(crate) fn invalidate_profile(&mut self, profile: &str) -> Option<u64> {
        let generation = self.tracker.invalidate(profile)?;
        if let Some(session) = self.sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp4SessionState::Releasing;
        }
        Some(generation)
    }

    /// Invalidates every session whose link is in `links` and returns the
    /// sessions which must have their old lease withdrawn.
    ///
    /// The generation bump fences a job that is still running, so its
    /// lease result cannot be committed after the link went away.
    pub(crate) fn fence_link(
        &mut self,
        links: &BTreeSet<LinkId>,
    ) -> Vec<Dhcp4LinkFence> {
        let fenced = self
            .sessions
            .iter()
            .filter(|(_, session)| links.contains(&session.identity.link))
            .map(|(profile, _)| profile.clone())
            .collect::<Vec<_>>();
        let mut fences = Vec::new();
        for profile in fenced {
            let active = self.active_for_profile(&profile).cloned();
            if let Some(session) = self.sessions.get(&profile)
                && session.state != Dhcp4SessionState::Releasing
            {
                self.invalidate_profile(&profile);
            }
            let Some(session) = self.sessions.get(&profile) else {
                continue;
            };
            fences.push(Dhcp4LinkFence {
                identity: session.identity.clone(),
                generation: session.generation,
                lease: session
                    .lease
                    .clone()
                    .or_else(|| session.obsolete_lease.clone()),
                active_job: active.is_some(),
                active_job_id: active.and_then(|job| job.job_id),
            });
        }
        fences
    }

    pub(crate) fn status(&self) -> Dhcp4Status {
        let sessions = self
            .sessions
            .values()
            .map(|session| {
                let active = self
                    .active
                    .values()
                    .find(|job| job.profile == session.identity.profile);
                Dhcp4SessionStatus {
                    profile: session.identity.profile.clone(),
                    link: session.identity.link,
                    network_key: session.identity.network_key.clone(),
                    profile_generation: session.identity.profile_generation,
                    generation: session.generation,
                    state: session.state,
                    lease: session.lease.clone(),
                    job_id: active.and_then(|job| job.job_id),
                    attempts: session.attempts,
                    next_retry_at_unix_ms: session.next_retry_at_unix_ms,
                    error: session.error.clone(),
                }
            })
            .collect();
        Dhcp4Status { sessions }
    }
}

/// Bounded retry delay for failed DHCP discovery or renewal.
#[must_use]
pub(crate) fn retry_delay_ms(attempts: u32) -> u64 {
    let exponent = attempts.min(6);
    1_000_u64.saturating_mul(1_u64 << exponent).min(60_000)
}

#[cfg(test)]
#[path = "unit_tests/dhcp.rs"]
mod tests;
