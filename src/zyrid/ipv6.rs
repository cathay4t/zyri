// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri_engine::{
    Dhcp6GenerationTracker, Ipv6KernelState, Ipv6SessionIdentity,
    Ipv6SessionSelection, RaGenerationTracker,
};
use zyri_model::{DhcpLease6, Error, ObservedLink, RouterAdvertisementFacts};
use zyri_proto::{
    Dhcp6SessionState, Dhcp6SessionStatus, Ipv6Status, JobId, RaSessionState,
    RaSessionStatus,
};

/// Work requested from one detached IPv6 job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ipv6JobKind {
    RaSolicit,
    RaApply,
    RaCleanup,
    Dhcp6Restore,
    Dhcp6Acquire,
    Dhcp6Renew,
    Dhcp6Rebind,
    Dhcp6Expire,
    Dhcp6Replan,
    Dhcp6Release,
    Dhcp6Cleanup,
}

impl Ipv6JobKind {
    pub(crate) const fn is_ra(self) -> bool {
        matches!(self, Self::RaSolicit | Self::RaApply | Self::RaCleanup)
    }
}

/// Immutable session identity and context passed to an IPv6 worker job.
#[derive(Debug, Clone)]
pub(crate) struct Ipv6JobRequest {
    pub token: u64,
    pub identity: Ipv6SessionIdentity,
    pub generation: u64,
    pub kind: Ipv6JobKind,
    pub link: ObservedLink,
    pub facts: Option<RouterAdvertisementFacts>,
    pub previous_kernel: Option<Ipv6KernelState>,
    pub previous_lease: Option<DhcpLease6>,
    pub cleanup_lease: Option<DhcpLease6>,
    pub restore_lease: Option<DhcpLease6>,
}

/// Current non-secret state for one router-discovery session.
#[derive(Debug, Clone)]
pub(crate) struct ManagedRaSession {
    pub identity: Ipv6SessionIdentity,
    pub generation: u64,
    pub state: RaSessionState,
    pub facts: Option<RouterAdvertisementFacts>,
    pub kernel: Option<Ipv6KernelState>,
    pub obsolete_kernel: Option<Ipv6KernelState>,
    pub dad_retry: u32,
    pub attempts: u32,
    pub next_solicit_at_unix_ms: Option<u64>,
    pub error: Option<Error>,
}

impl ManagedRaSession {
    fn new(identity: Ipv6SessionIdentity, generation: u64) -> Self {
        Self {
            identity,
            generation,
            state: RaSessionState::Soliciting,
            facts: None,
            kernel: None,
            obsolete_kernel: None,
            dad_retry: 0,
            attempts: 0,
            next_solicit_at_unix_ms: None,
            error: None,
        }
    }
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
    pub dad_retry: u32,
    pub attempts: u32,
    pub next_retry_at_unix_ms: Option<u64>,
    pub error: Option<Error>,
    pub restore_attempted: bool,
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
            dad_retry: 0,
            attempts: 0,
            next_retry_at_unix_ms: None,
            error: None,
            restore_attempted: false,
        }
    }
}

/// An enqueued IPv6 job.
#[derive(Debug, Clone)]
pub(crate) struct ActiveIpv6Job {
    pub profile: String,
    pub job_id: Option<JobId>,
}

/// In-memory IPv6 state plus durable DHCPv6 lease cache.
#[derive(Debug, Default)]
pub(crate) struct Ipv6Runtime {
    pub loaded: bool,
    pub load_error: Option<Error>,
    pub shutting_down: bool,
    pub ra_tracker: RaGenerationTracker,
    pub ra_sessions: BTreeMap<String, ManagedRaSession>,
    pub dhcp6_tracker: Dhcp6GenerationTracker,
    pub dhcp6_sessions: BTreeMap<String, ManagedDhcp6Session>,
    pub active: BTreeMap<u64, ActiveIpv6Job>,
    pub persisted: BTreeMap<String, DhcpLease6>,
    next_token: u64,
}

impl Ipv6Runtime {
    pub(crate) fn active_for_profile(
        &self,
        profile: &str,
    ) -> Option<&ActiveIpv6Job> {
        self.active.values().find(|job| job.profile == profile)
    }

    pub(crate) fn begin_job(&mut self, profile: &str) -> u64 {
        self.next_token = self.next_token.wrapping_add(1).max(1);
        let token = self.next_token;
        self.active.insert(
            token,
            ActiveIpv6Job {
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

    pub(crate) fn finish_job(&mut self, token: u64) -> Option<ActiveIpv6Job> {
        self.active.remove(&token)
    }

    pub(crate) fn select_ra(
        &mut self,
        identity: Ipv6SessionIdentity,
    ) -> Ipv6SessionSelection {
        let selection = self.ra_tracker.select(identity.clone());
        let replace =
            self.ra_sessions
                .get(&identity.profile)
                .is_none_or(|session| {
                    session.generation != selection.generation
                        || session.identity != identity
                });
        if replace {
            let previous = self
                .ra_sessions
                .get(&identity.profile)
                .and_then(|session| session.kernel.clone());
            let mut session =
                ManagedRaSession::new(identity.clone(), selection.generation);
            session.obsolete_kernel = if selection.release_previous {
                None
            } else {
                previous.clone()
            };
            session.kernel = if selection.release_previous {
                previous
            } else {
                None
            };
            self.ra_sessions.insert(identity.profile.clone(), session);
        }
        selection
    }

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
                session.state = Dhcp6SessionState::Soliciting;
            }
            self.dhcp6_sessions
                .insert(identity.profile.clone(), session);
        }
        selection
    }

    pub(crate) fn retire_ra_profile(&mut self, profile: &str) {
        self.ra_tracker.remove(profile);
        self.ra_sessions.remove(profile);
    }

    pub(crate) fn retire_dhcp6_profile(&mut self, profile: &str) {
        self.dhcp6_tracker.remove(profile);
        self.dhcp6_sessions.remove(profile);
        self.persisted.remove(profile);
    }

    pub(crate) fn invalidate_dhcp6(&mut self, profile: &str) -> Option<u64> {
        let generation = self.dhcp6_tracker.invalidate(profile)?;
        if let Some(session) = self.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Releasing;
        }
        Some(generation)
    }

    pub(crate) fn status(&self) -> Ipv6Status {
        let ra_sessions = self
            .ra_sessions
            .values()
            .map(|session| {
                let active = self
                    .active
                    .values()
                    .find(|job| job.profile == session.identity.profile);
                RaSessionStatus {
                    profile: session.identity.profile.clone(),
                    link: session.identity.link,
                    network_key: session.identity.network_key.clone(),
                    profile_generation: session.identity.profile_generation,
                    generation: session.generation,
                    state: session.state,
                    facts: session.facts.clone(),
                    job_id: active.and_then(|job| job.job_id),
                    attempts: session.attempts,
                    next_solicit_at_unix_ms: session.next_solicit_at_unix_ms,
                    dad_retry: session.dad_retry,
                    error: session.error.clone(),
                }
            })
            .collect();
        let dhcp6_sessions = self
            .dhcp6_sessions
            .values()
            .map(|session| {
                let active = self
                    .active
                    .values()
                    .find(|job| job.profile == session.identity.profile);
                Dhcp6SessionStatus {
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
                    dad_retry: session.dad_retry,
                    error: session.error.clone(),
                }
            })
            .collect();
        Ipv6Status {
            ra_sessions,
            dhcp6_sessions,
        }
    }

    /// Returns all active DHCPv6 leases for resolver aggregation.
    pub(crate) fn dhcp6_leases(&self) -> Vec<DhcpLease6> {
        self.dhcp6_sessions
            .values()
            .filter_map(|session| session.lease.clone())
            .collect()
    }

    /// Returns all accumulated router advertisements for resolver
    /// aggregation.
    pub(crate) fn ra_facts(&self) -> Vec<RouterAdvertisementFacts> {
        self.ra_sessions
            .values()
            .filter_map(|session| session.facts.clone())
            .collect()
    }
}

/// Bounded retry delay for failed IPv6 work.
#[must_use]
pub(crate) fn ipv6_retry_delay_ms(attempts: u32) -> u64 {
    let exponent = attempts.min(6);
    1_000_u64.saturating_mul(1_u64 << exponent).min(60_000)
}

#[cfg(test)]
mod tests {
    use zyri_engine::Ipv6SessionIdentity;
    use zyri_model::{LinkId, LinkIncarnation, NetworkNamespaceId};
    use zyri_proto::{Dhcp6SessionState, RaSessionState};

    use super::Ipv6Runtime;

    fn identity(key: &str) -> Ipv6SessionIdentity {
        Ipv6SessionIdentity {
            profile: "lan".to_owned(),
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(9),
            ),
            network_key: key.to_owned(),
            profile_generation: 11,
        }
    }

    #[test]
    fn network_key_change_starts_new_generations() {
        let mut runtime = Ipv6Runtime::default();
        let first_ra = runtime.select_ra(identity("a"));
        let second_ra = runtime.select_ra(identity("b"));
        assert!(second_ra.changed);
        assert_ne!(first_ra.generation, second_ra.generation);
        assert_eq!(
            runtime.ra_sessions["lan"].state,
            RaSessionState::Soliciting
        );

        let first = runtime.select_dhcp6(identity("a"));
        let second = runtime.select_dhcp6(identity("b"));
        assert!(second.changed);
        assert_ne!(first.generation, second.generation);
        assert_eq!(
            runtime.dhcp6_sessions["lan"].state,
            Dhcp6SessionState::Soliciting
        );
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(super::ipv6_retry_delay_ms(0), 1_000);
        assert_eq!(super::ipv6_retry_delay_ms(1), 2_000);
        assert_eq!(super::ipv6_retry_delay_ms(10), 60_000);
    }
}
