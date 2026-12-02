// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri_engine::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, Dhcp4SessionSelection,
};
use zyri_model::{DhcpLease4, Error, ObservedLink};
use zyri_proto::{Dhcp4SessionState, Dhcp4SessionStatus, Dhcp4Status, JobId};

/// Work requested from one detached DHCPv4 job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dhcp4JobKind {
    Restore,
    Acquire,
    Renew,
    Rebind,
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
    pub link: ObservedLink,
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
mod tests {
    use zyri_engine::Dhcp4SessionIdentity;
    use zyri_model::{LinkId, LinkIncarnation, NetworkNamespaceId};
    use zyri_proto::{Dhcp4SessionState, JobId};

    use super::{Dhcp4Runtime, retry_delay_ms};

    fn identity(network_key: &str) -> Dhcp4SessionIdentity {
        Dhcp4SessionIdentity {
            profile: "lan".to_owned(),
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(9),
            ),
            network_key: network_key.to_owned(),
            profile_generation: 11,
        }
    }

    #[test]
    fn a_network_key_change_starts_a_new_generation_and_hides_the_old_lease() {
        let mut runtime = Dhcp4Runtime::default();
        let first = runtime.select(identity("wifi:ssid:a"));
        runtime.sessions.get_mut("lan").expect("session").lease =
            Some(dhcp_lease("wifi:ssid:a"));
        let second = runtime.select(identity("wifi:ssid:b"));
        let session = runtime.sessions.get("lan").expect("new session");
        assert!(second.changed);
        assert_ne!(first.generation, second.generation);
        assert!(session.lease.is_none());
        assert!(session.obsolete_lease.is_some());
        assert_eq!(session.state, Dhcp4SessionState::Discovering);
    }

    #[test]
    fn status_tracks_job_id_for_the_current_profile() {
        let mut runtime = Dhcp4Runtime::default();
        let generation = runtime.select(identity("wired")).generation;
        let token = runtime.begin_job("lan");
        runtime.attach_job_id(token, JobId::new(42));
        let status = runtime.status();
        assert_eq!(status.sessions.len(), 1);
        assert_eq!(status.sessions[0].generation, generation);
        assert_eq!(status.sessions[0].job_id, Some(JobId::new(42)));
        assert_eq!(status.sessions[0].state, Dhcp4SessionState::Discovering);
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(retry_delay_ms(0), 1_000);
        assert_eq!(retry_delay_ms(1), 2_000);
        assert_eq!(retry_delay_ms(10), 60_000);
    }

    #[test]
    fn beginning_and_finishing_a_job_is_race_safe_with_late_id_attachment() {
        let mut runtime = Dhcp4Runtime::default();
        let token = runtime.begin_job("lan");
        assert!(runtime.finish_job(token).is_some());
        runtime.attach_job_id(token, JobId::new(7));
        assert!(runtime.active.is_empty());
    }

    fn dhcp_lease(network_key: &str) -> zyri_model::DhcpLease4 {
        use std::net::{IpAddr, Ipv4Addr};

        use zyri_model::{Dhcp4Route, IpPrefix};

        zyri_model::DhcpLease4 {
            profile: "lan".to_owned(),
            link: identity(network_key).link,
            network_key: network_key.to_owned(),
            profile_generation: 11,
            address: IpPrefix::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                24,
            )
            .expect("address"),
            server: Ipv4Addr::new(192, 0, 2, 1),
            routes: vec![Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            dns_servers: Vec::new(),
            search_domains: Vec::new(),
            mtu: None,
            original_mtu: None,
            route_metric: 100,
            lease_duration_seconds: 3600,
            renewed_at_unix_ms: 1_000,
            renew_at_unix_ms: 1_800_000,
            rebind_at_unix_ms: 3_000_000,
            expires_at_unix_ms: 3_600_000,
        }
    }
}
