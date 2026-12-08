// SPDX-License-Identifier: Apache-2.0

//! Central finite activation-monitor schedule.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use zyri::{
    Interface, LinkId, NetworkState,
    engine::{ProfileBootState, classify_profile},
};
use zyri_ipc::ActivationMonitorStatus;

const QUERY_DELAYS_SECONDS: [u64; 7] = [1, 2, 4, 8, 16, 32, 64];
const MAX_ACTIVATION_MONITORS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ActivationMonitorKey {
    pub profile: String,
    pub revision: u64,
    pub link: LinkId,
}

#[derive(Debug, Clone)]
struct ActivationMonitor {
    key: ActivationMonitorKey,
    next_query: Instant,
    query_attempt: u32,
}

#[derive(Debug, Default)]
pub(crate) struct ActivationMonitorRegistry {
    monitors: BTreeMap<ActivationMonitorKey, ActivationMonitor>,
}

impl ActivationMonitorRegistry {
    /// Reconciles the finite activation-monitor set with the desired profiles.
    pub(crate) fn synchronize(
        &mut self,
        desired: &NetworkState,
        snapshot: &NetworkState,
        revision: u64,
        now: Instant,
    ) {
        let mut eligible = BTreeSet::new();
        for profile in desired.profiles() {
            let Some(key) = activation_key(profile, snapshot, revision) else {
                continue;
            };
            if self.monitors.len() >= MAX_ACTIVATION_MONITORS
                && !self.monitors.contains_key(&key)
            {
                continue;
            }
            eligible.insert(key);
        }
        self.monitors.retain(|key, _| eligible.contains(key));
        for key in eligible {
            self.monitors
                .entry(key.clone())
                .or_insert(ActivationMonitor {
                    key,
                    next_query: now + query_delay(0),
                    query_attempt: 0,
                });
        }
    }

    /// Removes every activation monitor, for example after shutdown starts.
    pub(crate) fn clear(&mut self) {
        self.monitors.clear();
    }

    /// Returns the nearest scheduled activation query.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.monitors
            .values()
            .map(|monitor| monitor.next_query)
            .min()
    }

    /// Advances and returns every activation monitor whose query is due.
    pub(crate) fn take_due(
        &mut self,
        now: Instant,
    ) -> Vec<ActivationMonitorKey> {
        let mut due = self
            .monitors
            .iter_mut()
            .filter(|(_, monitor)| monitor.next_query <= now)
            .map(|(key, monitor)| {
                monitor.query_attempt = monitor.query_attempt.saturating_add(1);
                monitor.next_query = now + query_delay(monitor.query_attempt);
                key.clone()
            })
            .collect::<Vec<_>>();
        due.sort();
        due
    }

    /// Returns non-secret monitor health for status replies.
    pub(crate) fn status(&self, now: Instant) -> Vec<ActivationMonitorStatus> {
        self.monitors
            .values()
            .map(|monitor| ActivationMonitorStatus {
                profile: monitor.key.profile.clone(),
                link: monitor.key.link,
                generation: monitor.key.revision,
                query_attempt: monitor.query_attempt,
                next_query_in_ms: u64::try_from(
                    monitor
                        .next_query
                        .saturating_duration_since(now)
                        .as_millis(),
                )
                .unwrap_or(u64::MAX),
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.monitors.len()
    }

    #[cfg(test)]
    pub(crate) fn monitor(
        &self,
        key: &ActivationMonitorKey,
    ) -> Option<Instant> {
        self.monitors.get(key).map(|monitor| monitor.next_query)
    }
}

fn activation_key(
    profile: &Interface,
    snapshot: &NetworkState,
    revision: u64,
) -> Option<ActivationMonitorKey> {
    if !profile.up() || !profile.auto_connect() {
        return None;
    }
    let readiness = classify_profile(profile, snapshot);
    let link = readiness.link?;
    match readiness.state {
        ProfileBootState::Ready => {
            let carrier = snapshot.interface_carrier(link)?;
            (!carrier).then_some(ActivationMonitorKey {
                profile: profile.profile_id().to_owned(),
                revision,
                link,
            })
        }
        ProfileBootState::UdevPending => Some(ActivationMonitorKey {
            profile: profile.profile_id().to_owned(),
            revision,
            link,
        }),
        ProfileBootState::Absent | ProfileBootState::Ambiguous => None,
    }
}

fn query_delay(attempt: u32) -> Duration {
    let index = usize::try_from(attempt)
        .unwrap_or(usize::MAX)
        .min(QUERY_DELAYS_SECONDS.len() - 1);
    Duration::from_secs(QUERY_DELAYS_SECONDS[index])
}

#[cfg(test)]
#[path = "unit_tests/activation.rs"]
mod tests;
