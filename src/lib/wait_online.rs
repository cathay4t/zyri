// SPDX-License-Identifier: Apache-2.0

//! Wait-online configuration and network readiness checks.

use serde::{Deserialize, Serialize};

use crate::{LinkState, NetworkRoute, NetworkState};

/// Default maximum time to wait for the network to become online.
pub const DEFAULT_WAIT_ONLINE_TIMEOUT_SEC: u32 = 30;

const GATEWAY4: &str = "0.0.0.0/0";
const GATEWAY6: &str = "::/0";

/// Top-level `wait-online` configuration.
///
/// Callers evaluate [`WaitOnline::is_met`] against fresh running state. Once
/// the conditions are met, no further tracking is required for
/// `network-online.target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WaitOnline {
    /// Maximum time in seconds to wait for all conditions to be met.
    ///
    /// Zero performs one readiness check and otherwise fails immediately.
    #[serde(default = "default_timeout_sec")]
    pub timeout_sec: u32,
    /// Conditions that must all be met before the network is online.
    ///
    /// Omitting the field defaults to [`WaitOnlineCondition::Gateway`]. An
    /// explicit empty list marks the network online immediately.
    #[serde(default = "default_conditions")]
    pub conditions: Vec<WaitOnlineCondition>,
}

fn default_timeout_sec() -> u32 {
    DEFAULT_WAIT_ONLINE_TIMEOUT_SEC
}

fn default_conditions() -> Vec<WaitOnlineCondition> {
    vec![WaitOnlineCondition::default()]
}

impl WaitOnline {
    /// Default maximum time to wait for online state.
    pub const DEFAULT_TIMEOUT_SEC: u32 = DEFAULT_WAIT_ONLINE_TIMEOUT_SEC;

    /// Returns whether every configured condition is met.
    #[must_use]
    pub fn is_met(&self, state: &NetworkState) -> bool {
        self.conditions
            .iter()
            .all(|condition| condition.is_met(state))
    }
}

impl Default for WaitOnline {
    fn default() -> Self {
        Self {
            timeout_sec: default_timeout_sec(),
            conditions: default_conditions(),
        }
    }
}

/// One network-online condition.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum WaitOnlineCondition {
    /// IPv4 or IPv6 default gateway on an interface with a usable link.
    #[default]
    Gateway,
    /// IPv4 default gateway on an interface with a usable link.
    Gateway4,
    /// IPv6 default gateway on an interface with a usable link.
    Gateway6,
}

impl WaitOnlineCondition {
    /// Returns whether this condition is met by the running state.
    #[must_use]
    pub fn is_met(&self, state: &NetworkState) -> bool {
        let Some(routes) = state.routes.running.as_deref() else {
            return false;
        };
        routes.iter().any(|route| {
            self.route_matches(route) && link_is_usable(state, route)
        })
    }

    fn route_matches(&self, route: &NetworkRoute) -> bool {
        if route.route_type.is_some() {
            return false;
        }
        match self {
            Self::Gateway => matches!(
                route.destination.as_deref(),
                Some(GATEWAY4) | Some(GATEWAY6)
            ),
            Self::Gateway4 => route.destination.as_deref() == Some(GATEWAY4),
            Self::Gateway6 => route.destination.as_deref() == Some(GATEWAY6),
        }
    }
}

fn link_is_usable(state: &NetworkState, route: &NetworkRoute) -> bool {
    let Some(name) = route.next_hop_interface.as_deref() else {
        return false;
    };
    state
        .profiles()
        .find(|interface| {
            interface.name() == name
                || interface.profile_id() == name
                || interface.base().kernel_iface_name == name
        })
        .and_then(|interface| interface.base().link_state)
        .is_some_and(|link_state| {
            matches!(link_state, LinkState::Up | LinkState::Unknown)
        })
}
