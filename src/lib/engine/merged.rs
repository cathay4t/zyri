// SPDX-License-Identifier: Apache-2.0

use super::planner::{Plan, plan_apply, verify_plan};
use crate::{Error, NetworkState, ObservedSnapshot};

/// Desired state resolved against the previous configuration and one
/// observed snapshot before planning kernel changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedNetworkState {
    pub desired: NetworkState,
    pub previous: Option<NetworkState>,
    pub observed: ObservedSnapshot,
}

impl MergedNetworkState {
    /// Validates and merges one apply input.
    pub fn new(
        desired: NetworkState,
        previous: Option<NetworkState>,
        observed: ObservedSnapshot,
    ) -> Result<Self, Error> {
        desired.validate()?;
        if let Some(previous) = &previous {
            previous.validate()?;
        }
        Ok(Self {
            desired,
            previous,
            observed,
        })
    }

    /// Produces the ordered plan for applying this merged state.
    pub fn plan(&self) -> Result<Plan, Error> {
        plan_apply(&self.desired, self.previous.as_ref(), &self.observed)
    }

    /// Verifies a plan against a fresh observation.
    pub fn verify(&self, observed: &ObservedSnapshot) -> Result<(), Error> {
        verify_plan(&self.plan()?, observed)
    }

    /// Returns the durable state to save after a successful apply.
    #[must_use]
    pub fn gen_state_for_save(&self) -> NetworkState {
        self.desired.clone()
    }

    /// Returns the state that should be applied to the kernel.
    #[must_use]
    pub fn gen_state_for_apply(&self) -> NetworkState {
        self.desired.clone()
    }

    /// Produces a plan that restores the previous durable state.
    pub fn revert(&self) -> Result<Plan, Error> {
        let previous =
            self.previous.clone().unwrap_or_else(NetworkState::empty);
        plan_apply(&previous, Some(&self.desired), &self.observed)
    }
}

#[cfg(test)]
#[path = "../unit_tests/engine/merged.rs"]
mod tests;
