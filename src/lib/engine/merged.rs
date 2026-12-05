// SPDX-License-Identifier: Apache-2.0

use super::planner::{Plan, plan_apply, verify_plan};
use crate::{DesiredState, Error, ObservedSnapshot};

/// Desired state resolved against the previous configuration and one
/// observed snapshot before planning kernel changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedNetworkState {
    pub desired: DesiredState,
    pub previous: Option<DesiredState>,
    pub observed: ObservedSnapshot,
    pub for_apply: DesiredState,
    pub for_verify: DesiredState,
    pub for_save: DesiredState,
    pub for_revert: DesiredState,
}

impl MergedNetworkState {
    /// Validates and merges one apply input.
    pub fn new(
        desired: DesiredState,
        previous: Option<DesiredState>,
        observed: ObservedSnapshot,
    ) -> Result<Self, Error> {
        desired.validate()?;
        if let Some(previous) = &previous {
            previous.validate()?;
        }
        let for_revert = previous.clone().unwrap_or_else(DesiredState::empty);
        let for_apply = desired.diff(&for_revert);
        Ok(Self {
            desired: desired.clone(),
            previous,
            observed,
            for_apply,
            for_verify: desired.clone(),
            for_save: desired,
            for_revert,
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

    /// Returns the minimal resource-level state to apply.
    #[must_use]
    pub fn gen_state_for_apply(&self) -> DesiredState {
        self.for_apply.clone()
    }

    /// Returns the expected post-apply state.
    #[must_use]
    pub fn gen_state_for_verify(&self) -> DesiredState {
        self.for_verify.clone()
    }

    /// Returns the durable state to save after a successful apply.
    #[must_use]
    pub fn gen_state_for_save(&self) -> DesiredState {
        self.for_save.clone()
    }

    /// Returns the generated resource-level diff.
    #[must_use]
    pub fn gen_diff(&self) -> DesiredState {
        self.for_apply.clone()
    }

    /// Returns the state used to restore the previous configuration.
    #[must_use]
    pub fn generate_revert(&self) -> DesiredState {
        self.for_revert.clone()
    }

    /// Produces a plan that restores the previous durable state.
    pub fn revert(&self) -> Result<Plan, Error> {
        plan_apply(&self.for_revert, Some(&self.desired), &self.observed)
    }
}

#[cfg(test)]
#[path = "../unit_tests/engine/merged.rs"]
mod tests;
