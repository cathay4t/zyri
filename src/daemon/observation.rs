// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri::{ChangeNotify, Error, NetworkState, ObservationHealth};

/// Bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    inner: Arc<zyri_netconf::linux::ObserverHandle>,
}

impl ObservationService {
    #[cfg(test)]
    pub(crate) fn start() -> Result<Self, Error> {
        Self::start_with_change(ChangeNotify::default())
    }

    pub(crate) fn start_with_change(
        change: ChangeNotify,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Arc::new(zyri_netconf::linux::ObserverHandle::start(
                zyri_netconf::linux::ObserverConfig {
                    change,
                    ..zyri_netconf::linux::ObserverConfig::default()
                },
            )?),
        })
    }

    pub(crate) fn cached(&self) -> Option<(NetworkState, ObservationHealth)> {
        self.inner
            .snapshot()
            .ok()
            .map(|snapshot| (snapshot, self.inner.health()))
    }

    pub(crate) fn take_link_transitions(
        &self,
    ) -> (Vec<zyri::LinkTransition>, bool) {
        self.inner.take_link_transitions()
    }

    pub(crate) fn fresh(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh(deadline)?;
        Ok((snapshot, self.inner.health()))
    }
}
