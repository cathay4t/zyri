// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "core-network")]
use std::sync::Arc;
use std::time::Duration;

use zyri::{Error, ObservationHealth, ObservedSnapshot};
#[cfg(not(feature = "core-network"))]
use zyri::{ErrorCode, Retryability};

/// Feature-gated bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    #[cfg(feature = "core-network")]
    inner: Arc<zyri_netconf::linux::ObserverHandle>,
}

impl ObservationService {
    pub(crate) fn start() -> Result<Self, Error> {
        #[cfg(feature = "core-network")]
        {
            Ok(Self {
                inner: Arc::new(zyri_netconf::linux::ObserverHandle::start(
                    zyri_netconf::linux::ObserverConfig::default(),
                )?),
            })
        }
        #[cfg(not(feature = "core-network"))]
        {
            Ok(Self {})
        }
    }

    pub(crate) fn cached(
        &self,
    ) -> Option<(ObservedSnapshot, ObservationHealth)> {
        #[cfg(feature = "core-network")]
        {
            self.inner
                .snapshot()
                .ok()
                .map(|snapshot| (snapshot, self.inner.health()))
        }
        #[cfg(not(feature = "core-network"))]
        {
            None
        }
    }

    pub(crate) fn fresh(
        &self,
        deadline: Duration,
    ) -> Result<(ObservedSnapshot, ObservationHealth), Error> {
        #[cfg(feature = "core-network")]
        {
            let snapshot = self.inner.fresh(deadline)?;
            Ok((snapshot, self.inner.health()))
        }
        #[cfg(not(feature = "core-network"))]
        {
            let _ = deadline;
            Err(Error::new(
                ErrorCode::UnsupportedCapability,
                "kernel observation requires the core-network feature",
                Retryability::Never,
            ))
        }
    }

    #[cfg(feature = "core-network")]
    pub(crate) fn wait_for_change(
        &self,
        generation: u64,
        timeout: Duration,
    ) -> Result<ObservedSnapshot, Error> {
        self.inner.wait_for_change(generation, timeout)
    }
}
