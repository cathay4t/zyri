// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "core-network")]
use std::sync::Arc;
use std::time::Duration;

use zyri::{ChangeNotify, Error, ObservationHealth, ObservedSnapshot};
#[cfg(not(feature = "core-network"))]
use zyri::{ErrorCode, Retryability};

/// Feature-gated bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    #[cfg(feature = "core-network")]
    inner: Arc<zyri_netconf::linux::ObserverHandle>,
}

impl ObservationService {
    #[cfg(any(test, not(feature = "core-network")))]
    pub(crate) fn start() -> Result<Self, Error> {
        Self::start_with_change(ChangeNotify::default())
    }

    pub(crate) fn start_with_change(
        change: ChangeNotify,
    ) -> Result<Self, Error> {
        #[cfg(feature = "core-network")]
        {
            Ok(Self {
                inner: Arc::new(zyri_netconf::linux::ObserverHandle::start(
                    zyri_netconf::linux::ObserverConfig {
                        change,
                        ..zyri_netconf::linux::ObserverConfig::default()
                    },
                )?),
            })
        }
        #[cfg(not(feature = "core-network"))]
        {
            let _ = change;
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
}
