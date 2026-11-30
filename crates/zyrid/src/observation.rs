use std::time::Duration;

use zyri_model::{Error, ObservationHealth, ObservedSnapshot};
#[cfg(not(feature = "core-network"))]
use zyri_model::{ErrorCode, Retryability};

/// Feature-gated bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    #[cfg(feature = "core-network")]
    inner: zyri_linux::ObserverHandle,
}

impl ObservationService {
    pub(crate) fn start() -> Result<Self, Error> {
        #[cfg(feature = "core-network")]
        {
            Ok(Self {
                inner: zyri_linux::ObserverHandle::start(
                    zyri_linux::ObserverConfig::default(),
                )?,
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
}
