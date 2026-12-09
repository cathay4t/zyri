// SPDX-License-Identifier: Apache-2.0

//! System suspend/resume detection.
//!
//! The daemon has no dependency on logind; instead it watches the
//! divergence between `CLOCK_BOOTTIME` (which keeps counting while the
//! system is suspended) and `CLOCK_MONOTONIC` (which stops). A gap
//! between the two clocks can only be produced by a suspend/resume
//! cycle, so this also catches suspends that bypass logind (e.g. a VM
//! pause, or a container host suspend).

use std::time::{Duration, Instant};

use nix::time::{ClockId, clock_gettime};
use zyri::{Error, ErrorCode, Retryability};

/// How often the two clocks are sampled. The detector only has to be
/// fast enough to refresh the network path shortly after wake.
const RESUME_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Minimum divergence between the boottime and monotonic clocks that is
/// treated as a suspend. A smaller drift is polling jitter.
const RESUME_THRESHOLD: Duration = Duration::from_secs(2);

/// Monitors the host for suspend/resume cycles.
#[derive(Debug)]
pub(crate) struct ResumeMonitor {
    /// Last sampled `CLOCK_BOOTTIME`, `None` when the clock is not
    /// available and monitoring is disabled.
    last_boottime: Option<Duration>,
    last_monotonic: Instant,
    /// Next clock sample deadline. Keeping an absolute deadline avoids a
    /// busy reconciliation loop starving the one-second poll.
    next_poll: Instant,
}

impl ResumeMonitor {
    pub(crate) fn new() -> Self {
        let last_boottime = match boottime() {
            Ok(boottime) => Some(boottime),
            Err(error) => {
                // Suspend/resume detection is a best-effort feature: a
                // host without CLOCK_BOOTTIME must still be able to run
                // the daemon.
                log::warn!(target: "zyrid", "{error}; suspend/resume detection is disabled");
                None
            }
        };
        Self {
            last_boottime,
            last_monotonic: Instant::now(),
            next_poll: Instant::now() + RESUME_POLL_INTERVAL,
        }
    }

    /// Returns how long to wait before the next clock sample.
    pub(crate) fn next_poll_in(&self) -> Duration {
        self.next_poll.saturating_duration_since(Instant::now())
    }

    /// Samples the clocks when the poll deadline is due and returns how
    /// long the system was suspended when a resume is detected.
    pub(crate) fn poll(&mut self) -> Option<Duration> {
        let last_boottime = self.last_boottime?;
        let now = Instant::now();
        if now < self.next_poll {
            return None;
        }
        self.next_poll = now + RESUME_POLL_INTERVAL;
        let boottime = match boottime() {
            Ok(boottime) => boottime,
            Err(error) => {
                log::warn!(target: "zyrid", "{error}; suspend/resume detection is disabled");
                self.last_boottime = None;
                return None;
            }
        };
        let monotonic = Instant::now();
        let boottime_delta = boottime.saturating_sub(last_boottime);
        let monotonic_delta =
            monotonic.saturating_duration_since(self.last_monotonic);
        self.last_boottime = Some(boottime);
        self.last_monotonic = monotonic;
        suspend_duration(boottime_delta, monotonic_delta)
    }
}

/// Return how long the system was suspended when `boottime_delta`
/// advanced at least [`RESUME_THRESHOLD`] more than `monotonic_delta`.
///
/// A negative difference (the monotonic clock advanced further than
/// boottime) is a clock anomaly, not a resume.
fn suspend_duration(
    boottime_delta: Duration,
    monotonic_delta: Duration,
) -> Option<Duration> {
    let suspended = boottime_delta.checked_sub(monotonic_delta)?;
    (suspended >= RESUME_THRESHOLD).then_some(suspended)
}

fn boottime() -> Result<Duration, Error> {
    let now = clock_gettime(ClockId::CLOCK_BOOTTIME).map_err(|error| {
        Error::new(
            ErrorCode::DependencyUnavailable,
            format!("failed to read CLOCK_BOOTTIME: {error}"),
            Retryability::Never,
        )
    })?;
    // CLOCK_BOOTTIME is non-negative and tv_nsec is always below one
    // second, so both casts are lossless.
    Ok(Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32))
}

#[cfg(test)]
#[path = "unit_tests/resume.rs"]
mod tests;
