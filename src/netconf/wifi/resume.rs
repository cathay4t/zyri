// SPDX-License-Identifier: Apache-2.0

//! System resume detection for the Wi-Fi owner.
//!
//! Suspend/resume is a platform event, not an nl80211 event. A
//! `CLOCK_REALTIME` timerfd armed with `TFD_TIMER_ABSTIME` and
//! `TFD_TIMER_CANCEL_ON_SET` is canceled by the kernel when the realtime
//! clock changes. `timekeeping_resume()` also feeds resume through the same
//! timerfd cancellation path.
//!
//! Other realtime changes, such as an NTP step or a manual clock set, produce
//! the same `ECANCELED` result. Compare `CLOCK_BOOTTIME` with `Instant`
//! (`CLOCK_MONOTONIC`) after every event and notify shuli only when the
//! boottime clock advanced further than the monotonic clock.

use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::{
        time::TimeSpec,
        timerfd::{
            ClockId as TimerClockId, Expiration, TimerFd, TimerFlags,
            TimerSetTimeFlags,
        },
    },
    time::ClockId as TimeClockId,
};
use shuli_wifi::WifiClient;
use tokio::io::unix::AsyncFd;

/// Ignore clock deltas below this size. Reading the two clocks at slightly
/// different instants and scheduler jitter produce tiny differences.
const RESUME_JUMP_THRESHOLD: Duration = Duration::from_secs(1);

/// Arm the one-shot timer far enough into the future that normal expiry is
/// rare. The timer is re-armed after every event anyway.
const TIMERFD_ARM_WINDOW: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Retry delay after a timerfd creation or setup error.
const TIMERFD_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Spawn the resume watcher on the Wi-Fi owner's runtime.
pub(crate) fn spawn(client: WifiClient) {
    let _ = tokio::spawn(watch(client));
}

#[derive(Debug, Clone, Copy)]
struct ClockSample {
    boottime: Duration,
    monotonic: Instant,
}

impl ClockSample {
    fn now() -> io::Result<Self> {
        let boottime = nix::time::clock_gettime(TimeClockId::CLOCK_BOOTTIME)
            .map_err(io::Error::from)?;
        let monotonic = Instant::now();
        Ok(Self {
            boottime: Duration::from(boottime),
            monotonic,
        })
    }

    /// Return how long the host was suspended between two samples.
    fn suspend_since(self, previous: Self) -> Option<Duration> {
        let boot_elapsed = self.boottime.checked_sub(previous.boottime)?;
        let monotonic_elapsed =
            self.monotonic.checked_duration_since(previous.monotonic)?;
        let jump = boot_elapsed.checked_sub(monotonic_elapsed)?;
        (jump >= RESUME_JUMP_THRESHOLD).then_some(jump)
    }
}

fn observe(client: &WifiClient, previous: &mut Option<ClockSample>) {
    let sample = match ClockSample::now() {
        Ok(sample) => sample,
        Err(error) => {
            log::warn!("failed to read CLOCK_BOOTTIME: {error}");
            return;
        }
    };
    if let Some(previous) = *previous
        && let Some(slept) = sample.suspend_since(previous)
    {
        log::info!(
            "system resume detected after sleeping {slept:?}; notifying Wi-Fi"
        );
        client.notify_resume();
    }
    *previous = Some(sample);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimerEvent {
    Expired,
    ClockChanged,
}

struct TimerSource(TimerFd);

impl AsFd for TimerSource {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for TimerSource {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

struct ResumeTimer {
    fd: AsyncFd<TimerSource>,
}

impl ResumeTimer {
    fn new() -> io::Result<Self> {
        let timer = TimerFd::new(
            TimerClockId::CLOCK_REALTIME,
            TimerFlags::TFD_NONBLOCK | TimerFlags::TFD_CLOEXEC,
        )
        .map_err(io::Error::from)?;
        // `AsyncFd::new` is deprecated because it does not enforce I/O
        // safety. TimerSource owns the TimerFd for the lifetime of the
        // AsyncFd and never replaces the descriptor, so the older safe
        // constructor is appropriate here. `AsyncFd::register` would require
        // `unsafe`, which this crate forbids.
        #[allow(deprecated)]
        let fd = AsyncFd::new(TimerSource(timer))?;
        Ok(Self { fd })
    }

    /// Arm an absolute timer far in the future with
    /// `TFD_TIMER_CANCEL_ON_SET`. The kernel wakes the timerfd when the
    /// realtime clock is set or when the system resumes.
    fn arm(&self) -> io::Result<()> {
        let now = nix::time::clock_gettime(TimeClockId::CLOCK_REALTIME)
            .map_err(io::Error::from)?;
        let deadline = now + TimeSpec::from(TIMERFD_ARM_WINDOW);
        self.fd
            .get_ref()
            .0
            .set(
                Expiration::OneShot(deadline),
                TimerSetTimeFlags::TFD_TIMER_ABSTIME
                    | TimerSetTimeFlags::TFD_TIMER_CANCEL_ON_SET,
            )
            .map_err(io::Error::from)
    }

    async fn wait(&self) -> io::Result<TimerEvent> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| read_timerfd(inner.get_ref())) {
                Ok(Ok(event)) => {
                    guard.clear_ready();
                    return Ok(event);
                }
                Ok(Err(error)) => {
                    guard.clear_ready();
                    return Err(error);
                }
                Err(_would_block) => {}
            }
        }
    }
}

fn read_timerfd(timer: &TimerSource) -> io::Result<TimerEvent> {
    let mut ticks = [0_u8; std::mem::size_of::<u64>()];
    loop {
        match nix::unistd::read(timer.as_fd(), &mut ticks) {
            Ok(_) => return Ok(TimerEvent::Expired),
            Err(Errno::ECANCELED) => return Ok(TimerEvent::ClockChanged),
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
}

async fn watch(client: WifiClient) {
    loop {
        let timer = match ResumeTimer::new() {
            Ok(timer) => timer,
            Err(error) => {
                log::warn!(
                    "cannot create resume timerfd: {error}; retrying in \
                     {TIMERFD_RETRY_DELAY:?}"
                );
                tokio::time::sleep(TIMERFD_RETRY_DELAY).await;
                continue;
            }
        };
        log::debug!("watching timerfd CLOCK_REALTIME for system resume");

        let mut previous = match ClockSample::now() {
            Ok(sample) => Some(sample),
            Err(error) => {
                log::warn!(
                    "failed to read CLOCK_BOOTTIME for resume detection: \
                     {error}"
                );
                None
            }
        };

        loop {
            match timer.arm() {
                Ok(()) => {}
                Err(error)
                    if error.raw_os_error()
                        == Some(Errno::ECANCELED as i32) =>
                {
                    log::debug!("clock changed while arming resume timerfd");
                    observe(&client, &mut previous);
                    continue;
                }
                Err(error) => {
                    log::warn!(
                        "cannot arm resume timerfd: {error}; restarting \
                         watcher"
                    );
                    break;
                }
            }

            match timer.wait().await {
                Ok(TimerEvent::Expired) | Ok(TimerEvent::ClockChanged) => {
                    observe(&client, &mut previous);
                }
                Err(error) => {
                    log::warn!(
                        "resume timerfd wait failed: {error}; restarting \
                         watcher"
                    );
                    break;
                }
            }
        }

        tokio::time::sleep(TIMERFD_RETRY_DELAY).await;
    }
}

#[cfg(test)]
#[path = "../unit_tests/wifi/resume.rs"]
mod tests;
