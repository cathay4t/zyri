// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::suspend_duration;

const RESUME_THRESHOLD: Duration = Duration::from_secs(2);

#[test]
fn clocks_advancing_together_is_not_a_resume() {
    assert_eq!(
        suspend_duration(Duration::from_secs(5), Duration::from_secs(5)),
        None
    );
}

#[test]
fn polling_jitter_is_not_a_resume() {
    assert_eq!(
        suspend_duration(
            Duration::from_millis(5000),
            Duration::from_millis(4999)
        ),
        None
    );
}

#[test]
fn suspend_is_detected_from_the_clock_gap() {
    assert_eq!(
        suspend_duration(Duration::from_secs(61), Duration::from_secs(1)),
        Some(Duration::from_secs(60))
    );
}

#[test]
fn threshold_gap_is_a_resume() {
    assert_eq!(
        suspend_duration(
            Duration::from_secs(3) + RESUME_THRESHOLD,
            Duration::from_secs(3)
        ),
        Some(RESUME_THRESHOLD)
    );
}

#[test]
fn monotonic_jump_forward_is_not_a_resume() {
    assert_eq!(
        suspend_duration(Duration::from_secs(1), Duration::from_secs(30)),
        None
    );
}
