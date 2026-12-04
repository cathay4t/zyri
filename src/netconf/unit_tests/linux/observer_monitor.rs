// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::next_reconnect_delay;

#[test]
fn reconnect_delay_is_bounded_exponential_backoff() {
    let initial = Duration::from_millis(100);
    let maximum = Duration::from_secs(2);
    assert_eq!(
        next_reconnect_delay(initial, maximum),
        Duration::from_millis(200)
    );
    assert_eq!(
        next_reconnect_delay(Duration::from_secs(2), maximum),
        maximum
    );
}
