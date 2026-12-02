// SPDX-License-Identifier: Apache-2.0

use zyri_engine::Ipv6SessionIdentity;
use zyri_model::{LinkId, LinkIncarnation, NetworkNamespaceId};
use zyri_proto::{Dhcp6SessionState, RaSessionState};

use super::Ipv6Runtime;

fn identity(key: &str) -> Ipv6SessionIdentity {
    Ipv6SessionIdentity {
        profile: "lan".to_owned(),
        link: LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(9),
        ),
        network_key: key.to_owned(),
        profile_generation: 11,
    }
}

#[test]
fn network_key_change_starts_new_generations() {
    let mut runtime = Ipv6Runtime::default();
    let first_ra = runtime.select_ra(identity("a"));
    let second_ra = runtime.select_ra(identity("b"));
    assert!(second_ra.changed);
    assert_ne!(first_ra.generation, second_ra.generation);
    assert_eq!(runtime.ra_sessions["lan"].state, RaSessionState::Soliciting);

    let first = runtime.select_dhcp6(identity("a"));
    let second = runtime.select_dhcp6(identity("b"));
    assert!(second.changed);
    assert_ne!(first.generation, second.generation);
    assert_eq!(
        runtime.dhcp6_sessions["lan"].state,
        Dhcp6SessionState::Soliciting
    );
}

#[test]
fn retry_backoff_is_bounded() {
    assert_eq!(super::ipv6_retry_delay_ms(0), 1_000);
    assert_eq!(super::ipv6_retry_delay_ms(1), 2_000);
    assert_eq!(super::ipv6_retry_delay_ms(10), 60_000);
}
