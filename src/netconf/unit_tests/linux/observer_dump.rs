// SPDX-License-Identifier: Apache-2.0

use super::{format_mac, link_identity};

#[test]
fn mac_formatting_and_sysfs_identity_are_stable() {
    assert_eq!(
        format_mac(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        link_identity(Some("/sys/devices/pci0/net/eth0"), None, "eth0"),
        "sysfs:/sys/devices/pci0/net/eth0"
    );
}
