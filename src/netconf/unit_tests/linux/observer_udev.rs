// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    path::PathBuf,
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    event_requires_refresh, is_net_device_initialized,
    is_net_device_initialized_in,
};

static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let id = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir()
        .join(format!("zyri-udev-probe-{}-{id}", process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn missing_udev_monitor_does_not_block_observation() {
    assert!(is_net_device_initialized(42, false));
}

#[test]
fn udev_initialization_uses_ifindex_database_entry() {
    let root = temp_dir();
    assert!(!is_net_device_initialized_in(&root, 42));

    fs::write(root.join("n42"), "").unwrap();
    assert!(is_net_device_initialized_in(&root, 42));
    assert!(!is_net_device_initialized_in(&root, 43));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn only_network_events_trigger_link_refresh() {
    assert!(event_requires_refresh(true, None));
    assert!(event_requires_refresh(false, Some("net")));
    assert!(!event_requires_refresh(false, Some("pci")));
}
