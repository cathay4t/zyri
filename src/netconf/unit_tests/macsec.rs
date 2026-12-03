// SPDX-License-Identifier: Apache-2.0

use zyri::ErrorCode;

use super::{MacsecInterfaceConfig, MacsecService};

fn config() -> MacsecInterfaceConfig {
    MacsecInterfaceConfig {
        profile: "macsec0".to_owned(),
        interface: "macsec0".to_owned(),
        parent: "eth0".to_owned(),
        cak: vec![0x11; 16],
        ckn: b"lab".to_vec(),
        key_server_priority: 0x10,
        can_be_key_server: true,
        replay_window: 32,
        encrypt: true,
    }
}

#[test]
fn worker_configuration_debug_output_is_redacted() {
    let debug = format!("{:?}", config());
    assert!(debug.contains("cak_len"));
    assert!(debug.contains("ckn_len"));
    assert!(!debug.contains("17, 17"));
}

#[test]
fn empty_macsec_service_starts_and_shuts_down_without_workers() {
    let mut service = MacsecService::start(Vec::new()).expect("start");
    assert!(service.status().is_empty());
    service.shutdown();
}

#[test]
fn invalid_configuration_is_rejected_before_workers_start() {
    let mut service = MacsecService::start(Vec::new()).expect("start");
    let cases = [
        ("short CAK", {
            let mut config = config();
            config.cak = vec![0x11; 15];
            config
        }),
        ("long CAK", {
            let mut config = config();
            config.cak = vec![0x11; 33];
            config
        }),
        ("empty CKN", {
            let mut config = config();
            config.ckn.clear();
            config
        }),
        ("long CKN", {
            let mut config = config();
            config.ckn = vec![0x11; 33];
            config
        }),
        ("missing parent", {
            let mut config = config();
            config.parent.clear();
            config
        }),
        ("missing interface", {
            let mut config = config();
            config.interface.clear();
            config
        }),
        ("missing profile", {
            let mut config = config();
            config.profile.clear();
            config
        }),
    ];
    for (name, config) in cases {
        let error = service
            .configure(vec![config])
            .expect_err(&format!("{name} must fail"));
        assert_eq!(error.code(), ErrorCode::InvalidRequest, "{name}");
        assert!(service.status().is_empty(), "{name} started a worker");
    }
}
