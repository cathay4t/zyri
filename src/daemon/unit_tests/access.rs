// SPDX-License-Identifier: Apache-2.0

use zyri::ErrorCode;
use zyri_ipc::{Command, JobId};

use super::{PeerIdentity, authorize};

#[test]
fn non_root_can_query_redacted_state() {
    let peer = PeerIdentity::new(42, 1000, 1000);
    for command in [
        Command::Ping,
        Command::Status {
            include_secrets: false,
            fresh: false,
        },
        Command::Capabilities,
        Command::Jobs,
        Command::JobStatus {
            job_id: JobId::new(1),
        },
        Command::WaitForJob {
            job_id: JobId::new(1),
        },
        Command::ShowConfig {
            include_secrets: false,
        },
        Command::ShowRunning,
        Command::WifiScan {
            interface: None,
            hidden_ssids: Vec::new(),
            dump: true,
        },
    ] {
        authorize(peer, &command).expect("read-only command");
    }
}

#[test]
fn non_root_cannot_request_secrets_or_mutate() {
    let peer = PeerIdentity::new(42, 1000, 1000);
    for command in [
        Command::Status {
            include_secrets: true,
            fresh: false,
        },
        Command::ShowConfig {
            include_secrets: true,
        },
        Command::Cancel {
            job_id: JobId::new(1),
        },
        Command::StartControlJob {
            stage_delay_ms: 1,
            job_deadline_ms: 100,
        },
        Command::Apply {
            configuration_yaml: String::new(),
            job_deadline_ms: 100,
            options: zyri_ipc::ApplyOptions::default(),
        },
        Command::Up {
            name: "eth0".to_owned(),
            job_deadline_ms: 100,
        },
        Command::Down {
            name: "eth0".to_owned(),
            job_deadline_ms: 100,
        },
        Command::WifiScan {
            interface: None,
            hidden_ssids: Vec::new(),
            dump: false,
        },
        Command::WifiControl { enabled: false },
        Command::WifiConnect {
            ssid: "test".to_owned(),
            password: None,
            hidden: false,
            job_deadline_ms: 100,
        },
    ] {
        let error = authorize(peer, &command).expect_err("denied");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }
}

#[test]
fn root_can_use_every_command() {
    let peer = PeerIdentity::new(7, 0, 0);
    assert!(peer.is_root());
    for command in [
        Command::Ping,
        Command::Status {
            include_secrets: true,
            fresh: false,
        },
        Command::Capabilities,
        Command::Jobs,
        Command::JobStatus {
            job_id: JobId::new(1),
        },
        Command::WaitForJob {
            job_id: JobId::new(1),
        },
        Command::Cancel {
            job_id: JobId::new(1),
        },
        Command::StartControlJob {
            stage_delay_ms: 1,
            job_deadline_ms: 100,
        },
        Command::Apply {
            configuration_yaml: String::new(),
            job_deadline_ms: 100,
            options: zyri_ipc::ApplyOptions::default(),
        },
        Command::Up {
            name: "eth0".to_owned(),
            job_deadline_ms: 100,
        },
        Command::Down {
            name: "eth0".to_owned(),
            job_deadline_ms: 100,
        },
        Command::ShowConfig {
            include_secrets: false,
        },
        Command::ShowConfig {
            include_secrets: true,
        },
        Command::ShowRunning,
        Command::WifiScan {
            interface: None,
            hidden_ssids: Vec::new(),
            dump: false,
        },
        Command::WifiControl { enabled: true },
        Command::WifiConnect {
            ssid: "test".to_owned(),
            password: None,
            hidden: false,
            job_deadline_ms: 100,
        },
    ] {
        authorize(peer, &command).expect("root command");
    }
}
