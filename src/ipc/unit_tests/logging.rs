// SPDX-License-Identifier: Apache-2.0

use serde_json::json;
use zyri::NetworkState;

use crate::{
    AccessInfo, ApplyOptions, Command, EventIngressStatus, PersistenceSource,
    PersistenceState, PersistenceStatus, Reply, ReplyPayload, Request,
    RequestId, RestorePolicy, SecretValue, Status,
    logging::{reply_yaml, request_yaml},
};

const SECRET: &str = "correct horse battery staple";

fn configuration_yaml() -> String {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "Home",
            "profile-name": "Home",
            "type": "wifi-cfg",
            "wifi": {
                "ssid": "Home",
                "auth-type": "WPA2-PSK",
                "password": SECRET
            }
        }]
    }))
    .expect("valid Wi-Fi state");
    rmsd_yaml::to_string(&state).expect("serialize Wi-Fi state")
}

#[test]
fn apply_request_trace_redacts_secrets_but_keeps_yaml() {
    let request = Request {
        request_id: RequestId::new(1),
        deadline_ms: 500,
        command: Command::Apply {
            configuration_yaml: configuration_yaml(),
            job_deadline_ms: 30_000,
            options: ApplyOptions::default(),
        },
    };

    let rendered = request_yaml(&request);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("Home"), "{rendered}");
    assert!(rendered.contains("password"), "{rendered}");
}

#[test]
fn wifi_connect_trace_redacts_password() {
    let request = Request {
        request_id: RequestId::new(2),
        deadline_ms: 500,
        command: Command::WifiConnect {
            ssid: "Home".to_owned(),
            password: Some(SECRET.to_owned()),
            hidden: false,
            job_deadline_ms: 30_000,
        },
    };

    let rendered = request_yaml(&request);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("Home"), "{rendered}");
}

#[test]
fn desired_configuration_reply_trace_redacts_secrets() {
    let reply = Reply::success(
        RequestId::new(3),
        ReplyPayload::DesiredConfiguration {
            revision: 7,
            configuration_yaml: Some(configuration_yaml()),
        },
    );

    let rendered = reply_yaml(&reply);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("revision: 7"), "{rendered}");
}

#[test]
fn status_reply_trace_redacts_revealed_secret_material() {
    let reply = Reply::success(
        RequestId::new(4),
        ReplyPayload::Status {
            status: Box::new(Status {
                daemon_version: "0.1.0".to_owned(),
                protocol_version: 2,
                model_version: zyri::ContractVersion::CURRENT,
                uptime_ms: 1,
                access: AccessInfo {
                    pid: 1,
                    uid: 0,
                    gid: 0,
                    privileged: true,
                },
                configuration: "loaded".to_owned(),
                configuration_revision: 1,
                queue_capacity: 32,
                event_capacity: 1024,
                dropped_events: 0,
                event_ingress: EventIngressStatus::default(),
                activation_monitors: Vec::new(),
                job_count: 0,
                running_job_count: 0,
                secret_material: SecretValue::revealed(SECRET.to_owned()),
                persistence: PersistenceStatus {
                    state_directory: "/var/lib/zyri".to_owned(),
                    policy: RestorePolicy::Degraded,
                    source: PersistenceSource::None,
                    state: PersistenceState::NoState,
                    quarantined_files: Vec::new(),
                    error: None,
                    boot_activations: Vec::new(),
                },
                dhcp: Default::default(),
                ipv6: Default::default(),
                wifi: Default::default(),
                ovs: Default::default(),
                macsec: Default::default(),
                resolver: Default::default(),
                resolver_file: Default::default(),
                dns_cache: Default::default(),
                observed: None,
                observation: None,
            }),
        },
    );

    let rendered = reply_yaml(&reply);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("[redacted]"), "{rendered}");
}

#[test]
fn invalid_yaml_is_omitted_instead_of_leaking_secrets() {
    let request = Request {
        request_id: RequestId::new(5),
        deadline_ms: 500,
        command: Command::Apply {
            configuration_yaml: format!("password: {SECRET}\n: invalid"),
            job_deadline_ms: 30_000,
            options: ApplyOptions::default(),
        },
    };

    let rendered = request_yaml(&request);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("omitted"), "{rendered}");
}
