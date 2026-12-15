// SPDX-License-Identifier: Apache-2.0

//! Control-plane request execution independent of the Unix-socket transport.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use zyri::{
    DnsResolver, Error, ErrorCode, ErrorContext, NetworkState, Retryability,
};
use zyri_ipc::{
    Command, MAX_REQUEST_DEADLINE_MS, Reply, ReplyPayload, Request, Status,
};

use crate::{
    access::{PeerIdentity, authorize},
    configuration::ConfigurationService,
    event::EventSender,
    observation::ObservationService,
    operation::{PendingOperations, PendingQueries, QueryReply},
    switch::{ApplyEvent, TaskId, WifiEvent, WifiReply},
};

/// Policy facts needed to authorize and describe control requests.
#[derive(Clone)]
pub(crate) struct DaemonPolicy {
    pub(crate) features: Arc<Vec<String>>,
    pub(crate) privileged: bool,
}

/// Execution context for one control request received from the API endpoint.
pub(crate) struct RequestContext {
    pub(crate) peer: PeerIdentity,
    pub(crate) observation: Arc<ObservationService>,
    pub(crate) configuration: Arc<ConfigurationService>,
    pub(crate) event_tx: EventSender,
    pub(crate) operations: Arc<PendingOperations>,
    pub(crate) queries: Arc<PendingQueries>,
    pub(crate) policy: DaemonPolicy,
    pub(crate) epoch: Instant,
    pub(crate) received_at: Instant,
}

/// Executes one control request. This function may block on short queries.
pub(crate) fn process_request(
    context: RequestContext,
    request: Request,
) -> Reply {
    let RequestContext {
        peer,
        observation,
        configuration,
        event_tx,
        operations,
        queries,
        policy,
        epoch,
        received_at,
    } = context;
    let request_id = request.request_id;
    if request_id.get() == 0 {
        return Reply::error(
            request_id,
            invalid_request("request ID zero is reserved"),
        );
    }
    if request.deadline_ms == 0 || request.deadline_ms > MAX_REQUEST_DEADLINE_MS
    {
        return Reply::error(
            request_id,
            invalid_request(format!(
                "request deadline must be between 1 and \
                 {MAX_REQUEST_DEADLINE_MS} ms"
            )),
        );
    }
    if let Err(error) = authorize(peer, &request.command) {
        log::warn!(
            target: "zyrid",
            "denied {} request {} from uid {}: {}",
            request.command.operation_name(),
            request_id.get(),
            peer.uid(),
            error
        );
        return Reply::error(request_id, error);
    }

    let request_deadline =
        received_at + Duration::from_millis(request.deadline_ms);
    let operation = request.command.operation_name();
    let result = match request.command {
        Command::Ping => Ok(ReplyPayload::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            network_state_version: zyri::NETWORK_STATE_VERSION,
        }),
        Command::Status { include_secrets } => {
            let secret = match configuration.secret_material() {
                Ok(secret) => secret,
                Err(error) => return Reply::error(request_id, error),
            };
            let secret_material = if include_secrets && peer.is_root() {
                zyri_ipc::SecretValue::revealed(secret)
            } else {
                zyri_ipc::SecretValue::redacted(secret)
            };
            let persistence = configuration.persistence_status();
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let observation = observation
                .fresh(remaining)
                .map(|(snapshot, health)| (Some(snapshot), Some(health)));
            let (observed, observation_health) = match observation {
                Ok(observation) => observation,
                Err(error) => return Reply::error(request_id, error),
            };
            let (wifi, observed) = match query_wifi(
                &event_tx,
                &queries,
                request_deadline,
                WifiEvent::QueryStatus {
                    snapshot: observed.map(Box::new),
                },
            ) {
                Ok(WifiReply::Status { status, observed }) => {
                    (*status, observed.map(|snapshot| *snapshot))
                }
                Ok(_) => {
                    return Reply::error(
                        request_id,
                        Error::new(
                            ErrorCode::Internal,
                            "Wi-Fi endpoint returned the wrong status reply",
                            Retryability::Never,
                        ),
                    );
                }
                Err(error) => return Reply::error(request_id, error),
            };
            let resolver = configuration.resolver_facts(observed.as_ref());
            Ok(ReplyPayload::Status {
                status: Box::new(Status {
                    daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                    network_state_version: zyri::NETWORK_STATE_VERSION,
                    uptime_ms: duration_ms(received_at - epoch),
                    access: peer.access_info(),
                    configuration: configuration.summary(),
                    configuration_revision: configuration.show().0,
                    event_ingress: event_tx.status(),
                    secret_material,
                    persistence,
                    dhcp: match query_dhcp4(
                        &event_tx,
                        &queries,
                        request_deadline,
                    ) {
                        Ok(status) => status,
                        Err(error) => return Reply::error(request_id, error),
                    },
                    ipv6: match query_dhcp6(
                        &event_tx,
                        &queries,
                        request_deadline,
                    ) {
                        Ok(status) => status,
                        Err(error) => return Reply::error(request_id, error),
                    },
                    wifi,
                    ovs: configuration.ovs_status(),
                    macsec: configuration.macsec_status(),
                    resolver,
                    resolver_file: configuration.resolver_status(),
                    dns_cache: configuration.dns_status(),
                    observed,
                    observation: observation_health,
                }),
            })
        }
        Command::Capabilities => Ok(ReplyPayload::Capabilities {
            capabilities: zyri_ipc::Capabilities {
                network_state_version: zyri::NETWORK_STATE_VERSION,
                features: policy.features.to_vec(),
                interface_types: crate::capabilities::interface_capabilities(
                    policy.features.as_slice(),
                )
                .into_iter()
                .map(|capability| capability.name.to_owned())
                .collect(),
                commands: crate::capabilities::command_capabilities(
                    policy.features.as_slice(),
                    policy.privileged,
                ),
            },
        }),
        Command::Apply {
            configuration_yaml,
            task_deadline_ms,
            options,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to apply network \
                     configuration",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("apply")))
            } else {
                let network_state: NetworkState = match NetworkState::from_yaml(
                    configuration_yaml.as_bytes(),
                ) {
                    Ok(configuration) => configuration,
                    Err(error) => {
                        return Reply::error(
                            request_id,
                            invalid_request(format!(
                                "invalid YAML configuration: {error}"
                            )),
                        );
                    }
                };
                let deadline = request_deadline.min(
                    Instant::now() + Duration::from_millis(task_deadline_ms),
                );
                submit_operation(
                    &event_tx,
                    &operations,
                    deadline,
                    ApplyEvent::Apply {
                        desired: Box::new(network_state),
                        options,
                    },
                    "apply",
                )
                .map(|()| ReplyPayload::Applied {
                    revision: configuration.show().0,
                })
            }
        }
        Command::Up {
            name,
            task_deadline_ms,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to activate network \
                     profiles",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("up")))
            } else {
                let remaining =
                    request_deadline.saturating_duration_since(Instant::now());
                let mut observed = match observation.fresh(remaining) {
                    Ok((snapshot, _)) => snapshot,
                    Err(error) => return Reply::error(request_id, error),
                };
                configuration.overlay_wifi(&mut observed);
                let deadline = request_deadline.min(
                    Instant::now() + Duration::from_millis(task_deadline_ms),
                );
                submit_operation(
                    &event_tx,
                    &operations,
                    deadline,
                    ApplyEvent::Up {
                        name: name.clone(),
                        snapshot: Box::new(observed),
                    },
                    "up",
                )
                .map(|()| ReplyPayload::UpCompleted { name })
            }
        }
        Command::Down {
            name,
            task_deadline_ms,
        } => {
            if !policy.privileged {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "zyrid must run with effective UID 0 to deactivate \
                     network profiles",
                    Retryability::Never,
                )
                .with_context(ErrorContext::default().with_operation("down")))
            } else {
                let remaining =
                    request_deadline.saturating_duration_since(Instant::now());
                let mut observed = match observation.fresh(remaining) {
                    Ok((snapshot, _)) => snapshot,
                    Err(error) => return Reply::error(request_id, error),
                };
                configuration.overlay_wifi(&mut observed);
                let deadline = request_deadline.min(
                    Instant::now() + Duration::from_millis(task_deadline_ms),
                );
                submit_operation(
                    &event_tx,
                    &operations,
                    deadline,
                    ApplyEvent::Down {
                        name: name.clone(),
                        snapshot: Box::new(observed),
                    },
                    "down",
                )
                .map(|()| ReplyPayload::DownCompleted { name })
            }
        }
        Command::ShowConfig { include_secrets } => {
            let (revision, configuration) = configuration.show_saved();
            visible_configuration(
                include_secrets && peer.is_root(),
                configuration,
            )
            .map(|configuration_yaml| {
                ReplyPayload::DesiredConfiguration {
                    revision,
                    configuration_yaml,
                }
            })
        }
        Command::ShowRunning => {
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let (mut observed, _) = match observation.fresh(remaining) {
                Ok(observation) => observation,
                Err(error) => return Reply::error(request_id, error),
            };
            configuration.overlay_wifi(&mut observed);
            let mut state = observed;
            state.dns_resolver =
                configuration.running_dns_resolver().map(|running| {
                    DnsResolver {
                        running: Some(running),
                        config: None,
                        cache: None,
                    }
                });
            state
                .to_yaml()
                .map(|state_yaml| ReplyPayload::RunningState { state_yaml })
        }
        Command::WifiScan {
            interface,
            hidden_ssids,
            dump,
        } => {
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let observed = match observation.fresh(remaining) {
                Ok((snapshot, _)) => snapshot,
                Err(error) => return Reply::error(request_id, error),
            };
            match query_wifi(
                &event_tx,
                &queries,
                request_deadline,
                WifiEvent::QueryScan {
                    snapshot: Box::new(observed),
                    interface,
                    hidden_ssids,
                    dump,
                },
            ) {
                Ok(WifiReply::Scan {
                    results,
                    active_ssids,
                }) => Ok(ReplyPayload::WifiScan {
                    results,
                    active_ssids,
                }),
                Ok(_) => Err(Error::new(
                    ErrorCode::Internal,
                    "Wi-Fi endpoint returned the wrong scan reply",
                    Retryability::Never,
                )),
                Err(error) => Err(error),
            }
        }
        Command::WifiControl { enabled } => {
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let observed = match observation.fresh(remaining) {
                Ok((snapshot, _)) => snapshot,
                Err(error) => return Reply::error(request_id, error),
            };
            match query_wifi(
                &event_tx,
                &queries,
                request_deadline,
                WifiEvent::Control {
                    enabled,
                    snapshot: Box::new(observed),
                },
            ) {
                Ok(WifiReply::Control) => {
                    Ok(ReplyPayload::WifiControl { enabled })
                }
                Ok(_) => Err(Error::new(
                    ErrorCode::Internal,
                    "Wi-Fi endpoint returned the wrong control reply",
                    Retryability::Never,
                )),
                Err(error) => Err(error),
            }
        }
        Command::WifiConnect {
            ssid,
            password,
            hidden,
            task_deadline_ms,
        } => {
            let remaining =
                request_deadline.saturating_duration_since(Instant::now());
            let observed = match observation.fresh(remaining) {
                Ok((snapshot, _)) => snapshot,
                Err(error) => return Reply::error(request_id, error),
            };
            let deadline = request_deadline
                .min(Instant::now() + Duration::from_millis(task_deadline_ms));
            submit_wifi_connect(
                &event_tx,
                &operations,
                deadline,
                ssid.clone(),
                password,
                hidden,
                Box::new(observed),
                "wifi_connect",
            )
            .map(|()| ReplyPayload::WifiConnectCompleted { ssid })
        }
    };

    if Instant::now() >= request_deadline
        && !matches!(&result, Err(error) if error.code() == ErrorCode::Timeout)
    {
        return Reply::error(request_id, request_timeout(operation));
    }
    match result {
        Ok(payload) => Reply::success(request_id, payload),
        Err(error) => Reply::error(request_id, error),
    }
}

fn submit_operation(
    event_tx: &EventSender,
    operations: &PendingOperations,
    deadline: Instant,
    event: ApplyEvent,
    operation: &'static str,
) -> Result<(), Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(request_timeout(operation));
    }
    let task_id = TaskId::new();
    let waiter = operations.register(task_id);
    event_tx.send_apply(task_id, 0, Some(remaining), event);
    match waiter.wait(deadline) {
        Ok(result) => result,
        Err(()) => {
            operations.remove(task_id);
            event_tx.cancel_apply(task_id);
            Err(request_timeout(operation))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn submit_wifi_connect(
    event_tx: &EventSender,
    operations: &PendingOperations,
    deadline: Instant,
    ssid: String,
    password: Option<String>,
    hidden: bool,
    snapshot: Box<NetworkState>,
    operation: &'static str,
) -> Result<(), Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(request_timeout(operation));
    }
    let task_id = TaskId::new();
    let waiter = operations.register(task_id);
    event_tx.send_wifi_command(
        task_id,
        0,
        Some(remaining),
        WifiEvent::Connect {
            ssid,
            password,
            hidden,
            snapshot,
        },
    );
    match waiter.wait(deadline) {
        Ok(result) => result,
        Err(()) => {
            operations.remove(task_id);
            event_tx.cancel_wifi_connect(task_id);
            Err(request_timeout(operation))
        }
    }
}

fn query_wifi(
    event_tx: &EventSender,
    queries: &PendingQueries,
    deadline: Instant,
    event: WifiEvent,
) -> Result<WifiReply, Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(request_timeout("status"));
    }
    let task_id = TaskId::new();
    let waiter = queries.register(task_id);
    event_tx.send_wifi_command(task_id, 0, Some(remaining), event);
    match waiter.wait(deadline) {
        Ok(QueryReply::Wifi(result)) => result,
        Ok(_) => Err(Error::new(
            ErrorCode::Internal,
            "Wi-Fi endpoint returned the wrong query reply",
            Retryability::Never,
        )),
        Err(()) => {
            queries.remove(task_id);
            Err(request_timeout("status"))
        }
    }
}

fn query_dhcp4(
    event_tx: &EventSender,
    queries: &PendingQueries,
    deadline: Instant,
) -> Result<zyri_ipc::Dhcp4Status, Error> {
    let task_id = TaskId::new();
    let waiter = queries.register(task_id);
    event_tx.query_dhcp4(
        task_id,
        deadline.saturating_duration_since(Instant::now()),
    );
    match waiter.wait(deadline) {
        Ok(QueryReply::Dhcp4(status)) => Ok(*status),
        Ok(_) => Err(Error::new(
            ErrorCode::Internal,
            "DHCPv4 endpoint returned the wrong query reply",
            Retryability::Never,
        )),
        Err(()) => {
            queries.remove(task_id);
            Err(request_timeout("status"))
        }
    }
}

fn query_dhcp6(
    event_tx: &EventSender,
    queries: &PendingQueries,
    deadline: Instant,
) -> Result<zyri_ipc::Ipv6Status, Error> {
    let task_id = TaskId::new();
    let waiter = queries.register(task_id);
    event_tx.query_dhcp6(
        task_id,
        deadline.saturating_duration_since(Instant::now()),
    );
    match waiter.wait(deadline) {
        Ok(QueryReply::Dhcp6(status)) => Ok(*status),
        Ok(_) => Err(Error::new(
            ErrorCode::Internal,
            "DHCPv6 endpoint returned the wrong query reply",
            Retryability::Never,
        )),
        Err(()) => {
            queries.remove(task_id);
            Err(request_timeout("status"))
        }
    }
}

pub(crate) fn visible_configuration(
    include_secrets: bool,
    configuration: Option<NetworkState>,
) -> Result<Option<String>, Error> {
    let Some(configuration) = configuration else {
        return Ok(None);
    };
    let configuration = if include_secrets {
        configuration
    } else {
        configuration.redacted()
    };
    configuration.to_yaml().map(Some)
}

fn request_timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} request exceeded its deadline"),
        Retryability::AfterDelay,
    )
    .with_context(ErrorContext::default().with_operation(operation))
}

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
