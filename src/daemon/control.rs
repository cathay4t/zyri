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
    switch::{ApplyEvent, TaskId},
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
        Command::Status {
            include_secrets,
            fresh,
        } => {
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
            let observation = if fresh {
                let remaining =
                    request_deadline.saturating_duration_since(Instant::now());
                observation
                    .fresh(remaining)
                    .map(|(snapshot, health)| (Some(snapshot), Some(health)))
            } else {
                Ok(observation
                    .cached()
                    .map_or((None, None), |(snapshot, health)| {
                        (Some(snapshot), Some(health))
                    }))
            };
            let (mut observed, observation_health) = match observation {
                Ok(observation) => observation,
                Err(error) => return Reply::error(request_id, error),
            };
            if let Some(snapshot) = observed.as_mut() {
                configuration.overlay_wifi(snapshot);
            }
            let wifi = configuration.wifi_status(observed.as_ref());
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
                    resolver: configuration.resolver_facts(),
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
                let mut observed = match observation.cached() {
                    Some((snapshot, _)) => snapshot,
                    None => {
                        let remaining = request_deadline
                            .saturating_duration_since(Instant::now());
                        match observation.fresh(remaining) {
                            Ok((snapshot, _)) => snapshot,
                            Err(error) => {
                                return Reply::error(request_id, error);
                            }
                        }
                    }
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
                let mut observed = match observation.cached() {
                    Some((snapshot, _)) => snapshot,
                    None => {
                        let remaining = request_deadline
                            .saturating_duration_since(Instant::now());
                        match observation.fresh(remaining) {
                            Ok((snapshot, _)) => snapshot,
                            Err(error) => {
                                return Reply::error(request_id, error);
                            }
                        }
                    }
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
            if !dump && !configuration.wifi_enabled() {
                return Reply::error(
                    request_id,
                    Error::new(
                        ErrorCode::Conflict,
                        "WIFI is off",
                        Retryability::AfterExternalChange,
                    ),
                );
            }
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => {
                            return Reply::error(request_id, error);
                        }
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            let wifi = configuration.wifi_status(Some(&observed));
            let available = observed
                .interfaces
                .iter()
                .filter(|interface| {
                    interface.iface_type() == zyri::InterfaceType::WifiPhy
                })
                .map(|interface| interface.name().to_owned())
                .collect::<Vec<_>>();
            if let Some(interface) = interface.as_deref()
                && !available.iter().any(|name| name == interface)
            {
                return Reply::error(
                    request_id,
                    invalid_request(format!(
                        "Wi-Fi interface {interface:?} is not present"
                    )),
                );
            }
            let interfaces = interface
                .as_ref()
                .map_or_else(|| available.clone(), |name| vec![name.clone()]);
            let mut hidden = hidden_ssids;
            if !dump {
                for link in &wifi.links {
                    if let Some(observed) = &link.observed
                        && !hidden.contains(&observed.ssid)
                    {
                        hidden.push(observed.ssid.clone());
                    }
                }
            }
            let results = match zyri_netconf::scan(&interfaces, &hidden, dump) {
                Ok(results) => results,
                Err(error) => return Reply::error(request_id, error),
            };
            let mut active_ssids = wifi
                .links
                .iter()
                .filter_map(|link| {
                    link.observed.as_ref().map(|observed| observed.ssid.clone())
                })
                .collect::<Vec<_>>();
            active_ssids.sort();
            active_ssids.dedup();
            Ok(ReplyPayload::WifiScan {
                results,
                active_ssids,
            })
        }
        Command::WifiControl { enabled } => {
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => return Reply::error(request_id, error),
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            match configuration.wifi_control(enabled, &observed) {
                Ok(()) => Ok(ReplyPayload::WifiControl { enabled }),
                Err(error) => Err(error),
            }
        }
        Command::WifiConnect {
            ssid,
            password,
            hidden,
            task_deadline_ms,
        } => {
            if !configuration.wifi_enabled() {
                return Reply::error(
                    request_id,
                    Error::new(
                        ErrorCode::Conflict,
                        "WIFI is off",
                        Retryability::AfterExternalChange,
                    ),
                );
            }
            let mut observed = match observation.cached() {
                Some((snapshot, _)) => snapshot,
                None => {
                    let remaining = request_deadline
                        .saturating_duration_since(Instant::now());
                    match observation.fresh(remaining) {
                        Ok((snapshot, _)) => snapshot,
                        Err(error) => return Reply::error(request_id, error),
                    }
                }
            };
            configuration.overlay_wifi(&mut observed);
            let deadline = request_deadline
                .min(Instant::now() + Duration::from_millis(task_deadline_ms));
            submit_operation(
                &event_tx,
                &operations,
                deadline,
                ApplyEvent::WifiConnect {
                    ssid: ssid.clone(),
                    password,
                    hidden,
                    snapshot: Box::new(observed),
                },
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
