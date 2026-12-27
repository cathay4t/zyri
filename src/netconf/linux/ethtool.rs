// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Instant,
};

use ethtool as ethtool_lib;
use ethtool_lib::{
    EthtoolAttr, EthtoolBit, EthtoolBitset, EthtoolBitsetValue, EthtoolCmd,
    EthtoolError, EthtoolFeatureAttr, EthtoolFeatureGet, EthtoolHandle,
    EthtoolHeaderAttr, EthtoolHeaderFlags, EthtoolMessage,
};
use futures_util::StreamExt;
use zyri::{
    Error, ErrorCause, ErrorCode, EthtoolConfig, EthtoolFeatureConfig, LinkId,
    NetworkOperation, Retryability,
};

const MAX_WARNINGS: usize = 64;

pub(crate) fn is_ethtool_operation(operation: &NetworkOperation) -> bool {
    matches!(operation, NetworkOperation::SetEthtoolFeatures { .. })
}

/// Applies one ethtool mutation within the supplied deadline.
pub(crate) fn execute(
    operation: &NetworkOperation,
    deadline: Instant,
) -> Result<(), Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_error());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            Error::from_io("create ethtool executor runtime", &error)
        })?;
    runtime.block_on(async {
        let (connection, handle, _) =
            ethtool_lib::new_connection().map_err(|error| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("open ethtool netlink socket failed: {error}"),
                    Retryability::AfterDelay,
                )
                .with_cause(
                    ErrorCause::new(error.to_string())
                        .with_code("netlink.ethtool"),
                )
            })?;
        let driver = tokio::spawn(connection);
        let result = tokio::time::timeout(
            remaining,
            execute_with_handle(&handle, operation),
        )
        .await;
        driver.abort();
        match result {
            Ok(result) => result,
            Err(_) => Err(timeout_error()),
        }
    })
}

async fn execute_with_handle(
    handle: &EthtoolHandle,
    operation: &NetworkOperation,
) -> Result<(), Error> {
    match operation {
        NetworkOperation::SetEthtoolFeatures { link, features } => {
            let message = feature_set_message(*link, features)?;
            send_set_message(handle, message).await
        }
        _ => Err(Error::new(
            ErrorCode::Internal,
            "non-ethtool operation passed to ethtool executor",
            Retryability::Never,
        )),
    }
}

fn feature_set_message(
    link: LinkId,
    features: &EthtoolFeatureConfig,
) -> Result<EthtoolMessage, Error> {
    let bits = features
        .iter()
        .map(|(name, value)| EthtoolBit::named(name.clone(), *value))
        .collect::<Vec<_>>();
    let wanted = EthtoolBitset::new(
        0,
        EthtoolBitsetValue::Bits {
            bits,
            no_mask: false,
        },
    );
    Ok(EthtoolMessage::new(
        EthtoolCmd::FeatureSet,
        vec![
            EthtoolAttr::Feature(EthtoolFeatureAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(link.ifindex),
                EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
            ])),
            EthtoolAttr::Feature(EthtoolFeatureAttr::Wanted(wanted)),
        ],
    ))
}

async fn send_set_message(
    handle: &EthtoolHandle,
    message: EthtoolMessage,
) -> Result<(), Error> {
    use ethtool_lib::{
        packet_core::{
            NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
        },
        packet_generic::GenlMessage,
    };

    let mut netlink = NetlinkMessage::from(GenlMessage::from_payload(message));
    netlink.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut stream = handle.request(netlink).await.map_err(ethtool_error)?;
    while let Some(item) = stream.next().await {
        let reply = item.map_err(ethtool_error)?;
        match reply.payload {
            NetlinkPayload::Error(error) if error.code == 0 => {}
            NetlinkPayload::Error(error) => {
                return Err(ethtool_netlink_error(&error));
            }
            NetlinkPayload::Done(done)
                if matches!(done.code, None | Some(0)) => {}
            NetlinkPayload::Done(done) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!(
                        "ethtool mutation failed with netlink done code {:?}",
                        done.code
                    ),
                    Retryability::AfterDelay,
                )
                .with_cause(
                    ErrorCause::new(format!("{done:?}"))
                        .with_code("netlink.done"),
                ));
            }
            NetlinkPayload::InnerMessage(_) => {}
            other => {
                return Err(Error::new(
                    ErrorCode::Protocol,
                    format!(
                        "unexpected ethtool netlink reply: {}",
                        other.message_type()
                    ),
                    Retryability::Never,
                ));
            }
        }
    }
    Ok(())
}

fn ethtool_error(error: EthtoolError) -> Error {
    match &error {
        EthtoolError::NetlinkError(message) => {
            let errno = message.code.saturating_abs();
            netlink_errno_error(
                errno,
                format!("ethtool mutation failed: {error}"),
                error.to_string(),
            )
        }
        EthtoolError::NetlinkDoneError(done) => {
            let errno = done.code.unwrap_or(0).saturating_abs();
            netlink_errno_error(
                errno,
                format!("ethtool mutation failed: {error}"),
                error.to_string(),
            )
        }
        EthtoolError::InvalidInput(message) => Error::new(
            ErrorCode::InvalidRequest,
            format!("invalid ethtool request: {message}"),
            Retryability::Never,
        ),
        EthtoolError::UnexpectedMessage(_) | EthtoolError::Bug(_) => {
            Error::new(
                ErrorCode::Internal,
                format!("ethtool request failed: {error}"),
                Retryability::Never,
            )
        }
        _ => Error::new(
            ErrorCode::DependencyUnavailable,
            format!("ethtool request failed: {error}"),
            Retryability::AfterDelay,
        )
        .with_cause(
            ErrorCause::new(error.to_string()).with_code("netlink.ethtool"),
        ),
    }
}

fn ethtool_netlink_error(
    message: &ethtool_lib::packet_core::ErrorMessage,
) -> Error {
    let errno = message.code.saturating_abs();
    let detail = format!(
        "ethtool mutation failed: netlink error {} (os error {errno})",
        message.code
    );
    netlink_errno_error(errno, detail.clone(), detail)
}

fn netlink_errno_error(errno: i32, message: String, cause: String) -> Error {
    let (code, retryability, classification) = match errno {
        1 => (ErrorCode::PermissionDenied, Retryability::Never, "eperm"),
        2 | 19 => (ErrorCode::NotFound, Retryability::Never, "notfound"),
        3 => (ErrorCode::Io, Retryability::AfterDelay, "esrch"),
        16 => (
            ErrorCode::Conflict,
            Retryability::AfterExternalChange,
            "ebusy",
        ),
        17 => (
            ErrorCode::AlreadyExists,
            Retryability::AfterExternalChange,
            "eexist",
        ),
        22 => (ErrorCode::InvalidRequest, Retryability::Never, "einval"),
        95 => (
            ErrorCode::UnsupportedCapability,
            Retryability::Never,
            "eopnotsupp",
        ),
        110 => (ErrorCode::Timeout, Retryability::AfterDelay, "etimedout"),
        _ => (ErrorCode::Io, Retryability::AfterDelay, "netlink"),
    };
    Error::new(code, message, retryability).with_cause(
        ErrorCause::new(cause).with_code(format!("netlink.{classification}")),
    )
}

fn timeout_error() -> Error {
    Error::new(
        ErrorCode::Timeout,
        "ethtool mutation exceeded its deadline",
        Retryability::AfterDelay,
    )
}

/// Queries ethtool configuration for every link in the snapshot.
pub(crate) async fn read_configs(
    links: &[(u32, String)],
    warnings: &mut Vec<String>,
) -> HashMap<u32, EthtoolConfig> {
    let mut configs = HashMap::new();
    if links.is_empty() {
        return configs;
    }
    let (connection, handle, _) = match ethtool_lib::new_connection() {
        Ok(value) => value,
        Err(error) => {
            push_warning(
                warnings,
                format!("open ethtool netlink socket failed: {error}"),
            );
            return configs;
        }
    };
    let driver = tokio::spawn(connection);
    let name_to_index = links
        .iter()
        .map(|(ifindex, name)| (name.clone(), *ifindex))
        .collect::<HashMap<_, _>>();
    read_feature_configs(&handle, &name_to_index, &mut configs, warnings).await;
    driver.abort();
    configs
}

async fn read_feature_configs(
    handle: &EthtoolHandle,
    name_to_index: &HashMap<String, u32>,
    configs: &mut HashMap<u32, EthtoolConfig>,
    warnings: &mut Vec<String>,
) {
    let message = EthtoolFeatureGet::new().build();
    let mut stream = handle.feature().get(message).execute();
    while let Some(item) = stream.next().await {
        let reply = match item {
            Ok(reply) => reply,
            Err(error) => {
                if !is_skippable_query_error(&error) {
                    push_warning(
                        warnings,
                        format!("query ethtool features failed: {error}"),
                    );
                }
                break;
            }
        };
        let Some((ifindex, name)) = reply_target(&reply) else {
            continue;
        };
        let Some(ifindex) = ifindex.or_else(|| {
            name.and_then(|name| name_to_index.get(&name).copied())
        }) else {
            continue;
        };
        let Some(feature) = parse_feature_config(&reply) else {
            continue;
        };
        configs.entry(ifindex).or_default().feature = Some(feature);
    }
}

fn reply_target(
    message: &EthtoolMessage,
) -> Option<(Option<u32>, Option<String>)> {
    for attr in &message.attrs {
        let headers = match attr {
            EthtoolAttr::Feature(EthtoolFeatureAttr::Header(headers)) => {
                headers
            }
            _ => continue,
        };
        let mut index = None;
        let mut name = None;
        for header in headers {
            match header {
                EthtoolHeaderAttr::DevIndex(value) => index = Some(*value),
                EthtoolHeaderAttr::DevName(value) => name = Some(value.clone()),
                _ => {}
            }
        }
        return Some((index, name));
    }
    None
}

fn parse_feature_config(
    message: &EthtoolMessage,
) -> Option<EthtoolFeatureConfig> {
    let mut fixed = BTreeSet::new();
    let mut changeable = BTreeMap::new();
    for attr in &message.attrs {
        let EthtoolAttr::Feature(feature) = attr else {
            continue;
        };
        match feature {
            EthtoolFeatureAttr::NoChange(bitset) => {
                for (_, name, _) in bitset.iter_bits() {
                    if let Some(name) = name {
                        fixed.insert(name.to_owned());
                    }
                }
            }
            EthtoolFeatureAttr::Hw(bitset) => {
                for (_, name, value) in bitset.iter_bits() {
                    let Some(name) = name else {
                        continue;
                    };
                    if value {
                        changeable.insert(name.to_owned(), false);
                    } else {
                        fixed.insert(name.to_owned());
                    }
                }
            }
            EthtoolFeatureAttr::Active(bitset) => {
                for (_, name, _) in bitset.iter_bits() {
                    let Some(name) = name else {
                        continue;
                    };
                    if changeable.contains_key(name) {
                        changeable.insert(name.to_owned(), true);
                    }
                }
            }
            _ => {}
        }
    }
    changeable.retain(|name, _| !fixed.contains(name));
    if changeable.is_empty() {
        None
    } else {
        Some(EthtoolFeatureConfig::from(changeable))
    }
}

fn is_skippable_query_error(error: &EthtoolError) -> bool {
    match error {
        EthtoolError::NetlinkError(message) => {
            matches!(message.code.saturating_abs(), 1 | 19 | 22 | 95)
        }
        EthtoolError::NetlinkDoneError(done) => {
            matches!(done.code.unwrap_or(0).saturating_abs(), 1 | 19 | 22 | 95)
        }
        _ => false,
    }
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    }
}

#[cfg(test)]
#[path = "../unit_tests/linux/ethtool.rs"]
mod tests;
