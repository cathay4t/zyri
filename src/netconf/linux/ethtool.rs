// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Instant,
};

use ethtool as ethtool_lib;
use ethtool_lib::{
    EthtoolAttr, EthtoolBit, EthtoolBitset, EthtoolBitsetValue, EthtoolCmd,
    EthtoolCoalesceAttr, EthtoolCoalesceGet, EthtoolError, EthtoolFeatureAttr,
    EthtoolFeatureGet, EthtoolFecAttr, EthtoolFecGet,
    EthtoolFecMode as KernelFecMode, EthtoolHandle, EthtoolHeaderAttr,
    EthtoolHeaderFlags, EthtoolMessage, EthtoolRingAttr, EthtoolRingGet,
};
use futures_util::StreamExt;
use zyri::{
    Error, ErrorCause, ErrorCode, EthtoolCoalesceConfig, EthtoolConfig,
    EthtoolFeatureConfig, EthtoolFecConfig, EthtoolFecMode, EthtoolRingConfig,
    LinkId, NetworkOperation, Retryability,
};

const MAX_WARNINGS: usize = 64;

pub(crate) fn is_ethtool_operation(operation: &NetworkOperation) -> bool {
    matches!(
        operation,
        NetworkOperation::SetEthtoolFeatures { .. }
            | NetworkOperation::SetEthtoolCoalesce { .. }
            | NetworkOperation::SetEthtoolRing { .. }
            | NetworkOperation::SetEthtoolFec { .. }
    )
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
        NetworkOperation::SetEthtoolCoalesce { link, config } => {
            let message = coalesce_set_message(*link, config);
            send_set_message(handle, message).await
        }
        NetworkOperation::SetEthtoolRing { link, config } => {
            let message = ring_set_message(*link, config);
            send_set_message(handle, message).await
        }
        NetworkOperation::SetEthtoolFec { link, config } => {
            let message = fec_set_message(*link, config);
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

fn coalesce_set_message(
    link: LinkId,
    config: &EthtoolCoalesceConfig,
) -> EthtoolMessage {
    let mut attrs =
        vec![EthtoolAttr::Coalesce(EthtoolCoalesceAttr::Header(vec![
            EthtoolHeaderAttr::DevIndex(link.ifindex),
            EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
        ]))];
    if let Some(value) = config.adaptive_rx {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::UseAdaptiveRx(
            value,
        )));
    }
    if let Some(value) = config.adaptive_tx {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::UseAdaptiveTx(
            value,
        )));
    }
    if let Some(value) = config.pkt_rate_high {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::PktRateHigh(
            value,
        )));
    }
    if let Some(value) = config.pkt_rate_low {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::PktRateLow(
            value,
        )));
    }
    if let Some(value) = config.rx_frames {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxMaxFrames(
            value,
        )));
    }
    if let Some(value) = config.rx_frames_high {
        attrs.push(EthtoolAttr::Coalesce(
            EthtoolCoalesceAttr::RxMaxFramesHigh(value),
        ));
    }
    if let Some(value) = config.rx_frames_irq {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxMaxFramesIrq(
            value,
        )));
    }
    if let Some(value) = config.rx_frames_low {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxMaxFramesLow(
            value,
        )));
    }
    if let Some(value) = config.rx_usecs {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecs(value)));
    }
    if let Some(value) = config.rx_usecs_high {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecsHigh(
            value,
        )));
    }
    if let Some(value) = config.rx_usecs_irq {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecsIrq(
            value,
        )));
    }
    if let Some(value) = config.rx_usecs_low {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecsLow(
            value,
        )));
    }
    if let Some(value) = config.sample_interval {
        attrs.push(EthtoolAttr::Coalesce(
            EthtoolCoalesceAttr::RateSampleInterval(value),
        ));
    }
    if let Some(value) = config.stats_block_usecs {
        attrs.push(EthtoolAttr::Coalesce(
            EthtoolCoalesceAttr::StatsBlockUsecs(value),
        ));
    }
    if let Some(value) = config.tx_frames {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxMaxFrames(
            value,
        )));
    }
    if let Some(value) = config.tx_frames_high {
        attrs.push(EthtoolAttr::Coalesce(
            EthtoolCoalesceAttr::TxMaxFramesHigh(value),
        ));
    }
    if let Some(value) = config.tx_frames_irq {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxMaxFramesIrq(
            value,
        )));
    }
    if let Some(value) = config.tx_frames_low {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxMaxFramesLow(
            value,
        )));
    }
    if let Some(value) = config.tx_usecs {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxUsecs(value)));
    }
    if let Some(value) = config.tx_usecs_high {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxUsecsHigh(
            value,
        )));
    }
    if let Some(value) = config.tx_usecs_irq {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxUsecsIrq(
            value,
        )));
    }
    if let Some(value) = config.tx_usecs_low {
        attrs.push(EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxUsecsLow(
            value,
        )));
    }
    EthtoolMessage::new(EthtoolCmd::CoalesceSet, attrs)
}

fn ring_set_message(
    link: LinkId,
    config: &EthtoolRingConfig,
) -> EthtoolMessage {
    let mut attrs = vec![EthtoolAttr::Ring(EthtoolRingAttr::Header(vec![
        EthtoolHeaderAttr::DevIndex(link.ifindex),
        EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
    ]))];
    if let Some(value) = config.rx {
        attrs.push(EthtoolAttr::Ring(EthtoolRingAttr::Rx(value)));
    }
    if let Some(value) = config.rx_jumbo {
        attrs.push(EthtoolAttr::Ring(EthtoolRingAttr::RxJumbo(value)));
    }
    if let Some(value) = config.rx_mini {
        attrs.push(EthtoolAttr::Ring(EthtoolRingAttr::RxMini(value)));
    }
    if let Some(value) = config.tx {
        attrs.push(EthtoolAttr::Ring(EthtoolRingAttr::Tx(value)));
    }
    EthtoolMessage::new(EthtoolCmd::RingSet, attrs)
}

fn fec_set_message(link: LinkId, config: &EthtoolFecConfig) -> EthtoolMessage {
    let mut attrs = vec![EthtoolAttr::Fec(EthtoolFecAttr::Header(vec![
        EthtoolHeaderAttr::DevIndex(link.ifindex),
        EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
    ]))];
    if config.auto != Some(true)
        && let Some(mode) = config.mode
    {
        let bit = match mode {
            EthtoolFecMode::Off => u32::from(KernelFecMode::None),
            EthtoolFecMode::Rs => u32::from(KernelFecMode::Rs),
            EthtoolFecMode::Baser => u32::from(KernelFecMode::Baser),
            EthtoolFecMode::Llrs => u32::from(KernelFecMode::Llrs),
        };
        let modes = EthtoolBitset::new(
            0,
            EthtoolBitsetValue::Bits {
                bits: vec![EthtoolBit::new(bit, None, true)],
                no_mask: true,
            },
        );
        attrs.push(EthtoolAttr::Fec(EthtoolFecAttr::Modes(modes)));
    }
    if let Some(auto) = config.auto {
        attrs.push(EthtoolAttr::Fec(EthtoolFecAttr::Auto(auto)));
    }
    EthtoolMessage::new(EthtoolCmd::FecSet, attrs)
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
    read_coalesce_configs(&handle, &name_to_index, &mut configs, warnings)
        .await;
    read_ring_configs(&handle, &name_to_index, &mut configs, warnings).await;
    read_fec_configs(&handle, &name_to_index, &mut configs, warnings).await;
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

async fn read_coalesce_configs(
    handle: &EthtoolHandle,
    name_to_index: &HashMap<String, u32>,
    configs: &mut HashMap<u32, EthtoolConfig>,
    warnings: &mut Vec<String>,
) {
    let message = EthtoolCoalesceGet::new().build();
    let mut stream = handle.coalesce().get(message).execute();
    while let Some(item) = stream.next().await {
        let reply = match item {
            Ok(reply) => reply,
            Err(error) => {
                if !is_skippable_query_error(&error) {
                    push_warning(
                        warnings,
                        format!("query ethtool coalesce failed: {error}"),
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
        let Some(coalesce) = parse_coalesce_config(&reply) else {
            continue;
        };
        configs.entry(ifindex).or_default().coalesce = Some(coalesce);
    }
}

async fn read_ring_configs(
    handle: &EthtoolHandle,
    name_to_index: &HashMap<String, u32>,
    configs: &mut HashMap<u32, EthtoolConfig>,
    warnings: &mut Vec<String>,
) {
    let message = EthtoolRingGet::new().build();
    let mut stream = handle.ring().get(message).execute();
    while let Some(item) = stream.next().await {
        let reply = match item {
            Ok(reply) => reply,
            Err(error) => {
                if !is_skippable_query_error(&error) {
                    push_warning(
                        warnings,
                        format!("query ethtool ring failed: {error}"),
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
        let Some(ring) = parse_ring_config(&reply) else {
            continue;
        };
        configs.entry(ifindex).or_default().ring = Some(ring);
    }
}

async fn read_fec_configs(
    handle: &EthtoolHandle,
    name_to_index: &HashMap<String, u32>,
    configs: &mut HashMap<u32, EthtoolConfig>,
    warnings: &mut Vec<String>,
) {
    let message = EthtoolFecGet::new().build();
    let mut stream = handle.fec().get(message).execute();
    while let Some(item) = stream.next().await {
        let reply = match item {
            Ok(reply) => reply,
            Err(error) => {
                if !is_skippable_query_error(&error) {
                    push_warning(
                        warnings,
                        format!("query ethtool FEC failed: {error}"),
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
        let Some(fec) = parse_fec_config(&reply) else {
            continue;
        };
        configs.entry(ifindex).or_default().fec = Some(fec);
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
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::Header(headers)) => {
                headers
            }
            EthtoolAttr::Ring(EthtoolRingAttr::Header(headers)) => headers,
            EthtoolAttr::Fec(EthtoolFecAttr::Header(headers)) => headers,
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

fn parse_coalesce_config(
    message: &EthtoolMessage,
) -> Option<EthtoolCoalesceConfig> {
    let mut config = EthtoolCoalesceConfig::default();
    for attr in &message.attrs {
        let EthtoolAttr::Coalesce(attr) = attr else {
            continue;
        };
        match attr {
            EthtoolCoalesceAttr::RxUsecs(value) => {
                config.rx_usecs = Some(*value)
            }
            EthtoolCoalesceAttr::RxMaxFrames(value) => {
                config.rx_frames = Some(*value)
            }
            EthtoolCoalesceAttr::RxUsecsIrq(value) => {
                config.rx_usecs_irq = Some(*value)
            }
            EthtoolCoalesceAttr::RxMaxFramesIrq(value) => {
                config.rx_frames_irq = Some(*value)
            }
            EthtoolCoalesceAttr::TxUsecs(value) => {
                config.tx_usecs = Some(*value)
            }
            EthtoolCoalesceAttr::TxMaxFrames(value) => {
                config.tx_frames = Some(*value)
            }
            EthtoolCoalesceAttr::TxUsecsIrq(value) => {
                config.tx_usecs_irq = Some(*value)
            }
            EthtoolCoalesceAttr::TxMaxFramesIrq(value) => {
                config.tx_frames_irq = Some(*value)
            }
            EthtoolCoalesceAttr::StatsBlockUsecs(value) => {
                config.stats_block_usecs = Some(*value)
            }
            EthtoolCoalesceAttr::UseAdaptiveRx(value) => {
                config.adaptive_rx = Some(*value)
            }
            EthtoolCoalesceAttr::UseAdaptiveTx(value) => {
                config.adaptive_tx = Some(*value)
            }
            EthtoolCoalesceAttr::PktRateLow(value) => {
                config.pkt_rate_low = Some(*value)
            }
            EthtoolCoalesceAttr::RxUsecsLow(value) => {
                config.rx_usecs_low = Some(*value)
            }
            EthtoolCoalesceAttr::RxMaxFramesLow(value) => {
                config.rx_frames_low = Some(*value)
            }
            EthtoolCoalesceAttr::TxUsecsLow(value) => {
                config.tx_usecs_low = Some(*value)
            }
            EthtoolCoalesceAttr::TxMaxFramesLow(value) => {
                config.tx_frames_low = Some(*value)
            }
            EthtoolCoalesceAttr::PktRateHigh(value) => {
                config.pkt_rate_high = Some(*value)
            }
            EthtoolCoalesceAttr::RxUsecsHigh(value) => {
                config.rx_usecs_high = Some(*value)
            }
            EthtoolCoalesceAttr::RxMaxFramesHigh(value) => {
                config.rx_frames_high = Some(*value)
            }
            EthtoolCoalesceAttr::TxUsecsHigh(value) => {
                config.tx_usecs_high = Some(*value)
            }
            EthtoolCoalesceAttr::TxMaxFramesHigh(value) => {
                config.tx_frames_high = Some(*value)
            }
            EthtoolCoalesceAttr::RateSampleInterval(value) => {
                config.sample_interval = Some(*value)
            }
            _ => {}
        }
    }
    (!config.is_empty()).then_some(config)
}

fn parse_ring_config(message: &EthtoolMessage) -> Option<EthtoolRingConfig> {
    let mut config = EthtoolRingConfig::default();
    for attr in &message.attrs {
        let EthtoolAttr::Ring(attr) = attr else {
            continue;
        };
        match attr {
            EthtoolRingAttr::Rx(value) => config.rx = Some(*value),
            EthtoolRingAttr::RxMax(value) => config.rx_max = Some(*value),
            EthtoolRingAttr::RxJumbo(value) => config.rx_jumbo = Some(*value),
            EthtoolRingAttr::RxJumboMax(value) => {
                config.rx_jumbo_max = Some(*value)
            }
            EthtoolRingAttr::RxMini(value) => config.rx_mini = Some(*value),
            EthtoolRingAttr::RxMiniMax(value) => {
                config.rx_mini_max = Some(*value)
            }
            EthtoolRingAttr::Tx(value) => config.tx = Some(*value),
            EthtoolRingAttr::TxMax(value) => config.tx_max = Some(*value),
            _ => {}
        }
    }
    (!config.is_empty()).then_some(config)
}

fn parse_fec_config(message: &EthtoolMessage) -> Option<EthtoolFecConfig> {
    let mut config = EthtoolFecConfig::default();
    for attr in &message.attrs {
        let EthtoolAttr::Fec(attr) = attr else {
            continue;
        };
        match attr {
            EthtoolFecAttr::Auto(value) => config.auto = Some(*value),
            EthtoolFecAttr::Active(mode) => {
                config.mode = match mode {
                    KernelFecMode::None => Some(EthtoolFecMode::Off),
                    KernelFecMode::Rs => Some(EthtoolFecMode::Rs),
                    KernelFecMode::Baser => Some(EthtoolFecMode::Baser),
                    KernelFecMode::Llrs => Some(EthtoolFecMode::Llrs),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    (!config.is_empty()).then_some(config)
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
