// SPDX-License-Identifier: Apache-2.0

use crate::{
    ErrorCode, EthtoolCoalesceConfig, EthtoolConfig, EthtoolFeatureConfig,
    EthtoolFecConfig, EthtoolFecMode, EthtoolRingConfig, InterfaceKind,
    LinkSelector, MergedNetworkState, NetworkOperation, NetworkState,
    tests::support::{interface, live_interface, running_state},
    verify_plan_details,
};

fn features<const N: usize>(
    entries: [(&str, bool); N],
) -> EthtoolFeatureConfig {
    entries
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

fn ethtool_feature(feature: EthtoolFeatureConfig) -> EthtoolConfig {
    EthtoolConfig {
        feature: Some(feature),
        ..Default::default()
    }
}

fn desired_with_ethtool(ethtool: EthtoolConfig) -> NetworkState {
    let mut interface = interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        Some(1500),
        Some("02:00:00:00:00:01".to_owned()),
        Vec::new(),
        None,
        None,
    );
    interface.base_mut().ethtool = Some(ethtool);
    NetworkState::from_interfaces(vec![interface])
}

fn desired_with_features(feature: EthtoolFeatureConfig) -> NetworkState {
    desired_with_ethtool(ethtool_feature(feature))
}

fn observed_with_ethtool(ethtool: Option<EthtoolConfig>) -> NetworkState {
    let mut link = live_interface(7, "eth0", InterfaceKind::Ethernet, true);
    link.base_mut().ethtool = ethtool;
    running_state(vec![link])
}

fn observed_with_features(
    feature: Option<EthtoolFeatureConfig>,
) -> NetworkState {
    observed_with_ethtool(feature.map(ethtool_feature))
}

#[test]
fn ethtool_feature_parses_bool_like_values_and_sorts_output() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    feature:
      tx-tcp-segmentation: "true"
      rx-gro: 0
      rx-lro: false
"#,
    )
    .expect("parse ethtool feature state");
    let feature = state
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.feature.as_ref())
        .expect("feature config");
    assert_eq!(feature.get("tx-tcp-segmentation"), Some(&true));
    assert_eq!(feature.get("rx-gro"), Some(&false));
    assert_eq!(feature.get("rx-lro"), Some(&false));

    let yaml = state.to_yaml().expect("serialize ethtool feature state");
    let rx_gro = yaml.find("rx-gro").expect("rx-gro");
    let rx_lro = yaml.find("rx-lro").expect("rx-lro");
    let tso = yaml.find("tx-tcp-segmentation").expect("tso");
    assert!(rx_gro < rx_lro && rx_lro < tso, "{yaml}");
}

#[test]
fn ethtool_feature_rejects_invalid_values() {
    let result = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    feature:
      rx-gro: maybe
"#,
    );
    assert!(result.is_err());
}

#[test]
fn ethtool_feature_alias_canonicalizes_and_rejects_conflicts() {
    let mut state = desired_with_features(features([("gro", true)]));
    let observed = observed_with_features(Some(features([("rx-gro", false)])));
    let merged = MergedNetworkState::from_observed(
        state.clone(),
        None,
        observed.clone(),
    )
    .expect("merged state");
    let saved = merged.gen_state_for_save();
    let feature = saved
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.feature.as_ref())
        .expect("saved feature");
    assert_eq!(feature.get("rx-gro"), Some(&true));
    assert_eq!(feature.get("gro"), None);
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::SetEthtoolFeatures { features, .. }
                    if features.get("rx-gro") == Some(&true)
                        && features.get("gro").is_none()
            )
        })
    }));

    state = desired_with_features(features([("rx-gro", true), ("gro", false)]));
    let error = MergedNetworkState::from_observed(state, None, observed)
        .expect_err("conflicting alias must fail");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[test]
fn ethtool_feature_partial_merge_preserves_saved_features() {
    let mut base =
        desired_with_features(features([("rx-gro", true), ("rx-lro", false)]));
    let fragment = desired_with_features(features([("rx-lro", true)]));
    let merged = crate::merge_network_states(base.clone(), fragment)
        .expect("merge feature fragment");
    let feature = merged
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.feature.as_ref())
        .expect("merged feature");
    assert_eq!(feature.get("rx-gro"), Some(&true));
    assert_eq!(feature.get("rx-lro"), Some(&true));

    base = desired_with_features(features([("rx-gro", false)]));
    let merged = crate::merge_network_states(base, NetworkState::empty())
        .expect("merge empty fragment");
    assert_eq!(
        merged
            .interface_by_name("eth0")
            .expect("eth0")
            .base()
            .ethtool
            .as_ref()
            .and_then(|config| config.feature.as_ref())
            .and_then(|feature| feature.get("rx-gro")),
        Some(&false)
    );
}

#[test]
fn ethtool_feature_plans_changes_inverse_and_verification() {
    let desired = desired_with_features(features([("rx-gro", true)]));
    let observed = observed_with_features(Some(features([
        ("rx-gro", false),
        ("rx-lro", true),
    ])));
    let merged =
        MergedNetworkState::from_observed(desired, None, observed.clone())
            .expect("merged state");
    let plan = merged.plan().expect("plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .find(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetEthtoolFeatures { .. }
            )
        })
        .expect("feature operation");
    match &operation.operation {
        NetworkOperation::SetEthtoolFeatures { features, .. } => {
            assert_eq!(features.get("rx-gro"), Some(&true));
            assert_eq!(features.get("rx-lro"), None);
        }
        _ => unreachable!(),
    }
    match operation.inverse() {
        NetworkOperation::SetEthtoolFeatures { features, .. } => {
            assert_eq!(features.get("rx-gro"), Some(&false));
        }
        _ => unreachable!(),
    }
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetAdminState { .. }
                    | NetworkOperation::SetMtu { .. }
                    | NetworkOperation::SetMacAddress { .. }
            )
        })
    }));
    assert_ne!(
        verify_plan_details(&plan, &observed),
        Vec::new(),
        "old observed state must fail verification"
    );
    let mut updated = observed;
    updated
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .ethtool = Some(ethtool_feature(features([
        ("rx-gro", true),
        ("rx-lro", true),
    ])));
    assert!(verify_plan_details(&plan, &updated).is_empty());
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|planned| {
            crate::operation_is_satisfied(&planned.operation, &updated)
        })
    }));
}

#[test]
fn ethtool_feature_matching_state_produces_no_operation() {
    let desired = desired_with_features(features([("rx-gro", true)]));
    let observed = observed_with_features(Some(features([
        ("rx-gro", true),
        ("rx-lro", false),
    ])));
    let merged = MergedNetworkState::from_observed(
        desired,
        Some(observed_with_features(Some(features([("rx-gro", true)])))),
        observed.clone(),
    )
    .expect("merged state");
    let plan = merged.plan().expect("plan");
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetEthtoolFeatures { .. }
            )
        })
    }));
    assert!(verify_plan_details(&plan, &observed).is_empty());
}

#[test]
fn ethtool_feature_requires_readable_and_supported_state() {
    let desired = desired_with_features(features([("rx-gro", true)]));
    let error = MergedNetworkState::from_observed(
        desired.clone(),
        None,
        observed_with_features(None),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing observed ethtool state must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    let error = MergedNetworkState::from_observed(
        desired,
        None,
        observed_with_features(Some(features([("rx-lro", false)]))),
    )
    .expect("merged state")
    .plan()
    .expect_err("unsupported feature must fail");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
}

#[test]
fn planning_context_profile_does_not_reapply_saved_ethtool() {
    let mut desired = desired_with_features(features([("rx-gro", true)]));
    let mut saved = desired.clone();
    saved
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .ethtool = Some(ethtool_feature(features([("rx-gro", true)])));
    let observed = observed_with_features(Some(features([("rx-gro", false)])));
    let mut route_only = NetworkState::empty();
    route_only.routes = crate::Routes {
        running: None,
        config: Some(vec![crate::RouteEntry {
            state: None,
            destination: Some("198.51.100.0/24".to_owned()),
            next_hop_interface: Some("lan".to_owned()),
            next_hop_address: None,
            metric: None,
            table_id: Some(254),
            route_type: None,
            source: None,
            ..Default::default()
        }]),
    };
    let merged = MergedNetworkState::new(route_only, observed, Some(saved))
        .expect("merged route-only apply");
    let plan = merged.plan().expect("plan");
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetEthtoolFeatures { .. }
            )
        })
    }));
    desired = merged.gen_state_for_save();
    assert_eq!(
        desired
            .interface_by_name("eth0")
            .expect("eth0")
            .base()
            .ethtool
            .as_ref()
            .and_then(|config| config.feature.as_ref())
            .and_then(|feature| feature.get("rx-gro")),
        Some(&true)
    );
}

#[test]
fn ethtool_feature_config_validation_rejects_bad_names() {
    let state = desired_with_features(features([("bad\nname", true)]));
    let error = state.validate().expect_err("bad feature name");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    let state = desired_with_features(features([(
        "a-very-long-feature-name-exceeding-kernel-limit",
        true,
    )]));
    let error = state.validate().expect_err("too long feature name");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

fn ethtool_coalesce(coalesce: EthtoolCoalesceConfig) -> EthtoolConfig {
    EthtoolConfig {
        coalesce: Some(coalesce),
        ..Default::default()
    }
}

#[test]
fn ethtool_coalesce_parses_documented_fields() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    coalesce:
      adaptive-rx: "0"
      adaptive-tx: "1"
      pkt-rate-high: "101"
      pkt-rate-low: "102"
      rx-frames: "103"
      rx-frames-high: "104"
      rx-frames-irq: "105"
      rx-frames-low: "106"
      rx-usecs: "107"
      rx-usecs-high: "108"
      rx-usecs-irq: "109"
      rx-usecs-low: "110"
      sample-interval: "111"
      stats-block-usecs: "112"
      tx-frames: "113"
      tx-frames-high: "114"
      tx-frames-irq: "115"
      tx-frames-low: "116"
      tx-usecs: "117"
      tx-usecs-high: "118"
      tx-usecs-irq: "119"
      tx-usecs-low: "120"
"#,
    )
    .expect("parse coalesce state");
    let coalesce = state
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.coalesce.as_ref())
        .expect("coalesce config");
    assert_eq!(coalesce.adaptive_rx, Some(false));
    assert_eq!(coalesce.adaptive_tx, Some(true));
    assert_eq!(coalesce.pkt_rate_high, Some(101));
    assert_eq!(coalesce.pkt_rate_low, Some(102));
    assert_eq!(coalesce.rx_frames, Some(103));
    assert_eq!(coalesce.rx_frames_high, Some(104));
    assert_eq!(coalesce.rx_frames_irq, Some(105));
    assert_eq!(coalesce.rx_frames_low, Some(106));
    assert_eq!(coalesce.rx_usecs, Some(107));
    assert_eq!(coalesce.rx_usecs_high, Some(108));
    assert_eq!(coalesce.rx_usecs_irq, Some(109));
    assert_eq!(coalesce.rx_usecs_low, Some(110));
    assert_eq!(coalesce.sample_interval, Some(111));
    assert_eq!(coalesce.stats_block_usecs, Some(112));
    assert_eq!(coalesce.tx_frames, Some(113));
    assert_eq!(coalesce.tx_frames_high, Some(114));
    assert_eq!(coalesce.tx_frames_irq, Some(115));
    assert_eq!(coalesce.tx_frames_low, Some(116));
    assert_eq!(coalesce.tx_usecs, Some(117));
    assert_eq!(coalesce.tx_usecs_high, Some(118));
    assert_eq!(coalesce.tx_usecs_irq, Some(119));
    assert_eq!(coalesce.tx_usecs_low, Some(120));
}

#[test]
fn ethtool_coalesce_partial_merge_preserves_saved_fields() {
    let base = desired_with_ethtool(ethtool_coalesce(EthtoolCoalesceConfig {
        rx_usecs: Some(10),
        rx_frames: Some(20),
        ..Default::default()
    }));
    let fragment =
        desired_with_ethtool(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_usecs: Some(30),
            ..Default::default()
        }));
    let merged = crate::merge_network_states(base, fragment)
        .expect("merge coalesce fragment");
    let coalesce = merged
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.coalesce.as_ref())
        .expect("merged coalesce");
    assert_eq!(coalesce.rx_usecs, Some(30));
    assert_eq!(coalesce.rx_frames, Some(20));
}

#[test]
fn ethtool_coalesce_plans_only_changed_fields_and_verifies() {
    let desired =
        desired_with_ethtool(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_usecs: Some(30),
            adaptive_rx: Some(true),
            ..Default::default()
        }));
    let observed =
        observed_with_ethtool(Some(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_usecs: Some(10),
            rx_frames: Some(20),
            adaptive_rx: Some(false),
            ..Default::default()
        })));
    let merged =
        MergedNetworkState::from_observed(desired, None, observed.clone())
            .expect("merged state");
    let plan = merged.plan().expect("plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .find(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetEthtoolCoalesce { .. }
            )
        })
        .expect("coalesce operation");
    match &operation.operation {
        NetworkOperation::SetEthtoolCoalesce { config, .. } => {
            assert_eq!(config.rx_usecs, Some(30));
            assert_eq!(config.adaptive_rx, Some(true));
            assert_eq!(config.rx_frames, None);
            assert_eq!(config.adaptive_tx, None);
        }
        _ => unreachable!(),
    }
    match operation.inverse() {
        NetworkOperation::SetEthtoolCoalesce { config, .. } => {
            assert_eq!(config.rx_usecs, Some(10));
            assert_eq!(config.adaptive_rx, Some(false));
            assert_eq!(config.rx_frames, None);
        }
        _ => unreachable!(),
    }
    assert_ne!(verify_plan_details(&plan, &observed), Vec::new());
    let updated =
        observed_with_ethtool(Some(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_usecs: Some(30),
            rx_frames: Some(20),
            adaptive_rx: Some(true),
            ..Default::default()
        })));
    assert!(verify_plan_details(&plan, &updated).is_empty());
}

#[test]
fn ethtool_coalesce_requires_readable_fields() {
    let desired =
        desired_with_ethtool(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_usecs: Some(30),
            ..Default::default()
        }));
    let error = MergedNetworkState::from_observed(
        desired.clone(),
        None,
        observed_with_ethtool(None),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing coalesce state must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    let error = MergedNetworkState::from_observed(
        desired,
        None,
        observed_with_ethtool(Some(ethtool_coalesce(EthtoolCoalesceConfig {
            rx_frames: Some(20),
            ..Default::default()
        }))),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing coalesce field must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
}

fn ethtool_ring(ring: EthtoolRingConfig) -> EthtoolConfig {
    EthtoolConfig {
        ring: Some(ring),
        ..Default::default()
    }
}

#[test]
fn ethtool_ring_parses_documented_fields() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    ring:
      rx: "200"
      rx-max: "201"
      rx-jumbo: "202"
      rx-jumbo-max: "203"
      rx-mini: "204"
      rx-mini-max: "205"
      tx: "206"
      tx-max: "207"
"#,
    )
    .expect("parse ring state");
    let ring = state
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.ring.as_ref())
        .expect("ring config");
    assert_eq!(ring.rx, Some(200));
    assert_eq!(ring.rx_max, Some(201));
    assert_eq!(ring.rx_jumbo, Some(202));
    assert_eq!(ring.rx_jumbo_max, Some(203));
    assert_eq!(ring.rx_mini, Some(204));
    assert_eq!(ring.rx_mini_max, Some(205));
    assert_eq!(ring.tx, Some(206));
    assert_eq!(ring.tx_max, Some(207));
}

#[test]
fn ethtool_ring_partial_merge_preserves_saved_fields() {
    let base = desired_with_ethtool(ethtool_ring(EthtoolRingConfig {
        rx: Some(128),
        tx: Some(256),
        ..Default::default()
    }));
    let fragment = desired_with_ethtool(ethtool_ring(EthtoolRingConfig {
        rx: Some(512),
        ..Default::default()
    }));
    let merged = crate::merge_network_states(base, fragment)
        .expect("merge ring fragment");
    let ring = merged
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.ring.as_ref())
        .expect("merged ring");
    assert_eq!(ring.rx, Some(512));
    assert_eq!(ring.tx, Some(256));
}

#[test]
fn ethtool_ring_plans_only_settable_fields_and_verifies() {
    let desired = desired_with_ethtool(ethtool_ring(EthtoolRingConfig {
        rx: Some(512),
        rx_max: Some(4096),
        rx_jumbo: Some(64),
        ..Default::default()
    }));
    let observed =
        observed_with_ethtool(Some(ethtool_ring(EthtoolRingConfig {
            rx: Some(128),
            rx_max: Some(4096),
            rx_jumbo: Some(64),
            tx: Some(256),
            tx_max: Some(4096),
            ..Default::default()
        })));
    let merged =
        MergedNetworkState::from_observed(desired, None, observed.clone())
            .expect("merged state");
    let plan = merged.plan().expect("plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .find(|planned| {
            matches!(planned.operation, NetworkOperation::SetEthtoolRing { .. })
        })
        .expect("ring operation");
    match &operation.operation {
        NetworkOperation::SetEthtoolRing { config, .. } => {
            assert_eq!(config.rx, Some(512));
            assert_eq!(config.rx_jumbo, None);
            assert_eq!(config.rx_max, None);
            assert_eq!(config.tx, None);
        }
        _ => unreachable!(),
    }
    match operation.inverse() {
        NetworkOperation::SetEthtoolRing { config, .. } => {
            assert_eq!(config.rx, Some(128));
            assert_eq!(config.rx_jumbo, None);
        }
        _ => unreachable!(),
    }
    assert_ne!(verify_plan_details(&plan, &observed), Vec::new());
    let updated =
        observed_with_ethtool(Some(ethtool_ring(EthtoolRingConfig {
            rx: Some(512),
            rx_max: Some(4096),
            rx_jumbo: Some(64),
            tx: Some(256),
            tx_max: Some(4096),
            ..Default::default()
        })));
    assert!(verify_plan_details(&plan, &updated).is_empty());
}

#[test]
fn ethtool_ring_drops_query_only_max_fields_from_desired() {
    let desired = desired_with_ethtool(ethtool_ring(EthtoolRingConfig {
        rx_max: Some(4096),
        ..Default::default()
    }));
    let observed =
        observed_with_ethtool(Some(ethtool_ring(EthtoolRingConfig {
            rx: Some(128),
            rx_max: Some(4096),
            ..Default::default()
        })));
    let merged = MergedNetworkState::from_observed(desired, None, observed)
        .expect("merged state");
    let saved = merged.gen_state_for_save();
    let ring = saved
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.ring.as_ref());
    assert_eq!(ring, None);
}

#[test]
fn ethtool_ring_requires_readable_fields() {
    let desired = desired_with_ethtool(ethtool_ring(EthtoolRingConfig {
        rx: Some(512),
        ..Default::default()
    }));
    let error = MergedNetworkState::from_observed(
        desired.clone(),
        None,
        observed_with_ethtool(None),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing ring state must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    let error = MergedNetworkState::from_observed(
        desired,
        None,
        observed_with_ethtool(Some(ethtool_ring(EthtoolRingConfig {
            tx: Some(256),
            ..Default::default()
        }))),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing ring field must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
}

fn ethtool_fec(fec: EthtoolFecConfig) -> EthtoolConfig {
    EthtoolConfig {
        fec: Some(fec),
        ..Default::default()
    }
}

#[test]
fn ethtool_fec_parses_documented_fields() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    fec:
      auto: "true"
      mode: rs
"#,
    )
    .expect("parse FEC state");
    let fec = state
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.fec.as_ref())
        .expect("FEC config");
    assert_eq!(fec.auto, Some(true));
    assert_eq!(fec.mode, Some(EthtoolFecMode::Rs));

    for (value, expected) in [
        ("off", EthtoolFecMode::Off),
        ("rs", EthtoolFecMode::Rs),
        ("baser", EthtoolFecMode::Baser),
        ("llrs", EthtoolFecMode::Llrs),
    ] {
        let yaml = format!(
            "version: 1\ninterfaces:\n- name: eth0\n  type: ethernet\n  \
             state: up\n  ethtool:\n    fec:\n      mode: {value}\n"
        );
        let state: NetworkState =
            NetworkState::from_yaml(yaml.as_bytes()).expect("parse mode");
        let fec = state
            .interface_by_name("eth0")
            .expect("eth0")
            .base()
            .ethtool
            .as_ref()
            .and_then(|config| config.fec.as_ref())
            .expect("FEC config");
        assert_eq!(fec.mode, Some(expected));
    }
    let invalid = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ethtool:
    fec:
      mode: invalid
"#,
    );
    assert!(invalid.is_err());
}

#[test]
fn ethtool_fec_auto_true_discards_mode_on_apply() {
    let desired = desired_with_ethtool(ethtool_fec(EthtoolFecConfig {
        auto: Some(true),
        mode: Some(EthtoolFecMode::Off),
    }));
    let observed = observed_with_ethtool(Some(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Rs),
    })));
    let merged =
        MergedNetworkState::from_observed(desired, None, observed.clone())
            .expect("merged state");
    let saved = merged.gen_state_for_save();
    let fec = saved
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.fec.as_ref())
        .expect("saved FEC");
    assert_eq!(fec.auto, Some(true));
    assert_eq!(fec.mode, None);

    let plan = merged.plan().expect("plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .find(|planned| {
            matches!(planned.operation, NetworkOperation::SetEthtoolFec { .. })
        })
        .expect("FEC operation");
    match &operation.operation {
        NetworkOperation::SetEthtoolFec { config, .. } => {
            assert_eq!(config.auto, Some(true));
            assert_eq!(config.mode, None);
        }
        _ => unreachable!(),
    }
    let mut updated = observed;
    updated
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .ethtool = Some(ethtool_fec(EthtoolFecConfig {
        auto: Some(true),
        mode: Some(EthtoolFecMode::Rs),
    }));
    assert!(verify_plan_details(&plan, &updated).is_empty());
}

#[test]
fn ethtool_fec_partial_merge_preserves_saved_fields() {
    let base = desired_with_ethtool(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Baser),
    }));
    let fragment = desired_with_ethtool(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        ..Default::default()
    }));
    let merged = crate::merge_network_states(base, fragment)
        .expect("merge FEC fragment");
    let fec = merged
        .interface_by_name("eth0")
        .expect("eth0")
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.fec.as_ref())
        .expect("merged FEC");
    assert_eq!(fec.auto, Some(false));
    assert_eq!(fec.mode, Some(EthtoolFecMode::Baser));
}

#[test]
fn ethtool_fec_plans_mode_changes_and_verifies() {
    let desired = desired_with_ethtool(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Rs),
    }));
    let observed = observed_with_ethtool(Some(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Baser),
    })));
    let merged =
        MergedNetworkState::from_observed(desired, None, observed.clone())
            .expect("merged state");
    let plan = merged.plan().expect("plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .find(|planned| {
            matches!(planned.operation, NetworkOperation::SetEthtoolFec { .. })
        })
        .expect("FEC operation");
    match &operation.operation {
        NetworkOperation::SetEthtoolFec { config, .. } => {
            assert_eq!(config.auto, None);
            assert_eq!(config.mode, Some(EthtoolFecMode::Rs));
        }
        _ => unreachable!(),
    }
    match operation.inverse() {
        NetworkOperation::SetEthtoolFec { config, .. } => {
            assert_eq!(config.auto, None);
            assert_eq!(config.mode, Some(EthtoolFecMode::Baser));
        }
        _ => unreachable!(),
    }
    assert_ne!(verify_plan_details(&plan, &observed), Vec::new());
    let updated = observed_with_ethtool(Some(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Rs),
    })));
    assert!(verify_plan_details(&plan, &updated).is_empty());
}

#[test]
fn ethtool_fec_requires_readable_fields() {
    let desired = desired_with_ethtool(ethtool_fec(EthtoolFecConfig {
        auto: Some(false),
        mode: Some(EthtoolFecMode::Rs),
    }));
    let error = MergedNetworkState::from_observed(
        desired.clone(),
        None,
        observed_with_ethtool(None),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing FEC state must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    let error = MergedNetworkState::from_observed(
        desired,
        None,
        observed_with_ethtool(Some(ethtool_fec(EthtoolFecConfig {
            auto: Some(false),
            mode: None,
        }))),
    )
    .expect("merged state")
    .plan()
    .expect_err("missing FEC mode must fail");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
}
