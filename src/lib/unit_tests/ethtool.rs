// SPDX-License-Identifier: Apache-2.0

use crate::{
    ErrorCode, EthtoolConfig, EthtoolFeatureConfig, InterfaceKind,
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
    }
}

fn desired_with_features(feature: EthtoolFeatureConfig) -> NetworkState {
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
    interface.base_mut().ethtool = Some(ethtool_feature(feature));
    NetworkState::from_interfaces(vec![interface])
}

fn observed_with_features(
    feature: Option<EthtoolFeatureConfig>,
) -> NetworkState {
    let mut link = live_interface(7, "eth0", InterfaceKind::Ethernet, true);
    link.base_mut().ethtool = feature.map(ethtool_feature);
    running_state(vec![link])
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
