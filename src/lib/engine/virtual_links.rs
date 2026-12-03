// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::{
    Error, ErrorCode, ErrorContext, InterfaceKind, NetworkState, ObservedLink,
    ObservedSnapshot, Retryability, VirtualLinkDesired,
    engine::{
        ResourceLeaseKey,
        planner::{
            ManagedVirtualLink, NetworkExpectation, NetworkOperation, Plan,
            PlannedOperation, ResourcePlan,
        },
    },
};

/// Plans creation and deletion of virtual links before layer-3 work.
///
/// Deletions run before creations so a changed veth peer or bond mode can be
/// replaced safely. The returned plan is reversible and can be compensated
/// when a later phase fails.
pub fn plan_virtual_link_phase(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    desired.validate()?;
    if let Some(previous) = previous {
        previous.validate()?;
    }
    let desired_links = desired
        .virtual_links
        .iter()
        .map(|link| (link.profile.as_str(), link))
        .collect::<BTreeMap<_, _>>();
    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    let mut removed_names = BTreeSet::new();

    if let Some(previous) = previous {
        for link in virtual_link_order(previous)?.into_iter().rev() {
            if link.config.is_macsec() {
                continue;
            }
            let unchanged = desired_links
                .get(link.profile.as_str())
                .is_some_and(|desired| {
                    desired.kind() == link.kind()
                        && !desired.config.requires_recreate(&link.config)
                });
            if unchanged {
                continue;
            }
            let Some(profile) = previous.profile(&link.profile) else {
                continue;
            };
            let Some(name) = profile_name(profile) else {
                continue;
            };
            let Some(observed_link) = observed.links.iter().find(|item| {
                item.name == name && observed_kind_matches(item, link.kind())
            }) else {
                continue;
            };
            let managed = ManagedVirtualLink {
                network_namespace: observed.network_namespace,
                profile: link.profile.clone(),
                name: observed_link.name.clone(),
                kind: link.kind(),
                parent: parent_name(previous, &link.config),
                config: link.config.clone(),
            };
            operations.push(PlannedOperation::new(
                NetworkOperation::DeleteVirtualLink(managed.clone()),
                NetworkOperation::CreateVirtualLink(managed),
            ));
            expectations.push(NetworkExpectation::LinkAbsent {
                name: name.to_owned(),
            });
            removed_names.insert(name.to_owned());
        }
    }

    for link in virtual_link_order(desired)? {
        if link.config.is_macsec() {
            continue;
        }
        let Some(profile) = desired.profile(&link.profile) else {
            continue;
        };
        let Some(name) = profile_name(profile) else {
            return Err(invalid(format!(
                "virtual link profile {:?} must use a name selector",
                profile.id
            )));
        };
        if let Some(existing) =
            observed.links.iter().find(|item| item.name == name)
        {
            if !removed_names.contains(name)
                && observed_kind_matches(existing, link.kind())
            {
                continue;
            }
            if !observed_kind_matches(existing, link.kind())
                && !removed_names.contains(name)
            {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "link {name:?} already exists with kind {:?}, not \
                         requested kind {:?}",
                        existing.kind,
                        link.kind()
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
        }
        let managed = ManagedVirtualLink {
            network_namespace: observed.network_namespace,
            profile: link.profile.clone(),
            name: name.to_owned(),
            kind: link.kind(),
            parent: parent_name(desired, &link.config),
            config: link.config.clone(),
        };
        operations.push(PlannedOperation::new(
            NetworkOperation::CreateVirtualLink(managed.clone()),
            NetworkOperation::DeleteVirtualLink(managed),
        ));
        expectations.push(NetworkExpectation::LinkKind {
            name: name.to_owned(),
            kind: link.kind(),
        });
    }

    Ok(plan_from_parts(
        observed,
        operations,
        expectations,
        "virtual-links",
    ))
}

/// Plans controller attachment and detachment after links exist.
pub fn plan_controller_phase(
    desired: &NetworkState,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    desired.validate()?;
    let mut controllers = Vec::new();
    let mut desired_ports = BTreeMap::new();
    for link in &desired.virtual_links {
        if !matches!(link.kind(), InterfaceKind::Bridge | InterfaceKind::Bond) {
            continue;
        }
        let ports = link.config.ports();
        let controller = resolve_observed(desired, &link.profile, observed)?;
        controllers.push(controller.id);
        for port in ports {
            if let Some(existing) =
                desired_ports.insert(port.clone(), link.profile.clone())
            {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to both {existing:?} and \
                     {:?}",
                    link.profile
                )));
            }
        }
    }

    let mut planned = BTreeMap::new();
    // Detach ports that are still attached to a desired controller but are no
    // longer listed by it, or are moving to another controller.
    for link in &observed.links {
        let Some(controller) = link.controller else {
            continue;
        };
        if !controllers.contains(&controller) {
            continue;
        }
        let profile = desired
            .profiles
            .iter()
            .find(|profile| profile_name(profile) == Some(link.name.as_str()))
            .map(|profile| profile.id.as_str());
        let keep = profile
            .and_then(|profile| desired_ports.get(profile))
            .is_some_and(|desired_controller| {
                resolve_observed(desired, desired_controller, observed)
                    .is_ok_and(|item| item.id == controller)
            });
        if !keep {
            planned.insert(
                link.id,
                (None, Some(controller), Some(link.name.clone())),
            );
        }
    }

    for link in &desired.virtual_links {
        if !matches!(link.kind(), InterfaceKind::Bridge | InterfaceKind::Bond) {
            continue;
        }
        let controller = resolve_observed(desired, &link.profile, observed)?;
        for port in link.config.ports() {
            let port_link = resolve_observed(desired, port, observed)?;
            if port_link.controller == Some(controller.id) {
                continue;
            }
            let entry = planned.entry(port_link.id).or_insert((
                Some(controller.id),
                port_link.controller,
                Some(port_link.name.clone()),
            ));
            entry.0 = Some(controller.id);
        }
    }

    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    for (port, (controller, previous, name)) in planned {
        operations.push(PlannedOperation::new(
            NetworkOperation::SetController { port, controller },
            NetworkOperation::SetController {
                port,
                controller: previous,
            },
        ));
        expectations.push(NetworkExpectation::Controller { port, controller });
        let _ = name;
    }
    Ok(plan_from_parts(
        observed,
        operations,
        expectations,
        "controllers",
    ))
}

/// Returns virtual links in dependency order: ports before controllers.
pub fn virtual_link_order(
    state: &NetworkState,
) -> Result<Vec<&VirtualLinkDesired>, Error> {
    let links = state
        .virtual_links
        .iter()
        .map(|link| (link.profile.as_str(), link))
        .collect::<BTreeMap<_, _>>();
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut ordered = Vec::new();
    for link in &state.virtual_links {
        visit_link(link, &links, &mut visiting, &mut visited, &mut ordered)?;
    }
    Ok(ordered)
}

fn visit_link<'a>(
    link: &'a VirtualLinkDesired,
    links: &BTreeMap<&str, &'a VirtualLinkDesired>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
    ordered: &mut Vec<&'a VirtualLinkDesired>,
) -> Result<(), Error> {
    if visited.contains(&link.profile) {
        return Ok(());
    }
    if !visiting.insert(link.profile.clone()) {
        return Err(invalid(format!(
            "virtual link dependency cycle includes profile {:?}",
            link.profile
        )));
    }
    for dependency in link.config.dependencies() {
        if let Some(dependency_link) = links.get(dependency) {
            visit_link(dependency_link, links, visiting, visited, ordered)?;
        }
    }
    visiting.remove(&link.profile);
    visited.insert(link.profile.clone());
    ordered.push(link);
    Ok(())
}

fn resolve_observed<'a>(
    state: &'a NetworkState,
    profile_id: &str,
    observed: &'a ObservedSnapshot,
) -> Result<&'a ObservedLink, Error> {
    let profile = state.profile(profile_id).ok_or_else(|| {
        invalid(format!("unknown interface profile {profile_id:?}"))
    })?;
    observed
        .links
        .iter()
        .find(|link| {
            profile.selector.matches(link)
                && observed_kind_matches(link, profile.kind)
        })
        .ok_or_else(|| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                format!("profile {profile_id:?} link is not present"),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("resolve_controller")
                    .with_profile(profile_id),
            )
        })
}

fn parent_name(
    state: &NetworkState,
    config: &crate::VirtualLinkConfig,
) -> Option<String> {
    let parent = config.parent()?;
    state
        .profile(parent)
        .and_then(profile_name)
        .map(ToOwned::to_owned)
}

fn profile_name(profile: &crate::InterfaceProfile) -> Option<&str> {
    match &profile.selector {
        crate::LinkSelector::Name(name) => Some(name),
        _ => None,
    }
}

fn observed_kind_matches(link: &ObservedLink, kind: InterfaceKind) -> bool {
    match kind {
        InterfaceKind::Loopback => {
            link.name == "lo" || link.kind.as_deref() == Some("loopback")
        }
        InterfaceKind::Ethernet => {
            link.name != "lo"
                && link.wifi_phy.is_none()
                && matches!(link.kind.as_deref(), None | Some("ethernet"))
        }
        InterfaceKind::Wifi => link.wifi_phy.is_some(),
        InterfaceKind::Dummy => link.kind.as_deref() == Some("dummy"),
        InterfaceKind::Veth => link.kind.as_deref() == Some("veth"),
        InterfaceKind::Bridge => link.kind.as_deref() == Some("bridge"),
        InterfaceKind::Bond => link.kind.as_deref() == Some("bond"),
        InterfaceKind::Vlan => link.kind.as_deref() == Some("vlan"),
        InterfaceKind::IpVlan => link.kind.as_deref() == Some("ipvlan"),
        InterfaceKind::Vrf => link.kind.as_deref() == Some("vrf"),
        InterfaceKind::Vxlan => link.kind.as_deref() == Some("vxlan"),
        InterfaceKind::WireGuard => link.kind.as_deref() == Some("wireguard"),
        InterfaceKind::Macsec => link.kind.as_deref() == Some("macsec"),
        InterfaceKind::OvsBridge => matches!(
            link.kind.as_deref(),
            Some("openvswitch" | "ovs" | "ovs_bridge")
        ),
    }
}

fn plan_from_parts(
    observed: &ObservedSnapshot,
    operations: Vec<PlannedOperation>,
    expectations: Vec<NetworkExpectation>,
    profile: &str,
) -> Plan {
    if operations.is_empty() && expectations.is_empty() {
        return Plan::default();
    }
    let lease = ResourceLeaseKey::NamespaceRules(observed.network_namespace);
    Plan {
        resources: vec![ResourcePlan {
            lease,
            profile: Some(profile.to_owned()),
            operations,
            expectations,
        }],
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Plans WireGuard device and peer configuration after the link exists.
pub fn plan_wireguard_phase(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    let mut operations = Vec::new();
    for link in &desired.virtual_links {
        if !link.config.is_wireguard() {
            continue;
        }
        let observed_link = resolve_observed(desired, &link.profile, observed)?;
        let previous_config = previous
            .and_then(|state| {
                state.virtual_links.iter().find(|item| {
                    item.profile == link.profile && item.config.is_wireguard()
                })
            })
            .map(|item| item.config.clone());
        if previous_config.as_ref() == Some(&link.config) {
            continue;
        }
        let inverse = previous_config.unwrap_or_else(|| link.config.clone());
        operations.push(PlannedOperation::new(
            NetworkOperation::SetWireguard {
                link: observed_link.id,
                config: link.config.clone(),
            },
            NetworkOperation::SetWireguard {
                link: observed_link.id,
                config: inverse,
            },
        ));
    }
    Ok(plan_from_parts(
        observed,
        operations,
        Vec::new(),
        "wireguard",
    ))
}
