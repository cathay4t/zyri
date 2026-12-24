// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashSet};

use zyri::{
    ApplyDelta, Error, ErrorCode, Interface, InterfaceKind, LinkSelector,
    LiveLink, ManagedVirtualLink, NetworkExpectation, NetworkOperation,
    NetworkState, NipartInterface, Plan, PlannedOperation, ResourceLeaseKey,
    ResourcePlan, Retryability, live_links, resolve_profile,
};

/// Plans creation and deletion of virtual links before layer-3 work.
pub fn plan_virtual_link_phase(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    plan_virtual_link_phase_with_filter(desired, previous, observed, |_| true)
}

/// Plans boot creation for saved virtual profiles that auto-connect.
///
/// A missing virtual link is not waiting for external hardware: Zyri owns its
/// creation. Profiles with `auto-connect: false` and down profiles stay absent
/// until an explicit apply or activation requests them.
pub fn plan_boot_virtual_link_phase(
    desired: &NetworkState,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    plan_virtual_link_phase_with_filter(desired, None, observed, |profile| {
        profile.up() && profile.base().auto_connect_on_boot()
    })
}

fn plan_virtual_link_phase_with_filter<F>(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    include: F,
) -> Result<Plan, Error>
where
    F: Fn(&Interface) -> bool,
{
    desired.validate()?;
    if let Some(previous) = previous {
        previous.validate()?;
    }
    let desired_virtual_links = desired.virtual_links();
    let desired_links = desired_virtual_links
        .iter()
        .map(|link| (link.profile_id(), link))
        .collect::<BTreeMap<_, _>>();
    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    let mut removed_names = BTreeSet::new();

    if let Some(previous) = previous {
        for link in virtual_link_order(previous)?.into_iter().rev() {
            if matches!(link, Interface::Macsec(_)) {
                continue;
            }
            let kind = link.kind()?;
            let unchanged =
                desired_links.get(link.profile_id()).is_some_and(|desired| {
                    desired.kind().ok() == Some(kind)
                        && !desired.need_delete_before_change(&link)
                });
            if unchanged {
                continue;
            }
            let Some(profile) = previous.profile(link.profile_id()) else {
                continue;
            };
            let Some(name) = profile_name(profile)? else {
                continue;
            };
            let Ok(observed_link) = resolve_profile(profile, observed) else {
                continue;
            };
            if observed_link.name != name
                || !observed_kind_matches(observed_link, kind)
            {
                continue;
            }
            let managed = ManagedVirtualLink {
                profile: link.profile_id().to_owned(),
                name: observed_link.name.to_owned(),
                parent: parent_name(previous, &link)?,
                interface: link.clone(),
            };
            operations.push(PlannedOperation::new(
                NetworkOperation::DeleteVirtualLink(managed.clone()),
                NetworkOperation::CreateVirtualLink(managed),
            ));
            expectations
                .push(NetworkExpectation::LinkAbsent { name: name.clone() });
            removed_names.insert(name.clone());
        }
    }

    for link in virtual_link_order(desired)? {
        if matches!(link, Interface::Macsec(_)) {
            continue;
        }
        let kind = link.kind()?;
        let Some(profile) = desired.profile(link.profile_id()) else {
            continue;
        };
        if !include(profile) {
            continue;
        }
        let Some(name) = profile_name(profile)? else {
            return Err(invalid(format!(
                "virtual link profile {:?} must use a name selector",
                profile.profile_id()
            )));
        };
        if let Some(existing) =
            live_links(observed).find(|item| item.name == name)
        {
            if !removed_names.contains(&name)
                && observed_kind_matches(existing, kind)
            {
                continue;
            }
            if !observed_kind_matches(existing, kind)
                && !removed_names.contains(&name)
            {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "link {name:?} already exists as {:?}, not requested \
                         kind {:?}",
                        existing.interface.iface_type(),
                        kind
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
        }
        let managed = ManagedVirtualLink {
            profile: link.profile_id().to_owned(),
            name: name.clone(),
            parent: parent_name(desired, &link)?,
            interface: link.clone(),
        };
        operations.push(PlannedOperation::new(
            NetworkOperation::CreateVirtualLink(managed.clone()),
            NetworkOperation::DeleteVirtualLink(managed),
        ));
        expectations.push(NetworkExpectation::LinkKind {
            name: name.clone(),
            kind,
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
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    let virtual_links = desired.virtual_links();
    let mut controllers = Vec::new();
    let mut desired_ports = BTreeMap::new();
    for link in &virtual_links {
        if !matches!(
            link.kind(),
            Ok(InterfaceKind::Bridge | InterfaceKind::Bond)
        ) {
            continue;
        }
        let controller =
            resolve_observed(desired, link.profile_id(), observed)?;
        controllers.push(controller.id);
        for port in link.ports().into_iter().flatten() {
            if let Some(existing) = desired_ports
                .insert(port.to_owned(), link.profile_id().to_owned())
            {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to both {existing:?} and \
                     {:?}",
                    link.profile_id()
                )));
            }
        }
    }

    let mut planned = BTreeMap::new();
    for link in live_links(observed) {
        let Some(controller_name) = link.interface.base().controller.as_deref()
        else {
            continue;
        };
        let Some(controller) = live_links(observed)
            .find(|item| item.name == controller_name)
            .map(|item| item.id)
        else {
            continue;
        };
        if !controllers.contains(&controller) {
            continue;
        }
        let profile = desired
            .profiles()
            .find(|profile| {
                profile_name(profile).ok().flatten().as_deref()
                    == Some(link.name)
            })
            .map(Interface::profile_id);
        let keep = profile
            .and_then(|profile| desired_ports.get(profile))
            .is_some_and(|desired_controller| {
                resolve_observed(desired, desired_controller, observed)
                    .is_ok_and(|item| item.id == controller)
            });
        if !keep {
            planned.insert(
                link.id,
                (None, Some(controller), Some(link.name.to_owned())),
            );
        }
    }

    for link in &virtual_links {
        if !matches!(
            link.kind(),
            Ok(InterfaceKind::Bridge | InterfaceKind::Bond)
        ) {
            continue;
        }
        let controller =
            resolve_observed(desired, link.profile_id(), observed)?;
        for port in link.ports().into_iter().flatten() {
            let port_link = resolve_observed(desired, port, observed)?;
            let previous_controller =
                port_link.interface.base().controller.as_deref().and_then(
                    |name| {
                        live_links(observed)
                            .find(|item| item.name == name)
                            .map(|item| item.id)
                    },
                );
            if previous_controller == Some(controller.id) {
                continue;
            }
            let entry = planned.entry(port_link.id).or_insert((
                Some(controller.id),
                previous_controller,
                Some(port_link.name.to_owned()),
            ));
            entry.0 = Some(controller.id);
        }
    }

    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    for (port, (controller, previous, _name)) in planned {
        operations.push(PlannedOperation::new(
            NetworkOperation::SetController { port, controller },
            NetworkOperation::SetController {
                port,
                controller: previous,
            },
        ));
        expectations.push(NetworkExpectation::Controller { port, controller });
    }
    Ok(plan_from_parts(
        observed,
        operations,
        expectations,
        "controllers",
    ))
}

/// Returns virtual links in dependency order: ports before controllers.
pub(crate) fn virtual_link_order(
    state: &NetworkState,
) -> Result<Vec<Interface>, Error> {
    let mut links = state.virtual_links();
    links.sort_by_key(|link| link.base().up_priority.unwrap_or(u32::MAX));
    let by_profile = links
        .iter()
        .map(|link| (link.profile_id(), link))
        .collect::<BTreeMap<_, _>>();
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut ordered = Vec::new();
    for link in &links {
        visit_link(
            link,
            &by_profile,
            &mut visiting,
            &mut visited,
            &mut ordered,
        )?;
    }
    Ok(ordered)
}

fn visit_link<'a>(
    link: &'a Interface,
    links: &BTreeMap<&str, &'a Interface>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
    ordered: &mut Vec<Interface>,
) -> Result<(), Error> {
    if visited.contains(link.profile_id()) {
        return Ok(());
    }
    if !visiting.insert(link.profile_id().to_owned()) {
        return Err(invalid(format!(
            "virtual link dependency cycle includes profile {:?}",
            link.profile_id()
        )));
    }
    for dependency in link.dependencies() {
        if let Some(dependency_link) = links.get(dependency) {
            visit_link(dependency_link, links, visiting, visited, ordered)?;
        }
    }
    visiting.remove(link.profile_id());
    visited.insert(link.profile_id().to_owned());
    ordered.push(link.clone());
    Ok(())
}

fn resolve_observed<'a>(
    state: &NetworkState,
    profile_id: &str,
    observed: &'a NetworkState,
) -> Result<LiveLink<'a>, Error> {
    let profile = state.profile(profile_id).ok_or_else(|| {
        invalid(format!("unknown interface profile {profile_id:?}"))
    })?;
    let kind = profile.kind()?;
    resolve_profile(profile, observed).and_then(|link| {
        if observed_kind_matches(link, kind) {
            Ok(link)
        } else {
            Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!("profile {profile_id:?} link has an unexpected kind"),
                Retryability::AfterDelay,
            ))
        }
    })
}

fn parent_name(
    state: &NetworkState,
    interface: &Interface,
) -> Result<Option<String>, Error> {
    let Some(parent) = interface.parent() else {
        return Ok(None);
    };
    Ok(state
        .profile(parent)
        .and_then(|profile| profile_name(profile).ok().flatten()))
}

fn profile_name(profile: &Interface) -> Result<Option<String>, Error> {
    Ok(match profile.selector()? {
        LinkSelector::Name(name) => Some(name),
        _ => None,
    })
}

fn observed_kind_matches(link: LiveLink<'_>, kind: InterfaceKind) -> bool {
    link.interface.kind().ok() == Some(kind)
}

fn plan_from_parts(
    _observed: &NetworkState,
    operations: Vec<PlannedOperation>,
    expectations: Vec<NetworkExpectation>,
    profile: &str,
) -> Plan {
    if operations.is_empty() && expectations.is_empty() {
        return Plan::default();
    }
    let mut resource = ResourcePlan::new(
        ResourceLeaseKey::VirtualLinks,
        Some(profile.to_owned()),
    );
    resource.operations = operations;
    for expectation in expectations {
        resource.push_expectation(expectation);
    }
    Plan {
        resources: vec![resource],
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Plans WireGuard device and peer configuration after the link exists.
///
/// `desired` supplies the complete configuration while `changes` selects the
/// interfaces whose WireGuard section actually changed.
pub fn plan_wireguard_phase(
    desired: &NetworkState,
    changes: &ApplyDelta,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    if let Some(previous) = previous {
        previous.validate()?;
    }
    let mut operations = Vec::new();
    let previous_virtual_links = previous
        .map(NetworkState::virtual_links)
        .unwrap_or_default();
    for link in desired.virtual_links() {
        if !matches!(link, Interface::Wireguard(_)) {
            continue;
        }
        let Some(Interface::Wireguard(changed)) =
            changes.profile(link.profile_id())
        else {
            continue;
        };
        if changed.wireguard.is_none() {
            continue;
        }
        let observed_link =
            resolve_observed(desired, link.profile_id(), observed)?;
        let previous_interface = previous_virtual_links
            .iter()
            .find(|item| {
                item.profile_id() == link.profile_id()
                    && matches!(item, Interface::Wireguard(_))
            })
            .cloned();
        let inverse = previous_interface.unwrap_or_else(|| link.clone());
        operations.push(PlannedOperation::new(
            NetworkOperation::SetWireguard {
                link: observed_link.id,
                interface: link.clone(),
            },
            NetworkOperation::SetWireguard {
                link: observed_link.id,
                interface: inverse,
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

#[cfg(test)]
#[path = "unit_tests/virtual_links.rs"]
mod tests;
