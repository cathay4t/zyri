// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashSet};

use zyri::{
    ApplyDelta, BondPortConfig, Error, ErrorCode, Interface, InterfaceKind,
    LinkId, LinkSelector, LinuxBridgePortVlan, LinuxBridgeVlanMode, LiveLink,
    ManagedVirtualLink, NetworkExpectation, NetworkOperation, NetworkState,
    NipartInterface, Plan, PlannedOperation, ResourceLeaseKey, ResourcePlan,
    Retryability, live_links, resolve_profile,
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
                interface: resolve_managed_interface(previous, &link)?,
            };
            operations.push(PlannedOperation::new(
                NetworkOperation::DeleteVirtualLink(managed.clone()),
                NetworkOperation::CreateVirtualLink(managed),
            ));
            let recreated =
                desired_links.get(link.profile_id()).is_some_and(|desired| {
                    desired.base().state != zyri::InterfaceState::Absent
                        && profile_name(desired).ok().flatten().as_deref()
                            == Some(name.as_str())
                });
            if !recreated {
                expectations.push(NetworkExpectation::LinkAbsent {
                    name: name.clone(),
                });
            }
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
            interface: resolve_managed_interface(desired, &link)?,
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

struct DesiredPort {
    controller_id: LinkId,
}

#[derive(Default)]
struct PortPlan {
    controller: Option<LinkId>,
    previous_controller: Option<LinkId>,
    controller_changed: bool,
    bring_down_before_attach: bool,
    priority: Option<i32>,
    previous_priority: Option<i32>,
    queue_id: Option<u16>,
    previous_queue_id: Option<u16>,
}

/// Plans controller attachment and detachment after links exist.
pub fn plan_controller_phase(
    desired: &NetworkState,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    let virtual_links = desired.virtual_links();
    let mut controllers = Vec::new();
    let mut desired_ports: BTreeMap<String, DesiredPort> = BTreeMap::new();
    for link in &virtual_links {
        let is_controller = matches!(
            link.kind(),
            Ok(InterfaceKind::Bridge | InterfaceKind::Bond)
        );
        if !is_controller {
            continue;
        }
        let controller =
            resolve_observed(desired, link.profile_id(), observed)?;
        let port_names: Vec<&str> = match link {
            Interface::Bond(iface) => iface
                .bond
                .as_ref()
                .and_then(|bond| bond.ports.as_deref())
                .unwrap_or_default()
                .iter()
                .map(|port| port.name.as_str())
                .collect(),
            _ => link.ports().unwrap_or_default(),
        };
        controllers.push(controller.id);
        for port in port_names {
            let existing_controller = desired_ports
                .insert(
                    port.to_owned(),
                    DesiredPort {
                        controller_id: controller.id,
                    },
                )
                .map(|existing| existing.controller_id);
            if existing_controller.is_some() {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to multiple controllers"
                )));
            }
        }
    }

    let mut planned: BTreeMap<LinkId, PortPlan> = BTreeMap::new();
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
            .is_some_and(|desired_port| {
                desired_port.controller_id == controller
            });
        if !keep {
            planned.insert(
                link.id,
                PortPlan {
                    controller: None,
                    previous_controller: Some(controller),
                    controller_changed: true,
                    ..PortPlan::default()
                },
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
        let controller_is_bond = matches!(link, Interface::Bond(_));
        let controller =
            resolve_observed(desired, link.profile_id(), observed)?;
        let port_configs: Vec<(&str, Option<i32>, Option<u16>)> = match link {
            Interface::Bond(iface) => iface
                .bond
                .as_ref()
                .and_then(|bond| bond.ports.as_deref())
                .unwrap_or_default()
                .iter()
                .map(|port| (port.name.as_str(), port.priority, port.queue_id))
                .collect(),
            _ => link
                .ports()
                .unwrap_or_default()
                .into_iter()
                .map(|name| (name, None, None))
                .collect(),
        };
        for (port_name, priority, queue_id) in port_configs {
            let port_link = resolve_observed(desired, port_name, observed)?;
            let previous_controller =
                port_link.interface.base().controller.as_deref().and_then(
                    |name| {
                        live_links(observed)
                            .find(|item| item.name == name)
                            .map(|item| item.id)
                    },
                );
            let observed_bond_port =
                observed_bond_port_config(observed, port_link.interface);
            let observed_priority =
                observed_bond_port.and_then(|port| port.priority);
            let observed_queue_id =
                observed_bond_port.and_then(|port| port.queue_id);
            let priority_change =
                priority.filter(|value| observed_priority != Some(*value));
            let queue_id_change =
                queue_id.filter(|value| observed_queue_id != Some(*value));
            let controller_changed = previous_controller != Some(controller.id);
            if !controller_changed
                && priority_change.is_none()
                && queue_id_change.is_none()
            {
                continue;
            }
            let entry = planned.entry(port_link.id).or_default();
            if controller_changed {
                entry.controller = Some(controller.id);
                entry.controller_changed = true;
                if entry.previous_controller.is_none() {
                    entry.previous_controller = previous_controller;
                }
                if controller_is_bond && port_link.interface.up() {
                    entry.bring_down_before_attach = true;
                }
            }
            if let Some(value) = priority_change {
                entry.priority = Some(value);
                entry.previous_priority = Some(observed_priority.unwrap_or(0));
            }
            if let Some(value) = queue_id_change {
                entry.queue_id = Some(value);
                entry.previous_queue_id = Some(observed_queue_id.unwrap_or(0));
            }
        }
    }

    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    for (port, plan) in planned {
        if plan.bring_down_before_attach {
            operations.push(PlannedOperation::new(
                NetworkOperation::SetAdminState {
                    link: port,
                    up: false,
                },
                NetworkOperation::SetAdminState {
                    link: port,
                    up: true,
                },
            ));
            expectations.push(NetworkExpectation::LinkUp {
                link: port,
                up: false,
            });
        }
        if plan.controller_changed {
            operations.push(PlannedOperation::new(
                NetworkOperation::SetController {
                    port,
                    controller: plan.controller,
                },
                NetworkOperation::SetController {
                    port,
                    controller: plan.previous_controller,
                },
            ));
            expectations.push(NetworkExpectation::Controller {
                port,
                controller: plan.controller,
            });
        }
        if plan.priority.is_some() || plan.queue_id.is_some() {
            let priority = plan.priority;
            let queue_id = plan.queue_id;
            let inverse_priority =
                priority.map(|_| plan.previous_priority.unwrap_or(0));
            let inverse_queue_id =
                queue_id.map(|_| plan.previous_queue_id.unwrap_or(0));
            operations.push(PlannedOperation::new(
                NetworkOperation::SetBondPort {
                    port,
                    priority,
                    queue_id,
                },
                NetworkOperation::SetBondPort {
                    port,
                    priority: inverse_priority,
                    queue_id: inverse_queue_id,
                },
            ));
            expectations.push(NetworkExpectation::BondPort {
                port,
                priority,
                queue_id,
            });
        }
    }
    Ok(plan_from_parts(
        observed,
        operations,
        expectations,
        "controllers",
    ))
}

/// Plans Linux bridge port parameters and VLAN filtering after ports attach.
pub fn plan_bridge_phase(
    desired: &NetworkState,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    let mut operations = Vec::new();
    let mut expectations = Vec::new();
    for link in desired.virtual_links() {
        let Interface::LinuxBridge(iface) = &link else {
            continue;
        };
        let Some(bridge_config) = iface.bridge.as_ref() else {
            continue;
        };
        let desired_ports = bridge_config.ports.as_deref().unwrap_or_default();
        if bridge_config.vlan.is_none() && desired_ports.is_empty() {
            continue;
        }
        let observed_bridge =
            resolve_observed(desired, link.profile_id(), observed)?;
        let Interface::LinuxBridge(observed_iface) = observed_bridge.interface
        else {
            continue;
        };
        let observed_config = observed_iface.bridge.as_ref();
        if let Some(desired_vlan) = bridge_config.vlan.as_ref() {
            let observed_vlan =
                observed_config.and_then(|config| config.vlan.as_ref());
            if !bridge_vlan_config_equal(Some(desired_vlan), observed_vlan) {
                operations.push(PlannedOperation::new(
                    NetworkOperation::SetBridgeVlan {
                        link: observed_bridge.id,
                        self_entry: true,
                        vlan: Some(desired_vlan.clone()),
                    },
                    NetworkOperation::SetBridgeVlan {
                        link: observed_bridge.id,
                        self_entry: true,
                        vlan: observed_vlan.cloned(),
                    },
                ));
                expectations.push(NetworkExpectation::BridgeVlan {
                    link: observed_bridge.id,
                    self_entry: true,
                    vlan: Some(desired_vlan.clone()),
                });
            }
        }
        for port_config in desired_ports {
            let port_link =
                resolve_observed(desired, &port_config.name, observed)?;
            let observed_port_config = observed_config
                .and_then(|config| config.ports.as_ref())
                .and_then(|ports| {
                    ports.iter().find(|port| {
                        port.name == port_link.name
                            || port.name == port_config.name
                    })
                });
            let hairpin_change =
                port_config.stp_hairpin_mode.and_then(|desired_value| {
                    let observed_value = observed_port_config
                        .and_then(|port| port.stp_hairpin_mode)
                        .unwrap_or(false);
                    (desired_value != observed_value)
                        .then_some((desired_value, observed_value))
                });
            let path_cost_change =
                port_config.stp_path_cost.and_then(|desired_value| {
                    let observed_value = observed_port_config
                        .and_then(|port| port.stp_path_cost)
                        .unwrap_or(100);
                    (desired_value != observed_value)
                        .then_some((desired_value, observed_value))
                });
            let priority_change =
                port_config.stp_priority.and_then(|desired_value| {
                    let observed_value = observed_port_config
                        .and_then(|port| port.stp_priority)
                        .unwrap_or(32);
                    (desired_value != observed_value)
                        .then_some((desired_value, observed_value))
                });
            if hairpin_change.is_some()
                || path_cost_change.is_some()
                || priority_change.is_some()
            {
                operations.push(PlannedOperation::new(
                    NetworkOperation::SetBridgePort {
                        port: port_link.id,
                        hairpin_mode: hairpin_change.map(|(value, _)| value),
                        path_cost: path_cost_change.map(|(value, _)| value),
                        priority: priority_change.map(|(value, _)| value),
                    },
                    NetworkOperation::SetBridgePort {
                        port: port_link.id,
                        hairpin_mode: hairpin_change.map(|(_, old)| old),
                        path_cost: path_cost_change.map(|(_, old)| old),
                        priority: priority_change.map(|(_, old)| old),
                    },
                ));
                expectations.push(NetworkExpectation::BridgePort {
                    port: port_link.id,
                    hairpin_mode: hairpin_change.map(|(value, _)| value),
                    path_cost: path_cost_change.map(|(value, _)| value),
                    priority: priority_change.map(|(value, _)| value),
                });
            }
            if let Some(desired_vlan) = port_config.vlan.as_ref() {
                let observed_vlan =
                    observed_port_config.and_then(|port| port.vlan.as_ref());
                if !bridge_vlan_config_equal(Some(desired_vlan), observed_vlan)
                {
                    operations.push(PlannedOperation::new(
                        NetworkOperation::SetBridgeVlan {
                            link: port_link.id,
                            self_entry: false,
                            vlan: Some(desired_vlan.clone()),
                        },
                        NetworkOperation::SetBridgeVlan {
                            link: port_link.id,
                            self_entry: false,
                            vlan: observed_vlan.cloned(),
                        },
                    ));
                    expectations.push(NetworkExpectation::BridgeVlan {
                        link: port_link.id,
                        self_entry: false,
                        vlan: Some(desired_vlan.clone()),
                    });
                }
            }
        }
    }
    Ok(plan_from_parts(
        observed,
        operations,
        expectations,
        "bridges",
    ))
}

fn bridge_vlan_config_equal(
    left: Option<&LinuxBridgePortVlan>,
    right: Option<&LinuxBridgePortVlan>,
) -> bool {
    canonical_bridge_vlan(left) == canonical_bridge_vlan(right)
}

#[allow(clippy::type_complexity)]
fn canonical_bridge_vlan(
    vlan: Option<&LinuxBridgePortVlan>,
) -> (LinuxBridgeVlanMode, Option<u16>, bool, BTreeSet<u16>) {
    let Some(vlan) = vlan else {
        return (LinuxBridgeVlanMode::Access, None, false, BTreeSet::new());
    };
    let mode = vlan.mode.unwrap_or_else(|| {
        if vlan.trunk_tags.is_some() {
            LinuxBridgeVlanMode::Trunk
        } else {
            LinuxBridgeVlanMode::Access
        }
    });
    let mut trunk_ids = BTreeSet::new();
    if let Some(tags) = vlan.trunk_tags.as_ref() {
        for tag in tags {
            match tag {
                zyri::LinuxBridgeVlanTrunkTag::Id(id) => {
                    trunk_ids.insert(*id);
                }
                zyri::LinuxBridgeVlanTrunkTag::IdRange(range) => {
                    if range.min <= range.max && range.max <= 4094 {
                        for id in range.min..=range.max {
                            trunk_ids.insert(id);
                        }
                    }
                }
            }
        }
    }
    (
        mode,
        vlan.tag,
        vlan.enable_native.unwrap_or(false),
        trunk_ids,
    )
}

fn observed_bond_port_config<'a>(
    state: &'a NetworkState,
    port: &Interface,
) -> Option<&'a BondPortConfig> {
    let controller_name = port.base().controller.as_deref()?;
    let controller = state.interface_by_name(controller_name)?;
    let Interface::Bond(bond) = controller else {
        return None;
    };
    bond.bond
        .as_ref()?
        .ports
        .as_ref()?
        .iter()
        .find(|item| item.name == port.name())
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

fn resolve_managed_interface(
    state: &NetworkState,
    interface: &Interface,
) -> Result<Interface, Error> {
    let Interface::Hsr(hsr) = interface else {
        return Ok(interface.clone());
    };
    let mut hsr = hsr.clone();
    if let Some(config) = hsr.hsr.as_ref()
        && hsr.base.mac_address.is_none()
    {
        for port in [config.port1.as_deref(), config.port2.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(mac) = state
                .profile(port)
                .and_then(|profile| profile.base().mac_address.clone())
            {
                hsr.base.mac_address = Some(mac);
                break;
            }
        }
    }
    if let Some(config) = hsr.hsr.as_mut() {
        for port in [
            config.port1.as_mut(),
            config.port2.as_mut(),
            config.interlink.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(profile) = state.profile(port.as_str()) {
                let kernel_name = profile_name(profile)?.ok_or_else(|| {
                    invalid(format!(
                        "HSR port profile {port:?} must use a name selector"
                    ))
                })?;
                *port = kernel_name;
            }
        }
    }
    Ok(Interface::Hsr(hsr))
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
