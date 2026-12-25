// SPDX-License-Identifier: Apache-2.0

//! Boot-state selection for daemon activation.
//!
//! The daemon owns two fundamentally different classes of saved state:
//!
//! * physical links, which become active from their link events; and
//! * virtual links, which no link event announces and therefore must be created
//!   directly during boot.
//!
//! This module builds the boot-only view used by the daemon. It mirrors the
//! nipart design: `auto-connect: false` profiles and their dependents are
//! removed, then the virtual interfaces whose dependency chain is already
//! satisfiable are selected for the non-NIC boot apply. Virtual profiles whose
//! parent or port is absent are reported as pending so a later link event can
//! create them.

use std::collections::{BTreeMap, BTreeSet};

use zyri::{
    Error, Interface, InterfaceAutoConnect, NetworkState, NipartInterface,
    RouteRules, resolve_profile,
};

/// One boot-time non-NIC selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootNonNicSelection {
    /// Virtual profiles that can be created and configured during boot, plus
    /// the dependency profiles needed to resolve them.
    pub state: NetworkState,
    /// Profile IDs of the virtual interfaces to create and configure.
    pub virtual_profiles: Vec<String>,
    /// Virtual profiles that must wait for an absent parent or port. The set
    /// contains the dependency names which are not ready yet.
    pub pending_virtuals: BTreeMap<String, BTreeSet<String>>,
}

/// Returns the saved state which may participate in daemon boot activation.
///
/// Profiles with `auto-connect: false`, their dependents, and routes or route
/// rules targeting them stay saved-only for an explicit apply or `up`
/// request. A bare `wifi-phy` is also excluded: its matching `wifi-cfg` is
/// handed to shuli, and layer-3 is applied by the association event.
pub fn boot_desired_state(desired: &NetworkState) -> NetworkState {
    let aliases = profile_aliases(desired);
    let mut excluded = excluded_profile_ids(desired, &aliases);
    // A bare Wi-Fi PHY has no saved Wi-Fi activation policy. The matching
    // `wifi-cfg` profile is handed to shuli and its layer-3 state is applied
    // only after the association link-up event, so boot must not plan the
    // PHY itself.
    excluded.extend(
        desired
            .profiles()
            .filter(|profile| profile.is_bare_wifi_phy())
            .map(|profile| profile.profile_id().to_owned()),
    );
    // An auto-connect controller pulls in all of its declared ports, even
    // when a port profile itself is manual. Keep such port profiles in the
    // boot view for controller attachment. Their own L3 remains excluded
    // because they are still in `excluded`.
    let retained_ports =
        retained_controller_ports(desired, &aliases, &excluded);
    let removed_interfaces = excluded
        .difference(&retained_ports)
        .cloned()
        .collect::<BTreeSet<_>>();

    let mut boot = desired.clone();
    if !removed_interfaces.is_empty() {
        boot.interfaces.retain(|interface| {
            !removed_interfaces.contains(interface.profile_id())
        });
    }
    if !excluded.is_empty() {
        if let Some(routes) = boot.routes.config.as_mut() {
            routes.retain(|route| {
                route.next_hop_interface.as_deref().is_none_or(|target| {
                    !alias_is_excluded(target, &aliases, &excluded)
                })
            });
        }
        if let Some(rules) = boot.route_rules.as_mut()
            && let Some(config) = rules.config.as_mut()
        {
            config.retain(|rule| {
                rule.iif.as_deref().is_none_or(|iif| {
                    !alias_is_excluded(iif, &aliases, &excluded)
                })
            });
        }
    }
    boot.assign_up_priority();
    boot
}

fn retained_controller_ports(
    desired: &NetworkState,
    aliases: &BTreeMap<String, String>,
    excluded: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut retained = BTreeSet::new();
    for controller in desired.profiles() {
        if excluded.contains(controller.profile_id())
            || !controller.is_controller()
            || !controller.auto_connect()
        {
            continue;
        }
        for port in controller.ports().into_iter().flatten() {
            if let Some(profile_id) = alias_profile_id(port, aliases) {
                retained.insert(profile_id.clone());
            }
        }
    }
    retained
}

/// Returns the saved physical profiles eligible for the boot admin-up step.
///
/// Eligibility is exactly `state: up` plus `auto-connect: true` (including the
/// omitted default). Down, ignore, manual and unmanaged links are excluded.
pub fn physical_admin_up_profiles(desired: &NetworkState) -> Vec<&Interface> {
    desired
        .profiles()
        .filter(|profile| {
            profile.iface_type().is_physical()
                && profile.up()
                && profile.auto_connect()
        })
        .collect()
}

/// Selects the virtual interfaces which can be applied before physical link
/// activation begins.
///
/// A virtual link is creatable when it already exists or when every parent,
/// port, and controller dependency is present or itself creatable. Routes and
/// route rules are included only when their target is one of these selected
/// virtual profiles. Global route rules remain eligible.
pub fn select_boot_non_nic_state(
    boot: &NetworkState,
    observed: &NetworkState,
) -> Result<BootNonNicSelection, Error> {
    boot.validate()?;
    let aliases = profile_aliases(boot);
    let mut ready_ids = BTreeSet::new();
    let mut selected_ids = BTreeSet::new();
    let mut virtuals = Vec::new();

    for profile in boot.profiles() {
        if !profile.is_virtual() {
            if resolve_profile(profile, observed).is_ok() {
                ready_ids.insert(profile.profile_id().to_owned());
            }
            continue;
        }
        if !profile.up() || matches!(profile, Interface::Macsec(_)) {
            continue;
        }
        virtuals.push(profile);
    }

    // Start with every profile whose selector already resolves. This includes
    // virtual links which survived a daemon restart.
    for profile in boot.profiles() {
        if resolve_profile(profile, observed).is_ok() {
            ready_ids.insert(profile.profile_id().to_owned());
        }
    }

    loop {
        let mut changed = false;
        for profile in &virtuals {
            let profile_id = profile.profile_id();
            if selected_ids.contains(profile_id) {
                continue;
            }
            if resolve_profile(profile, observed).is_ok()
                || dependencies_ready(
                    &profile.dependencies(),
                    &aliases,
                    &ready_ids,
                    observed,
                )
            {
                selected_ids.insert(profile_id.to_owned());
                ready_ids.insert(profile_id.to_owned());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut pending_virtuals = BTreeMap::new();
    for profile in &virtuals {
        let profile_id = profile.profile_id();
        if selected_ids.contains(profile_id) {
            continue;
        }
        let missing = profile
            .dependencies()
            .into_iter()
            .filter(|dependency| {
                !dependency_ready(dependency, &aliases, &ready_ids, observed)
            })
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        pending_virtuals.insert(profile_id.to_owned(), missing);
    }

    let order = boot
        .profiles()
        .enumerate()
        .map(|(index, profile)| (profile.profile_id().to_owned(), index))
        .collect::<BTreeMap<_, _>>();
    let priority = |profile_id: &str| {
        boot.profile(profile_id)
            .and_then(|profile| profile.base().up_priority)
            .unwrap_or(u32::MAX)
    };
    let profile_order = |profile_id: &str| {
        (
            priority(profile_id),
            order.get(profile_id).copied().unwrap_or(usize::MAX),
        )
    };
    let mut virtual_profiles = selected_ids.iter().cloned().collect::<Vec<_>>();
    virtual_profiles.sort_by_key(|profile_id| profile_order(profile_id));

    let mut included_ids = selected_ids.clone();
    for profile_id in &selected_ids {
        let Some(interface) = boot.virtual_link(profile_id) else {
            continue;
        };
        for dependency in interface.dependencies() {
            if let Some(dependency_id) = aliases.get(dependency) {
                included_ids.insert(dependency_id.clone());
            }
        }
    }

    let mut included_ids = included_ids.into_iter().collect::<Vec<_>>();
    included_ids.sort_by_key(|profile_id| profile_order(profile_id));
    let mut state = NetworkState::empty();
    for profile_id in &included_ids {
        if let Some(profile) = boot.profile(profile_id) {
            state.interfaces.push(profile.clone());
        }
    }
    if let Some(routes) = boot.routes.config.as_ref() {
        for route in routes {
            let selected = match route.next_hop_interface.as_deref() {
                Some(target) => {
                    route_target_selected(target, &aliases, &selected_ids)
                }
                None => route.route_type.is_some(),
            };
            if selected {
                state
                    .routes
                    .config
                    .get_or_insert_default()
                    .push(route.clone());
            }
        }
    }
    if let Some(rules) =
        boot.route_rules.as_ref().and_then(|r| r.config.as_ref())
    {
        let selected_rules = rules
            .iter()
            .filter(|rule| {
                rule.iif.as_deref().is_none_or(|iif| {
                    route_target_selected(iif, &aliases, &selected_ids)
                        || dependency_ready(iif, &aliases, &ready_ids, observed)
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        if !selected_rules.is_empty() {
            state.route_rules = Some(RouteRules {
                running: None,
                config: Some(selected_rules),
            });
        }
    }

    Ok(BootNonNicSelection {
        state,
        virtual_profiles,
        pending_virtuals,
    })
}

fn excluded_profile_ids(
    desired: &NetworkState,
    aliases: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    // Manual profiles and everything whose parent chain depends on them are
    // excluded from boot activation. Ports and controller membership are
    // deliberately not pruning edges: an auto-connect controller pulls in all
    // of its declared ports, while a manual port's own L3 profile remains
    // manual.
    let mut excluded = desired
        .profiles()
        .filter(|profile| {
            profile
                .base()
                .auto_connect
                .as_ref()
                .is_some_and(InterfaceAutoConnect::is_manual)
        })
        .map(|profile| profile.profile_id().to_owned())
        .collect::<BTreeSet<_>>();
    if excluded.is_empty() {
        return excluded;
    }
    loop {
        let mut changed = false;
        for profile in desired.profiles() {
            let profile_id = profile.profile_id();
            if excluded.contains(profile_id) {
                continue;
            }
            if profile.parent().is_some_and(|parent| {
                alias_is_excluded(parent, aliases, &excluded)
            }) {
                excluded.insert(profile_id.to_owned());
                changed = true;
            }
        }
        if !changed {
            return excluded;
        }
    }
}

fn dependencies_ready(
    dependencies: &[&str],
    aliases: &BTreeMap<String, String>,
    ready_ids: &BTreeSet<String>,
    observed: &NetworkState,
) -> bool {
    dependencies.iter().all(|dependency| {
        dependency_ready(dependency, aliases, ready_ids, observed)
    })
}

fn dependency_ready(
    dependency: &str,
    aliases: &BTreeMap<String, String>,
    ready_ids: &BTreeSet<String>,
    observed: &NetworkState,
) -> bool {
    alias_profile_id(dependency, aliases)
        .is_some_and(|profile_id| ready_ids.contains(profile_id))
        || observed.interface_by_name(dependency).is_some()
}

fn route_target_selected(
    target: &str,
    aliases: &BTreeMap<String, String>,
    selected_ids: &BTreeSet<String>,
) -> bool {
    alias_profile_id(target, aliases)
        .is_some_and(|profile_id| selected_ids.contains(profile_id))
}

fn alias_is_excluded(
    name: &str,
    aliases: &BTreeMap<String, String>,
    excluded: &BTreeSet<String>,
) -> bool {
    excluded.contains(name)
        || alias_profile_id(name, aliases)
            .is_some_and(|profile_id| excluded.contains(profile_id))
}

fn alias_profile_id<'a>(
    name: &str,
    aliases: &'a BTreeMap<String, String>,
) -> Option<&'a String> {
    aliases.get(name)
}

fn profile_aliases(state: &NetworkState) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for interface in state.interfaces.iter() {
        let profile_id = interface.profile_id().to_owned();
        aliases.insert(interface.name().to_owned(), profile_id.clone());
        aliases.insert(profile_id.clone(), profile_id.clone());
        if !interface.base().kernel_iface_name.is_empty() {
            aliases.insert(
                interface.base().kernel_iface_name.clone(),
                profile_id.clone(),
            );
        }
        if let Some(profile_name) = interface.base().profile_name.as_ref() {
            aliases.insert(profile_name.clone(), profile_id);
        }
    }
    aliases
}

#[cfg(test)]
#[path = "unit_tests/boot.rs"]
mod tests;
