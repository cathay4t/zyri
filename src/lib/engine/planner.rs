// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::{
    AddressId, Dhcp4Route, DhcpLease4, Error, ErrorCode, ErrorContext,
    Interface, InterfaceKind, IpFamily, IpPrefix, LinkId, NetworkNamespaceId,
    NetworkRoutes, NetworkState, ObservedLink, ObservedRoute, ObservedRule,
    ObservedSnapshot, Retryability, StaticRoute, StaticRule, UdevState,
    VirtualLinkConfig, dhcp4_route_table, engine::leases::ResourceLeaseKey,
};

/// A static route resolved to one live link incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRoute {
    pub link: LinkId,
    pub family: IpFamily,
    pub destination: Option<IpPrefix>,
    pub gateway: Option<std::net::IpAddr>,
    pub preferred_source: Option<std::net::IpAddr>,
    pub table: u32,
    pub metric: Option<u32>,
    pub protocol: ManagedRouteProtocol,
    /// Remaining route lifetime in seconds when the route is temporary.
    pub lifetime_seconds: Option<u32>,
}

/// Kernel ownership protocol for a managed route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedRouteProtocol {
    Static,
    Dhcp,
    Ra,
}

impl ManagedRouteProtocol {
    const fn observation_name(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dhcp => "dhcp",
            Self::Ra => "ra",
        }
    }

    fn observed_protocol_matches(self, observation_name: &str) -> bool {
        // Kernel boot routes are treated as static routes by the public
        // schema, so an identical running boot route already satisfies a
        // desired static route.
        observation_name == self.observation_name()
            || (self == Self::Static && observation_name == "boot")
    }
}

impl ManagedRoute {
    fn from_config(
        profile: &Interface,
        link: LinkId,
        route: &StaticRoute,
    ) -> Result<Self, Error> {
        Ok(Self {
            link,
            family: StaticRoute::family(route).map_err(|_| {
                invalid(format!(
                    "route on profile {:?} does not identify one address \
                     family",
                    profile.profile_id()
                ))
            })?,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
        })
    }

    fn from_observation(
        link: LinkId,
        family: IpFamily,
        route: &StaticRoute,
        observed: &ObservedRoute,
    ) -> Self {
        Self {
            link,
            family,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
        }
        .with_observed_facts(observed)
    }

    fn with_observed_facts(mut self, observed: &ObservedRoute) -> Self {
        if self.destination.is_none() {
            self.destination = observed.destination;
        }
        if self.gateway.is_none() {
            self.gateway = observed.gateway;
        }
        if self.preferred_source.is_none() {
            self.preferred_source = observed.source;
        }
        self
    }

    pub(crate) fn matches(&self, observed: &ObservedRoute) -> bool {
        observed.id.family == self.family
            && observed.output_link == Some(self.link)
            && observed.destination == self.destination
            && observed.gateway == self.gateway
            && observed.source == self.preferred_source
            && observed.id.table == self.table
            && observed.id.priority == self.metric
            && observed.kind == "unicast"
            && self
                .protocol
                .observed_protocol_matches(observed.protocol.as_str())
    }
}

/// A policy routing rule resolved to the current namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRule {
    pub network_namespace: NetworkNamespaceId,
    pub family: IpFamily,
    pub priority: Option<u32>,
    pub table: u32,
    pub source: Option<IpPrefix>,
    pub destination: Option<IpPrefix>,
    pub iifname: Option<String>,
    pub oifname: Option<String>,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
}

impl ManagedRule {
    fn from_config(
        network_namespace: NetworkNamespaceId,
        rule: &StaticRule,
    ) -> Self {
        Self {
            network_namespace,
            family: rule.family,
            priority: rule.priority,
            table: rule.table,
            source: rule.source,
            destination: rule.destination,
            iifname: rule.iifname.clone(),
            oifname: rule.oifname.clone(),
            fwmark: rule.fwmark,
            fwmask: rule.fwmask,
        }
    }

    fn matches(&self, observed: &ObservedRule) -> bool {
        observed.id.network_namespace == self.network_namespace
            && observed.id.family == self.family
            && observed.id.priority == self.priority
            && observed.id.table == self.table
            && observed.source == self.source
            && observed.destination == self.destination
            && observed.iifname == self.iifname
            && observed.oifname == self.oifname
            && observed.fwmark == self.fwmark
            && observed.fwmask == self.fwmask
            && observed.action == "to_table"
    }
}

/// One address together with optional kernel lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedAddress {
    pub id: AddressId,
    /// Preferred lifetime in seconds. `None` uses the kernel default.
    pub preferred_lifetime_seconds: Option<u32>,
    /// Valid lifetime in seconds. `None` uses the kernel default.
    pub valid_lifetime_seconds: Option<u32>,
}

/// One virtual link resolved to its namespace and kernel name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedVirtualLink {
    pub network_namespace: NetworkNamespaceId,
    pub profile: String,
    pub name: String,
    pub kind: InterfaceKind,
    pub parent: Option<String>,
    pub config: VirtualLinkConfig,
}

/// One reversible kernel operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkOperation {
    SetAdminState {
        link: LinkId,
        up: bool,
    },
    SetMtu {
        link: LinkId,
        mtu: u32,
    },
    SetMacAddress {
        link: LinkId,
        address: String,
    },
    AddAddress(AddressId),
    /// Adds or updates an address together with its preferred and valid
    /// lifetimes in seconds.
    AddAddressWithLifetime(ManagedAddress),
    RemoveAddress(AddressId),
    AddRoute(ManagedRoute),
    RemoveRoute(ManagedRoute),
    AddRule(ManagedRule),
    RemoveRule(ManagedRule),
    CreateVirtualLink(ManagedVirtualLink),
    DeleteVirtualLink(ManagedVirtualLink),
    SetController {
        port: LinkId,
        controller: Option<LinkId>,
    },
    SetWireguard {
        link: LinkId,
        config: VirtualLinkConfig,
    },
}

impl NetworkOperation {
    /// Returns the live link identity targeted by this operation, if any.
    #[must_use]
    pub fn link(&self) -> Option<LinkId> {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetMacAddress { link, .. } => Some(*link),
            Self::AddAddress(id)
            | Self::AddAddressWithLifetime(ManagedAddress { id, .. })
            | Self::RemoveAddress(id) => Some(id.link),
            Self::AddRoute(route) | Self::RemoveRoute(route) => {
                Some(route.link)
            }
            Self::SetController { port, .. }
            | Self::SetWireguard { link: port, .. } => Some(*port),
            Self::AddRule(_)
            | Self::RemoveRule(_)
            | Self::CreateVirtualLink(_)
            | Self::DeleteVirtualLink(_) => None,
        }
    }

    pub(crate) fn resource_id(&self) -> String {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetMacAddress { link, .. } => link.to_string(),
            Self::AddAddress(id)
            | Self::AddAddressWithLifetime(ManagedAddress { id, .. })
            | Self::RemoveAddress(id) => {
                format!("{}/{}/{}", id.link, id.address, id.prefix_len)
            }
            Self::AddRoute(route) | Self::RemoveRoute(route) => {
                format!(
                    "{} family {:?} table {}",
                    route.link, route.family, route.table
                )
            }
            Self::AddRule(rule) | Self::RemoveRule(rule) => format!(
                "{} family {:?} priority {:?} table {}",
                rule.network_namespace, rule.family, rule.priority, rule.table
            ),
            Self::CreateVirtualLink(link) | Self::DeleteVirtualLink(link) => {
                format!("virtual link {}/{}", link.profile, link.name)
            }
            Self::SetController { port, controller } => match controller {
                Some(controller) => {
                    format!("controller {controller} for port {port}")
                }
                None => format!("detach controller from port {port}"),
            },
            Self::SetWireguard { link, .. } => {
                format!("WireGuard configuration on {link}")
            }
        }
    }
}

/// One action and its inverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOperation {
    pub operation: NetworkOperation,
    pub inverse: NetworkOperation,
}

impl PlannedOperation {
    pub(crate) fn new(
        operation: NetworkOperation,
        inverse: NetworkOperation,
    ) -> Self {
        Self { operation, inverse }
    }
}

/// Expected state for one managed resource after a successful apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkExpectation {
    LinkUp {
        link: LinkId,
        up: bool,
    },
    LinkMtu {
        link: LinkId,
        mtu: u32,
    },
    LinkMac {
        link: LinkId,
        address: String,
    },
    Address {
        id: AddressId,
        present: bool,
    },
    Route {
        route: ManagedRoute,
        present: bool,
    },
    Rule {
        rule: ManagedRule,
        present: bool,
    },
    LinkKind {
        name: String,
        kind: InterfaceKind,
    },
    LinkAbsent {
        name: String,
    },
    Controller {
        port: LinkId,
        controller: Option<LinkId>,
    },
}

/// Operations and verification conditions for one independently leased
/// resource set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePlan {
    pub lease: ResourceLeaseKey,
    pub profile: Option<String>,
    pub operations: Vec<PlannedOperation>,
    pub expectations: Vec<NetworkExpectation>,
}

impl ResourcePlan {
    pub(crate) fn new(
        lease: ResourceLeaseKey,
        profile: Option<String>,
    ) -> Self {
        Self {
            lease,
            profile,
            operations: Vec::new(),
            expectations: Vec::new(),
        }
    }
}

/// Pure plan produced from desired, prior desired, and observed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub resources: Vec<ResourcePlan>,
}

impl Plan {
    /// Returns whether the plan contains no kernel mutations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resources
            .iter()
            .all(|resource| resource.operations.is_empty())
    }

    /// Returns the inverse operations in safe reverse execution order.
    #[must_use]
    pub fn inverse(&self) -> Vec<NetworkOperation> {
        self.resources
            .iter()
            .rev()
            .flat_map(|resource| resource.operations.iter().rev())
            .map(|planned| planned.inverse.clone())
            .collect()
    }
}

/// Plans an explicit apply.
///
/// Auto-connect profiles bring their link administrative and link attributes
/// up immediately. Their address, route, and rule work remains inactive until
/// carrier is observed up.
pub fn plan_apply(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    desired.validate()?;
    if let Some(previous) = previous {
        previous.validate()?;
    }

    let mut groups = BTreeMap::new();
    let mut claimed_links = BTreeSet::new();
    let mut resolved_links = BTreeMap::new();
    let mut active_profiles = BTreeSet::new();
    for profile in desired.profiles() {
        let link = match resolve_profile(profile, observed) {
            Ok(link) => link,
            Err(error)
                if profile.base().state.is_absent()
                    && error.code() == ErrorCode::DependencyUnavailable =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if !claimed_links.insert(link.id) {
            return Err(conflict(
                format!("multiple profiles resolve to link {:?}", link.name),
                profile,
            ));
        }
        resolved_links.insert(profile.profile_id(), link.id);
        let include_l3 = (!profile.auto_connect() || link.carrier)
            && link_l3_ready(profile, link);
        if include_l3 {
            active_profiles.insert(profile.profile_id());
        }
        plan_profile(
            desired,
            previous,
            observed,
            profile,
            link,
            true,
            include_l3,
            &mut groups,
        )?;
    }

    if let Some(previous) = previous {
        for profile in desired.profiles() {
            let Some(previous_profile) = previous.profile(profile.profile_id())
            else {
                continue;
            };
            if previous_profile.selector().ok() == profile.selector().ok() {
                continue;
            }
            let Ok(old_link) = resolve_profile(previous_profile, observed)
            else {
                continue;
            };
            if claimed_links.contains(&old_link.id)
                || resolved_links.get(profile.profile_id())
                    == Some(&old_link.id)
            {
                continue;
            }
            let lease = ResourceLeaseKey::Link(old_link.id);
            let group = groups.entry(lease).or_insert_with(|| {
                ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
            });
            plan_addresses(
                &[],
                Some(previous_profile),
                old_link,
                observed,
                group,
                false,
            );
            plan_all_previous_routes(
                previous,
                previous_profile,
                old_link,
                observed,
                group,
            )?;
        }
    }

    plan_removed_profiles(
        desired,
        previous,
        observed,
        &claimed_links,
        &mut groups,
    )?;
    plan_rule_changes(
        desired,
        previous,
        observed,
        &active_profiles,
        true,
        &mut groups,
    )?;

    Ok(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    })
}

/// Plans only the layer-3 activation for one link after carrier comes up.
pub fn plan_carrier_activation(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
    link: LinkId,
) -> Result<Option<Plan>, Error> {
    desired.validate()?;
    let mut groups = BTreeMap::new();
    let mut active_profiles = BTreeSet::new();
    for profile in desired.profiles() {
        if !profile.auto_connect() {
            continue;
        }
        let Ok(observed_link) = resolve_profile(profile, observed) else {
            continue;
        };
        if observed_link.id != link
            || !observed_link.carrier
            || !link_l3_ready(profile, observed_link)
        {
            continue;
        }
        active_profiles.insert(profile.profile_id());
        plan_profile(
            desired,
            previous,
            observed,
            profile,
            observed_link,
            false,
            true,
            &mut groups,
        )?;
    }
    if active_profiles.is_empty() {
        return Ok(None);
    }
    plan_rule_changes(
        desired,
        previous,
        observed,
        &active_profiles,
        false,
        &mut groups,
    )?;
    Ok(Some(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    }))
}

/// Plans startup restoration for one profile's link-scoped resources.
///
/// Each profile is resolved independently so a missing or not-yet-ready link
/// cannot prevent unrelated profiles from being restored.
pub fn plan_profile_restore(
    desired: &NetworkState,
    observed: &ObservedSnapshot,
    profile_id: &str,
) -> Result<Plan, Error> {
    desired.validate()?;
    let profile = desired.profile(profile_id).ok_or_else(|| {
        invalid(format!("desired profile {profile_id:?} does not exist"))
    })?;
    let link = resolve_profile(profile, observed)?;
    let include_l3 = (!profile.auto_connect() || link.carrier)
        && link_l3_ready(profile, link);
    let mut groups = BTreeMap::new();
    plan_profile(
        desired,
        None,
        observed,
        profile,
        link,
        true,
        include_l3,
        &mut groups,
    )?;
    Ok(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    })
}

/// Plans global and currently active profile-gated rules as one namespace
/// resource.
pub fn plan_boot_rules(
    desired: &NetworkState,
    observed: &ObservedSnapshot,
    active_profiles: &BTreeSet<String>,
) -> Result<Plan, Error> {
    desired.validate()?;
    let mut groups = BTreeMap::new();
    let active_profiles = active_profiles.iter().map(String::as_str).collect();
    plan_rule_changes(
        desired,
        None,
        observed,
        &active_profiles,
        true,
        &mut groups,
    )?;
    Ok(Plan {
        resources: groups.into_values().collect(),
    })
}

/// Plans global routing rules that are independent of any link readiness.
pub fn plan_global_rules(
    desired: &NetworkState,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    desired.validate()?;
    let mut groups = BTreeMap::new();
    plan_rule_changes(
        desired,
        None,
        observed,
        &BTreeSet::new(),
        true,
        &mut groups,
    )?;
    Ok(Plan {
        resources: groups.into_values().collect(),
    })
}

/// Plans the complete kernel footprint of one DHCPv4 lease transition.
///
/// `next` is `None` for expiry, release, shutdown, or profile removal.
/// Supplying the same lease for `previous` and `next` verifies and repairs
/// routes that disappeared while the address remained configured.
pub fn plan_dhcp4_lease(
    profile: &Interface,
    previous: Option<&DhcpLease4>,
    next: Option<&DhcpLease4>,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    if profile.dhcp4().is_none() && next.is_some() {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv4",
            profile.profile_id()
        )));
    }
    if let Some(lease) = previous {
        lease.validate()?;
        if lease.profile != profile.profile_id() {
            return Err(invalid(format!(
                "previous DHCPv4 lease belongs to profile {:?}, not {:?}",
                lease.profile,
                profile.profile_id()
            )));
        }
    }
    if let Some(lease) = next {
        lease.validate()?;
        if lease.profile != profile.profile_id() {
            return Err(invalid(format!(
                "new DHCPv4 lease belongs to profile {:?}, not {:?}",
                lease.profile,
                profile.profile_id()
            )));
        }
    }
    let link = next
        .map(|lease| lease.link)
        .or_else(|| previous.map(|lease| lease.link));
    let Some(link) = link else {
        return Ok(Plan::default());
    };
    let lease_key = ResourceLeaseKey::Link(link);
    let mut group =
        ResourcePlan::new(lease_key, Some(profile.profile_id().to_owned()));
    let old_address = previous.map(|lease| AddressId {
        link,
        address: lease.address.address,
        prefix_len: lease.address.prefix_len,
    });
    let new_address = next.map(|lease| AddressId {
        link,
        address: lease.address.address,
        prefix_len: lease.address.prefix_len,
    });
    let address_changes = old_address != new_address;

    let old_routes = previous.map(dhcp4_managed_routes).unwrap_or_default();
    let new_routes = next.map(dhcp4_managed_routes).unwrap_or_default();
    for (old, managed) in &old_routes {
        if next.zip(previous).is_some_and(|(next, previous)| {
            next.address == previous.address
                && new_routes.iter().any(|(route, _)| route == old)
        }) {
            continue;
        }
        let present =
            observed.routes.iter().any(|route| managed.matches(route));
        if present {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed.clone()),
                NetworkOperation::AddRoute(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: managed.clone(),
            present: false,
        });
    }

    if address_changes && let Some(address) = old_address.as_ref() {
        let statically_owned = previous
            .is_some_and(|lease| profile.addresses().contains(&lease.address));
        if statically_owned {
            group.expectations.push(NetworkExpectation::Address {
                id: address.clone(),
                present: true,
            });
        } else {
            let present = address_present(observed, address);
            if present {
                group.operations.push(PlannedOperation::new(
                    NetworkOperation::RemoveAddress(address.clone()),
                    NetworkOperation::AddAddress(address.clone()),
                ));
            }
            group.expectations.push(NetworkExpectation::Address {
                id: address.clone(),
                present: false,
            });
        }
    }

    let dhcp_mtu_enabled = profile.mtu().ok().flatten().is_none();
    let next_mtu = if dhcp_mtu_enabled {
        next.and_then(|lease| lease.mtu)
    } else {
        None
    };
    let previous_mtu = if dhcp_mtu_enabled {
        previous.and_then(|lease| lease.mtu)
    } else {
        None
    };
    let restore_mtu = if previous_mtu.is_some() && next_mtu != previous_mtu {
        previous.and_then(|lease| lease.original_mtu)
    } else {
        None
    };
    let desired_mtu = next_mtu.or(restore_mtu);
    if desired_mtu
        != observed
            .links
            .iter()
            .find(|item| item.id == link)
            .and_then(|item| item.mtu)
        && let Some(mtu) = desired_mtu
    {
        let Some(old_mtu) = observed
            .links
            .iter()
            .find(|item| item.id == link)
            .and_then(|item| item.mtu)
        else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot apply DHCPv4 MTU on link {link}: current MTU is \
                     unreadable"
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu { link, mtu },
            NetworkOperation::SetMtu { link, mtu: old_mtu },
        ));
    }
    if let Some(mtu) = desired_mtu {
        group
            .expectations
            .push(NetworkExpectation::LinkMtu { link, mtu });
    }

    if let Some(address) = new_address.as_ref() {
        if !address_present(observed, address) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddAddress(address.clone()),
                NetworkOperation::RemoveAddress(address.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Address {
            id: address.clone(),
            present: true,
        });
    }

    for (_, managed) in &new_routes {
        if observed.routes.iter().any(|route| managed.matches(route)) {
            group.expectations.push(NetworkExpectation::Route {
                route: managed.clone(),
                present: true,
            });
            continue;
        }
        let replacing_previous = old_routes.iter().any(|(_, old)| {
            old.family == managed.family
                && old.destination == managed.destination
                && old.table == managed.table
                && old.metric == managed.metric
                && observed.routes.iter().any(|route| old.matches(route))
        });
        let conflict = observed.routes.iter().any(|route| {
            route.output_link == Some(link)
                && route.id.family == managed.family
                && route.destination == managed.destination
                && route.id.table == managed.table
                && route.id.priority == managed.metric
                && !replacing_previous
        });
        if conflict {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "DHCPv4 route on profile {:?} conflicts with a \
                     pre-existing route",
                    profile.profile_id()
                ),
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("plan_dhcp4_route")
                    .with_profile(profile.profile_id())
                    .with_interface(
                        observed
                            .links
                            .iter()
                            .find(|item| item.id == link)
                            .map_or("unknown", |item| item.name.as_str()),
                    ),
            ));
        }
        group.operations.push(PlannedOperation::new(
            NetworkOperation::AddRoute(managed.clone()),
            NetworkOperation::RemoveRoute(managed.clone()),
        ));
        group.expectations.push(NetworkExpectation::Route {
            route: managed.clone(),
            present: true,
        });
    }

    Ok(Plan {
        resources: if group.operations.is_empty()
            && group.expectations.is_empty()
        {
            Vec::new()
        } else {
            vec![group]
        },
    })
}

fn dhcp4_managed_routes(lease: &DhcpLease4) -> Vec<(Dhcp4Route, ManagedRoute)> {
    lease
        .routes
        .iter()
        .copied()
        .map(|route| {
            (
                route,
                ManagedRoute {
                    link: lease.link,
                    family: IpFamily::Ipv4,
                    destination: route.destination,
                    gateway: route.gateway.map(std::net::IpAddr::V4),
                    preferred_source: None,
                    table: dhcp4_route_table(),
                    metric: Some(lease.route_metric),
                    protocol: ManagedRouteProtocol::Dhcp,
                    lifetime_seconds: None,
                },
            )
        })
        .collect()
}

/// Startup readiness classification for one configured profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileBootState {
    Absent,
    KernelSeen,
    UdevPending,
    UdevUnavailable,
    Ambiguous,
    Ready,
}

/// One profile's readiness and matching link, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBootObservation {
    pub state: ProfileBootState,
    pub link: Option<LinkId>,
    pub link_name: Option<String>,
}

/// Classifies one profile without failing unrelated profiles.
#[must_use]
pub fn classify_profile(
    profile: &Interface,
    observed: &ObservedSnapshot,
) -> ProfileBootObservation {
    let Ok(selector) = profile.selector() else {
        return ProfileBootObservation {
            state: ProfileBootState::Ambiguous,
            link: None,
            link_name: None,
        };
    };
    let matches = observed
        .links
        .iter()
        .filter(|link| selector.matches(link))
        .collect::<Vec<_>>();
    let [link] = matches.as_slice() else {
        return ProfileBootObservation {
            state: if matches.is_empty() {
                ProfileBootState::Absent
            } else {
                ProfileBootState::Ambiguous
            },
            link: None,
            link_name: None,
        };
    };
    let state = if !profile_kind_matches(profile, link) {
        ProfileBootState::Ambiguous
    } else if !requires_udev_ready(profile) {
        ProfileBootState::Ready
    } else {
        match link.udev.state {
            UdevState::KernelSeen => ProfileBootState::KernelSeen,
            UdevState::Pending => ProfileBootState::UdevPending,
            UdevState::Unavailable => ProfileBootState::UdevUnavailable,
            UdevState::Ready => ProfileBootState::Ready,
        }
    };
    ProfileBootObservation {
        state,
        link: Some(link.id),
        link_name: Some(link.name.clone()),
    }
}

/// Resolves one profile to exactly one applicable observed link.
pub fn resolve_profile<'a>(
    profile: &Interface,
    observed: &'a ObservedSnapshot,
) -> Result<&'a ObservedLink, Error> {
    let selector = profile.selector()?;
    let matches = observed
        .links
        .iter()
        .filter(|link| selector.matches(link))
        .collect::<Vec<_>>();
    let link = match matches.as_slice() {
        [] => {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "profile {:?} selector does not match a live link",
                    profile.profile_id()
                ),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("resolve_profile")
                    .with_profile(profile.profile_id()),
            ));
        }
        [link] => *link,
        _ => {
            return Err(conflict(
                format!(
                    "profile {:?} selector matches {} links",
                    profile.profile_id(),
                    matches.len()
                ),
                profile,
            ));
        }
    };
    if !link.is_ready() && requires_udev_ready(profile) {
        return Err(Error::new(
            ErrorCode::DependencyUnavailable,
            format!(
                "profile {:?} matched link {:?} before udev readiness",
                profile.profile_id(),
                link.name
            ),
            Retryability::AfterDelay,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("resolve_profile")
                .with_interface(&link.name)
                .with_profile(profile.profile_id())
                .with_resource_id(link.id.to_string()),
        ));
    }
    if !profile_kind_matches(profile, link) {
        return Err(conflict(
            format!(
                "profile {:?} expects {:?}, but link {:?} is {:?}",
                profile.profile_id(),
                profile.kind().ok(),
                link.name,
                link.kind
            ),
            profile,
        ));
    }
    Ok(link)
}

fn requires_udev_ready(profile: &Interface) -> bool {
    matches!(
        profile.kind().ok(),
        Some(
            InterfaceKind::Loopback
                | InterfaceKind::Ethernet
                | InterfaceKind::Wifi
        )
    )
}

fn profile_kind_matches(profile: &Interface, link: &ObservedLink) -> bool {
    match profile.kind().ok() {
        None => false,
        Some(kind) => match kind {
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
            InterfaceKind::WireGuard => {
                link.kind.as_deref() == Some("wireguard")
            }
            InterfaceKind::Macsec => link.kind.as_deref() == Some("macsec"),
            InterfaceKind::OvsBridge => matches!(
                link.kind.as_deref(),
                Some("openvswitch" | "ovs" | "ovs_bridge")
            ),
        },
    }
}

/// Wi-Fi layer-3 work is authorized by shuli association rather than the
/// kernel carrier bit alone.
fn link_l3_ready(profile: &Interface, link: &ObservedLink) -> bool {
    profile.kind().ok() != Some(InterfaceKind::Wifi)
        || (link.phy_authorized && link.address_network_key.is_some())
}

#[allow(clippy::too_many_arguments)]
fn plan_profile(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
    profile: &Interface,
    link: &ObservedLink,
    include_link: bool,
    include_l3: bool,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let lease = ResourceLeaseKey::Link(link.id);
    let group = groups.entry(lease).or_insert_with(|| {
        ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
    });

    if include_link {
        plan_link(profile, link, group)?;
    }
    let previous_profile =
        previous.and_then(|state| state.profile(profile.profile_id()));
    let addresses = profile.addresses();
    plan_addresses(
        &addresses,
        previous_profile,
        link,
        observed,
        group,
        include_l3,
    );
    plan_routes(
        desired, previous, profile, link, observed, group, include_l3,
    )?;
    Ok(())
}

fn plan_link(
    profile: &Interface,
    link: &ObservedLink,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    if link.admin_up != profile.up() {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetAdminState {
                link: link.id,
                up: profile.up(),
            },
            NetworkOperation::SetAdminState {
                link: link.id,
                up: link.admin_up,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::LinkUp {
        link: link.id,
        up: profile.up(),
    });

    if let Some(mtu) = profile.mtu().ok().flatten()
        && link.mtu != Some(mtu)
    {
        let Some(old_mtu) = link.mtu else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot safely change MTU on link {:?}: current MTU is \
                     unreadable",
                    link.name
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu { link: link.id, mtu },
            NetworkOperation::SetMtu {
                link: link.id,
                mtu: old_mtu,
            },
        ));
    }
    if let Some(mtu) = profile.mtu().ok().flatten() {
        group
            .expectations
            .push(NetworkExpectation::LinkMtu { link: link.id, mtu });
    }

    if let Some(address) = profile.mac_address()
        && !link
            .hardware_address
            .as_deref()
            .is_some_and(|actual| mac_equal(actual, address))
    {
        let Some(old_address) = &link.hardware_address else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot safely change MAC address on link {:?}: current \
                     address is unreadable",
                    link.name
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMacAddress {
                link: link.id,
                address: address.to_owned(),
            },
            NetworkOperation::SetMacAddress {
                link: link.id,
                address: old_address.clone(),
            },
        ));
    }
    if let Some(address) = profile.mac_address() {
        group.expectations.push(NetworkExpectation::LinkMac {
            link: link.id,
            address: address.to_owned(),
        });
    }
    Ok(())
}

fn plan_addresses(
    desired_addresses: &[IpPrefix],
    previous_profile: Option<&Interface>,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
    include_additions: bool,
) {
    let desired_addresses =
        desired_addresses.iter().copied().collect::<HashSet<_>>();
    let previous_addresses = previous_profile
        .map(Interface::addresses)
        .unwrap_or_default();

    for old in &previous_addresses {
        if desired_addresses.contains(old) {
            continue;
        }
        let id = AddressId {
            link: link.id,
            address: old.address,
            prefix_len: old.prefix_len,
        };
        if address_present(observed, &id) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id.clone()),
            ));
            group
                .expectations
                .push(NetworkExpectation::Address { id, present: false });
        }
    }

    if !include_additions {
        return;
    }
    for desired in desired_addresses {
        let id = AddressId {
            link: link.id,
            address: desired.address,
            prefix_len: desired.prefix_len,
        };
        if !address_present(observed, &id) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddAddress(id.clone()),
                NetworkOperation::RemoveAddress(id.clone()),
            ));
        }
        group
            .expectations
            .push(NetworkExpectation::Address { id, present: true });
    }
}

fn plan_routes(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    profile: &Interface,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
    include_additions: bool,
) -> Result<(), Error> {
    let desired_routes = desired.configured_routes()?;
    let current_routes = desired_routes
        .iter()
        .filter(|route| route.profile == profile.profile_id())
        .collect::<Vec<_>>();
    let previous_routes = previous
        .map(|state| {
            state.configured_routes().map(|routes| {
                routes
                    .into_iter()
                    .filter(|route| route.profile == profile.profile_id())
                    .collect::<Vec<_>>()
            })
        })
        .transpose()?
        .unwrap_or_default();

    for old in &previous_routes {
        if current_routes.contains(&old) {
            continue;
        }
        let family = old.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.profile_id()
            ))
        })?;
        let observed_route = observed.routes.iter().find(|route| {
            route.output_link == Some(link.id)
                && route.id.family == family
                && route.destination == old.destination
                && route.gateway == old.gateway
                && route.source == old.preferred_source
                && route.id.table == old.table
                && route.id.priority == old.metric
        });
        if let Some(observed_route) = observed_route {
            let managed = ManagedRoute::from_observation(
                link.id,
                family,
                old,
                observed_route,
            );
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed.clone()),
                NetworkOperation::AddRoute(managed.clone()),
            ));
            group.expectations.push(NetworkExpectation::Route {
                route: managed,
                present: false,
            });
        }
    }

    if !include_additions {
        return Ok(());
    }
    for route in current_routes {
        let managed = ManagedRoute::from_config(profile, link.id, route)?;
        if !observed.routes.iter().any(|item| managed.matches(item)) {
            if observed.routes.iter().any(|item| {
                item.output_link == Some(link.id)
                    && item.id.family == managed.family
                    && item.destination == managed.destination
                    && item.id.table == managed.table
                    && item.id.priority == managed.metric
            }) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "profile {:?} route conflicts with a pre-existing \
                         route in table {}",
                        profile.profile_id(),
                        route.table
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("plan_route")
                        .with_profile(profile.profile_id())
                        .with_interface(&link.name),
                ));
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRoute(managed.clone()),
                NetworkOperation::RemoveRoute(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: managed,
            present: true,
        });
    }
    Ok(())
}

fn plan_all_previous_routes(
    previous: &NetworkState,
    profile: &Interface,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    for route in previous
        .configured_routes()?
        .iter()
        .filter(|route| route.profile == profile.profile_id())
    {
        let family = route.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.profile_id()
            ))
        })?;
        let Some(observed_route) = observed.routes.iter().find(|item| {
            item.output_link == Some(link.id)
                && item.id.family == family
                && item.destination == route.destination
                && item.gateway == route.gateway
                && item.source == route.preferred_source
                && item.id.table == route.table
                && item.id.priority == route.metric
        }) else {
            continue;
        };
        let managed = ManagedRoute::from_observation(
            link.id,
            family,
            route,
            observed_route,
        );
        group.operations.push(PlannedOperation::new(
            NetworkOperation::RemoveRoute(managed.clone()),
            NetworkOperation::AddRoute(managed.clone()),
        ));
        group.expectations.push(NetworkExpectation::Route {
            route: managed,
            present: false,
        });
    }
    Ok(())
}

fn plan_removed_profiles(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
    claimed_links: &BTreeSet<LinkId>,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let Some(previous) = previous else {
        return Ok(());
    };
    for profile in previous.profiles() {
        if desired.profile(profile.profile_id()).is_some() {
            continue;
        }
        let Ok(link) = resolve_profile(profile, observed) else {
            continue;
        };
        if claimed_links.contains(&link.id) {
            continue;
        }
        let lease = ResourceLeaseKey::Link(link.id);
        let group = groups.entry(lease).or_insert_with(|| {
            ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
        });
        plan_addresses(&[], Some(profile), link, observed, group, false);
        plan_routes(
            desired,
            Some(previous),
            profile,
            link,
            observed,
            group,
            false,
        )?;
    }
    Ok(())
}

fn plan_rule_changes(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &ObservedSnapshot,
    active_profiles: &BTreeSet<&str>,
    include_global: bool,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let namespace = observed.network_namespace;
    let lease = ResourceLeaseKey::NamespaceRules(namespace);
    let mut group = ResourcePlan::new(lease, None);
    let desired_rules = desired.configured_rules()?;
    let previous_rules = previous
        .map(NetworkState::configured_rules)
        .transpose()?
        .unwrap_or_default();

    for old in &previous_rules {
        if desired_rules.contains(old) {
            continue;
        }
        let managed = ManagedRule::from_config(namespace, old);
        if observed.rules.iter().any(|rule| managed.matches(rule)) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRule(managed.clone()),
                NetworkOperation::AddRule(managed.clone()),
            ));
            group.expectations.push(NetworkExpectation::Rule {
                rule: managed,
                present: false,
            });
        }
    }
    for rule in &desired_rules {
        let _ = active_profiles;
        if !include_global {
            continue;
        }
        let managed = ManagedRule::from_config(namespace, rule);
        if !observed.rules.iter().any(|item| managed.matches(item)) {
            if observed.rules.iter().any(|item| {
                item.id.family == managed.family
                    && item.id.priority == managed.priority
                    && item.id.table == managed.table
            }) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "static rule conflicts with a pre-existing rule at \
                         priority {:?} in table {}",
                        managed.priority, managed.table
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("plan_rule")
                        .with_profile("global")
                        .with_resource_id(format!(
                            "{namespace:?} family {:?}",
                            rule.family
                        )),
                ));
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRule(managed.clone()),
                NetworkOperation::RemoveRule(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Rule {
            rule: managed,
            present: true,
        });
    }
    if !group.operations.is_empty() || !group.expectations.is_empty() {
        groups.insert(lease, group);
    }
    Ok(())
}

fn address_present(observed: &ObservedSnapshot, id: &AddressId) -> bool {
    observed.addresses.iter().any(|address| {
        address.id.link == id.link
            && address.address == id.address
            && address.prefix_len == id.prefix_len
    })
}

fn conflict(message: impl Into<String>, profile: &Interface) -> Error {
    Error::new(
        ErrorCode::Conflict,
        message,
        Retryability::AfterExternalChange,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("plan")
            .with_profile(profile.profile_id()),
    )
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Verifies every expectation against one post-apply observed snapshot.
pub fn verify_plan(
    plan: &Plan,
    observed: &ObservedSnapshot,
) -> Result<(), Error> {
    for resource in &plan.resources {
        for expectation in &resource.expectations {
            if !expectation_matches(expectation, observed) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "post-apply verification failed for {}: \
                         {expectation:?}",
                        resource.lease,
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("verify")
                        .with_profile(
                            resource.profile.as_deref().unwrap_or("namespace"),
                        )
                        .with_resource_id(resource.lease.to_string()),
                ));
            }
        }
    }
    Ok(())
}

fn expectation_matches(
    expectation: &NetworkExpectation,
    observed: &ObservedSnapshot,
) -> bool {
    let link = |id: LinkId| observed.links.iter().find(|link| link.id == id);
    match expectation {
        NetworkExpectation::LinkUp { link: id, up } => {
            link(*id).is_some_and(|link| link.admin_up == *up)
        }
        NetworkExpectation::LinkMtu { link: id, mtu } => {
            link(*id).is_some_and(|link| link.mtu == Some(*mtu))
        }
        NetworkExpectation::LinkMac { link: id, address } => link(*id)
            .is_some_and(|link| {
                link.hardware_address
                    .as_deref()
                    .is_some_and(|actual| mac_equal(actual, address))
            }),
        NetworkExpectation::Address { id, present } => {
            address_present(observed, id) == *present
        }
        NetworkExpectation::LinkKind { name, kind } => observed
            .links
            .iter()
            .find(|link| link.name == *name)
            .is_some_and(|link| observed_kind_matches(link, *kind)),
        NetworkExpectation::LinkAbsent { name } => {
            !observed.links.iter().any(|link| link.name == *name)
        }
        NetworkExpectation::Controller { port, controller } => observed
            .links
            .iter()
            .find(|link| link.id == *port)
            .is_some_and(|link| link.controller == *controller),
        NetworkExpectation::Route { route, present } => {
            observed.routes.iter().any(|item| route.matches(item)) == *present
        }
        NetworkExpectation::Rule { rule, present } => {
            observed.rules.iter().any(|item| rule.matches(item)) == *present
        }
    }
}

/// Returns whether one operation's target state is present in an observation.
pub fn operation_is_satisfied(
    operation: &NetworkOperation,
    observed: &ObservedSnapshot,
) -> bool {
    match operation {
        NetworkOperation::SetAdminState { link, up } => observed
            .links
            .iter()
            .find(|item| item.id == *link)
            .is_some_and(|item| item.admin_up == *up),
        NetworkOperation::SetMtu { link, mtu } => observed
            .links
            .iter()
            .find(|item| item.id == *link)
            .is_some_and(|item| item.mtu == Some(*mtu)),
        NetworkOperation::SetMacAddress { link, address } => observed
            .links
            .iter()
            .find(|item| item.id == *link)
            .and_then(|item| item.hardware_address.as_deref())
            .is_some_and(|actual| mac_equal(actual, address)),
        NetworkOperation::AddAddress(id) => address_present(observed, id),
        NetworkOperation::AddAddressWithLifetime(ManagedAddress {
            id, ..
        }) => address_present(observed, id),
        NetworkOperation::RemoveAddress(id) => !address_present(observed, id),
        NetworkOperation::AddRoute(route) => {
            observed.routes.iter().any(|item| route.matches(item))
        }
        NetworkOperation::RemoveRoute(route) => {
            !observed.routes.iter().any(|item| route.matches(item))
        }
        NetworkOperation::AddRule(rule) => {
            observed.rules.iter().any(|item| rule.matches(item))
        }
        NetworkOperation::RemoveRule(rule) => {
            !observed.rules.iter().any(|item| rule.matches(item))
        }
        NetworkOperation::CreateVirtualLink(link) => observed
            .links
            .iter()
            .find(|item| item.name == link.name)
            .is_some_and(|item| observed_kind_matches(item, link.kind)),
        NetworkOperation::DeleteVirtualLink(link) => {
            !observed.links.iter().any(|item| item.name == link.name)
        }
        NetworkOperation::SetController { port, controller } => observed
            .links
            .iter()
            .find(|item| item.id == *port)
            .is_some_and(|item| item.controller == *controller),
        NetworkOperation::SetWireguard { .. } => true,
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

pub(crate) fn mac_equal(left: &str, right: &str) -> bool {
    left.chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .eq(right
            .chars()
            .filter(|character| character.is_ascii_hexdigit())
            .flat_map(char::to_lowercase))
}

#[cfg(test)]
#[path = "../unit_tests/engine/planner.rs"]
mod tests;

/// Plans one merged network state using its per-resource apply views.
///
/// Partial applies only resolve and touch resources affected by the desired
/// document. Saved profiles that were not mentioned are deliberately kept out
/// of the planning scope so an unplugged or otherwise unavailable unrelated
/// profile cannot fail this apply.
pub fn plan_merged(merged: &crate::MergedNetworkState) -> Result<Plan, Error> {
    let routes_changed = merged.routes.is_changed();
    let rules_changed = merged.route_rules.is_changed();
    let interface_changes = merged
        .ifaces
        .iter()
        .filter(|entry| entry.is_changed())
        .collect::<Vec<_>>();
    if interface_changes.is_empty() && !routes_changed && !rules_changed {
        return Ok(Plan::default());
    }

    let committed = merged.gen_state_for_save().without_absent_profiles();
    let mut removed_profiles = BTreeSet::new();
    for entry in &interface_changes {
        if !entry.is_absent() {
            continue;
        }
        let profile = entry
            .for_apply
            .as_ref()
            .or(entry.desired.as_ref())
            .or(entry.current.as_ref());
        let Some(profile) = profile else {
            continue;
        };
        removed_profiles.insert(profile.profile_id().to_owned());
        removed_profiles.insert(profile.name().to_owned());
        if !profile.base().kernel_iface_name.is_empty() {
            removed_profiles.insert(profile.base().kernel_iface_name.clone());
        }
    }
    let rules_need_cleanup = removed_profiles.iter().any(|profile| {
        merged
            .saved
            .as_ref()
            .and_then(|saved| saved.route_rules.as_ref())
            .and_then(|rules| rules.config.as_ref())
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| rule.iif.as_deref() == Some(profile.as_str()))
            })
    });
    let route_scope = routes_changed || !removed_profiles.is_empty();
    let rule_scope = rules_changed || rules_need_cleanup;
    let mut desired = NetworkState::empty();
    desired.version = committed.version;
    let mut previous = NetworkState::empty();
    previous.version = committed.version;
    let mut desired_profiles = BTreeSet::new();
    let mut previous_profiles = BTreeSet::new();
    let mut full_profiles = BTreeSet::new();

    for entry in &interface_changes {
        let Some(interface) =
            entry.for_apply.as_ref().or(entry.desired.as_ref())
        else {
            continue;
        };
        let profile = interface.profile_id().to_owned();
        if let Some(desired_interface) = committed.profile(&profile) {
            desired_profiles.insert(profile.clone());
            full_profiles.insert(profile.clone());
            desired.interfaces.push(desired_interface.clone());
        }
        if let Some(saved_interface) = merged
            .saved
            .as_ref()
            .and_then(|saved| saved.profile(&profile))
        {
            previous_profiles.insert(profile);
            previous.interfaces.push(saved_interface.clone());
        }
    }

    if route_scope {
        desired.routes = if routes_changed {
            merged.routes.gen_state_for_plan()
        } else {
            committed.routes.clone()
        };
        previous.routes = if routes_changed {
            merged.routes.gen_state_for_previous()
        } else {
            merged
                .saved
                .as_ref()
                .map_or_else(NetworkRoutes::default, |saved| {
                    saved.routes.clone()
                })
        };
        for target in merged.routes.changed_profiles() {
            let Some(profile) = profile_by_route_target(&committed, target)
            else {
                let positive_request =
                    merged.routes.for_apply.as_ref().is_some_and(|routes| {
                        routes.iter().any(|route| {
                            !route.state.is_some_and(|state| {
                                state == crate::NetworkRouteState::Absent
                            }) && route.next_hop_interface.as_deref()
                                == Some(target)
                        })
                    });
                if absent_profile_matches(&merged.desired, target)
                    && !positive_request
                {
                    // The profile is intentionally absent. Its saved routes
                    // were removed from the effective state and the saved
                    // profile is already in the previous scope, so
                    // `plan_removed_profiles` handles the cleanup.
                    continue;
                }
                if !positive_request
                    && let Some(current_profile) =
                        profile_by_route_target(&merged.current, target)
                {
                    // Removing a running route through an interface that is
                    // not managed by this document does not need a saved
                    // profile.
                    let profile_id = current_profile.profile_id().to_owned();
                    if desired_profiles.insert(profile_id.clone()) {
                        desired.interfaces.push(planning_context_profile(
                            current_profile,
                            &merged.observed,
                        ));
                    }
                    continue;
                }
                return Err(invalid(format!(
                    "route references unknown or absent profile {target:?}"
                )));
            };
            let profile_id = profile.profile_id().to_owned();
            if desired.profile(&profile_id).is_none() {
                desired_profiles.insert(profile_id.clone());
                desired.interfaces.push(
                    if full_profiles.contains(&profile_id) {
                        profile.clone()
                    } else {
                        planning_context_profile(profile, &merged.observed)
                    },
                );
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous.profile(&profile_id).is_none()
            {
                previous_profiles.insert(profile_id);
                previous.interfaces.push(planning_context_profile(
                    saved_interface,
                    &merged.observed,
                ));
            }
        }
    }

    if rule_scope {
        desired.route_rules = if rules_changed {
            merged.route_rules.gen_state_for_plan()
        } else {
            committed.route_rules.clone()
        };
        previous.route_rules = if rules_changed {
            merged.route_rules.gen_state_for_previous()
        } else {
            merged
                .saved
                .as_ref()
                .and_then(|saved| saved.route_rules.clone())
        };
        let rule_targets = desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .into_iter()
            .flatten()
            .chain(
                previous
                    .route_rules
                    .as_ref()
                    .and_then(|rules| rules.config.as_ref())
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|rule| rule.iif.clone())
            .collect::<BTreeSet<_>>();
        for target in rule_targets {
            if desired.profile(&target).is_some() {
                continue;
            }
            let Some(profile) = profile_by_route_target(&committed, &target)
            else {
                continue;
            };
            let profile_id = profile.profile_id().to_owned();
            if desired_profiles.insert(profile_id.clone()) {
                desired.interfaces.push(
                    if full_profiles.contains(&profile_id) {
                        profile.clone()
                    } else {
                        planning_context_profile(profile, &merged.observed)
                    },
                );
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous_profiles.insert(profile_id.clone())
            {
                previous.interfaces.push(planning_context_profile(
                    saved_interface,
                    &merged.observed,
                ));
            }
        }
    }

    let mut wifi_context = desired
        .interfaces
        .iter()
        .filter_map(|interface| interface.wifi())
        .filter_map(|wifi| wifi.base_iface.clone())
        .collect::<BTreeSet<_>>();
    loop {
        let mut added = false;
        for profile in std::mem::take(&mut wifi_context) {
            if desired.profile(&profile).is_some() {
                continue;
            }
            let Some(interface) = profile_by_route_target(&committed, &profile)
            else {
                continue;
            };
            let profile_id = interface.profile_id().to_owned();
            if desired_profiles.insert(profile_id.clone()) {
                desired.interfaces.push(interface.clone());
                added = true;
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous_profiles.insert(profile_id.clone())
            {
                previous.interfaces.push(saved_interface.clone());
            }
            if let Some(base) =
                interface.wifi().and_then(|wifi| wifi.base_iface.clone())
            {
                wifi_context.insert(base);
            }
        }
        if !added && wifi_context.is_empty() {
            break;
        }
    }

    plan_apply(&desired, Some(&previous), &merged.observed)
}

fn absent_profile_matches(state: &NetworkState, target: &str) -> bool {
    state.profiles().any(|profile| {
        profile.base().state.is_absent()
            && (profile.profile_id() == target
                || profile.name() == target
                || profile.base().kernel_iface_name == target)
    })
}

fn profile_by_route_target<'a>(
    state: &'a NetworkState,
    target: &str,
) -> Option<&'a Interface> {
    state.profile(target).or_else(|| {
        state.profiles().find(|profile| {
            profile.name() == target
                || profile.base().kernel_iface_name == target
                || profile.profile_id() == target
        })
    })
}

/// Builds an identity-only interface used to resolve a route target without
/// applying unrelated properties from the saved profile.
fn planning_context_profile(
    profile: &Interface,
    observed: &ObservedSnapshot,
) -> Interface {
    let mut context = profile.clone();
    let base = context.base_mut();
    if base.identifier == Some(crate::InterfaceIdentifier::MacAddress)
        && base.permanent_mac_address.is_none()
    {
        base.permanent_mac_address = base.mac_address.clone();
    }
    base.description = None;
    base.auto_connect = None;
    base.mtu = None;
    base.mac_address = None;
    base.ipv4 = None;
    base.ipv6 = None;
    base.state = match resolve_profile(profile, observed) {
        Ok(link) if link.admin_up => crate::InterfaceState::Up,
        Ok(_) => crate::InterfaceState::Down,
        Err(_) => crate::InterfaceState::Up,
    };
    context
}
