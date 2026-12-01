use std::collections::{BTreeMap, BTreeSet, HashSet};

use zyri_model::{
    AddressId, DesiredState, Error, ErrorCode, ErrorContext, InterfaceKind,
    InterfaceProfile, IpFamily, IpPrefix, LinkId, NetworkNamespaceId,
    ObservedLink, ObservedRoute, ObservedRule, ObservedSnapshot, Retryability,
    StaticRoute, StaticRule, UdevState,
};

use crate::leases::ResourceLeaseKey;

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
}

impl ManagedRoute {
    fn from_config(
        profile: &InterfaceProfile,
        link: LinkId,
        route: &StaticRoute,
    ) -> Result<Self, Error> {
        Ok(Self {
            link,
            family: StaticRoute::family(route).map_err(|_| {
                invalid(format!(
                    "route on profile {:?} does not identify one address \
                     family",
                    profile.id
                ))
            })?,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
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

    fn matches(&self, observed: &ObservedRoute) -> bool {
        observed.id.family == self.family
            && observed.output_link == Some(self.link)
            && observed.destination == self.destination
            && observed.gateway == self.gateway
            && observed.source == self.preferred_source
            && observed.id.table == self.table
            && observed.id.priority == self.metric
            && observed.kind == "unicast"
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

/// One reversible kernel operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkOperation {
    SetAdminState { link: LinkId, up: bool },
    SetMtu { link: LinkId, mtu: u32 },
    SetMacAddress { link: LinkId, address: String },
    AddAddress(AddressId),
    RemoveAddress(AddressId),
    AddRoute(ManagedRoute),
    RemoveRoute(ManagedRoute),
    AddRule(ManagedRule),
    RemoveRule(ManagedRule),
}

impl NetworkOperation {
    /// Returns the live link identity targeted by this operation, if any.
    #[must_use]
    pub fn link(&self) -> Option<LinkId> {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetMacAddress { link, .. } => Some(*link),
            Self::AddAddress(id) | Self::RemoveAddress(id) => Some(id.link),
            Self::AddRoute(route) | Self::RemoveRoute(route) => {
                Some(route.link)
            }
            Self::AddRule(_) | Self::RemoveRule(_) => None,
        }
    }

    pub(crate) fn resource_id(&self) -> String {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetMacAddress { link, .. } => link.to_string(),
            Self::AddAddress(id) | Self::RemoveAddress(id) => {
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
    fn new(operation: NetworkOperation, inverse: NetworkOperation) -> Self {
        Self { operation, inverse }
    }
}

/// Expected state for one managed resource after a successful apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkExpectation {
    LinkUp { link: LinkId, up: bool },
    LinkMtu { link: LinkId, mtu: u32 },
    LinkMac { link: LinkId, address: String },
    Address { id: AddressId, present: bool },
    Route { route: ManagedRoute, present: bool },
    Rule { rule: ManagedRule, present: bool },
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
    fn new(lease: ResourceLeaseKey, profile: Option<String>) -> Self {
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
    desired: &DesiredState,
    previous: Option<&DesiredState>,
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
    for profile in &desired.profiles {
        let link = resolve_profile(profile, observed)?;
        if !claimed_links.insert(link.id) {
            return Err(conflict(
                format!("multiple profiles resolve to link {:?}", link.name),
                profile,
            ));
        }
        resolved_links.insert(profile.id.as_str(), link.id);
        let include_l3 = !profile.auto_connect || link.carrier;
        if include_l3 {
            active_profiles.insert(profile.id.as_str());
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
        for profile in &desired.profiles {
            let Some(previous_profile) = previous.profile(&profile.id) else {
                continue;
            };
            if previous_profile.selector == profile.selector {
                continue;
            }
            let Ok(old_link) = resolve_profile(previous_profile, observed)
            else {
                continue;
            };
            if claimed_links.contains(&old_link.id)
                || resolved_links.get(profile.id.as_str()) == Some(&old_link.id)
            {
                continue;
            }
            let lease = ResourceLeaseKey::Link(old_link.id);
            let group = groups.entry(lease).or_insert_with(|| {
                ResourcePlan::new(lease, Some(profile.id.clone()))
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
    desired: &DesiredState,
    previous: Option<&DesiredState>,
    observed: &ObservedSnapshot,
    link: LinkId,
) -> Result<Option<Plan>, Error> {
    desired.validate()?;
    let mut groups = BTreeMap::new();
    let mut active_profiles = BTreeSet::new();
    for profile in &desired.profiles {
        if !profile.auto_connect {
            continue;
        }
        let Ok(observed_link) = resolve_profile(profile, observed) else {
            continue;
        };
        if observed_link.id != link || !observed_link.carrier {
            continue;
        }
        active_profiles.insert(profile.id.as_str());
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
    desired: &DesiredState,
    observed: &ObservedSnapshot,
    profile_id: &str,
) -> Result<Plan, Error> {
    desired.validate()?;
    let profile = desired.profile(profile_id).ok_or_else(|| {
        invalid(format!("desired profile {profile_id:?} does not exist"))
    })?;
    let link = resolve_profile(profile, observed)?;
    let include_l3 = !profile.auto_connect || link.carrier;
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
    desired: &DesiredState,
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
    desired: &DesiredState,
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
    profile: &InterfaceProfile,
    observed: &ObservedSnapshot,
) -> ProfileBootObservation {
    let matches = observed
        .links
        .iter()
        .filter(|link| profile.selector.matches(link))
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
    profile: &InterfaceProfile,
    observed: &'a ObservedSnapshot,
) -> Result<&'a ObservedLink, Error> {
    let matches = observed
        .links
        .iter()
        .filter(|link| profile.selector.matches(link))
        .collect::<Vec<_>>();
    let link = match matches.as_slice() {
        [] => {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "profile {:?} selector does not match a live link",
                    profile.id
                ),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("resolve_profile")
                    .with_profile(&profile.id),
            ));
        }
        [link] => *link,
        _ => {
            return Err(conflict(
                format!(
                    "profile {:?} selector matches {} links",
                    profile.id,
                    matches.len()
                ),
                profile,
            ));
        }
    };
    if !link.is_ready() {
        return Err(Error::new(
            ErrorCode::DependencyUnavailable,
            format!(
                "profile {:?} matched link {:?} before udev readiness",
                profile.id, link.name
            ),
            Retryability::AfterDelay,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("resolve_profile")
                .with_interface(&link.name)
                .with_profile(&profile.id)
                .with_resource_id(link.id.to_string()),
        ));
    }
    if !profile_kind_matches(profile, link) {
        return Err(conflict(
            format!(
                "profile {:?} expects {:?}, but link {:?} is {:?}",
                profile.id, profile.kind, link.name, link.kind
            ),
            profile,
        ));
    }
    Ok(link)
}

fn profile_kind_matches(
    profile: &InterfaceProfile,
    link: &ObservedLink,
) -> bool {
    match profile.kind {
        InterfaceKind::Loopback => {
            link.name == "lo" || link.kind.as_deref() == Some("loopback")
        }
        InterfaceKind::Ethernet => {
            link.name != "lo"
                && link.wifi_phy.is_none()
                && matches!(link.kind.as_deref(), None | Some("ethernet"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_profile(
    desired: &DesiredState,
    previous: Option<&DesiredState>,
    observed: &ObservedSnapshot,
    profile: &InterfaceProfile,
    link: &ObservedLink,
    include_link: bool,
    include_l3: bool,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let lease = ResourceLeaseKey::Link(link.id);
    let group = groups
        .entry(lease)
        .or_insert_with(|| ResourcePlan::new(lease, Some(profile.id.clone())));

    if include_link {
        plan_link(profile, link, group)?;
    }
    let previous_profile =
        previous.and_then(|state| state.profile(&profile.id));
    plan_addresses(
        &profile.addresses,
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
    profile: &InterfaceProfile,
    link: &ObservedLink,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    if link.admin_up != profile.up {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetAdminState {
                link: link.id,
                up: profile.up,
            },
            NetworkOperation::SetAdminState {
                link: link.id,
                up: link.admin_up,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::LinkUp {
        link: link.id,
        up: profile.up,
    });

    if let Some(mtu) = profile.mtu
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
    if let Some(mtu) = profile.mtu {
        group
            .expectations
            .push(NetworkExpectation::LinkMtu { link: link.id, mtu });
    }

    if let Some(address) = &profile.mac_address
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
                address: address.clone(),
            },
            NetworkOperation::SetMacAddress {
                link: link.id,
                address: old_address.clone(),
            },
        ));
    }
    if let Some(address) = &profile.mac_address {
        group.expectations.push(NetworkExpectation::LinkMac {
            link: link.id,
            address: address.clone(),
        });
    }
    Ok(())
}

fn plan_addresses(
    desired_addresses: &[IpPrefix],
    previous_profile: Option<&InterfaceProfile>,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
    include_additions: bool,
) {
    let desired_addresses =
        desired_addresses.iter().copied().collect::<HashSet<_>>();
    let previous_addresses = previous_profile
        .map(|profile| profile.addresses.as_slice())
        .unwrap_or_default();

    for old in previous_addresses {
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
    desired: &DesiredState,
    previous: Option<&DesiredState>,
    profile: &InterfaceProfile,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
    include_additions: bool,
) -> Result<(), Error> {
    let current_routes = desired
        .routes
        .iter()
        .filter(|route| route.profile == profile.id)
        .collect::<Vec<_>>();
    let previous_routes = previous
        .map(|state| {
            state
                .routes
                .iter()
                .filter(|route| route.profile == profile.id)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    for old in &previous_routes {
        if current_routes.iter().any(|route| route == old) {
            continue;
        }
        let family = old.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.id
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
                        profile.id, route.table
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("plan_route")
                        .with_profile(&profile.id)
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
    previous: &DesiredState,
    profile: &InterfaceProfile,
    link: &ObservedLink,
    observed: &ObservedSnapshot,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    for route in previous
        .routes
        .iter()
        .filter(|route| route.profile == profile.id)
    {
        let family = route.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.id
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
    desired: &DesiredState,
    previous: Option<&DesiredState>,
    observed: &ObservedSnapshot,
    claimed_links: &BTreeSet<LinkId>,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let Some(previous) = previous else {
        return Ok(());
    };
    for profile in &previous.profiles {
        if desired.profile(&profile.id).is_some() {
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
            ResourcePlan::new(lease, Some(profile.id.clone()))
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
    desired: &DesiredState,
    previous: Option<&DesiredState>,
    observed: &ObservedSnapshot,
    active_profiles: &BTreeSet<&str>,
    include_global: bool,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let namespace = observed.network_namespace;
    let lease = ResourceLeaseKey::NamespaceRules(namespace);
    let mut group = ResourcePlan::new(lease, None);
    let previous_rules = previous
        .map(|state| state.rules.as_slice())
        .unwrap_or_default();

    for old in previous_rules {
        if desired.rules.contains(old) {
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
    for rule in &desired.rules {
        let selected =
            rule.profile.as_deref().map_or(include_global, |profile| {
                active_profiles.contains(profile)
            });
        if !selected {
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
                        .with_profile(
                            rule.profile.as_deref().unwrap_or("global"),
                        )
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

fn conflict(message: impl Into<String>, profile: &InterfaceProfile) -> Error {
    Error::new(
        ErrorCode::Conflict,
        message,
        Retryability::AfterExternalChange,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("plan")
            .with_profile(&profile.id),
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
                        "post-apply verification failed for {}",
                        resource.lease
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
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri_model::{
        DESIRED_STATE_VERSION, DesiredState, InterfaceKind, InterfaceProfile,
        IpPrefix, LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
        NetworkNamespaceId, ObservedAddress, ObservedLink, ObservedRoute,
        ObservedRule, ObservedSnapshot, RouteId, RuleId, StaticRoute,
        StaticRule, UdevState,
    };

    use super::{
        NetworkOperation, ProfileBootState, classify_profile, plan_apply,
        plan_boot_rules, plan_carrier_activation, plan_profile_restore,
        verify_plan,
    };

    fn namespace() -> NetworkNamespaceId {
        NetworkNamespaceId::new(1, 2)
    }

    fn link_id() -> LinkId {
        LinkId::new(namespace(), 7, LinkIncarnation::new(42))
    }

    fn observed_link(carrier: bool) -> ObservedLink {
        ObservedLink {
            id: link_id(),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier,
            running: carrier,
            oper_state: if carrier { "UP" } else { "DOWN" }.to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
        }
    }

    fn snapshot(carrier: bool) -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace(),
            links: vec![observed_link(carrier)],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: Default::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn address() -> IpPrefix {
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address")
    }

    fn desired() -> DesiredState {
        DesiredState {
            version: DESIRED_STATE_VERSION,
            profiles: vec![InterfaceProfile {
                id: "lan".to_owned(),
                selector: LinkSelector::Name("eth0".to_owned()),
                kind: InterfaceKind::Ethernet,
                up: true,
                auto_connect: true,
                mtu: Some(1500),
                mac_address: Some("02:00:00:00:00:01".to_owned()),
                addresses: vec![address()],
            }],
            routes: vec![StaticRoute {
                profile: "lan".to_owned(),
                destination: None,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                preferred_source: None,
                table: 254,
                metric: None,
            }],
            rules: Vec::new(),
        }
    }

    #[test]
    fn boot_classification_distinguishes_absent_and_udev_states() {
        let desired = desired();
        let profile = &desired.profiles[0];
        let mut observed = snapshot(true);
        let expected = [
            (UdevState::KernelSeen, ProfileBootState::KernelSeen),
            (UdevState::Pending, ProfileBootState::UdevPending),
            (UdevState::Unavailable, ProfileBootState::UdevUnavailable),
            (UdevState::Ready, ProfileBootState::Ready),
        ];
        for (udev, state) in expected {
            observed.links[0].udev.state = udev;
            assert_eq!(classify_profile(profile, &observed).state, state);
        }
        observed.links.clear();
        assert_eq!(
            classify_profile(profile, &observed).state,
            ProfileBootState::Absent
        );
    }

    #[test]
    fn boot_classification_reports_ambiguous_selector_matches() {
        let desired = desired();
        let mut observed = snapshot(true);
        let mut duplicate = observed.links[0].clone();
        duplicate.id = LinkId::new(namespace(), 8, LinkIncarnation::new(43));
        observed.links.push(duplicate);
        assert_eq!(
            classify_profile(&desired.profiles[0], &observed).state,
            ProfileBootState::Ambiguous
        );
    }

    #[test]
    fn ready_profile_restore_does_not_require_missing_profiles() {
        let mut desired = desired();
        let mut missing = desired.profiles[0].clone();
        missing.id = "missing".to_owned();
        missing.selector = LinkSelector::Name("missing0".to_owned());
        desired.profiles.push(missing);
        let plan = plan_profile_restore(&desired, &snapshot(true), "lan")
            .expect("ready profile plan");
        assert!(!plan.is_empty());
    }

    #[test]
    fn unchanged_state_is_a_no_op() {
        let desired = desired();
        let id = AddressId {
            link: link_id(),
            address: address().address,
            prefix_len: 24,
        };
        let mut observed = snapshot(true);
        observed.addresses.push(ObservedAddress {
            id: id.clone(),
            link: link_id(),
            family: IpFamily::Ipv4,
            address: id.address,
            prefix_len: 24,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
        });
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: None,
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            source: None,
            output_link: Some(link_id()),
            protocol: "static".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
        });

        let plan = plan_apply(&desired, Some(&desired), &observed)
            .expect("plan unchanged state");
        assert!(plan.is_empty());
    }

    #[test]
    fn carrier_down_defers_l3_but_plans_link_up() {
        let mut observed = snapshot(false);
        observed.links[0].admin_up = false;
        let plan = plan_apply(&desired(), None, &observed).expect("plan");
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::SetAdminState { .. }
                )
            })
        }));
        assert!(!plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::AddAddress(_)
                        | NetworkOperation::AddRoute(_)
                )
            })
        }));
    }

    #[test]
    fn carrier_down_still_cleans_up_l3_resources_removed_from_desired() {
        let previous = desired();
        let mut desired = previous.clone();
        desired.profiles[0].addresses.clear();
        desired.routes.clear();
        let id = AddressId {
            link: link_id(),
            address: address().address,
            prefix_len: 24,
        };
        let mut observed = snapshot(false);
        observed.addresses.push(ObservedAddress {
            id: id.clone(),
            link: link_id(),
            family: IpFamily::Ipv4,
            address: id.address,
            prefix_len: 24,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
        });
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: None,
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            source: None,
            output_link: Some(link_id()),
            protocol: "static".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
        });

        let plan = plan_apply(&desired, Some(&previous), &observed)
            .expect("deferred cleanup plan");
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::RemoveAddress(_)
                )
            })
        }));
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(operation.operation, NetworkOperation::RemoveRoute(_))
            })
        }));
        assert!(!plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::AddAddress(_)
                        | NetworkOperation::AddRoute(_)
                )
            })
        }));
    }

    #[test]
    fn carrier_activation_plans_only_layer3() {
        let plan = plan_carrier_activation(
            &desired(),
            None,
            &snapshot(true),
            link_id(),
        )
        .expect("plan carrier activation")
        .expect("matching carrier profile");
        assert!(plan.resources.iter().all(|resource| {
            resource.operations.iter().all(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::AddAddress(_)
                        | NetworkOperation::AddRoute(_)
                )
            })
        }));
    }

    #[test]
    fn carrier_activation_reports_no_match_after_a_transient_event() {
        assert!(
            plan_carrier_activation(
                &desired(),
                None,
                &snapshot(false),
                link_id(),
            )
            .expect("plan")
            .is_none()
        );
    }

    #[test]
    fn profile_rules_are_gated_but_global_rules_are_not() {
        let mut desired = desired();
        desired.rules.push(StaticRule {
            profile: Some("lan".to_owned()),
            family: IpFamily::Ipv4,
            priority: Some(4242),
            table: 100,
            source: None,
            destination: None,
            iifname: None,
            oifname: Some("eth0".to_owned()),
            fwmark: None,
            fwmask: None,
        });
        let deferred = plan_apply(&desired, None, &snapshot(false))
            .expect("carrier-down plan");
        assert!(!deferred.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(operation.operation, NetworkOperation::AddRule(_))
            })
        }));
        let boot_rules = plan_boot_rules(
            &desired,
            &snapshot(false),
            &std::collections::BTreeSet::new(),
        )
        .expect("carrier-down boot rules");
        assert!(boot_rules.resources.is_empty());

        let activation = plan_carrier_activation(
            &desired,
            Some(&desired),
            &snapshot(true),
            link_id(),
        )
        .expect("activation plan")
        .expect("matching profile");
        assert!(activation.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(operation.operation, NetworkOperation::AddRule(_))
            })
        }));

        desired.rules[0].profile = None;
        let global = plan_apply(&desired, None, &snapshot(false))
            .expect("global rule plan");
        assert!(global.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(operation.operation, NetworkOperation::AddRule(_))
            })
        }));
    }

    #[test]
    fn inverse_plan_removes_new_resources_in_reverse_order() {
        let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
        let inverse = plan.inverse();
        assert!(matches!(
            inverse.first(),
            Some(NetworkOperation::RemoveRoute(_))
        ));
        assert!(inverse.iter().any(|operation| matches!(
            operation,
            NetworkOperation::RemoveAddress(_)
        )));
    }

    #[test]
    fn verification_rejects_missing_expected_resources() {
        let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
        let error = verify_plan(&plan, &snapshot(true))
            .expect_err("empty observed state cannot verify");
        assert_eq!(error.code(), zyri_model::ErrorCode::Conflict);
    }

    #[test]
    fn removed_profile_plans_managed_address_and_route_cleanup() {
        let previous = desired();
        let id = AddressId {
            link: link_id(),
            address: address().address,
            prefix_len: 24,
        };
        let mut observed = snapshot(true);
        observed.addresses.push(ObservedAddress {
            id: id.clone(),
            link: link_id(),
            family: IpFamily::Ipv4,
            address: id.address,
            prefix_len: 24,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
        });
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: None,
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            source: None,
            output_link: Some(link_id()),
            protocol: "static".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
        });

        let plan =
            plan_apply(&DesiredState::empty(), Some(&previous), &observed)
                .expect("cleanup plan");
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    operation.operation,
                    NetworkOperation::RemoveAddress(_)
                )
            })
        }));
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(operation.operation, NetworkOperation::RemoveRoute(_))
            })
        }));
    }

    #[test]
    fn unresolved_pending_and_duplicate_links_fail_before_mutation() {
        let missing =
            plan_apply(&missing_selector("missing0"), None, &snapshot(true))
                .expect_err("missing link");
        assert_eq!(
            missing.code(),
            zyri_model::ErrorCode::DependencyUnavailable
        );

        let mut pending = snapshot(true);
        pending.links[0].udev.state = UdevState::Pending;
        let error =
            plan_apply(&desired(), None, &pending).expect_err("pending link");
        assert_eq!(error.code(), zyri_model::ErrorCode::DependencyUnavailable);

        let mut duplicate = desired();
        duplicate.profiles.push(InterfaceProfile {
            id: "duplicate".to_owned(),
            ..duplicate.profiles[0].clone()
        });
        let error = plan_apply(&duplicate, None, &snapshot(true))
            .expect_err("duplicate link ownership");
        assert_eq!(error.code(), zyri_model::ErrorCode::Conflict);
    }

    #[test]
    fn conflicting_preexisting_route_fails_before_replacement() {
        let mut observed = snapshot(true);
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: None,
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            source: None,
            output_link: Some(link_id()),
            protocol: "static".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
        });
        let error = plan_apply(&desired(), None, &observed)
            .expect_err("conflicting route must fail");
        assert_eq!(error.code(), zyri_model::ErrorCode::Conflict);
    }

    #[test]
    fn selector_change_cleans_the_previous_link_before_using_the_new_one() {
        let previous = desired();
        let mut desired = previous.clone();
        desired.profiles[0].selector = LinkSelector::Name("eth1".to_owned());
        let id = AddressId {
            link: link_id(),
            address: address().address,
            prefix_len: 24,
        };
        let mut observed = snapshot(true);
        observed.addresses.push(ObservedAddress {
            id: id.clone(),
            link: link_id(),
            family: IpFamily::Ipv4,
            address: id.address,
            prefix_len: 24,
            scope: "universe".to_owned(),
            flags: 0,
            label: None,
        });
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                destination: None,
                table: 254,
                priority: None,
            },
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            source: None,
            output_link: Some(link_id()),
            protocol: "static".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
        });
        let mut replacement = observed.links[0].clone();
        replacement.id = LinkId::new(namespace(), 8, LinkIncarnation::new(43));
        replacement.name = "eth1".to_owned();
        observed.links.push(replacement);

        let plan =
            plan_apply(&desired, Some(&previous), &observed).expect("plan");
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    &operation.operation,
                    NetworkOperation::RemoveAddress(removed)
                        if removed.link == link_id()
                )
            })
        }));
        assert!(plan.resources.iter().any(|resource| {
            resource.operations.iter().any(|operation| {
                matches!(
                    &operation.operation,
                    NetworkOperation::AddAddress(added)
                        if added.link.ifindex == 8
                )
            })
        }));
    }

    fn missing_selector(name: &str) -> DesiredState {
        let mut state = desired();
        state.profiles[0].selector = LinkSelector::Name(name.to_owned());
        state
    }

    use zyri_model::{AddressId, IpFamily};

    fn _rule_for_type_coverage() -> ObservedRule {
        ObservedRule {
            id: RuleId {
                network_namespace: namespace(),
                family: IpFamily::Ipv4,
                priority: Some(1000),
                table: 100,
            },
            source: None,
            destination: None,
            iifname: None,
            oifname: None,
            fwmark: None,
            fwmask: None,
            action: "to_table".to_owned(),
            flags: 0,
        }
    }
}
