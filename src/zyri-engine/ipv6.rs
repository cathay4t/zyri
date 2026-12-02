// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr},
};

use zyri_model::{
    Dhcp6Mode, DhcpLease6, Error, ErrorCode, ErrorContext, InterfaceProfile,
    IpFamily, IpPrefix, LinkSelector, ObservedLink, ObservedSnapshot,
    Retryability, RouterAdvertisementFacts, ipv6_route_table,
};

use crate::{
    leases::ResourceLeaseKey,
    planner::{
        ManagedAddress, ManagedRoute, ManagedRouteProtocol, NetworkExpectation,
        NetworkOperation, Plan, PlannedOperation, ResourcePlan,
    },
    session::{SessionGenerationTracker, SessionIdentity, SessionSelection},
};

/// Stable identity shared by router-discovery and DHCPv6 sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6SessionIdentity {
    pub profile: String,
    pub link: zyri_model::LinkId,
    pub network_key: String,
    pub profile_generation: u64,
}

impl SessionIdentity for Ipv6SessionIdentity {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn can_release(&self, previous: &Self) -> bool {
        previous.link == self.link && previous.network_key == self.network_key
    }
}

/// Generation comparison for one selected IPv6 session.
pub type Ipv6SessionSelection = SessionSelection<Ipv6SessionIdentity>;

/// Generation tracker for router-discovery sessions.
pub type RaGenerationTracker = SessionGenerationTracker<Ipv6SessionIdentity>;

/// Generation tracker for DHCPv6 sessions.
pub type Dhcp6GenerationTracker = SessionGenerationTracker<Ipv6SessionIdentity>;

/// Builds the identity used by router discovery.
pub fn ra_session_identity(
    profile: &InterfaceProfile,
    link: &ObservedLink,
) -> Result<Ipv6SessionIdentity, Error> {
    let config = profile.ipv6.as_ref().ok_or_else(|| {
        invalid(format!(
            "profile {:?} does not enable IPv6 autoconfiguration",
            profile.id
        ))
    })?;
    if !config.ra {
        return Err(invalid(format!(
            "profile {:?} does not enable router discovery",
            profile.id
        )));
    }
    ipv6_session_identity(profile, link)
}

/// Builds the identity used by DHCPv6.
pub fn dhcp6_session_identity(
    profile: &InterfaceProfile,
    link: &ObservedLink,
) -> Result<Ipv6SessionIdentity, Error> {
    let config = profile.ipv6.as_ref().ok_or_else(|| {
        invalid(format!(
            "profile {:?} does not enable IPv6 autoconfiguration",
            profile.id
        ))
    })?;
    if config.dhcp6 == Dhcp6Mode::Off {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv6",
            profile.id
        )));
    }
    ipv6_session_identity(profile, link)
}

fn ipv6_session_identity(
    profile: &InterfaceProfile,
    link: &ObservedLink,
) -> Result<Ipv6SessionIdentity, Error> {
    if !link.is_l3_authorized() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "PHY owner has not authorized IPv6 on link {:?}",
                link.name
            ),
            Retryability::AfterExternalChange,
        ));
    }
    Ok(Ipv6SessionIdentity {
        profile: profile.id.clone(),
        link: link.id,
        network_key: ipv6_network_key(link)?,
        profile_generation: ipv6_profile_generation(profile),
    })
}

/// Derives a durable address-network key that excludes volatile BSSID data.
pub fn ipv6_network_key(link: &ObservedLink) -> Result<String, Error> {
    crate::dhcp::dhcp4_network_key(link)
}

/// Returns a stable fingerprint for IPv6-relevant profile fields.
#[must_use]
pub fn ipv6_profile_generation(profile: &InterfaceProfile) -> u64 {
    let mut hash = FNV_OFFSET;
    feed(&mut hash, profile.id.as_bytes());
    match &profile.selector {
        LinkSelector::PermanentMac(value) => {
            feed(&mut hash, b"permanent-mac");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::SysfsPath(value) => {
            feed(&mut hash, b"sysfs-path");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::Name(value) => {
            feed(&mut hash, b"name");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::AlternativeName(value) => {
            feed(&mut hash, b"alternative-name");
            feed(&mut hash, value.as_bytes());
        }
    }
    feed(&mut hash, &[profile.up.into(), profile.auto_connect.into()]);
    if let Some(mtu) = profile.mtu {
        feed(&mut hash, &mtu.to_be_bytes());
    }
    if let Some(mac) = profile.mac_address.as_deref() {
        feed(&mut hash, mac.to_ascii_lowercase().as_bytes());
    }
    for address in profile
        .addresses
        .iter()
        .filter(|address| address.address.is_ipv6())
    {
        feed_address(&mut hash, *address);
    }
    if let Some(config) = profile.ipv6.as_ref() {
        feed(&mut hash, &[config.ra.into()]);
        feed(
            &mut hash,
            &[match config.dhcp6 {
                Dhcp6Mode::Off => 0,
                Dhcp6Mode::Stateless => 1,
                Dhcp6Mode::Stateful => 2,
            }],
        );
        feed(&mut hash, &[config.request_prefix_delegation.into()]);
        feed(&mut hash, &config.route_metric.to_be_bytes());
    }
    hash
}

/// One IPv6 address with absolute preferred and valid lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6ManagedAddress {
    pub id: zyri_model::AddressId,
    pub preferred_until_unix_ms: u64,
    pub valid_until_unix_ms: u64,
}

/// One MTU managed by IPv6 autoconfiguration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6MtuState {
    pub mtu: u32,
    pub original_mtu: Option<u32>,
}

/// Complete kernel footprint owned by one IPv6 dynamic source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6KernelState {
    pub profile: String,
    pub link: zyri_model::LinkId,
    pub addresses: Vec<Ipv6ManagedAddress>,
    pub routes: Vec<ManagedRoute>,
    pub mtu: Option<Ipv6MtuState>,
}

impl Ipv6KernelState {
    /// Creates an empty kernel footprint.
    #[must_use]
    pub const fn empty(profile: String, link: zyri_model::LinkId) -> Self {
        Self {
            profile,
            link,
            addresses: Vec::new(),
            routes: Vec::new(),
            mtu: None,
        }
    }
}

/// Derives the kernel state owned by router discovery.
#[must_use]
pub fn ra_kernel_state(
    profile: &InterfaceProfile,
    link: &ObservedLink,
    facts: Option<&RouterAdvertisementFacts>,
    dad_retry: u32,
    now_unix_ms: u64,
) -> Ipv6KernelState {
    let mut state = Ipv6KernelState::empty(profile.id.clone(), link.id);
    let Some(config) = profile.ipv6.as_ref().filter(|config| config.ra) else {
        return state;
    };
    let Some(facts) = facts else {
        return state;
    };

    let mut seen = HashSet::new();
    for prefix in &facts.prefixes {
        if !prefix.autonomous
            || prefix.prefix.prefix_len != 64
            || prefix.valid_until_unix_ms <= now_unix_ms
        {
            continue;
        }
        let IpAddr::V6(prefix_address) = prefix.prefix.address else {
            continue;
        };
        let address = slaac_address(
            prefix_address,
            &profile.id,
            &facts.network_key,
            &link.name,
            facts.profile_generation,
            dad_retry,
        );
        if !seen.insert(address) {
            continue;
        }
        state.addresses.push(Ipv6ManagedAddress {
            id: zyri_model::AddressId {
                link: link.id,
                address: IpAddr::V6(address),
                prefix_len: 64,
            },
            preferred_until_unix_ms: prefix.preferred_until_unix_ms,
            valid_until_unix_ms: prefix.valid_until_unix_ms,
        });
    }

    if let Some(router) = facts.selected_router(now_unix_ms) {
        state.routes.push(ManagedRoute {
            link: link.id,
            family: IpFamily::Ipv6,
            destination: None,
            gateway: Some(IpAddr::V6(router.address)),
            preferred_source: None,
            table: ipv6_route_table(),
            metric: Some(config.route_metric),
            protocol: ManagedRouteProtocol::Ra,
            lifetime_seconds: Some(remaining_seconds(
                router.expires_at_unix_ms,
                now_unix_ms,
            )),
        });
    }
    for route in &facts.routes {
        if route.expires_at_unix_ms <= now_unix_ms {
            continue;
        }
        state.routes.push(ManagedRoute {
            link: link.id,
            family: IpFamily::Ipv6,
            destination: Some(route.destination),
            gateway: Some(IpAddr::V6(route.gateway)),
            preferred_source: None,
            table: ipv6_route_table(),
            metric: Some(
                config
                    .route_metric
                    .saturating_add(route.preference.metric_offset()),
            ),
            protocol: ManagedRouteProtocol::Ra,
            lifetime_seconds: Some(remaining_seconds(
                route.expires_at_unix_ms,
                now_unix_ms,
            )),
        });
    }

    if profile.mtu.is_none()
        && profile.dhcp4.is_none()
        && let Some(mtu) = facts
            .mtu
            .as_ref()
            .filter(|mtu| mtu.expires_at_unix_ms > now_unix_ms)
    {
        state.mtu = Some(Ipv6MtuState {
            mtu: mtu.mtu,
            original_mtu: mtu.original_mtu,
        });
    }
    state
}

/// Derives the kernel state owned by one DHCPv6 lease.
#[must_use]
pub fn dhcp6_kernel_state(
    profile: &InterfaceProfile,
    lease: &DhcpLease6,
    now_unix_ms: u64,
) -> Ipv6KernelState {
    let mut state = Ipv6KernelState::empty(profile.id.clone(), lease.link);
    for address in &lease.addresses {
        if address.valid_until_unix_ms <= now_unix_ms {
            continue;
        }
        state.addresses.push(Ipv6ManagedAddress {
            id: zyri_model::AddressId {
                link: lease.link,
                address: address.address.address,
                prefix_len: address.address.prefix_len,
            },
            preferred_until_unix_ms: address.preferred_until_unix_ms,
            valid_until_unix_ms: address.valid_until_unix_ms,
        });
    }
    state
}

/// Returns the on-link prefixes a DHCPv6 client may use to size IA_NA
/// addresses.
#[must_use]
pub fn dhcp6_onlink_prefixes(
    facts: Option<&RouterAdvertisementFacts>,
    now_unix_ms: u64,
) -> Vec<IpPrefix> {
    facts
        .into_iter()
        .flat_map(|facts| facts.prefixes.iter())
        .filter(|prefix| {
            prefix.on_link && prefix.valid_until_unix_ms > now_unix_ms
        })
        .map(|prefix| prefix.prefix)
        .collect()
}

/// Selects the interface identifier and prefix length for a DHCPv6 address.
#[must_use]
pub fn dhcp6_address_prefix(
    address: Ipv6Addr,
    onlink_prefixes: &[IpPrefix],
) -> IpPrefix {
    let IpAddr::V6(address_ip) = IpAddr::V6(address) else {
        unreachable!()
    };
    let matching = onlink_prefixes
        .iter()
        .filter_map(|prefix| {
            let IpAddr::V6(prefix_address) = prefix.address else {
                return None;
            };
            prefix_contains(prefix_address, prefix.prefix_len, address_ip)
                .then_some(prefix.prefix_len)
        })
        .max();
    IpPrefix {
        address: IpAddr::V6(address_ip),
        prefix_len: matching.unwrap_or(128),
    }
}

/// Plans one IPv6 dynamic kernel-state transition.
pub fn plan_ipv6_kernel_state(
    profile: &InterfaceProfile,
    previous: Option<&Ipv6KernelState>,
    next: Option<&Ipv6KernelState>,
    observed: &ObservedSnapshot,
) -> Result<Plan, Error> {
    if let Some(state) = previous {
        validate_state(profile, state)?;
    }
    if let Some(state) = next {
        validate_state(profile, state)?;
    }
    let link = next
        .map(|state| state.link)
        .or_else(|| previous.map(|state| state.link));
    let Some(link) = link else {
        return Ok(Plan::default());
    };
    let lease = ResourceLeaseKey::Link(link);
    let mut group = ResourcePlan::new(lease, Some(profile.id.clone()));
    let now_unix_ms = unix_time_ms();

    let old_addresses = previous
        .map(|state| state.addresses.as_slice())
        .unwrap_or_default();
    let new_addresses = next
        .map(|state| state.addresses.as_slice())
        .unwrap_or_default();
    for old in old_addresses {
        if new_addresses.iter().any(|new| new.id == old.id) {
            continue;
        }
        if profile.addresses.contains(&IpPrefix {
            address: old.id.address,
            prefix_len: old.id.prefix_len,
        }) {
            continue;
        }
        if address_exists(observed, &old.id) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(old.id.clone()),
                NetworkOperation::AddAddress(old.id.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Address {
            id: old.id.clone(),
            present: false,
        });
    }
    for new in new_addresses {
        let previous_lifetime = old_addresses
            .iter()
            .find(|old| old.id == new.id)
            .map(|old| (old.preferred_until_unix_ms, old.valid_until_unix_ms));
        let lifetime_changed =
            previous_lifetime.is_some_and(|(preferred, valid)| {
                preferred != new.preferred_until_unix_ms
                    || valid != new.valid_until_unix_ms
            });
        let present = address_present(observed, &new.id);
        if previous_lifetime.is_none() || lifetime_changed || !present {
            let inverse = old_addresses
                .iter()
                .find(|old| old.id == new.id)
                .map_or_else(
                    || NetworkOperation::RemoveAddress(new.id.clone()),
                    |old| {
                        NetworkOperation::AddAddressWithLifetime(
                            ManagedAddress {
                                id: old.id.clone(),
                                preferred_lifetime_seconds: Some(
                                    remaining_seconds(
                                        old.preferred_until_unix_ms,
                                        now_unix_ms,
                                    ),
                                ),
                                valid_lifetime_seconds: Some(
                                    remaining_seconds(
                                        old.valid_until_unix_ms,
                                        now_unix_ms,
                                    ),
                                ),
                            },
                        )
                    },
                );
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddAddressWithLifetime(ManagedAddress {
                    id: new.id.clone(),
                    preferred_lifetime_seconds: Some(remaining_seconds(
                        new.preferred_until_unix_ms,
                        now_unix_ms,
                    )),
                    valid_lifetime_seconds: Some(remaining_seconds(
                        new.valid_until_unix_ms,
                        now_unix_ms,
                    )),
                }),
                inverse,
            ));
        }
        group.expectations.push(NetworkExpectation::Address {
            id: new.id.clone(),
            present: true,
        });
    }

    let old_routes = previous
        .map(|state| state.routes.as_slice())
        .unwrap_or_default();
    let new_routes = next
        .map(|state| state.routes.as_slice())
        .unwrap_or_default();
    for old in old_routes {
        if new_routes.iter().any(|new| {
            route_identity_eq(old, new)
                && old.gateway == new.gateway
                && old.metric == new.metric
                && old.lifetime_seconds == new.lifetime_seconds
        }) {
            continue;
        }
        if observed.routes.iter().any(|route| old.matches(route)) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(old.clone()),
                NetworkOperation::AddRoute(old.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: old.clone(),
            present: false,
        });
    }
    for new in new_routes {
        let previous_route =
            old_routes.iter().find(|old| route_identity_eq(old, new));
        let observed_present =
            observed.routes.iter().any(|route| new.matches(route));
        let replacing_previous = previous_route.is_some_and(|old| {
            old.gateway != new.gateway
                || old.metric != new.metric
                || old.lifetime_seconds != new.lifetime_seconds
        });
        if !observed_present {
            let conflict = observed.routes.iter().any(|route| {
                route.output_link == Some(link)
                    && route.id.family == new.family
                    && route.destination == new.destination
                    && route.id.table == new.table
                    && route.id.priority == new.metric
                    && !replacing_previous
            });
            if conflict {
                let conflicting = observed.routes.iter().find(|route| {
                    route.output_link == Some(link)
                        && route.id.family == new.family
                        && route.destination == new.destination
                        && route.id.table == new.table
                        && route.id.priority == new.metric
                });
                if let Some(conflicting) =
                    conflicting.filter(|route| route.protocol == "ra")
                {
                    let managed =
                        managed_route_from_observed(link, conflicting);
                    group.operations.push(PlannedOperation::new(
                        NetworkOperation::RemoveRoute(managed.clone()),
                        NetworkOperation::AddRoute(managed),
                    ));
                } else {
                    return Err(Error::new(
                        ErrorCode::Conflict,
                        format!(
                            "IPv6 route on profile {:?} conflicts with a \
                             pre-existing route",
                            profile.id
                        ),
                        Retryability::AfterExternalChange,
                    )
                    .with_context(
                        ErrorContext::default()
                            .with_operation("plan_ipv6_route")
                            .with_profile(&profile.id),
                    ));
                }
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRoute(new.clone()),
                NetworkOperation::RemoveRoute(new.clone()),
            ));
        } else if replacing_previous {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRoute(new.clone()),
                NetworkOperation::RemoveRoute(new.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: new.clone(),
            present: true,
        });
    }

    let old_mtu = previous.and_then(|state| state.mtu.as_ref());
    let new_mtu = next.and_then(|state| state.mtu.as_ref());
    let observed_mtu = observed
        .links
        .iter()
        .find(|item| item.id == link)
        .and_then(|item| item.mtu);
    if let Some(new_mtu) = new_mtu
        && observed_mtu != Some(new_mtu.mtu)
    {
        let Some(old_mtu) = observed_mtu else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot apply IPv6 MTU on link {link}: current MTU is \
                     unreadable"
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu {
                link,
                mtu: new_mtu.mtu,
            },
            NetworkOperation::SetMtu { link, mtu: old_mtu },
        ));
        group.expectations.push(NetworkExpectation::LinkMtu {
            link,
            mtu: new_mtu.mtu,
        });
    } else if new_mtu.is_none()
        && let Some(old_mtu) = old_mtu
        && let Some(original) = old_mtu.original_mtu
        && observed_mtu != Some(original)
    {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu {
                link,
                mtu: original,
            },
            NetworkOperation::SetMtu {
                link,
                mtu: old_mtu.mtu,
            },
        ));
        group.expectations.push(NetworkExpectation::LinkMtu {
            link,
            mtu: original,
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

fn validate_state(
    profile: &InterfaceProfile,
    state: &Ipv6KernelState,
) -> Result<(), Error> {
    if state.profile != profile.id {
        return Err(invalid(format!(
            "IPv6 kernel state belongs to profile {:?}, not {:?}",
            state.profile, profile.id
        )));
    }
    for address in &state.addresses {
        if address.id.link != state.link {
            return Err(invalid(
                "IPv6 kernel state address belongs to another link",
            ));
        }
        if address.valid_until_unix_ms < address.preferred_until_unix_ms {
            return Err(invalid(
                "IPv6 kernel state address valid lifetime is shorter than its \
                 preferred lifetime",
            ));
        }
    }
    for route in &state.routes {
        if route.link != state.link || route.family != IpFamily::Ipv6 {
            return Err(invalid(
                "IPv6 kernel state route belongs to another link or family",
            ));
        }
    }
    Ok(())
}

fn route_identity_eq(left: &ManagedRoute, right: &ManagedRoute) -> bool {
    left.link == right.link
        && left.family == right.family
        && left.destination == right.destination
        && left.table == right.table
        && left.metric == right.metric
}

fn address_exists(
    observed: &ObservedSnapshot,
    id: &zyri_model::AddressId,
) -> bool {
    observed.addresses.iter().any(|address| {
        address.id.link == id.link
            && address.address == id.address
            && address.prefix_len == id.prefix_len
    })
}

fn managed_route_from_observed(
    link: zyri_model::LinkId,
    route: &zyri_model::ObservedRoute,
) -> ManagedRoute {
    ManagedRoute {
        link,
        family: route.id.family,
        destination: route.destination,
        gateway: route.gateway,
        preferred_source: route.source,
        table: route.id.table,
        metric: route.id.priority,
        protocol: ManagedRouteProtocol::Ra,
        lifetime_seconds: route.lifetime_seconds,
    }
}

fn address_present(
    observed: &ObservedSnapshot,
    id: &zyri_model::AddressId,
) -> bool {
    observed.addresses.iter().any(|address| {
        address.id.link == id.link
            && address.address == id.address
            && address.prefix_len == id.prefix_len
            && !address.is_dad_failed()
    })
}

fn prefix_contains(
    prefix: Ipv6Addr,
    prefix_len: u8,
    address: Ipv6Addr,
) -> bool {
    if prefix_len > 128 {
        return false;
    }
    let mask = if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    };
    u128::from(prefix) & mask == u128::from(address) & mask
}

fn remaining_seconds(until_unix_ms: u64, now_unix_ms: u64) -> u32 {
    u32::try_from(until_unix_ms.saturating_sub(now_unix_ms).div_ceil(1000))
        .unwrap_or(u32::MAX)
}

/// Derives the RFC 7217 stable interface identifier for a SLAAC prefix.
#[must_use]
pub fn slaac_address(
    prefix: Ipv6Addr,
    profile: &str,
    network_key: &str,
    link_name: &str,
    profile_generation: u64,
    dad_retry: u32,
) -> Ipv6Addr {
    let mut counter = dad_retry;
    loop {
        let mut material = Vec::new();
        material.extend_from_slice(b"zyri-slaac-v1");
        push_field(&mut material, profile.as_bytes());
        push_field(&mut material, network_key.as_bytes());
        push_field(&mut material, link_name.as_bytes());
        push_field(&mut material, &profile_generation.to_be_bytes());
        push_field(&mut material, &prefix.octets());
        push_field(&mut material, &counter.to_be_bytes());
        let digest = sha256(&material);
        let mut iid = [0_u8; 8];
        iid.copy_from_slice(&digest[..8]);
        // RFC 7217 requires the universal/local bit to be zero.
        iid[0] &= 0xfd;
        let value = u64::from_be_bytes(iid);
        let reserved = (0xfdff_ffff_ffff_ff80_u64..=0xfdff_ffff_ffff_ffff_u64)
            .contains(&value);
        if value != 0 && !reserved {
            let mut octets = prefix.octets();
            octets[8..].copy_from_slice(&iid);
            return Ipv6Addr::from(octets);
        }
        counter = counter.wrapping_add(1);
    }
}

/// Returns a deterministic DHCPv6 IAID that changes after a DAD failure.
#[must_use]
pub fn dhcp6_iaid(profile: &str, network_key: &str, dad_retry: u32) -> u32 {
    let mut hash = FNV_OFFSET;
    feed(&mut hash, b"zyri-dhcp6-iaid-v1");
    feed(&mut hash, profile.as_bytes());
    feed(&mut hash, network_key.as_bytes());
    feed(&mut hash, &dad_retry.to_be_bytes());
    u32::try_from(hash & 0xffff_ffff).unwrap_or(1).max(1)
}

fn feed_address(hash: &mut u64, address: IpPrefix) {
    match address.address {
        IpAddr::V4(value) => {
            feed(hash, b"ipv4");
            feed(hash, &value.octets());
        }
        IpAddr::V6(value) => {
            feed(hash, b"ipv6");
            feed(hash, &value.octets());
        }
    }
    feed(hash, &[address.prefix_len]);
}

fn push_field(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(bytes);
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn feed(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Minimal SHA-256 used for stable-privacy interface identifiers.
fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_length = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_length.to_be_bytes());
    for chunk in data.as_chunks::<64>().0 {
        let mut words = [0_u32; 64];
        for (index, bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*bytes);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let s1 =
                e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let s0 =
                a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut output = [0_u8; 32];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use zyri_model::{
        DesiredState, Dhcp6Address, Dhcp6Mode, DhcpLease6, InterfaceKind,
        InterfaceProfile, IpPrefix, Ipv6Config, LinkId, LinkIncarnation,
        LinkSelector, LinkUdevState, NetworkNamespaceId, ObservedLink,
        ObservedRoute, ObservedSnapshot, RaDnsServer, RaMtu, RaPreference,
        RaPrefix, RaRouter, RaSearchDomain, RouteId, RouterAdvertisementFacts,
        UdevState,
    };

    use super::{
        Ipv6KernelState, dhcp6_address_prefix, dhcp6_kernel_state,
        plan_ipv6_kernel_state, ra_kernel_state, ra_session_identity, sha256,
        slaac_address,
    };
    use crate::planner::{
        ManagedRoute, ManagedRouteProtocol, NetworkExpectation,
        NetworkOperation,
    };

    fn namespace() -> NetworkNamespaceId {
        NetworkNamespaceId::new(1, 2)
    }

    fn link_id() -> LinkId {
        LinkId::new(namespace(), 7, LinkIncarnation::new(8))
    }

    fn observed_link() -> ObservedLink {
        ObservedLink {
            id: link_id(),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:07".to_owned()),
            permanent_mac: Some("02:00:00:00:00:07".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }
    }

    fn profile() -> InterfaceProfile {
        InterfaceProfile {
            id: "lan".to_owned(),
            selector: LinkSelector::Name("eth0".to_owned()),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: true,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: None,
            ipv6: Some(Ipv6Config {
                ra: true,
                dhcp6: Dhcp6Mode::Stateful,
                request_prefix_delegation: false,
                route_metric: 1024,
            }),
        }
    }

    fn snapshot() -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace(),
            links: vec![observed_link()],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: Default::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn facts() -> RouterAdvertisementFacts {
        RouterAdvertisementFacts {
            profile: "lan".to_owned(),
            link: link_id(),
            network_key: "wired:mac:020000000007".to_owned(),
            profile_generation: 3,
            observed_at_unix_ms: 1_000,
            routers: vec![
                RaRouter {
                    address: "fe80::1".parse().expect("router"),
                    preference: RaPreference::Medium,
                    expires_at_unix_ms: 100_000,
                },
                RaRouter {
                    address: "fe80::2".parse().expect("router"),
                    preference: RaPreference::High,
                    expires_at_unix_ms: 90_000,
                },
            ],
            prefixes: vec![RaPrefix {
                prefix: IpPrefix::new(
                    IpAddr::V6("2001:db8:1::".parse().expect("prefix")),
                    64,
                )
                .expect("prefix"),
                on_link: true,
                autonomous: true,
                preferred_until_unix_ms: 80_000,
                valid_until_unix_ms: 100_000,
            }],
            routes: Vec::new(),
            mtu: Some(RaMtu {
                mtu: 1400,
                original_mtu: Some(1500),
                expires_at_unix_ms: 100_000,
            }),
            dns_servers: vec![RaDnsServer {
                address: "2001:db8::53".parse().expect("DNS server"),
                expires_at_unix_ms: 50_000,
            }],
            search_domains: vec![RaSearchDomain {
                domain: "example.test".to_owned(),
                expires_at_unix_ms: 50_000,
            }],
        }
    }

    #[test]
    fn sha256_matches_the_fips_vector() {
        let digest = sha256(b"abc");
        assert_eq!(
            digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41,
                0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3,
                0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
                0x15, 0xad,
            ]
        );
    }

    #[test]
    fn slaac_address_is_stable_and_rotates_after_dad_failure() {
        let prefix = "2001:db8:1::".parse::<Ipv6Addr>().expect("prefix");
        let first = slaac_address(prefix, "lan", "key", "eth0", 7, 0);
        assert_eq!(first, slaac_address(prefix, "lan", "key", "eth0", 7, 0));
        assert_eq!(&first.octets()[..8], &prefix.octets()[..8]);
        assert_ne!(first, slaac_address(prefix, "lan", "key", "eth0", 7, 1));
        assert_eq!(first.octets()[8] & 0x02, 0);
    }

    #[test]
    fn router_state_selects_the_best_default_router_and_applies_mtu() {
        let profile = profile();
        let state = ra_kernel_state(
            &profile,
            &observed_link(),
            Some(&facts()),
            0,
            10_000,
        );
        assert_eq!(state.addresses.len(), 1);
        assert_eq!(state.routes.len(), 1);
        assert_eq!(
            state.routes[0].gateway,
            Some(IpAddr::V6("fe80::2".parse().expect("router")))
        );
        assert_eq!(state.mtu.as_ref().expect("MTU").mtu, 1400);

        let plan =
            plan_ipv6_kernel_state(&profile, None, Some(&state), &snapshot())
                .expect("plan");
        assert!(plan.resources[0].operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddressWithLifetime(_)
            )
        }));
        assert!(plan.resources[0].operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRoute(_))
        }));
        assert!(plan.resources[0].expectations.iter().any(|expectation| {
            matches!(expectation, NetworkExpectation::LinkMtu { mtu: 1400, .. })
        }));
    }

    #[test]
    fn dhcp6_state_uses_onlink_prefixes_and_removal_is_planned() {
        let profile = profile();
        let prefixes = vec![
            IpPrefix::new(
                IpAddr::V6("2001:db8:1::".parse().expect("prefix")),
                64,
            )
            .expect("prefix"),
        ];
        let address = dhcp6_address_prefix(
            "2001:db8:1::100".parse().expect("address"),
            &prefixes,
        );
        assert_eq!(address.prefix_len, 64);
        let lease = DhcpLease6 {
            profile: "lan".to_owned(),
            link: link_id(),
            network_key: "wired:mac:020000000007".to_owned(),
            profile_generation: 3,
            iaid: 7,
            server_duid: "00030001020000000001".to_owned(),
            addresses: vec![Dhcp6Address {
                address,
                preferred_until_unix_ms: 50_000,
                valid_until_unix_ms: 100_000,
            }],
            delegated_prefixes: Vec::new(),
            dns_servers: Vec::new(),
            search_domains: Vec::new(),
            renewed_at_unix_ms: 1_000,
            renew_at_unix_ms: 20_000,
            rebind_at_unix_ms: 30_000,
            expires_at_unix_ms: 100_000,
        };
        let state = dhcp6_kernel_state(&profile, &lease, 10_000);
        let plan =
            plan_ipv6_kernel_state(&profile, None, Some(&state), &snapshot())
                .expect("plan");
        assert!(plan.resources[0].operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddressWithLifetime(_)
            )
        }));

        let empty =
            super::Ipv6KernelState::empty(state.profile.clone(), state.link);
        let withdraw = plan_ipv6_kernel_state(
            &profile,
            Some(&state),
            Some(&empty),
            &snapshot(),
        )
        .expect("withdraw");
        assert!(
            withdraw.resources[0]
                .expectations
                .iter()
                .any(|expectation| {
                    matches!(
                        expectation,
                        NetworkExpectation::Address { present: false, .. }
                    )
                })
        );
    }

    #[test]
    fn dad_failed_addresses_are_still_removed() {
        let profile = profile();
        let state = ra_kernel_state(
            &profile,
            &observed_link(),
            Some(&facts()),
            0,
            10_000,
        );
        let mut observed = snapshot();
        observed.addresses.push(zyri_model::ObservedAddress {
            id: state.addresses[0].id.clone(),
            link: link_id(),
            family: zyri_model::IpFamily::Ipv6,
            address: state.addresses[0].id.address,
            prefix_len: 64,
            scope: "universe".to_owned(),
            flags: zyri_model::IFA_F_DADFAILED,
            label: None,
            preferred_lifetime_seconds: Some(3600),
            valid_lifetime_seconds: Some(7200),
        });
        let empty =
            super::Ipv6KernelState::empty(state.profile.clone(), state.link);
        let plan = plan_ipv6_kernel_state(
            &profile,
            Some(&state),
            Some(&empty),
            &observed,
        )
        .expect("remove DAD-failed address");
        assert!(plan.resources[0].operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveAddress(_))
        }));
    }

    #[test]
    fn gateway_change_removes_the_old_route_before_adding_the_new_one() {
        let profile = profile();
        let mut previous =
            Ipv6KernelState::empty(profile.id.clone(), link_id());
        previous.routes.push(ManagedRoute {
            link: link_id(),
            family: zyri_model::IpFamily::Ipv6,
            destination: None,
            gateway: Some(IpAddr::V6("fe80::1".parse().expect("router"))),
            preferred_source: None,
            table: 254,
            metric: Some(1024),
            protocol: ManagedRouteProtocol::Ra,
            lifetime_seconds: Some(1800),
        });
        let mut next = Ipv6KernelState::empty(profile.id.clone(), link_id());
        next.routes.push(ManagedRoute {
            gateway: Some(IpAddr::V6("fe80::2".parse().expect("router"))),
            ..previous.routes[0].clone()
        });
        let mut observed = snapshot();
        let old = &previous.routes[0];
        observed.routes.push(ObservedRoute {
            id: RouteId {
                network_namespace: namespace(),
                family: zyri_model::IpFamily::Ipv6,
                destination: None,
                table: 254,
                priority: Some(1024),
            },
            destination: None,
            gateway: old.gateway,
            source: None,
            output_link: Some(link_id()),
            protocol: "ra".to_owned(),
            scope: "universe".to_owned(),
            kind: "unicast".to_owned(),
            flags: 0,
            lifetime_seconds: Some(1800),
        });
        let plan = plan_ipv6_kernel_state(
            &profile,
            Some(&previous),
            Some(&next),
            &observed,
        )
        .expect("gateway change");
        let operations = &plan.resources[0].operations;
        assert!(operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::RemoveRoute(route)
                    if route.gateway
                        == Some(IpAddr::V6("fe80::1".parse().expect("router")))
            )
        }));
        assert!(operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::AddRoute(route)
                    if route.gateway
                        == Some(IpAddr::V6("fe80::2".parse().expect("router")))
            )
        }));
    }

    #[test]
    fn identities_require_enabled_features() {
        let mut profile = profile();
        let link = observed_link();
        assert!(ra_session_identity(&profile, &link).is_ok());
        profile.ipv6.as_mut().expect("IPv6 config").dhcp6 = Dhcp6Mode::Off;
        assert!(super::dhcp6_session_identity(&profile, &link).is_err());
        let _ = DesiredState::empty();
        let _ = Ipv4Addr::LOCALHOST;
    }
}
