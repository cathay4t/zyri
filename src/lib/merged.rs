// SPDX-License-Identifier: Apache-2.0

//! Per-resource views used while merging a desired document with the
//! previously saved configuration and the current observation.
//!
//! The public network-state document uses partial editing semantics: an
//! omitted section or property preserves the previously saved value. Routes
//! and route rules are additive; `state: absent` removes matching entries.
//! DNS resolver properties are merged field by field, while an explicit empty
//! `dns-resolver` object disables resolver ownership.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
    IpFamily, NetworkDnsClient, NetworkDnsResolver, NetworkRoute,
    NetworkRouteRule, NetworkRouteRules, NetworkRouteState, NetworkRoutes,
    NetworkState,
};

const DEFAULT_ROUTE_TABLE: u32 = 254;
const DEFAULT_RULE_PRIORITY: i64 = 30_000;

/// Merged static-route view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedRoutes {
    pub desired: NetworkRoutes,
    pub saved: NetworkRoutes,
    /// Minimal route changes requested by this apply.
    pub for_apply: Option<Vec<NetworkRoute>>,
    /// Routes expected after this apply.
    pub for_verify: Option<Vec<NetworkRoute>>,
    /// Effective durable route configuration.
    pub for_save: NetworkRoutes,
    changed_profiles: BTreeSet<String>,
    removed_current: Vec<NetworkRoute>,
}

impl MergedRoutes {
    /// Merges route configuration using additive partial-edit semantics.
    #[must_use]
    pub fn new(
        desired: &NetworkRoutes,
        current: &NetworkState,
        saved: Option<&NetworkState>,
    ) -> Self {
        let saved_routes =
            saved.map(|state| state.routes.clone()).unwrap_or_default();
        let current_routes = collect_current_routes(current);
        let saved_config = saved_routes.config.clone().unwrap_or_default();
        let mut effective = saved_config.clone();
        let mut for_apply = Vec::new();
        let mut changed_profiles = BTreeSet::new();
        let mut removed_current = Vec::new();

        if let Some(desired_config) = desired.config.as_deref() {
            for desired_route in desired_config {
                if is_ignored_route(desired_route) {
                    continue;
                }
                if is_absent_route(desired_route) {
                    let removed_saved = effective
                        .iter()
                        .filter(|saved| {
                            route_filter_matches(desired_route, saved)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    let removed_running = current_routes
                        .iter()
                        .filter(|current| {
                            route_filter_matches(desired_route, current)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if removed_saved.is_empty() && removed_running.is_empty() {
                        continue;
                    }
                    for route in &removed_saved {
                        if let Some(profile) = route.next_hop_interface.as_ref()
                        {
                            changed_profiles.insert(profile.clone());
                        }
                    }
                    for route in &removed_running {
                        if let Some(profile) = route.next_hop_interface.as_ref()
                        {
                            changed_profiles.insert(profile.clone());
                        }
                        if !saved_config
                            .iter()
                            .any(|saved| route_equivalent(saved, route))
                        {
                            removed_current.push(route.clone());
                        }
                    }
                    effective.retain(|saved| {
                        !route_filter_matches(desired_route, saved)
                    });
                    for_apply.push(desired_route.clone());
                    continue;
                }

                let mut route = desired_route.clone();
                if let Some(index) = effective
                    .iter()
                    .position(|saved| route_filter_matches(&route, saved))
                {
                    inherit_route_fields(&mut route, &effective[index]);
                    effective.remove(index);
                }
                effective.retain(|saved| !route_equivalent(saved, &route));

                let save_only = route.state == Some(NetworkRouteState::Saved);
                let in_saved = saved_config
                    .iter()
                    .any(|saved| route_equivalent(saved, &route));
                let in_current = current_routes
                    .iter()
                    .any(|current| route_equivalent(current, &route));
                if !save_only && (!in_saved || !in_current) {
                    for_apply.push(route.clone());
                }
                if !save_only
                    && let Some(profile) = route.next_hop_interface.as_ref()
                {
                    changed_profiles.insert(profile.clone());
                }
                effective.push(route);
            }
        }

        sort_routes(&mut effective);
        sort_routes(&mut for_apply);
        sort_routes(&mut removed_current);
        let for_verify = desired
            .config
            .as_ref()
            .map(|routes| {
                routes
                    .iter()
                    .filter(|route| !is_ignored_route(route))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .filter(|routes| !routes.is_empty());
        let for_save = NetworkRoutes {
            running: None,
            config: (!effective.is_empty()).then_some(effective),
        };
        Self {
            desired: desired.clone(),
            saved: saved_routes,
            for_apply: (!for_apply.is_empty()).then_some(for_apply),
            for_verify,
            for_save,
            changed_profiles,
            removed_current,
        }
    }

    /// Returns whether the apply contains route work.
    #[must_use]
    pub fn is_changed(&self) -> bool {
        self.for_apply
            .as_ref()
            .is_some_and(|routes| !routes.is_empty())
    }

    /// Returns the profiles whose route resources are affected.
    pub fn changed_profiles(&self) -> impl Iterator<Item = &str> {
        self.changed_profiles.iter().map(String::as_str)
    }

    /// Returns the effective route configuration used by the planner.
    #[must_use]
    pub fn gen_state_for_plan(&self) -> NetworkRoutes {
        self.for_save.clone()
    }

    /// Returns the previous route configuration used for removal planning.
    #[must_use]
    pub fn gen_state_for_previous(&self) -> NetworkRoutes {
        let mut config = self.saved.config.clone().unwrap_or_default();
        for route in &self.removed_current {
            if !config.iter().any(|item| route_equivalent(item, route)) {
                config.push(route.clone());
            }
        }
        sort_routes(&mut config);
        NetworkRoutes {
            running: None,
            config: (!config.is_empty()).then_some(config),
        }
    }

    /// Returns the minimal route section for an apply diff.
    #[must_use]
    pub fn gen_state_for_apply(&self) -> NetworkRoutes {
        NetworkRoutes {
            running: None,
            config: self.for_apply.clone(),
        }
    }

    /// Returns the desired routes used for post-apply verification.
    #[must_use]
    pub fn gen_state_for_verify(&self) -> NetworkRoutes {
        NetworkRoutes {
            running: None,
            config: self.for_verify.clone(),
        }
    }
}

/// Merged route-rule view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedRouteRules {
    pub desired: Option<NetworkRouteRules>,
    pub saved: Option<NetworkRouteRules>,
    pub for_apply: Option<Vec<NetworkRouteRule>>,
    pub for_verify: Option<Vec<NetworkRouteRule>>,
    pub for_save: Option<NetworkRouteRules>,
    removed_current: Vec<NetworkRouteRule>,
}

impl MergedRouteRules {
    /// Merges route-rule configuration using additive partial-edit semantics.
    #[must_use]
    pub fn new(
        desired: &Option<NetworkRouteRules>,
        current: &NetworkState,
        saved: Option<&NetworkState>,
    ) -> Self {
        let saved_rules = saved.and_then(|state| state.route_rules.clone());
        let saved_config = saved_rules
            .as_ref()
            .and_then(|rules| rules.config.clone())
            .unwrap_or_default();
        let current_config = current
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.clone())
            .unwrap_or_default();
        let mut effective = saved_config.clone();
        let mut for_apply = Vec::new();
        let mut removed_current = Vec::new();

        if let Some(desired_config) =
            desired.as_ref().and_then(|rules| rules.config.as_deref())
        {
            for desired_rule in desired_config {
                if is_ignored_rule(desired_rule) {
                    continue;
                }
                if is_absent_rule(desired_rule) {
                    let removed_saved = effective
                        .iter()
                        .filter(|saved| {
                            rule_filter_matches(desired_rule, saved)
                        })
                        .count();
                    let removed_running = current_config
                        .iter()
                        .filter(|current| {
                            rule_filter_matches(desired_rule, current)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if removed_saved == 0 && removed_running.is_empty() {
                        continue;
                    }
                    for rule in &removed_running {
                        if !saved_config
                            .iter()
                            .any(|saved| rule_equivalent(saved, rule))
                        {
                            removed_current.push(rule.clone());
                        }
                    }
                    effective.retain(|saved| {
                        !rule_filter_matches(desired_rule, saved)
                    });
                    for_apply.push(desired_rule.clone());
                    continue;
                }

                let mut rule = desired_rule.clone();
                if let Some(index) = effective
                    .iter()
                    .position(|saved| rule_filter_matches(&rule, saved))
                {
                    inherit_rule_fields(&mut rule, &effective[index]);
                    effective.remove(index);
                }
                effective.retain(|saved| !rule_equivalent(saved, &rule));

                let save_only = rule.state == Some(NetworkRouteState::Saved);
                let in_saved = saved_config
                    .iter()
                    .any(|saved| rule_equivalent(saved, &rule));
                let in_current = current_config
                    .iter()
                    .any(|current| rule_equivalent(current, &rule));
                if !save_only && (!in_saved || !in_current) {
                    for_apply.push(rule.clone());
                }
                effective.push(rule);
            }
        }

        sort_rules(&mut effective);
        sort_rules(&mut for_apply);
        sort_rules(&mut removed_current);
        let for_verify = desired
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .map(|rules| {
                rules
                    .iter()
                    .filter(|rule| !is_ignored_rule(rule))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .filter(|rules| !rules.is_empty());
        let for_save = (!effective.is_empty()).then_some(NetworkRouteRules {
            running: None,
            config: Some(effective),
        });
        Self {
            desired: desired.clone(),
            saved: saved_rules,
            for_apply: (!for_apply.is_empty()).then_some(for_apply),
            for_verify,
            for_save,
            removed_current,
        }
    }

    /// Returns whether the apply contains route-rule work.
    #[must_use]
    pub fn is_changed(&self) -> bool {
        self.for_apply
            .as_ref()
            .is_some_and(|rules| !rules.is_empty())
    }

    /// Returns the effective route-rule configuration used by the planner.
    #[must_use]
    pub fn gen_state_for_plan(&self) -> Option<NetworkRouteRules> {
        self.for_save.clone()
    }

    /// Returns the previous route rules used for removal planning.
    #[must_use]
    pub fn gen_state_for_previous(&self) -> Option<NetworkRouteRules> {
        let mut config = self
            .saved
            .as_ref()
            .and_then(|rules| rules.config.clone())
            .unwrap_or_default();
        for rule in &self.removed_current {
            if !config.iter().any(|item| rule_equivalent(item, rule)) {
                config.push(rule.clone());
            }
        }
        sort_rules(&mut config);
        (!config.is_empty()).then_some(NetworkRouteRules {
            running: None,
            config: Some(config),
        })
    }

    /// Returns the minimal route-rule section for an apply diff.
    #[must_use]
    pub fn gen_state_for_apply(&self) -> Option<NetworkRouteRules> {
        self.for_apply.clone().map(|config| NetworkRouteRules {
            running: None,
            config: Some(config),
        })
    }

    /// Returns the desired route rules used for post-apply verification.
    #[must_use]
    pub fn gen_state_for_verify(&self) -> Option<NetworkRouteRules> {
        self.for_verify.clone().map(|config| NetworkRouteRules {
            running: None,
            config: Some(config),
        })
    }
}

/// Merged DNS resolver and cache view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedDnsResolver {
    pub desired: Option<NetworkDnsResolver>,
    pub saved: Option<NetworkDnsResolver>,
    pub for_apply: Option<NetworkDnsResolver>,
    pub for_save: Option<NetworkDnsResolver>,
}

impl MergedDnsResolver {
    /// Merges DNS resolver configuration.
    ///
    /// An omitted `dns-resolver` section preserves the saved configuration.
    /// An explicit empty `dns-resolver` object disables resolver ownership.
    #[must_use]
    pub fn new(
        desired: Option<&NetworkDnsResolver>,
        saved: Option<&NetworkState>,
    ) -> Self {
        let saved = saved.and_then(|state| state.dns_resolver.clone());
        let Some(desired) = desired else {
            return Self {
                desired: None,
                saved: saved.clone(),
                for_apply: None,
                for_save: saved,
            };
        };

        // `dns-resolver: {}` is an explicit request to stop owning the
        // resolver file and the cache. An omitted section preserves both.
        if desired.config.is_none() && desired.cache.is_none() {
            return Self {
                desired: Some(desired.clone()),
                saved,
                for_apply: Some(NetworkDnsResolver::default()),
                for_save: None,
            };
        }

        let saved_config = saved.as_ref().and_then(|dns| dns.config.clone());
        let config = desired
            .config
            .as_ref()
            .map(|desired| merge_dns_client(saved_config.as_ref(), desired))
            .or(saved_config.clone());
        let cache = desired
            .cache
            .clone()
            .or_else(|| saved.as_ref().and_then(|dns| dns.cache.clone()));
        let for_save = (config.is_some() || cache.is_some()).then_some(
            NetworkDnsResolver {
                running: None,
                config: config.clone(),
                cache: cache.clone(),
            },
        );

        let config_changed = desired.config.is_some() && config != saved_config;
        let cache_changed = desired.cache.is_some()
            && cache != saved.as_ref().and_then(|dns| dns.cache.clone());
        let for_apply =
            (config_changed || cache_changed).then_some(NetworkDnsResolver {
                running: None,
                config: config_changed.then_some(config).flatten(),
                cache: cache_changed.then_some(cache).flatten(),
            });

        Self {
            desired: Some(desired.clone()),
            saved,
            for_apply,
            for_save,
        }
    }

    /// Returns whether this apply changes DNS configuration.
    #[must_use]
    pub fn is_changed(&self) -> bool {
        self.for_apply.is_some()
    }

    /// Returns the effective resolver configuration used for apply.
    #[must_use]
    pub fn gen_state_for_apply(&self) -> Option<NetworkDnsResolver> {
        self.for_apply.clone()
    }

    /// Returns the effective durable resolver configuration.
    #[must_use]
    pub fn gen_state_for_save(&self) -> Option<NetworkDnsResolver> {
        self.for_save.clone()
    }
}

fn collect_current_routes(current: &NetworkState) -> Vec<NetworkRoute> {
    let mut routes = current
        .routes
        .config
        .clone()
        .unwrap_or_default()
        .into_iter()
        .chain(current.routes.running.clone().unwrap_or_default())
        .collect::<Vec<_>>();
    sort_routes(&mut routes);
    routes.dedup_by(|left, right| route_equivalent(left, right));
    routes
}

fn is_absent_route(route: &NetworkRoute) -> bool {
    route.state == Some(NetworkRouteState::Absent)
}

fn is_ignored_route(route: &NetworkRoute) -> bool {
    route.state == Some(NetworkRouteState::Ignore)
}

fn is_absent_rule(rule: &NetworkRouteRule) -> bool {
    rule.state == Some(NetworkRouteState::Absent)
}

fn is_ignored_rule(rule: &NetworkRouteRule) -> bool {
    rule.state == Some(NetworkRouteState::Ignore)
}

fn route_filter_matches(
    filter: &NetworkRoute,
    candidate: &NetworkRoute,
) -> bool {
    let absent = is_absent_route(filter);
    if let Some(destination) = filter.destination.as_deref()
        && !destination.is_empty()
        && canonical_network(destination) != route_destination_key(candidate)
    {
        return false;
    }
    if let Some(interface) = filter.next_hop_interface.as_deref()
        && Some(interface) != candidate.next_hop_interface.as_deref()
    {
        return false;
    }
    if let Some(address) = filter.next_hop_address.as_deref() {
        if absent && address.is_empty() {
            if candidate
                .next_hop_address
                .as_deref()
                .is_some_and(|value| !value.is_empty())
            {
                return false;
            }
        } else if normalized_address(Some(address))
            != normalized_address(candidate.next_hop_address.as_deref())
        {
            return false;
        }
    }
    if let Some(table) = filter.table_id
        && table != 0
        && table != route_table(candidate)
    {
        return false;
    }
    if let Some(metric) = filter.metric
        && metric >= 0
        && Some(metric) != normalized_metric(candidate.metric)
    {
        return false;
    }
    if let Some(route_type) = filter.route_type
        && Some(route_type) != candidate.route_type
    {
        return false;
    }
    if let Some(source) = filter.source.as_deref()
        && normalized_address(Some(source))
            != normalized_address(candidate.source.as_deref())
    {
        return false;
    }
    true
}

fn inherit_route_fields(route: &mut NetworkRoute, saved: &NetworkRoute) {
    if route.destination.is_none() {
        route.destination.clone_from(&saved.destination);
    }
    if route.next_hop_interface.is_none() {
        route
            .next_hop_interface
            .clone_from(&saved.next_hop_interface);
    }
    if route.next_hop_address.is_none() {
        route.next_hop_address.clone_from(&saved.next_hop_address);
    }
    if route.metric.is_none() || route.metric == Some(-1) {
        route.metric = saved.metric;
    }
    if route.table_id.is_none() || route.table_id == Some(0) {
        route.table_id = saved.table_id;
    }
    if route.route_type.is_none() {
        route.route_type = saved.route_type;
    }
    if route.source.is_none() {
        route.source.clone_from(&saved.source);
    }
}

fn route_equivalent(left: &NetworkRoute, right: &NetworkRoute) -> bool {
    route_destination_key(left) == route_destination_key(right)
        && left.next_hop_interface == right.next_hop_interface
        && normalized_address(left.next_hop_address.as_deref())
            == normalized_address(right.next_hop_address.as_deref())
        && normalized_metric(left.metric) == normalized_metric(right.metric)
        && route_table(left) == route_table(right)
        && left.route_type == right.route_type
        && normalized_address(left.source.as_deref())
            == normalized_address(right.source.as_deref())
}

fn route_destination_key(route: &NetworkRoute) -> Option<String> {
    route
        .destination
        .as_deref()
        .filter(|value| !value.is_empty())
        .and_then(canonical_network)
        .or_else(|| {
            route.gateway_family().map(|family| match family {
                IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                IpFamily::Ipv6 => "::/0".to_owned(),
            })
        })
}

fn route_table(route: &NetworkRoute) -> u32 {
    route
        .table_id
        .filter(|table| *table != 0)
        .unwrap_or(DEFAULT_ROUTE_TABLE)
}

fn normalized_metric(metric: Option<i64>) -> Option<i64> {
    metric.filter(|metric| *metric >= 0)
}

trait RouteFamily {
    fn gateway_family(&self) -> Option<IpFamily>;
}

impl RouteFamily for NetworkRoute {
    fn gateway_family(&self) -> Option<IpFamily> {
        self.next_hop_address
            .as_deref()
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
            .map(IpFamily::of)
            .or_else(|| {
                self.destination
                    .as_deref()
                    .and_then(canonical_network)
                    .and_then(|value| value.parse::<IpAddr>().ok())
                    .map(IpFamily::of)
            })
    }
}

fn rule_filter_matches(
    filter: &NetworkRouteRule,
    candidate: &NetworkRouteRule,
) -> bool {
    let absent = is_absent_rule(filter);
    if !prefix_filter_matches(
        filter.source.as_deref(),
        candidate.source.as_deref(),
        absent,
    ) {
        return false;
    }
    if !prefix_filter_matches(
        filter.destination.as_deref(),
        candidate.destination.as_deref(),
        absent,
    ) {
        return false;
    }
    if let Some(family) = filter.family
        && Some(family) != rule_family(candidate)
    {
        return false;
    }
    if let Some(priority) = filter.priority
        && priority != 0
        && Some(priority) != rule_priority(candidate)
    {
        return false;
    }
    if let Some(table) = filter.table_id
        && table != 0
        && table != rule_table(candidate)
    {
        return false;
    }
    if let Some(mark) = filter.fwmark
        && mark != candidate.fwmark.unwrap_or(0)
    {
        return false;
    }
    if let Some(mask) = filter.fwmask
        && mask != candidate.fwmask.unwrap_or(0)
    {
        return false;
    }
    if let Some(iif) = filter.iif.as_deref()
        && Some(iif) != candidate.iif.as_deref()
    {
        return false;
    }
    if let Some(action) = filter.action
        && Some(action) != candidate.action
    {
        return false;
    }
    if let Some(length) = filter.suppress_prefix_length
        && Some(length) != candidate.suppress_prefix_length
    {
        return false;
    }
    true
}

fn prefix_filter_matches(
    filter: Option<&str>,
    candidate: Option<&str>,
    absent: bool,
) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    if filter.is_empty() {
        return absent
            && candidate.is_none_or(|candidate| candidate.is_empty());
    }
    canonical_network(filter)
        == candidate
            .filter(|value| !value.is_empty())
            .and_then(canonical_network)
}

fn inherit_rule_fields(rule: &mut NetworkRouteRule, saved: &NetworkRouteRule) {
    if rule.family.is_none() {
        rule.family = saved.family;
    }
    if rule.source.is_none() {
        rule.source.clone_from(&saved.source);
    }
    if rule.destination.is_none() {
        rule.destination.clone_from(&saved.destination);
    }
    if rule.priority.is_none() || rule.priority == Some(0) {
        rule.priority = saved.priority;
    }
    if rule.table_id.is_none() || rule.table_id == Some(0) {
        rule.table_id = saved.table_id;
    }
    if rule.fwmark.is_none() {
        rule.fwmark = saved.fwmark;
    }
    if rule.fwmask.is_none() {
        rule.fwmask = saved.fwmask;
    }
    if rule.action.is_none() {
        rule.action = saved.action;
    }
    if rule.iif.is_none() {
        rule.iif.clone_from(&saved.iif);
    }
    if rule.suppress_prefix_length.is_none() {
        rule.suppress_prefix_length = saved.suppress_prefix_length;
    }
}

fn rule_equivalent(left: &NetworkRouteRule, right: &NetworkRouteRule) -> bool {
    canonical_network_option(left.source.as_deref())
        == canonical_network_option(right.source.as_deref())
        && canonical_network_option(left.destination.as_deref())
            == canonical_network_option(right.destination.as_deref())
        && rule_family(left) == rule_family(right)
        && rule_priority(left) == rule_priority(right)
        && rule_table(left) == rule_table(right)
        && left.fwmark.unwrap_or(0) == right.fwmark.unwrap_or(0)
        && left.fwmask.unwrap_or(0) == right.fwmask.unwrap_or(0)
        && left.iif == right.iif
        && left.action == right.action
        && left.suppress_prefix_length == right.suppress_prefix_length
}

fn rule_family(rule: &NetworkRouteRule) -> Option<crate::NetworkAddressFamily> {
    rule.family
        .or_else(|| {
            canonical_network_option(rule.source.as_deref())
                .as_deref()
                .and_then(prefix_family)
        })
        .or_else(|| {
            canonical_network_option(rule.destination.as_deref())
                .as_deref()
                .and_then(prefix_family)
        })
}

fn prefix_family(value: &str) -> Option<crate::NetworkAddressFamily> {
    let address = value.split_once('/').map_or(value, |(address, _)| address);
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(_) => Some(crate::NetworkAddressFamily::Ipv4),
        IpAddr::V6(_) => Some(crate::NetworkAddressFamily::Ipv6),
    }
}

fn rule_priority(rule: &NetworkRouteRule) -> Option<i64> {
    Some(
        rule.priority
            .filter(|priority| *priority != 0)
            .unwrap_or(DEFAULT_RULE_PRIORITY),
    )
}

fn rule_table(rule: &NetworkRouteRule) -> u32 {
    rule.table_id
        .filter(|table| *table != 0)
        .unwrap_or(DEFAULT_ROUTE_TABLE)
}

fn canonical_network_option(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| !value.is_empty())
        .and_then(canonical_network)
}

fn canonical_network(value: &str) -> Option<String> {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let address = address.parse::<IpAddr>().ok()?;
    let maximum = if address.is_ipv4() { 32 } else { 128 };
    let prefix = prefix
        .map(str::parse::<u8>)
        .transpose()
        .ok()?
        .unwrap_or(maximum);
    if prefix > maximum {
        return None;
    }
    Some(format!("{address}/{prefix}"))
}

fn normalized_address(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<IpAddr>().ok())
        .map(|address| address.to_string())
        .filter(|value| {
            value != &Ipv4Addr::UNSPECIFIED.to_string()
                && value != &Ipv6Addr::UNSPECIFIED.to_string()
        })
}

fn merge_dns_client(
    saved: Option<&NetworkDnsClient>,
    desired: &NetworkDnsClient,
) -> NetworkDnsClient {
    if desired.server.is_none()
        && desired.search.is_none()
        && desired.options.is_none()
    {
        // `config: {}` clears the static resolver configuration.
        return NetworkDnsClient::default();
    }
    let mut merged = saved.cloned().unwrap_or_default();
    if desired.server.is_some() {
        merged.server.clone_from(&desired.server);
    }
    if desired.search.is_some() {
        merged.search.clone_from(&desired.search);
    }
    if desired.options.is_some() {
        merged.options.clone_from(&desired.options);
    }
    merged
}

fn sort_routes(routes: &mut [NetworkRoute]) {
    routes.sort_by(|left, right| {
        route_sort_key(left).cmp(&route_sort_key(right))
    });
}

fn route_sort_key(route: &NetworkRoute) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{:?}|{:?}",
        route.next_hop_interface.as_deref().unwrap_or_default(),
        route_destination_key(route).unwrap_or_default(),
        normalized_address(route.next_hop_address.as_deref())
            .unwrap_or_default(),
        normalized_metric(route.metric)
            .map(|value| value.to_string())
            .unwrap_or_default(),
        route_table(route),
        normalized_address(route.source.as_deref()).unwrap_or_default(),
        route.route_type,
        route.state,
    )
}

fn sort_rules(rules: &mut [NetworkRouteRule]) {
    rules.sort_by_key(rule_sort_key);
}

fn rule_sort_key(rule: &NetworkRouteRule) -> String {
    format!(
        "{:?}|{}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}",
        rule_family(rule),
        canonical_network_option(rule.source.as_deref()).unwrap_or_default(),
        canonical_network_option(rule.destination.as_deref())
            .unwrap_or_default(),
        rule_priority(rule).unwrap_or_default(),
        rule_table(rule),
        rule.fwmark.unwrap_or(0),
        rule.fwmask.unwrap_or(0),
        rule.iif.as_deref().unwrap_or_default(),
        rule.action,
        rule.suppress_prefix_length,
        rule.state,
        rule.destination.is_some(),
    )
}

#[cfg(test)]
#[path = "unit_tests/merged.rs"]
mod tests;
