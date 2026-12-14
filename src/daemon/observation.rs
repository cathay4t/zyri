// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri::{
    ChangeNotify, Error, Interface, LinkSelector, NetworkState,
    NipartInterface, ObservationHealth,
};

/// Bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    inner: Arc<zyri_netconf::ObserverHandle>,
}

impl ObservationService {
    #[cfg(test)]
    pub(crate) async fn start() -> Result<Self, Error> {
        Self::start_with_change(ChangeNotify::default()).await
    }

    pub(crate) async fn start_with_change(
        change: ChangeNotify,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Arc::new(
                zyri_netconf::ObserverHandle::start(
                    zyri_netconf::ObserverConfig {
                        change,
                        ..zyri_netconf::ObserverConfig::default()
                    },
                )
                .await?,
            ),
        })
    }

    pub(crate) async fn shutdown(&self, timeout: Duration) {
        self.inner.shutdown(timeout).await;
    }

    /// Updates the link selectors used by the reconciliation snapshot.
    pub(crate) fn set_link_interest(&self, desired: Option<&NetworkState>) {
        self.inner.set_link_interest(link_interest(desired));
    }

    /// Pauses or resumes the long-lived link-change monitors.
    pub(crate) fn set_monitor_active(&self, active: bool) {
        self.inner.set_monitor_active(active);
    }

    pub(crate) fn cached(&self) -> Option<(NetworkState, ObservationHealth)> {
        self.inner
            .snapshot()
            .ok()
            .map(|snapshot| (snapshot, self.inner.health()))
    }

    pub(crate) fn cached_for_reconcile(
        &self,
    ) -> Option<(NetworkState, ObservationHealth)> {
        self.inner
            .snapshot_for_reconcile()
            .ok()
            .map(|snapshot| (snapshot, self.inner.health()))
    }

    pub(crate) fn take_link_transitions(
        &self,
    ) -> (Vec<zyri::LinkTransition>, bool) {
        self.inner.take_link_transitions()
    }

    pub(crate) fn fresh(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh(deadline)?;
        Ok((snapshot, self.inner.health()))
    }

    pub(crate) async fn fresh_async(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh_async(deadline).await?;
        Ok((snapshot, self.inner.health()))
    }
}

fn link_interest(desired: Option<&NetworkState>) -> Option<Vec<LinkSelector>> {
    let Some(desired) = desired else {
        return Some(Vec::new());
    };
    // An unbound `wifi-cfg` has no kernel name to request. Observe every link
    // so the daemon can discover the Wi-Fi PHYs and resolve the profile
    // against the PHY that actually associates.
    if desired.interfaces.wifi_profiles().any(|interface| {
        interface.wifi().is_some_and(|wifi| {
            wifi.base_iface.as_deref().is_none_or(str::is_empty)
        })
    }) {
        return None;
    }
    let mut selectors = Vec::new();
    for profile in desired.profiles() {
        if let Ok(selector) = profile.selector() {
            push_selector(&mut selectors, selector);
        }
    }
    for link in desired.virtual_links() {
        if let Interface::Veth(iface) = &link
            && let Some(veth) = iface.veth.as_ref()
        {
            push_name(&mut selectors, &veth.peer);
        }
        if matches!(
            link,
            Interface::Vlan(_)
                | Interface::IpVlan(_)
                | Interface::Vxlan(_)
                | Interface::Macsec(_)
        ) && let Some(parent) = link.parent()
        {
            push_name(&mut selectors, parent);
        }
        if matches!(link, Interface::LinuxBridge(_) | Interface::Bond(_)) {
            for port in link.ports().into_iter().flatten() {
                push_name(&mut selectors, port);
            }
        }
        if let Interface::OvsBridge(iface) = &link
            && let Some(ports) = iface
                .bridge
                .as_ref()
                .and_then(|bridge| bridge.ports.as_ref())
        {
            for port in ports {
                push_name(&mut selectors, &port.name);
            }
        }
    }
    for route in desired.routes.config.iter().flatten() {
        if let Some(interface) = route.next_hop_interface.as_deref() {
            push_name(&mut selectors, interface);
        }
    }
    for rule in desired
        .route_rules
        .iter()
        .flat_map(|rules| rules.config.iter().flatten())
    {
        if let Some(interface) = rule.iif.as_deref() {
            push_name(&mut selectors, interface);
        }
    }
    for interface in desired.interfaces.wifi_profiles() {
        if let Some(base) = interface
            .wifi()
            .and_then(|wifi| wifi.base_iface.as_deref())
            .filter(|base| !base.is_empty())
        {
            push_name(&mut selectors, base);
        }
    }
    Some(selectors)
}

fn push_name(selectors: &mut Vec<LinkSelector>, name: &str) {
    push_selector(selectors, LinkSelector::Name(name.to_owned()));
}

fn push_selector(selectors: &mut Vec<LinkSelector>, selector: LinkSelector) {
    if !selectors.contains(&selector) {
        selectors.push(selector);
    }
}

#[cfg(test)]
mod tests {
    use zyri::{
        BaseInterface, Interface, InterfaceState, Interfaces, NetworkState,
        RouteEntry, Routes, VethConfig, VethInterface,
    };

    use super::link_interest;

    #[test]
    fn link_interest_includes_profiles_virtual_peers_and_route_targets() {
        let base = BaseInterface {
            name: "veth0".to_owned(),
            kernel_iface_name: "veth0".to_owned(),
            state: InterfaceState::Up,
            ..BaseInterface::default()
        };
        let desired = NetworkState {
            interfaces: Interfaces::from_vec(vec![Interface::Veth(
                VethInterface {
                    base,
                    veth: Some(VethConfig {
                        peer: "veth1".to_owned(),
                    }),
                },
            )]),
            routes: Routes {
                config: Some(vec![RouteEntry {
                    state: None,
                    destination: None,
                    next_hop_interface: Some("eth2".to_owned()),
                    next_hop_address: None,
                    metric: None,
                    table_id: None,
                    route_type: None,
                    source: None,
                }]),
                running: None,
            },
            ..NetworkState::default()
        };
        let interest =
            link_interest(Some(&desired)).expect("filtered link interest");
        for name in ["veth0", "veth1", "eth2"] {
            assert!(
                interest.contains(&zyri::LinkSelector::Name(name.to_owned())),
                "missing interest for {name}: {interest:?}"
            );
        }
    }
}
