// SPDX-License-Identifier: Apache-2.0

use crate::{
    InterfaceKind, IpPrefix, LinkId, LinkIncarnation, LinkSelector,
    LinkUdevState, MergedNetworkState, NetworkNamespaceId, NetworkState,
    ObservedLink, ObservedSnapshot, UdevState,
    tests::support::{interface, state},
};

fn snapshot() -> ObservedSnapshot {
    let namespace = NetworkNamespaceId::new(1, 2);
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: vec![ObservedLink {
            id: LinkId::new(namespace, 7, LinkIncarnation::new(3)),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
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
        }],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

fn desired() -> NetworkState {
    state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            false,
            None,
            None,
            vec![IpPrefix::new("192.0.2.10".parse().unwrap(), 24).unwrap()],
            None,
            None,
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

#[test]
fn unchanged_state_has_no_for_apply_view() {
    let desired = desired();
    let merged = MergedNetworkState::new(
        desired.clone(),
        desired.clone(),
        None,
        snapshot(),
    )
    .expect("merged state");

    let iface = merged.ifaces.get("lan").expect("merged interface");
    assert!(iface.for_apply.is_none());
    assert!(iface.for_verify.is_some());
    assert!(iface.for_save.is_some());
    assert!(merged.gen_state_for_apply().is_empty());
    assert!(merged.gen_diff().is_empty());
    assert!(merged.plan().expect("plan").is_empty());
}

#[test]
fn changed_interface_is_discovered_from_observed_current_state() {
    let merged = MergedNetworkState::from_observed(desired(), None, snapshot())
        .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("merged interface");
    let for_apply = iface.for_apply.as_ref().expect("for_apply");
    assert_eq!(for_apply.name(), "eth0");
    assert_eq!(
        for_apply.addresses(),
        vec![IpPrefix::new("192.0.2.10".parse().unwrap(), 24).unwrap()]
    );

    let apply = merged.gen_state_for_apply();
    assert_eq!(
        apply
            .profile("lan")
            .expect("apply profile")
            .addresses()
            .len(),
        1
    );
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                crate::engine::NetworkOperation::AddAddress(_)
            )
        })
    }));
}

#[test]
fn for_save_merges_previous_saved_properties() {
    let mut desired = desired();
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let mut saved_iface = desired.profile("lan").expect("lan").clone();
    saved_iface.base_mut().description = Some("saved description".to_owned());
    let mut saved = NetworkState::from_interfaces(vec![saved_iface]);
    saved.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1400);

    let merged = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&snapshot(), &[]),
        Some(saved),
        snapshot(),
    )
    .expect("merged state");
    let saved_iface = merged
        .ifaces
        .get("lan")
        .and_then(|iface| iface.for_save.as_ref())
        .expect("for_save");
    assert_eq!(
        saved_iface.base().description.as_deref(),
        Some("saved description")
    );
    assert_eq!(saved_iface.base().mtu, Some(1500));
}

#[test]
fn admin_state_change_is_a_real_for_apply_change() {
    let desired = desired();
    let mut current = desired.profile("lan").expect("lan").clone();
    current.base_mut().state = crate::InterfaceState::Down;
    let merged = crate::MergedInterface::new(
        Some(desired.profile("lan").expect("lan").clone()),
        Some(current),
        None,
    )
    .expect("merged interface");
    assert_eq!(
        merged.for_apply.expect("for_apply").base().state,
        crate::InterfaceState::Up
    );
}

#[test]
fn save_only_interface_has_no_apply_or_verify_view() {
    let mut desired = desired();
    desired.interfaces.get_mut("lan").unwrap().base_mut().state =
        crate::InterfaceState::Ignore;
    let merged = MergedNetworkState::new(
        desired,
        NetworkState::empty(),
        None,
        snapshot(),
    )
    .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("interface");
    assert!(iface.for_apply.is_none());
    assert!(iface.for_verify.is_none());
    assert!(iface.for_save.is_some());
}

#[test]
fn hidden_wifi_password_preserves_saved_for_save_value() {
    let saved = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Home",
            "password": "correct horse battery staple"
        }
    }))
    .expect("saved Wi-Fi interface");
    let desired = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Home",
            "password": crate::HIDE_SECRET_STR
        }
    }))
    .expect("desired Wi-Fi interface");
    let merged = crate::MergedInterface::new(Some(desired), None, Some(saved))
        .expect("merged interface");
    let for_save = merged.for_save.expect("for_save interface");
    assert_eq!(
        for_save.wifi().and_then(|wifi| wifi.password.as_deref()),
        Some("correct horse battery staple")
    );
}

#[test]
fn changed_mtu_keeps_full_ip_config_in_for_apply() {
    let mut desired = desired();
    let mut current = desired.clone();
    current.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1400);
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let merged = MergedNetworkState::new(desired, current, None, snapshot())
        .expect("merged state");
    let for_apply = merged
        .ifaces
        .get("lan")
        .and_then(|iface| iface.for_apply.as_ref())
        .expect("for_apply");
    assert_eq!(for_apply.base().mtu, Some(1500));
    assert_eq!(for_apply.addresses().len(), 1);
}

#[test]
fn observed_static_address_is_already_satisfied() {
    let mut desired = desired();
    let interface = desired.interfaces.get_mut("lan").unwrap();
    interface.base_mut().auto_connect = None;
    interface.base_mut().ipv6 = Some(crate::Ipv6 {
        enabled: Some(false),
        ..crate::Ipv6::default()
    });
    let mut observed = snapshot();
    let link = observed.links[0].id;
    observed.addresses.push(crate::ObservedAddress {
        id: crate::AddressId {
            link,
            address: "192.0.2.10".parse().unwrap(),
            prefix_len: 24,
        },
        link,
        family: crate::IpFamily::Ipv4,
        address: "192.0.2.10".parse().unwrap(),
        prefix_len: 24,
        scope: "universe".to_owned(),
        flags: 0,
        label: None,
        preferred_lifetime_seconds: None,
        valid_lifetime_seconds: None,
    });
    let merged = MergedNetworkState::from_observed(desired, None, observed)
        .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("interface");
    assert!(
        iface.for_apply.is_none(),
        "unexpected for_apply: {:#?}",
        iface.for_apply
    );
    assert!(merged.gen_state_for_apply().is_empty());
}

#[test]
fn userspace_wifi_profiles_are_kept_in_generated_states() {
    let mut desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "Home",
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": "Home",
                "base-iface": "wlan0"
            }
        }]
    }))
    .expect("wifi state");
    let mut observed = snapshot();
    observed.links[0].name = "wlan0".to_owned();
    observed.links[0].kind = Some("wlan".to_owned());
    observed.links[0].wifi_phy = Some(crate::WifiPhyObservation {
        name: "phy0".to_owned(),
        index: Some(0),
        device_path: None,
        mac_address: Some("02:00:00:00:00:01".to_owned()),
    });
    desired.materialize_wifi_profiles(Some(&observed));
    let merged = MergedNetworkState::new(
        desired.clone(),
        NetworkState::from_observed(&observed, &[]),
        None,
        observed.clone(),
    )
    .expect("merged wifi state");

    assert!(
        merged
            .gen_state_for_apply()
            .interfaces
            .wifi_cfg("Home")
            .is_some()
    );
    let saved = merged.gen_state_for_save();
    assert!(saved.interfaces.wifi_cfg("Home").is_some());

    let repeated = MergedNetworkState::new(
        desired,
        NetworkState::from_observed(&observed, &[]),
        Some(saved),
        observed,
    )
    .expect("repeated wifi state");
    assert!(
        repeated
            .ifaces
            .get("Home")
            .expect("wifi profile")
            .for_apply
            .is_none()
    );
    assert!(repeated.gen_state_for_apply().is_empty());
}
