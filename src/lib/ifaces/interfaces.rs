// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri_derive::JsonDisplayHideSecrets;

use super::{Interface, InterfaceType};

/// Ordered collection of interfaces.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonDisplayHideSecrets,
)]
#[serde(transparent)]
pub struct Interfaces(Vec<Interface>);

impl Interfaces {
    /// Replaces all secret material with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        for interface in self.iter_mut() {
            interface.hide_secrets();
        }
    }

    /// Creates an empty collection.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Builds a collection from an ordered interface list.
    #[must_use]
    pub fn from_vec(interfaces: Vec<Interface>) -> Self {
        Self(interfaces)
    }

    /// Returns the ordered interface slice.
    #[must_use]
    pub fn as_slice(&self) -> &[Interface] {
        &self.0
    }

    /// Returns the ordered mutable interface slice.
    pub fn as_mut_slice(&mut self) -> &mut [Interface] {
        &mut self.0
    }

    /// Iterates over interfaces.
    pub fn iter(&self) -> std::slice::Iter<'_, Interface> {
        self.0.iter()
    }

    /// Iterates mutably over interfaces.
    pub fn iter_mut(&mut self) -> std::slice::IterMut<'_, Interface> {
        self.0.iter_mut()
    }

    /// Returns the number of interfaces.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the collection is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Appends one interface.
    pub fn push(&mut self, interface: Interface) {
        self.0.push(interface);
    }

    /// Removes all interfaces.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Removes and returns all interfaces.
    #[must_use]
    pub fn into_vec(self) -> Vec<Interface> {
        self.0
    }

    /// Returns an interface by stable profile identifier.
    #[must_use]
    pub fn get(&self, profile: &str) -> Option<&Interface> {
        self.0.iter().find(|interface| {
            !interface.is_userspace() && interface.profile_id() == profile
        })
    }

    /// Returns a mutable interface by stable profile identifier.
    pub fn get_mut(&mut self, profile: &str) -> Option<&mut Interface> {
        self.0.iter_mut().find(|interface| {
            !interface.is_userspace() && interface.profile_id() == profile
        })
    }

    /// Returns a Wi-Fi config interface by profile identifier.
    #[must_use]
    pub fn wifi_cfg(&self, profile: &str) -> Option<&Interface> {
        self.0.iter().find(|interface| {
            interface.iface_type() == InterfaceType::WifiCfg
                && interface.profile_id() == profile
        })
    }

    /// Returns interfaces usable as managed profiles, excluding userspace
    /// profiles.
    pub fn profiles(&self) -> impl Iterator<Item = &Interface> {
        self.0.iter().filter(|interface| !interface.is_userspace())
    }

    /// Returns userspace Wi-Fi profiles.
    pub fn wifi_profiles(&self) -> impl Iterator<Item = &Interface> {
        self.0.iter().filter(|interface| {
            interface.iface_type() == InterfaceType::WifiCfg
        })
    }

    /// Removes one interface by stable profile identifier.
    pub fn remove(&mut self, profile: &str) -> Option<Interface> {
        let index = self.0.iter().position(|interface| {
            !interface.is_userspace() && interface.profile_id() == profile
        })?;
        Some(self.0.remove(index))
    }

    /// Retains matching interfaces.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&Interface) -> bool,
    {
        self.0.retain(|interface| f(interface));
    }

    /// Sorts interfaces by name while keeping userspace profiles stable after
    /// their physical interfaces.
    pub fn sort_by_name(&mut self) {
        self.0.sort_by(|left, right| {
            left.name().cmp(right.name()).then_with(|| {
                left.iface_type().as_str().cmp(right.iface_type().as_str())
            })
        });
    }
}

impl<'a> IntoIterator for &'a Interfaces {
    type Item = &'a Interface;
    type IntoIter = std::slice::Iter<'a, Interface>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a mut Interfaces {
    type Item = &'a mut Interface;
    type IntoIter = std::slice::IterMut<'a, Interface>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl IntoIterator for Interfaces {
    type Item = Interface;
    type IntoIter = std::vec::IntoIter<Interface>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
