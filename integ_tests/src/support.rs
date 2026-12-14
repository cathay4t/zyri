// SPDX-License-Identifier: Apache-2.0

//! Small support helpers shared by integration tests.

pub use crate::fixtures::{
    Binary, ChildGuard, DummyLink, NamespaceGuard, NetworkNamespace, Root,
    TestDirectory, TestRuntime, VethPair, activate_profile,
    apply_configuration, apply_yaml, command_output, connect_wifi,
    deactivate_profile, effective_uid, ifindex, netns, root, run_ip,
    test_directory, wait_for_path, wait_for_socket,
};
