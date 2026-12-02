// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Dev-only fixtures and integration-test helpers.

use std::path::{Path, PathBuf};

/// Returns the workspace root for integration tests and check tooling.
#[must_use]
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}
