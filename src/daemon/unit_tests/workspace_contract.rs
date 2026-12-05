// SPDX-License-Identifier: Apache-2.0

use std::{env, path::PathBuf, process::Command};

use serde_json::Value;

const PACKAGES: [&str; 7] = [
    "zyri",
    "zyri-cli",
    "zyri-daemon",
    "zyri-derive",
    "zyri-ipc",
    "zyri-netconf",
    "zyri-schema",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn metadata() -> Value {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(workspace_root())
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse cargo metadata")
}

fn package<'a>(metadata: &'a Value, name: &str) -> &'a Value {
    let matches: Vec<_> = metadata["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter(|package| package["name"] == name)
        .collect();
    assert_eq!(matches.len(), 1, "expected one package named {name}");
    matches[0]
}

fn bin_targets(metadata: &Value) -> Vec<(String, String)> {
    let mut targets = Vec::new();
    for package in metadata["packages"].as_array().expect("packages array") {
        for target in package["targets"].as_array().expect("targets array") {
            if target["kind"]
                .as_array()
                .expect("target kind array")
                .iter()
                .any(|kind| kind == "bin")
            {
                targets.push((
                    package["name"].as_str().expect("package name").to_owned(),
                    target["name"].as_str().expect("target name").to_owned(),
                ));
            }
        }
    }
    targets.sort();
    targets
}

#[test]
fn workspace_has_only_the_documented_packages() {
    let metadata = metadata();
    let mut packages: Vec<_> = metadata["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .map(|package| {
            package["name"]
                .as_str()
                .expect("workspace package name")
                .to_owned()
        })
        .collect();
    packages.sort();

    assert_eq!(packages, PACKAGES);
}

#[test]
fn workspace_has_exactly_two_named_binaries() {
    let metadata = metadata();
    assert_eq!(
        bin_targets(&metadata),
        vec![
            ("zyri-cli".to_owned(), "zyri".to_owned()),
            ("zyri-daemon".to_owned(), "zyrid".to_owned()),
        ]
    );
}

#[test]
fn network_crates_compile_all_dependencies_unconditionally() {
    let metadata = metadata();
    for package_name in ["zyri-daemon", "zyri-netconf"] {
        let package = package(&metadata, package_name);
        let features =
            package["features"].as_object().expect("features object");
        assert!(
            features.is_empty(),
            "{package_name} must not declare Cargo features: {features:?}"
        );
        let optional = package["dependencies"]
            .as_array()
            .expect("dependencies array")
            .iter()
            .filter(|dependency| dependency["optional"] == true)
            .map(|dependency| {
                dependency["name"].as_str().expect("dependency name")
            })
            .collect::<Vec<_>>();
        assert!(
            optional.is_empty(),
            "{package_name} must not declare optional dependencies: \
             {optional:?}"
        );
    }
}

#[test]
fn cli_dependencies_respect_the_architecture_boundary() {
    let metadata = metadata();
    let cli = package(&metadata, "zyri-cli");
    let mut dependencies: Vec<_> = cli["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .filter(|dependency| dependency["kind"].is_null())
        .map(|dependency| {
            dependency["name"]
                .as_str()
                .expect("dependency name")
                .to_owned()
        })
        .collect();
    dependencies.sort();

    assert_eq!(
        dependencies,
        vec![
            "clap".to_owned(),
            "env_logger".to_owned(),
            "log".to_owned(),
            "zyri".to_owned(),
            "zyri-ipc".to_owned(),
            "zyri-schema".to_owned(),
        ]
    );
}

#[test]
fn ipc_does_not_depend_on_the_public_schema() {
    let metadata = metadata();
    let ipc = package(&metadata, "zyri-ipc");
    let dependencies: Vec<_> = ipc["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .map(|dependency| {
            dependency["name"]
                .as_str()
                .expect("dependency name")
                .to_owned()
        })
        .collect();

    assert!(
        !dependencies.iter().any(|name| name == "zyri-schema"),
        "zyri-ipc must transport opaque YAML, not depend on the schema"
    );
}

#[test]
fn schema_does_not_depend_on_ipc() {
    let metadata = metadata();
    let schema = package(&metadata, "zyri-schema");
    let dependencies: Vec<_> = schema["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .map(|dependency| {
            dependency["name"]
                .as_str()
                .expect("dependency name")
                .to_owned()
        })
        .collect();

    assert!(
        !dependencies.iter().any(|name| name == "zyri-ipc"),
        "the public schema must not depend on the wire transport crate"
    );
}
