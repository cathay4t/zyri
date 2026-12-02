// SPDX-License-Identifier: Apache-2.0

use std::{env, process::Command};

use serde_json::{Value, json};
use zyri_testlib::workspace_root;

const PACKAGES: [&str; 13] = [
    "zyri",
    "zyri-client",
    "zyri-dns",
    "zyri-engine",
    "zyri-ipsec",
    "zyri-linux",
    "zyri-macsec",
    "zyri-model",
    "zyri-ovs",
    "zyri-proto",
    "zyri-testlib",
    "zyri-wifi",
    "zyrid",
];

const FEATURES: [&str; 6] = [
    "core-network",
    "wifi",
    "dns-cache",
    "ovs",
    "macsec",
    "ipsec",
];

const FEATURE_KEYS: [&str; 8] = [
    "core-network",
    "default",
    "dns-cache",
    "full",
    "ipsec",
    "macsec",
    "ovs",
    "wifi",
];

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
            ("zyri".to_owned(), "zyri".to_owned()),
            ("zyrid".to_owned(), "zyrid".to_owned()),
        ]
    );
}

#[test]
fn daemon_feature_contract_is_complete() {
    let metadata = metadata();
    let daemon = package(&metadata, "zyrid");
    let mut feature_keys: Vec<_> = daemon["features"]
        .as_object()
        .expect("features object")
        .keys()
        .map(String::as_str)
        .collect();
    feature_keys.sort_unstable();

    assert_eq!(feature_keys, FEATURE_KEYS);
    assert_eq!(daemon["features"]["default"], json!(["full"]));
    assert_eq!(daemon["features"]["full"], json!(FEATURES));
    assert_eq!(
        daemon["features"]["core-network"],
        json!(["dep:zyri-engine", "dep:zyri-linux"])
    );
    assert_eq!(daemon["features"]["wifi"], json!(["dep:zyri-wifi"]));
    assert_eq!(
        daemon["features"]["dns-cache"],
        json!(["dep:zyri-dns", "zyri-linux?/dns-cache"])
    );
    assert_eq!(daemon["features"]["ovs"], json!(["dep:zyri-ovs"]));
    assert_eq!(daemon["features"]["macsec"], json!(["dep:zyri-macsec"]));
    assert_eq!(daemon["features"]["ipsec"], json!(["dep:zyri-ipsec"]));
}

#[test]
fn cli_dependencies_respect_the_architecture_boundary() {
    let metadata = metadata();
    let cli = package(&metadata, "zyri");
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
            "zyri-client".to_owned(),
            "zyri-model".to_owned(),
            "zyri-proto".to_owned(),
        ]
    );
}
