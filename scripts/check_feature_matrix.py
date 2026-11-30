#!/usr/bin/env python3
"""Validate the declared feature contract and compile its smoke matrix."""

import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
FEATURES = [
    "core-network",
    "wifi",
    "dns-cache",
    "ovs",
    "macsec",
    "ipsec",
]
FEATURE_DEPENDENCIES = {
    "core-network": ["dep:zyri-engine", "dep:zyri-linux"],
    "wifi": ["dep:zyri-wifi"],
    "dns-cache": ["dep:zyri-dns"],
    "ovs": ["dep:zyri-ovs"],
    "macsec": ["dep:zyri-macsec"],
    "ipsec": ["dep:zyri-ipsec"],
}
EXPECTED_FEATURE_KEYS = frozenset((*FEATURES, "default", "full"))
PACKAGE_VERSION = "0.1.0"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def metadata():
    output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps", "--locked"],
        cwd=ROOT,
    )
    return json.loads(output)


def package(data, name):
    matches = [item for item in data["packages"] if item["name"] == name]
    if len(matches) != 1:
        raise SystemExit(f"expected one workspace package named {name!r}")
    return matches[0]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def validate_contract():
    data = metadata()
    daemon = package(data, "zyrid")
    validate_features(daemon["features"])


def validate_features(features):
    require(
        frozenset(features) == EXPECTED_FEATURE_KEYS,
        f"zyrid features must be exactly {sorted(EXPECTED_FEATURE_KEYS)!r}, "
        f"got {sorted(features)!r}",
    )
    require(
        features.get("default") == ["full"],
        "zyrid default features must be exactly ['full']",
    )
    require(
        features.get("full") == FEATURES,
        f"zyrid full features must be exactly {FEATURES!r}",
    )
    for feature in FEATURES:
        require(
            features.get(feature) == FEATURE_DEPENDENCIES[feature],
            f"zyrid feature {feature!r} must gate its implementation crate",
        )


def validate_builds():
    base = [CARGO, "build", "--locked", "--quiet", "--package", "zyrid"]
    run(*base)
    run(*base, "--no-default-features")
    run(*base, "--all-features")

    for feature in FEATURES:
        run(*base, "--no-default-features", "--features", feature)

    run(
        *base,
        "--no-default-features",
        "--features",
        "core-network,wifi,dns-cache",
    )
    run(
        CARGO,
        "build",
        "--locked",
        "--quiet",
        "--package",
        "zyri",
        "--no-default-features",
    )


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def validate_runtime_contracts():
    default_daemon = output(
        CARGO,
        "run",
        "--locked",
        "--quiet",
        "--package",
        "zyrid",
    )
    require(
        default_daemon
        == (
            f"zyrid {PACKAGE_VERSION} "
            "(core-network,wifi,dns-cache,ovs,macsec,ipsec)"
        ),
        f"unexpected default zyrid output: {default_daemon!r}",
    )

    empty_daemon = output(
        CARGO,
        "run",
        "--locked",
        "--quiet",
        "--package",
        "zyrid",
        "--no-default-features",
    )
    require(
        empty_daemon == f"zyrid {PACKAGE_VERSION} (no optional features)",
        f"unexpected empty zyrid output: {empty_daemon!r}",
    )

    embedded_daemon = output(
        CARGO,
        "run",
        "--locked",
        "--quiet",
        "--package",
        "zyrid",
        "--no-default-features",
        "--features",
        "core-network,wifi,dns-cache",
    )
    require(
        embedded_daemon
        == f"zyrid {PACKAGE_VERSION} (core-network,wifi,dns-cache)",
        f"unexpected embedded zyrid output: {embedded_daemon!r}",
    )

    cli = output(
        CARGO,
        "run",
        "--locked",
        "--quiet",
        "--package",
        "zyri",
    )
    require(
        cli == f"zyri {PACKAGE_VERSION} (protocol 1, model 1)",
        f"unexpected zyri output: {cli!r}",
    )


def main():
    validate_contract()
    validate_builds()
    validate_runtime_contracts()
    print(
        "feature matrix: builds and binary runtime contracts passed"
    )


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(f"feature matrix build failed with exit code {error.returncode}", file=sys.stderr)
        raise
