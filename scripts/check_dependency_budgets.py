#!/usr/bin/env python3
"""Enforce dependency budgets and duplicate-major-version policy."""

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
BUDGETS = json.loads((ROOT / "dependency-budgets.json").read_text())
PACKAGE_LINE = re.compile(r"^(?P<name>\S+) v(?P<version>\S+)(?:\s|$)")
CLI_FORBIDDEN_PACKAGES = {
    "aws-lc-rs",
    "ethtool",
    "genetlink",
    "mudz",
    "openssl",
    "openssl-sys",
    "ring",
    "rtnetlink",
    "rustls",
    "tokio",
    "zyri-dns",
    "zyri-engine",
    "zyri-ipsec",
    "zyri-linux",
    "zyri-macsec",
    "zyri-ovs",
    "zyri-testlib",
    "zyri-wifi",
}
CLI_FORBIDDEN_PREFIXES = ("ethtool", "genetlink", "netlink-", "shuli-")
CLI_ALLOWED_PACKAGES = {
    "itoa",
    "memchr",
    "proc-macro2",
    "quote",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "syn",
    "unicode-ident",
    "zmij",
    "zyri-client",
    "zyri-model",
    "zyri-proto",
}
DEFAULT_DAEMON_FEATURES = {
    "zyri-dns",
    "zyri-engine",
    "zyri-ipsec",
    "zyri-linux",
    "zyri-macsec",
    "zyri-ovs",
    "zyri-wifi",
}
EMBEDDED_DAEMON_FEATURES = {
    "zyri-dns",
    "zyri-engine",
    "zyri-linux",
    "zyri-wifi",
}
# `syn` 3 is required by current serde/tokio/futures macros, while
# `zerocopy-derive` still requires `syn` 2. Both are proc-macro build
# dependencies and never enter either installed binary.
# shuli's pinned netlink-0.9 stack uses genetlink 0.3.0, whose thiserror 1
# derive remains in the daemon graph while existing crates use thiserror 2.
DOCUMENTED_DUPLICATE_MAJORS = {"syn", "thiserror", "thiserror-impl"}


def run(*args, capture=False):
    return subprocess.run(
        args,
        cwd=ROOT,
        check=True,
        text=capture,
        stdout=subprocess.PIPE if capture else None,
    )


def check_duplicate_majors(packages):
    versions = defaultdict(set)
    for name, version in packages:
        versions[name].add(version)

    duplicate_majors = {}
    for name, package_versions in versions.items():
        if name in DOCUMENTED_DUPLICATE_MAJORS:
            continue
        majors = defaultdict(set)
        for version in package_versions:
            majors[version.split(".", 1)[0]].add(version)
        if len(majors) > 1:
            duplicate_majors[name] = {
                major: sorted(found) for major, found in majors.items()
            }

    if duplicate_majors:
        raise SystemExit(
            "duplicate major versions in dependency graph: "
            + json.dumps(duplicate_majors, sort_keys=True)
        )


def production_packages(package, args=()):
    output = subprocess.check_output(
        [
            CARGO,
            "tree",
            "--package",
            package,
            "--edges",
            "normal,build",
            "--no-dedupe",
            "--prefix",
            "none",
            *args,
        ],
        cwd=ROOT,
        text=True,
    )
    found = set()
    for line in output.splitlines():
        match = PACKAGE_LINE.match(line.strip())
        if match and match["name"] != package:
            found.add((match["name"], match["version"]))
    return found


def check_package_budget(label, packages):
    budget = BUDGETS["production_packages"][label]
    count = len(packages)
    enforce_package_budget(label, count, budget)
    names = ", ".join(f"{name} {version}" for name, version in sorted(packages))
    print(f"{label}: {count}/{budget} production packages [{names}]")


def enforce_package_budget(label, count, budget):
    if count > budget:
        raise SystemExit(
            f"{label} production dependency count {count} exceeds budget {budget}"
        )


def forbidden_cli_packages(cli_packages):
    names = {name for name, _ in cli_packages}
    forbidden = names & CLI_FORBIDDEN_PACKAGES
    forbidden.update(
        name
        for name in names
        for prefix in CLI_FORBIDDEN_PREFIXES
        if name.startswith(prefix)
    )
    return sorted(forbidden)


def unexpected_cli_packages(cli_packages):
    names = {name for name, _ in cli_packages}
    return sorted(names - CLI_ALLOWED_PACKAGES - set(forbidden_cli_packages(cli_packages)))


def check_architecture(cli_packages, daemon_packages, embedded_packages):
    forbidden = forbidden_cli_packages(cli_packages)
    if forbidden:
        raise SystemExit(f"zyri production graph contains forbidden packages: {forbidden}")
    unexpected = unexpected_cli_packages(cli_packages)
    if unexpected:
        raise SystemExit(
            "zyri production graph contains undocumented packages: "
            f"{unexpected}"
        )

    daemon_names = {name for name, _ in daemon_packages}
    missing = sorted(DEFAULT_DAEMON_FEATURES - daemon_names)
    if missing:
        raise SystemExit(f"default zyrid graph is missing feature crates: {missing}")
    if "zyri-testlib" in daemon_names:
        raise SystemExit("zyri-testlib must not enter the production daemon graph")

    embedded_names = {name for name, _ in embedded_packages}
    missing = sorted(EMBEDDED_DAEMON_FEATURES - embedded_names)
    if missing:
        raise SystemExit(f"embedded zyrid graph is missing selected crates: {missing}")
    excluded = sorted(
        embedded_names & (DEFAULT_DAEMON_FEATURES - EMBEDDED_DAEMON_FEATURES)
    )
    if excluded:
        raise SystemExit(f"embedded zyrid graph contains unselected crates: {excluded}")
    if "zyri-testlib" in embedded_names:
        raise SystemExit("zyri-testlib must not enter the embedded daemon graph")


def build_and_check_size(label, package, args=()):
    run(
        CARGO,
        "build",
        "--release",
        "--quiet",
        "--package",
        package,
        *args,
    )
    metadata_output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT,
        text=True,
    )
    data = json.loads(metadata_output)
    path = Path(data["target_directory"]) / "release" / package
    size = path.stat().st_size
    budget = BUDGETS["release_binary_bytes"][label]
    enforce_binary_size_budget(label, size, budget)
    print(f"{label}: {size}/{budget} release binary bytes")


def enforce_binary_size_budget(label, size, budget):
    if size > budget:
        raise SystemExit(f"{label} release binary {size} bytes exceeds budget {budget}")


def main():
    cli_packages = production_packages("zyri")
    daemon_packages = production_packages("zyrid")
    embedded_packages = production_packages(
        "zyrid",
        ("--no-default-features", "--features", "core-network,wifi,dns-cache"),
    )

    check_duplicate_majors(
        cli_packages | daemon_packages | embedded_packages
    )
    check_package_budget("zyri", cli_packages)
    check_package_budget("zyrid-default", daemon_packages)
    check_package_budget("zyrid-embedded", embedded_packages)
    check_architecture(cli_packages, daemon_packages, embedded_packages)

    build_and_check_size("zyri", "zyri")
    build_and_check_size("zyrid-default", "zyrid")
    build_and_check_size(
        "zyrid-embedded",
        "zyrid",
        ("--no-default-features", "--features", "core-network,wifi,dns-cache"),
    )
    print(
        "dependency checks: no undocumented duplicate majors and all budgets "
        "passed"
    )


if __name__ == "__main__":
    main()
