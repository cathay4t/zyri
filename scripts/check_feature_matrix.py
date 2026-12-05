#!/usr/bin/env python3
"""Validate the declared feature contract and runtime control-plane matrix."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
FEATURES = [
    "core-network",
    "virtual-l2",
    "virtual-l3",
    "wifi",
    "dns-cache",
    "ovs",
    "macsec",
    "ipsec",
]
FEATURE_DEPENDENCIES = {
    "core-network": ["dep:zyri-netconf", "zyri-netconf/core-network"],
    "virtual-l2": ["core-network", "zyri-netconf/virtual-l2"],
    "virtual-l3": ["virtual-l2", "zyri-netconf/virtual-l3"],
    "wifi": ["dep:zyri-netconf", "zyri-netconf/wifi"],
    "dns-cache": ["dep:zyri-netconf", "zyri-netconf/dns-cache"],
    "ovs": ["dep:zyri-netconf", "zyri-netconf/ovs"],
    "macsec": ["dep:zyri-netconf", "zyri-netconf/macsec"],
    "ipsec": ["dep:zyri-netconf", "zyri-netconf/ipsec"],
}
EXPECTED_FEATURE_KEYS = frozenset((*FEATURES, "default", "full"))
PACKAGE_VERSION = "0.1.0"
FEATURE_ISOLATION = {
    "none": {
        "present": {"zyri", "zyri-ipc"},
        "absent": {
            "nix",
            "nl-udev",
            "rtnetlink",
            "shuli-core",
            "shuli-wifi",
            "shuli-wired",
            "nl-macsec",
            "netlink-packet-macsec",
            "socket2",
            "tokio",
            "udev",
        },
    },
    "core-network": {
        "present": {"nix", "nl-udev", "rtnetlink", "socket2", "tokio", "udev"},
        "absent": {"shuli-core", "shuli-wifi", "shuli-wired"},
    },
    "wifi": {
        "present": {"shuli-core", "shuli-wifi", "tokio"},
        "absent": {"nix", "nl-udev", "rtnetlink", "udev"},
    },
    "dns-cache": {
        "present": {"socket2"},
        "absent": {
            "nl-udev",
            "rtnetlink",
            "shuli-core",
            "shuli-wifi",
            "udev",
        },
    },
    "macsec": {
        "present": {
            "shuli-core",
            "shuli-wired",
            "nl-macsec",
            "netlink-packet-macsec",
            "tokio",
        },
        "absent": {
            "nl-udev",
            "shuli-ap",
            "shuli-wifi",
            "udev",
            "wl-nl80211",
        },
    },
}


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def metadata():
    output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps"],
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
    daemon = package(data, "zyri-daemon")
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
    base = [CARGO, "build", "--quiet", "--package", "zyri-daemon"]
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
        "--quiet",
        "--package",
        "zyri-cli",
        "--no-default-features",
    )


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def tree_packages(*features):
    arguments = [
        CARGO,
        "tree",
        "--package",
        "zyri-daemon",
        "--edges",
        "normal",
        "--no-dedupe",
        "--prefix",
        "none",
        "--no-default-features",
    ]
    if features:
        arguments.extend(["--features", ",".join(features)])
    output = subprocess.check_output(arguments, cwd=ROOT, text=True)
    packages = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] != "zyri-daemon":
            packages.add(parts[0])
    return packages


def validate_feature_isolation():
    for label, contract in FEATURE_ISOLATION.items():
        features = [] if label == "none" else [label]
        packages = tree_packages(*features)
        missing = contract["present"] - packages
        require(
            not missing,
            f"{label} build is missing expected packages: {sorted(missing)}",
        )
        leaked = contract["absent"] & packages
        require(
            not leaked,
            f"{label} build contains disabled feature packages: "
            f"{sorted(leaked)}",
        )


def validate_runtime_contracts():
    default_daemon = output(
        CARGO,
        "run",
        "--quiet",
        "--package",
        "zyri-daemon",
        "--",
        "--version",
    )
    require(
        default_daemon
        == (
            f"zyrid {PACKAGE_VERSION} "
            "(protocol 1, model 1; "
            "core-network,virtual-l2,virtual-l3,wifi,dns-cache,ovs,macsec,"
            "ipsec)"
        ),
        f"unexpected default zyrid output: {default_daemon!r}",
    )

    empty_daemon = output(
        CARGO,
        "run",
        "--quiet",
        "--package",
        "zyri-daemon",
        "--no-default-features",
        "--",
        "--version",
    )
    require(
        empty_daemon
        == (
            f"zyrid {PACKAGE_VERSION} "
            "(protocol 1, model 1; no optional features)"
        ),
        f"unexpected empty zyrid output: {empty_daemon!r}",
    )

    embedded_daemon = output(
        CARGO,
        "run",
        "--quiet",
        "--package",
        "zyri-daemon",
        "--no-default-features",
        "--features",
        "core-network,wifi,dns-cache",
        "--",
        "--version",
    )
    require(
        embedded_daemon
        == (
            f"zyrid {PACKAGE_VERSION} "
            "(protocol 1, model 1; core-network,wifi,dns-cache)"
        ),
        f"unexpected embedded zyrid output: {embedded_daemon!r}",
    )

    cli = output(
        CARGO,
        "run",
        "--quiet",
        "--package",
        "zyri-cli",
        "--",
        "--version",
    )
    require(
        cli == f"zyri {PACKAGE_VERSION} (protocol 1, model 1)",
        f"unexpected zyri output: {cli!r}",
    )


def json_command(binary, socket, *arguments):
    result = subprocess.run(
        [binary, "--socket", socket, *arguments],
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
    )
    return json.loads(result.stdout)


def privilege_wrapper():
    if os.geteuid() == 0:
        return []
    try:
        available = subprocess.run(
            ["sudo", "-n", "true"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
    except FileNotFoundError:
        return None
    return ["sudo", "-n"] if available else None


def wait_for_control(binary, socket, daemon):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            stderr = daemon.stderr.read()
            raise SystemExit(
                f"zyrid exited before becoming ready: {stderr}"
            )
        try:
            reply = json_command(binary, socket, "ping")
            if reply["kind"] == "pong":
                return
        except (
            FileNotFoundError,
            subprocess.SubprocessError,
            json.JSONDecodeError,
        ):
            time.sleep(0.02)
    raise SystemExit("timed out waiting for zyrid control socket")


def validate_end_to_end_commands(data):
    run(
        CARGO,
        "build",
        "--quiet",
        "--package",
        "zyri-daemon",
    )
    target = Path(data["target_directory"]) / "debug"
    daemon_binary = target / "zyrid"
    cli_binary = target / "zyri"
    require(daemon_binary.is_file(), f"missing {daemon_binary}")
    require(cli_binary.is_file(), f"missing {cli_binary}")

    with tempfile.TemporaryDirectory(prefix="zyri-m04-e2e-") as temporary:
        socket = str(Path(temporary) / "control.sock")
        state_directory = str(Path(temporary) / "state")
        daemon = subprocess.Popen(
            [
                str(daemon_binary),
                "--socket",
                socket,
                "--state-dir",
                state_directory,
            ],
            cwd=ROOT,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            wait_for_control(str(cli_binary), socket, daemon)

            status = json_command(str(cli_binary), socket, "status")
            require(status["kind"] == "status", "status response kind")
            require(
                status["status"]["secret_material"] == "[redacted]",
                "ordinary status must redact secrets",
            )
            observed = status["status"]["observed"]
            require(observed is not None, "status must include observed state")
            require(
                bool(observed["links"]),
                "observed snapshot must contain kernel links",
            )
            require(
                status["status"]["observation"]["monitor_connected"],
                "rtnetlink monitor must be connected",
            )
            require(
                status["status"]["persistence"]["source"] == "none",
                "fresh state directory must report no persisted state",
            )
            fresh = json_command(
                str(cli_binary), socket, "status", "--fresh"
            )
            require(
                fresh["status"]["observed"]["generation"]
                >= observed["generation"],
                "fresh status generation must not go backwards",
            )

            root_wrapper = privilege_wrapper()
            require(
                root_wrapper is not None,
                "root peer coverage requires UID 0 or passwordless sudo",
            )
            root_status = subprocess.run(
                [
                    *root_wrapper,
                    str(cli_binary),
                    "--socket",
                    socket,
                    "status",
                    "--secrets",
                ],
                cwd=ROOT,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            root_status = json.loads(root_status.stdout)
            require(
                root_status["status"]["secret_material"] != "[redacted]"
                and len(root_status["status"]["secret_material"]) == 64,
                "root status did not reveal persisted secret material",
            )
            root_cancel = subprocess.run(
                [
                    *root_wrapper,
                    str(cli_binary),
                    "--socket",
                    socket,
                    "cancel",
                    "999",
                ],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            require(
                root_cancel.returncode != 0,
                "root cancel of a missing job must fail",
            )
            require(
                "not_found" in root_cancel.stderr,
                "root cancel did not return a typed not-found error",
            )

            capabilities = json_command(
                str(cli_binary), socket, "capabilities"
            )
            require(
                capabilities["kind"] == "capabilities",
                "capabilities response kind",
            )
            require(
                capabilities["capabilities"]["features"]
                == [
                    "core-network",
                    "virtual-l2",
                    "virtual-l3",
                    "wifi",
                    "dns-cache",
                    "ovs",
                    "macsec",
                    "ipsec",
                ],
                "daemon did not report compiled features",
            )
            require(
                capabilities["capabilities"]["interface_types"]
                == [
                    "loopback",
                    "ethernet",
                    "dummy",
                    "veth",
                    "bridge",
                    "bond",
                    "vlan",
                    "ipvlan",
                    "vrf",
                    "vxlan",
                    "wireguard",
                    "ovs_bridge",
                    "macsec",
                    "wifi",
                ],
                "daemon did not report compiled interface types",
            )
            profiles = capabilities["capabilities"]["build_profiles"]
            require(
                [profile["name"] for profile in profiles]
                == [
                    "embedded-minimal",
                    "embedded-wifi",
                    "embedded-router",
                    "laptop",
                    "server",
                    "full",
                ],
                "daemon did not report the stable build profiles",
            )
            apply_supported = (
                "apply" in capabilities["capabilities"]["commands"]
            )

            jobs = json_command(str(cli_binary), socket, "jobs")
            require(
                jobs == {"kind": "jobs", "jobs": []},
                "jobs response",
            )

            config_path = Path(temporary) / "empty-config.yml"
            config_path.write_text("version: 1\ninterfaces: []\n")
            apply_arguments = [
                str(cli_binary),
                "--socket",
                socket,
                "apply",
                "--file",
                str(config_path),
                "--wait",
            ]
            if os.geteuid() != 0:
                denied = subprocess.run(
                    apply_arguments,
                    cwd=ROOT,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                )
                require(
                    denied.returncode != 0,
                    "non-root apply must fail",
                )
                require(
                    "permission_denied" in denied.stderr,
                    "non-root apply did not return permission_denied",
                )

            if apply_supported:
                applied = subprocess.run(
                    [*root_wrapper, *apply_arguments],
                    cwd=ROOT,
                    check=True,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )
                applied = json.loads(applied.stdout)
                require(
                    applied["kind"] == "job",
                    "apply response kind",
                )
                require(
                    applied["job"]["state"] == "succeeded",
                    "empty apply must succeed",
                )
                shown = subprocess.run(
                    [
                        str(cli_binary),
                        "--socket",
                        socket,
                        "show",
                        "--config",
                    ],
                    cwd=ROOT,
                    check=True,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).stdout
                require(
                    "version: 1" in shown,
                    "show configuration did not emit YAML",
                )
                require(
                    "interfaces: []" in shown,
                    "show configuration did not report committed state",
                )
            else:
                denied = subprocess.run(
                    [*root_wrapper, *apply_arguments],
                    cwd=ROOT,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )
                require(
                    denied.returncode != 0,
                    "unprivileged daemon advertised/executed apply",
                )
                require(
                    "permission_denied" in denied.stderr,
                    "unprivileged daemon did not reject apply",
                )

            job_status = subprocess.run(
                [
                    str(cli_binary),
                    "--socket",
                    socket,
                    "job",
                    "status",
                    "999",
                ],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            require(
                job_status.returncode != 0,
                "job status of a missing job must fail",
            )
            require(
                "not_found" in job_status.stderr,
                "job status did not return a typed not-found error",
            )

            result = subprocess.run(
                [str(cli_binary), "--socket", socket, "cancel", "1"],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            if os.geteuid() == 0:
                require(
                    result.returncode != 0,
                    "root cancel of a missing job",
                )
                require(
                    "not_found" in result.stderr,
                    "typed not-found cancel",
                )
            else:
                require(
                    result.returncode != 0,
                    "non-root cancel must fail",
                )
                require(
                    "permission_denied" in result.stderr,
                    "typed permission-denied cancel",
                )
        finally:
            if daemon.poll() is None:
                daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
        require(daemon.returncode == 0, "zyrid SIGTERM exit status")
        require(
            not Path(socket).exists(),
            "zyrid did not remove its socket",
        )


def main():
    data = metadata()
    validate_contract()
    validate_builds()
    validate_feature_isolation()
    validate_runtime_contracts()
    validate_end_to_end_commands(data)
    print(
        "feature matrix: builds, runtime contracts, and control CLI passed"
    )


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(
            f"feature matrix build failed with exit code {error.returncode}",
            file=sys.stderr,
        )
        raise
