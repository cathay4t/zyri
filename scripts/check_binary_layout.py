#!/usr/bin/env python3
"""Check that only the zyri and zyrid production binaries are installable."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
EXPECTED_BINS = {"zyri", "zyrid"}
SERVICE_UNIT = ROOT / "package" / "zyri.service"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def metadata():
    output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT,
    )
    return json.loads(output)


def binary_targets(data):
    found = []
    for package in data["packages"]:
        for target in package["targets"]:
            if "bin" in target["kind"]:
                found.append((package["name"], target["name"], target["src_path"]))
    return sorted(found)


def check_metadata(data):
    targets = binary_targets(data)
    require(
        {name for _, name, _ in targets} == EXPECTED_BINS and len(targets) == 2,
        f"workspace binary targets must be exactly {sorted(EXPECTED_BINS)}, got {targets}",
    )

    expected = {
        "zyri": ("zyri-cli", ROOT / "src" / "cli" / "main.rs"),
        "zyrid": ("zyri-daemon", ROOT / "src" / "daemon" / "main.rs"),
    }
    for package_name, bin_name, source in targets:
        require(
            expected[bin_name][0] == package_name,
            f"binary {bin_name!r} belongs to unexpected package {package_name!r}",
        )
        require(
            Path(source) == expected[bin_name][1],
            f"binary {bin_name!r} has unexpected source {source}",
        )


def check_service_unit(text=None):
    if text is None:
        text = SERVICE_UNIT.read_text()
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    settings = {}
    for line in lines:
        key, separator, value = line.partition("=")
        if not separator:
            continue
        settings[key] = value
    require(
        settings.get("Type") == "notify",
        "zyri.service must use Type=notify readiness",
    )
    require(
        settings.get("NotifyAccess") == "main",
        "zyri.service must accept readiness from the main daemon",
    )
    require(
        settings.get("After") == "network-pre.target systemd-udevd.service",
        "zyri.service has incorrect startup ordering",
    )
    require(
        settings.get("Before") == "network.target",
        "zyri.service must start before network.target",
    )
    require(
        "systemd-udev-settle.service" not in text,
        "zyri.service must not depend on systemd-udev-settle.service",
    )
    require(
        settings.get("CapabilityBoundingSet")
        == "CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
        "zyri.service has an unexpected capability set",
    )
    exec_start = settings.get("ExecStart", "")
    require(
        exec_start.startswith("/usr/bin/zyrid "),
        "zyri.service must start only /usr/bin/zyrid",
    )
    require(
        all(
            not line.startswith("Exec")
            or line.startswith("ExecStart=")
            for line in lines
        ),
        "zyri.service must not define helper executables",
    )
    for directive in [
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6 AF_PACKET",
        "MemoryDenyWriteExecute=yes",
    ]:
        require(directive in lines, f"zyri.service is missing {directive}")
    return settings


def check_targets(data):
    subprocess.run(
        [CARGO, "build", "--workspace", "--bins", "--quiet"],
        cwd=ROOT,
        check=True,
    )
    target_dir = Path(data["target_directory"]) / "debug"
    for name in EXPECTED_BINS:
        path = target_dir / name
        require(path.is_file(), f"missing built binary {path}")
        require(os.access(path, os.X_OK), f"built binary is not executable: {path}")


def check_installation():
    with tempfile.TemporaryDirectory(prefix="zyri-install-") as temporary:
        install_root = Path(temporary)
        for name in sorted(EXPECTED_BINS):
            subprocess.run(
                [
                    CARGO,
                    "install",
                    "--locked",
                    "--path",
                    str(ROOT / "src" / ("cli" if name == "zyri" else "daemon")),
                    "--root",
                    str(install_root),
                    "--debug",
                    "--quiet",
                ],
                cwd=ROOT,
                check=True,
            )

        installed = sorted(path.name for path in (install_root / "bin").iterdir())
        require(
            installed == sorted(EXPECTED_BINS),
            f"installed binary set must be exactly {sorted(EXPECTED_BINS)}, got {installed}",
        )


def main():
    data = metadata()
    check_metadata(data)
    check_targets(data)
    check_installation()
    check_service_unit()
    print(
        "binary layout: exactly zyri and zyrid are present and installable; "
        "service hardening and readiness contract passed"
    )


if __name__ == "__main__":
    main()
