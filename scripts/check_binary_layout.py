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


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def metadata():
    output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps", "--locked"],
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

    expected_paths = {
        "zyri": ROOT / "crates" / "zyri" / "src" / "main.rs",
        "zyrid": ROOT / "crates" / "zyrid" / "src" / "main.rs",
    }
    for package_name, bin_name, source in targets:
        require(
            package_name == bin_name,
            f"binary {bin_name!r} belongs to unexpected package {package_name!r}",
        )
        require(
            Path(source) == expected_paths[bin_name],
            f"binary {bin_name!r} has unexpected source {source}",
        )

    require(
        any(package["name"] == "zyri-testlib" for package in data["packages"]),
        "zyri-testlib must remain a dev-only workspace crate",
    )


def check_targets(data):
    subprocess.run(
        [CARGO, "build", "--workspace", "--bins", "--locked", "--quiet"],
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
                    "--path",
                    str(ROOT / "crates" / name),
                    "--root",
                    str(install_root),
                    "--debug",
                    "--locked",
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
    print("binary layout: exactly zyri and zyrid are present and installable")


if __name__ == "__main__":
    main()
