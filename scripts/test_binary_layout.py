#!/usr/bin/env python3
"""Regression tests for binary-layout policy."""

import unittest

from check_binary_layout import ROOT, check_metadata


def package(name, target_name=None, source=None):
    targets = []
    if target_name is not None:
        targets.append(
            {
                "kind": ["bin"],
                "name": target_name,
                "src_path": str(source),
            }
        )
    return {"name": name, "targets": targets}


def valid_metadata():
    return {
        "packages": [
            package(
                "zyri",
                "zyri",
                ROOT / "crates" / "zyri" / "src" / "main.rs",
            ),
            package(
                "zyrid",
                "zyrid",
                ROOT / "crates" / "zyrid" / "src" / "main.rs",
            ),
            package("zyri-testlib"),
        ]
    }


class BinaryLayoutTests(unittest.TestCase):
    def test_expected_binary_layout_is_accepted(self):
        check_metadata(valid_metadata())

    def test_unexpected_helper_binary_is_rejected(self):
        data = valid_metadata()
        data["packages"].append(
            package(
                "zyri-helper",
                "zyri-helper",
                ROOT / "crates" / "zyri-helper" / "src" / "main.rs",
            )
        )

        with self.assertRaises(SystemExit):
            check_metadata(data)

    def test_unexpected_mismatched_binary_is_rejected(self):
        data = valid_metadata()
        data["packages"][0] = package(
            "wrong-package",
            "zyri",
            ROOT / "crates" / "zyri" / "src" / "main.rs",
        )

        with self.assertRaises(SystemExit):
            check_metadata(data)


if __name__ == "__main__":
    unittest.main()
