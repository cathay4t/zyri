#!/usr/bin/env python3
"""Regression tests for dependency policy helpers."""

import unittest
from unittest.mock import patch

from check_dependency_budgets import (
    DEFAULT_DAEMON_FEATURES,
    EMBEDDED_DAEMON_FEATURES,
    check_architecture,
    check_duplicate_majors,
    enforce_binary_size_budget,
    enforce_package_budget,
    forbidden_cli_packages,
    production_packages,
    unexpected_cli_packages,
)


class DuplicateMajorTests(unittest.TestCase):
    def test_single_version_is_allowed(self):
        packages = {("example", "1.2.3")}

        check_duplicate_majors(packages)

    def test_cross_major_versions_are_rejected(self):
        packages = {
            ("example", "1.2.3"),
            ("example", "2.0.0"),
        }

        with self.assertRaises(SystemExit):
            check_duplicate_majors(packages)

    def test_same_major_versions_are_allowed(self):
        packages = {
            ("example", "1.2.3"),
            ("example", "1.3.0"),
        }

        check_duplicate_majors(packages)

    def test_documented_syn_transition_is_allowed(self):
        packages = {
            ("syn", "2.0.119"),
            ("syn", "3.0.10"),
        }

        check_duplicate_majors(packages)

    def test_documented_shuli_thiserror_transition_is_allowed(self):
        packages = {
            ("thiserror", "1.0.69"),
            ("thiserror", "2.0.21"),
            ("thiserror-impl", "1.0.69"),
            ("thiserror-impl", "2.0.21"),
        }

        check_duplicate_majors(packages)


class ArchitecturePolicyTests(unittest.TestCase):
    @staticmethod
    def packages(names):
        return {(name, "1.0.0") for name in names}

    def daemon_packages(self):
        return self.packages(DEFAULT_DAEMON_FEATURES)

    def embedded_packages(self):
        return self.packages(EMBEDDED_DAEMON_FEATURES)

    def test_forbidden_cli_transitives_are_rejected(self):
        packages = self.packages(
            {
                "zyri-client",
                "zyri-model",
                "zyri-proto",
                "rtnetlink",
                "shuli-wifi",
                "tokio",
            }
        )

        self.assertEqual(
            forbidden_cli_packages(packages),
            ["rtnetlink", "shuli-wifi", "tokio"],
        )
        with self.assertRaises(SystemExit):
            check_architecture(
                packages,
                self.daemon_packages(),
                self.embedded_packages(),
            )

    def test_missing_default_daemon_feature_is_rejected(self):
        daemon = self.daemon_packages() - {("zyri-ipsec", "1.0.0")}

        with self.assertRaises(SystemExit):
            check_architecture(
                self.packages({"zyri-client"}),
                daemon,
                self.embedded_packages(),
            )

    def test_unexpected_embedded_feature_is_rejected(self):
        embedded = self.embedded_packages() | {("zyri-ovs", "1.0.0")}

        with self.assertRaises(SystemExit):
            check_architecture(
                self.packages({"zyri-client"}),
                self.daemon_packages(),
                embedded,
            )

    def test_package_budget_overrun_is_rejected(self):
        enforce_package_budget("synthetic", 10, 10)

        with self.assertRaises(SystemExit):
            enforce_package_budget("synthetic", 11, 10)

    def test_unexpected_cli_dependency_is_rejected(self):
        packages = self.packages({"zyri-client", "unreviewed-crate"})

        self.assertEqual(unexpected_cli_packages(packages), ["unreviewed-crate"])
        with self.assertRaises(SystemExit):
            check_architecture(
                packages,
                self.daemon_packages(),
                self.embedded_packages(),
            )

    def test_m02_json_runtime_stack_is_allowlisted(self):
        packages = self.packages(
            {
                "itoa",
                "memchr",
                "serde_json",
                "zmij",
                "zyri-client",
                "zyri-model",
                "zyri-proto",
            }
        )

        self.assertEqual(unexpected_cli_packages(packages), [])
        check_architecture(
            packages,
            self.daemon_packages(),
            self.embedded_packages(),
        )

    def test_binary_size_budget_overrun_is_rejected(self):
        enforce_binary_size_budget("synthetic", 10, 10)

        with self.assertRaises(SystemExit):
            enforce_binary_size_budget("synthetic", 11, 10)

    def test_production_graph_includes_build_dependencies(self):
        with patch(
            "check_dependency_budgets.subprocess.check_output",
            return_value="",
        ) as check_output:
            production_packages("zyri")

        command = check_output.call_args.args[0]
        edge_index = command.index("--edges")
        self.assertEqual(command[edge_index + 1], "normal,build")


if __name__ == "__main__":
    unittest.main()
