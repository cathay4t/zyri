#!/usr/bin/env python3
"""Regression tests for the declared feature contract."""

import unittest

from check_feature_matrix import FEATURE_DEPENDENCIES, FEATURES, validate_features


def valid_features():
    return {
        "default": ["full"],
        "full": list(FEATURES),
        **FEATURE_DEPENDENCIES,
    }


class FeatureContractTests(unittest.TestCase):
    def test_expected_contract_is_accepted(self):
        validate_features(valid_features())

    def test_wrong_default_is_rejected(self):
        contract = valid_features()
        contract["default"] = []

        with self.assertRaises(SystemExit):
            validate_features(contract)

    def test_incomplete_full_set_is_rejected(self):
        contract = valid_features()
        contract["full"] = FEATURES[:-1]

        with self.assertRaises(SystemExit):
            validate_features(contract)

    def test_missing_feature_gate_is_rejected(self):
        contract = valid_features()
        contract["wifi"] = []

        with self.assertRaises(SystemExit):
            validate_features(contract)

    def test_unreviewed_feature_is_rejected(self):
        contract = valid_features()
        contract["unreviewed"] = []

        with self.assertRaises(SystemExit):
            validate_features(contract)


if __name__ == "__main__":
    unittest.main()
