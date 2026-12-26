# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the network comparison data and Go evidence."""
from pathlib import Path
import runpy
import tempfile
import unittest


# Avoid importing a third-party module named coverage.
coverage = runpy.run_path(str(Path(__file__).with_name("coverage.py")))


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        folder = coverage["COMPARISONS"]
        self.rows = coverage["read_json"](folder / "network-e2e.json")
        self.groups = coverage["read_json"](folder / "coverage.json")

    def check_samples(self):
        return coverage["compare_samples"](self.rows, self.groups)

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "duplicate.json"
            path.write_text('{"T01": {}, "T01": {}}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                coverage["read_json"](path)

    def test_complete_baseline(self):
        self.assertEqual(self.check_samples(), 296)
        self.assertGreaterEqual(coverage["check_tests"](self.groups, None), 69)
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.check_samples()

    def test_missing_evidence(self):
        self.rows[0]["固定版本源码"] = ""
        with self.assertRaisesRegex(ValueError, "固定版本源码"):
            self.check_samples()

    def test_missing_scenario_even_without_samples(self):
        del self.groups["T17"]
        with self.assertRaisesRegex(ValueError, "T01-T17"):
            self.check_samples()

    def test_missing_or_duplicate_mapping(self):
        codes = self.groups["T02"]["samples"]["原同类"]
        code = codes.pop()
        with self.assertRaisesRegex(ValueError, "unmapped"):
            self.check_samples()
        codes.extend([code, code])
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.check_samples()

    def test_wrong_primary_scenario(self):
        code = self.groups["T02"]["samples"]["原同类"].pop()
        self.groups["T01"]["samples"]["原同类"].append(code)
        with self.assertRaisesRegex(ValueError, "wrong primary"):
            self.check_samples()

    def test_historical_classification(self):
        categories = self.groups["T02"]["samples"]
        for label in ("原同类", "原异义"):
            categories["关键断言"].append(categories[label].pop())
            with self.assertRaisesRegex(ValueError, "changed historical"):
                self.check_samples()
            categories[label].append(categories["关键断言"].pop())

    def test_missing_declaration(self):
        self.groups["T01"]["tests"][0]["name"] = "TestNoSuchTest"
        with self.assertRaisesRegex(ValueError, "missing declaration"):
            coverage["check_tests"](self.groups, None)

    def test_current_pass_requires_exact_package_and_test(self):
        keys = {coverage["go_test"](str(Path(test["file"]).parent), test["name"])
                for group in self.groups.values() for test in group["tests"]}
        self.assertEqual(coverage["check_tests"](self.groups, keys), len(keys))
        package, name = keys.pop()
        keys.update({(package + "/other", name), (package, name + "/subtest")})
        with self.assertRaisesRegex(ValueError, "missing current Go PASS"):
            coverage["check_tests"](self.groups, keys)
