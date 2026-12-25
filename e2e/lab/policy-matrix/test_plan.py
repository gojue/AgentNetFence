# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline checks for the two-guest policy matrix and its deployment files."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plan
from audit import policy_check


class MatrixTests(unittest.TestCase):
    def test_matrix_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "policy-matrix"
            plan.generate(target)
            with self.assertRaises(FileExistsError):
                plan.generate(target)
            for name in ("deploy.py", "egress.py", "verify.py", "guest.py", "observe.nft", "watch-tap.nft",
                         "policy/baseline.json", "policy/ingress.nft", "policy/matrix.sha256", "THIRD_PARTY_NOTICES.md"):
                self.assertTrue((target / name).is_file(), name)
            for name, data in plan.checked_files().items():
                self.assertEqual((target / name).read_bytes(), data, name)
            cfg = json.loads((target / "policy/node.json").read_bytes())
            self.assertEqual(cfg["generation"], 45)
            for slot in "ab":
                binding, = [b for b in cfg["bindings"] if b["vm"] == "vm-" + slot]
                cases = json.loads((target / f"cases-{slot}.json").read_bytes())
                self.assertEqual(len(cases), 43)
                self.assertEqual(len({q["case"] for q in cases}), 43)
                for q in cases:
                    self.assertEqual(q["expect"], policy_check(q, binding["rules"], cfg), (slot, q["case"]))

    def test_matrix_drift(self):
        files = plan.render()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "policy-matrix"
            for name, data in files.items():
                with self.subTest(name=name), patch.object(plan, "render", return_value={**files, name: data + b" "}):
                    with self.assertRaisesRegex(ValueError, "matrix.sha256"):
                        plan.generate(dest)
                    self.assertFalse(dest.exists())
