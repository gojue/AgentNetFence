# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression checks for observation and withdrawal on an interrupted exercise."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import remote_check as check
import renewal


class RemoteChecks(unittest.TestCase):
    def test_transient_checkpoint(self):
        active = dict(phase="active", audit_lost=0, runs=[dict(state="active")] * 2)
        output = [b'{"phase":"installing"}', json.dumps(active)]
        with patch.object(check.subprocess, "check_output", side_effect=output):
            self.assertEqual(check.status(), active)
        for bad in (dict(active, phase="failed"), dict(active, runs=[]), dict(active, audit_lost=1)):
            with patch.object(check.subprocess, "check_output", return_value=json.dumps(bad)):
                with self.assertRaises(ValueError):
                    check.status()

    def test_withdraw_before_requiring_healthy_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approval = root/"approval.json"
            trial, baseline = dict(revision=2), dict(revision=3)
            renewal.replace(approval, renewal.encode(trial))
            with patch.multiple(check, ROOT=root, APPROVAL=approval, REPORT={}), \
                 patch.object(check, "status", side_effect=ValueError("unhealthy node")):
                with self.assertRaisesRegex(ValueError, "unhealthy node"):
                    check.restore_approval(trial, baseline)
                self.assertEqual(renewal.load(approval), baseline)
                self.assertTrue(check.REPORT["baseline_written"])
                with self.assertRaisesRegex(ValueError, "concurrent"):
                    check.restore_approval(trial, trial)
                self.assertEqual(renewal.load(approval), baseline)


if __name__ == "__main__":
    unittest.main()
