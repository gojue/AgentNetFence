# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise publication using temporary files and an isolated process-identity stub."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import renewal


class RenewalTests(unittest.TestCase):
    now = 1781596800

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "schedule.json"
        self.bootstrap = self.root / "bootstrap.json"
        # Minimal synthetic DER bytes. The helper only pins the DER fingerprint.
        # mTLS and certificate verification belong to anf-policy and anf.
        cert = self.root / "node.crt"
        renewal.replace(cert, b"-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----\n")
        self.instances = [
            dict(vm="vm-" + v, run="run-" + v, pid=100 + i, slot=dict(netns="ns-" + v))
            for i, v in enumerate(["a", "b"])
        ]
        renewal.replace(self.bootstrap, renewal.encode(dict(
            node="lab", min_generation=46, instances=self.instances, tls=dict(cert=str(cert)))))
        owners = [dict(node="lab", vm=v["vm"], run=v["run"]) for v in self.instances]
        self.approval = dict(
            revision=1, approved_until=self.instant(120),
            nodes=[dict(node="lab", fingerprint=renewal.digest(b"cert"))],
            placements=owners, grants=[dict(o, policy_id="permit-" + o["vm"],
                                             rules=dict(internal_domains=[o["vm"] + ".test"]))
                                       for o in owners],
            deny=[], internal=["10.77.0.2/32"])
        mock = patch.object(renewal, "verify_owner", return_value=True)
        self.verify = mock.start()
        self.addCleanup(mock.stop)

    def instant(self, offset):
        return datetime.fromtimestamp(self.now + offset, timezone.utc).isoformat()

    def publisher(self, new):
        return renewal.Publisher(self.path, self.bootstrap, new)

    def test_lease_change_and_restart(self):
        pub = self.publisher(True)
        self.assertEqual(pub.publish(self.approval, self.now)["generation"], 46)
        schedule = renewal.load(self.path)
        self.assertNotIn("revision", schedule)
        self.assertEqual(schedule["grants"][0]["expires_at"], self.instant(27))
        self.assertEqual(schedule["grants"][0]["policy_id"], "permit-vm-a")
        self.assertIsNone(pub.publish(self.approval, self.now + 7))
        self.assertEqual(pub.publish(self.approval, self.now + 8)["generation"], 47)
        grant = deepcopy(self.approval)
        grant["revision"] = 2
        grant["grants"][0]["rules"]["internal_domains"].append("extra.test")
        self.assertEqual(pub.publish(grant, self.now + 9)["generation"], 48)
        self.assertIn("extra.test", renewal.load(self.path)["grants"][0]["rules"]["internal_domains"])
        revoke = dict(self.approval, revision=3)
        self.assertEqual(pub.publish(revoke, self.now + 10)["generation"], 49)
        self.assertEqual(renewal.load(self.path)["grants"][0]["rules"], self.approval["grants"][0]["rules"])
        resumed = self.publisher(False)
        for conflict in (grant, dict(grant, revision=3)):
            with self.assertRaises(ValueError):
                resumed.publish(conflict, self.now + 11)
            self.assertEqual(renewal.load(self.path)["generation"], 49)
        self.assertEqual(resumed.publish(revoke, self.now + 12)["generation"], 50)
        self.assertEqual(resumed.publish(revoke, self.now + 13, force=True)["generation"], 51)

    def test_deadline_and_clock(self):
        pub = self.publisher(True)
        self.assertEqual(pub.publish(self.approval, self.now + 110)["expires_at"], self.instant(120))
        for when in (109, 120, 121):
            with self.assertRaises(ValueError):
                pub.publish(self.approval, self.now + when, force=True)
        self.assertEqual(renewal.load(self.path)["generation"], 46)

    def test_exit_and_omission_are_terminal(self):
        pub = self.publisher(True)
        pub.publish(self.approval, self.now)
        self.verify.side_effect = lambda v: v["vm"] == "vm-b"
        self.assertEqual(pub.publish(self.approval, self.now + 1)["retired"], 1)
        self.verify.side_effect = None
        resumed = self.publisher(False)
        resumed.publish(self.approval, self.now + 2)
        self.assertEqual([g["vm"] for g in renewal.load(self.path)["grants"]], ["vm-b"])
        resumed.publish(dict(self.approval, revision=2, grants=[]), self.now + 3)
        resumed.publish(dict(self.approval, revision=3), self.now + 4)
        self.assertEqual(renewal.load(self.path)["grants"], [])

    def test_wrong_owner_and_unapproved_fields(self):
        pub = self.publisher(True)
        self.verify.return_value = False
        with self.assertRaises(ValueError):
            pub.publish(self.approval, self.now)
        self.verify.return_value = True
        for key, value in (("run", "new"), ("policy_id", "bad string"), ("expires_at", self.instant(40))):
            item = deepcopy(self.approval)
            item["grants"][0][key] = value
            with self.assertRaises(ValueError):
                pub.publish(item, self.now)
        with self.assertRaises(ValueError):
            pub.publish(dict(self.approval, nodes=[]), self.now)
        self.assertFalse(self.path.exists())

    def test_lock_and_interrupted_publication(self):
        with renewal.writer(self.path) as new:
            self.assertTrue(new)
            with self.assertRaises(BlockingIOError):
                with renewal.writer(self.path):
                    self.fail("second writer admitted")
            pub = self.publisher(new)
            pub.publish(self.approval, self.now)
            replace_file = renewal.replace

            def interrupt(path, content):
                if path == self.path:
                    raise OSError("interrupted schedule replacement")
                replace_file(path, content)

            with patch.object(renewal, "replace", side_effect=interrupt), self.assertRaises(OSError):
                pub.publish(dict(self.approval, revision=2), self.now + 1)
            self.assertEqual(renewal.load(self.path)["generation"], 46)
        with renewal.writer(self.path) as new:
            self.assertFalse(new)
            with self.assertRaises(ValueError):
                self.publisher(new)

    def test_reject_unsafe_approval_file(self):
        path = self.root / "approval.json"
        renewal.replace(path, b'{"revision":1,"revision":2}')
        with self.assertRaises(ValueError):
            renewal.load(path)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            renewal.read(path)
        link = self.root / "alias"
        link.symlink_to(self.bootstrap)
        with self.assertRaises(OSError):
            renewal.read(link)


if __name__ == "__main__":
    unittest.main()
