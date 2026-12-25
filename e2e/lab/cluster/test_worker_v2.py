# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline v2 Worker checks. No privileged process, network or VM is started."""

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import accept
import setup

from worker_v2 import LifecycleWorker


class WorkerChecks(unittest.TestCase):
    def setUp(self):
        self.worker = object.__new__(LifecycleWorker)
        self.worker.node = "node-a"
        self.worker.placement = dict(node="node-a", vm="web", run="run-1")
        self.worker.identity = dict(tenant_id="lab", sandbox_id="web", placement_epoch=1)
        self.worker.vm = Mock(slot="slot-1")
        self.worker.vm.process.poll.return_value = None
        self.worker.phase = "active"
        self.run_row = dict(tenant_id="lab", vm="web", run="run-1", slot="slot-1", placement_epoch=1,
                            policy_id="sandbox-web", policy_version=4, generation=11, installed=7, state="active")
        self.worker.status = Mock(return_value=[self.run_row])
        self.worker.report = Mock()

    def test_local_installation(self):
        row = self.worker.sync("active")
        self.assertEqual((row["generation"], row["installed"]), (11, 7))
        for key, value in (("tenant_id", "other"), ("vm", "missing"), ("run", "stale"),
                           ("slot", "changed"), ("placement_epoch", 0), ("policy_id", "other"),
                           ("policy_version", 0), ("installed", 0), ("installed", 12)):
            with self.subTest(key=key):
                self.worker.status.return_value = [dict(self.run_row, **{key: value})]
                with self.assertRaises(RuntimeError):
                    self.worker.current_run()
        self.worker.status.return_value = [self.run_row]
        self.worker.vm.process.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            self.worker.current_run()

    def test_release_requires_isolation_and_exit(self):
        worker = self.worker
        worker.freeze = Mock()
        worker.local_call = Mock()
        worker.vmm_stack = Mock()
        worker.resources = Mock()
        with self.assertRaises(RuntimeError):
            worker.stop_run(True)
        worker.freeze.assert_not_called()
        worker.phase = "isolated"
        with self.assertRaises(RuntimeError):
            worker.stop_run(True)
        worker.freeze.assert_not_called()
        worker.status.return_value = [dict(self.run_row, state="isolated")]
        with self.assertRaises(RuntimeError):
            worker.stop_run(True)
        worker.freeze.assert_called_once_with(True)
        worker.vmm_stack.close.assert_called_once()
        worker.local_call.assert_not_called()
        worker.resources.close.assert_not_called()

    def test_private_or_wrong_snapshot(self):
        valid = dict(node_id=self.worker.node, generation=9, deny=[], bindings=[])
        warm = dict(tenant_id="lab", state="warm", placement_epoch=1, run_id="run-1",
                    operation_id="create", sandbox_id="web", expires_at="2031-01-01T00:00:00Z")

        def read(snapshot, cache="no-store"):
            return self.worker.check_response("", 200, cache, json.dumps(snapshot).encode())

        self.assertEqual(read(valid)["bindings"], [])
        self.assertEqual(read(dict(valid, bindings=[warm]))["bindings"], [warm])
        with self.assertRaises(RuntimeError):
            read(valid, "public")
        for key, value in (("node_id", "other"), ("generation", 0), ("bindings", None), ("other_data", [])):
            with self.assertRaises(RuntimeError):
                read(dict(valid, **{key: value}))
        for key, value in (("tenant_id", "other"), ("state", "unexpected"), ("policy_id", "top"),
                           ("policy_version", 9), ("rules", {}), ("credential_refs", [])):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                read(dict(valid, bindings=[dict(warm, **{key: value})]))

    def test_denial_has_no_private_data(self):
        result = dict(code="SCOPE_DENIED", retryable=False)

        def denied(status, data):
            return self.worker.check_response("receipt", status, None, json.dumps(data).encode())

        self.assertEqual(denied(403, result)["code"], "SCOPE_DENIED")
        for status, body in ((200, result), (403, dict(result, bindings=[])), (409, dict(result, node_id="node-b"))):
            with self.assertRaises(RuntimeError):
                denied(status, body)


class AcceptanceChecks(unittest.TestCase):
    def test_worker_bundle_keeps_remote_layout(self):
        self.assertTrue((setup.LAB / "cluster/pki.sh").is_file())
        for package in setup.DARWIN_PACKAGES + setup.LINUX_PACKAGES:
            self.assertTrue((setup.REPO / package / "main.go").is_file(), package)

        def inspect_bundle(*args, payload):
            with tarfile.open(fileobj=payload, mode="r:gz") as bundle:
                scripts = {name for name in bundle.getnames() if name.endswith(".py")}
                self.assertEqual(scripts, {"lab/cluster/worker.py", "lab/cluster/worker_v2.py",
                                           "lab/handoff/probes.py", "lab/handoff/microvm.py",
                                           "lab/mkinitrd.py"})
                for name in scripts:
                    self.assertEqual(bundle.extractfile(name).read(), (setup.REPO / "e2e" / name).read_bytes())

        with tempfile.TemporaryDirectory() as path, patch.object(setup, "remote", side_effect=inspect_bundle) as send:
            scratch = Path(path)
            (scratch / "linux").mkdir()
            for name in ("node-a", "foreign", "origin", "node-b"):
                (scratch / "pki" / name).mkdir(parents=True)
            (scratch / "pki/proxy-root.crt").touch()
            (scratch / "pki/node-b/intermediate.pem").touch()
            setup.deploy(SimpleNamespace(fc="/fc", kernel="/kernel"), "a", {"ssh": "test", "boot": "a"}, scratch)
            send.assert_called_once()

    def test_requires_two_host_inventory_before_any_request(self):
        with tempfile.TemporaryDirectory() as path, patch.object(accept, "run") as submit, \
                patch("sys.argv", ["accept.py", "--root", path, "--prefix", "check"]):
            inventory = Path(path) / "scheduler.json"
            a = dict(ssh="lab@a", boot="boot-a", fingerprint="a" * 64)
            b = dict(ssh="lab@b", boot="boot-b", fingerprint="b" * 64)
            valid = dict(a=a, b=b, policy_port=18444)
            for cfg in ({}, dict(valid, protocol="v1"), dict(valid, protocol="v2"),
                        dict(valid, protocol="v3"), dict(valid, policy_port=0),
                        dict(valid, b=dict(b, boot=a["boot"])), dict(valid, b={})):
                inventory.write_text(json.dumps(cfg))
                with self.subTest(cfg=cfg), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    accept.main()
                submit.assert_not_called()
            inventory.write_text(json.dumps(valid))
            accept.main()
            self.assertEqual([c.args[1:] for c in submit.call_args_list], [
                ("check-1", "root", "memory", False),
                ("check-2", "intermediate", "memory", False),
                ("check-3", "root", "disk", False),
                ("check-4", "intermediate", "disk", True),
                ("check-5", "root", "disk", False),
            ])
            self.assertEqual(submit.call_args_list[-1].kwargs, {"destroy_paused": True})
