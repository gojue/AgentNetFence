# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline checkpoint and withdrawal checks with synthetic approvals."""
import json
from pathlib import Path
import subprocess
import time

import renewal

ROOT = Path(".")
APPROVAL = ROOT / "approval.json"
REPORT = {}


def require(value, message):
    if not value:
        raise ValueError(message)


def status():
    end = time.monotonic() + 3
    while True:
        data = json.loads(subprocess.check_output(["./anf", "status", "-state", "node.state"], timeout=4))
        if data["phase"] != "installing" or time.monotonic() >= end:
            break
        time.sleep(.05)
    require(data["phase"] == "active" and data["audit_lost"] == 0 and len(data["runs"]) == 2
            and all(r["state"] == "active" for r in data["runs"]), "incomplete node status")
    return data


def restore_approval(old, candidate):
    # The restore path must never require a healthy observer before withdrawal.
    require(renewal.load(APPROVAL) == old, "concurrent approval edit")
    renewal.replace(APPROVAL, renewal.encode(candidate))
    REPORT["baseline_written"] = True
    return status()
