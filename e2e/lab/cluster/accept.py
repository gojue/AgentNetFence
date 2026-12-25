#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run the real two-host acceptance matrix against a running local scheduler, serially."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import time


def call(root, path="", payload=None, status=200):
    args = ["curl", "--silent", "--show-error", "--max-time", "10", "--unix-socket",
            str(root / "sim.sock"), "--write-out", "\\n%{http_code}",
            "http://localhost/v1/experiments" + path]
    if payload is not None:
        args.extend(["-H", "Content-Type: application/json", "--data-binary",
                     json.dumps(payload) if payload else ""])
    content, code = subprocess.check_output(args).rsplit(b"\n", 1)
    if int(code) != status:
        raise RuntimeError(f"{path}: HTTP {code.decode()}, expected {status}")
    return json.loads(content) if content else {}


def run(root, name, mode, storage, manual, destroy_paused=False):
    spec = dict(id=name, mode=mode, storage=storage, manual=manual)
    if destroy_paused:
        spec["destroy_paused"] = True
    # A reused ID would return HTTP 200 and stale evidence. Require a fresh job.
    call(root, payload=spec, status=202)
    pending = {"running": "pause", "paused": "resume", "restored": "destroy"} if manual else {}
    deadline = time.monotonic() + 630
    path = "/" + name
    while time.monotonic() < deadline:
        row = call(root, path)
        if row["outcome"] != "pending":
            print(json.dumps(row), flush=True)
            if (row["outcome"] != "passed" or row["phase"] != "destroyed" or pending or
                    any(row.get(key) != value for key, value in spec.items())):
                raise RuntimeError(f"inspect evidence/{name}.jsonl before continuing")
            return
        phase = row["phase"]
        if phase in pending:
            if phase == "running":
                call(root, path + "/resume", {}, 409)
                # Exercise a real renewal while the manual caller is idle.
                for _ in range(32):
                    time.sleep(0.5)
                    if call(root, path)["generation"] > row["generation"]:
                        break
                else:
                    raise RuntimeError("no renewal observed")
            call(root, path + "/" + pending.pop(phase), {}, 202)
        time.sleep(0.5)
    raise TimeoutError(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--prefix", default=datetime.now(timezone.utc).strftime("fc-%Y%m%d-%H%M%S"))
    args = parser.parse_args()
    if not re.fullmatch("[a-z][a-z0-9-]{0,36}", args.prefix):
        parser.error("use a short, lowercase experiment prefix")
    cases = [("root", "memory"), ("intermediate", "memory"),
             ("root", "disk"), ("intermediate", "disk")]
    cfg = json.loads((args.root / "scheduler.json").read_text())
    if not isinstance(cfg, dict) or set(cfg) != {"a", "b", "policy_port"}:
        parser.error("scheduler.json must contain only a, b and policy_port")
    a, b, port = cfg["a"], cfg["b"], cfg["policy_port"]
    if (type(port) is not int or not 1 <= port <= 65535 or
            not isinstance(a, dict) or not isinstance(b, dict) or
            any(not a.get(k) or not b.get(k) or a[k] == b[k] for k in ("ssh", "boot", "fingerprint"))):
        parser.error("expected independent host identities and a valid policy port")
    for index, (mode, storage) in enumerate(cases, 1):
        run(args.root.resolve(), f"{args.prefix}-{index}", mode, storage, index == 4)
    run(args.root.resolve(), args.prefix + "-5", "root", "disk", False, destroy_paused=True)


if __name__ == "__main__":
    main()
