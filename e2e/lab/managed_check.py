#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""For a disposable managed lab only. Verify actual VM identities and replacement."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

from check import ORIGIN, probe, target_syn_count, verify_response
from configure import write
from protocol_check import ROOT, Session, reconcile, require, rows, policy


def call(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=20).strip()


def main_pid(name, binary):
    service = "nglab-" + name + ".service"
    pid = int(call("systemctl", "show", "-p", "MainPID", "--value", service))
    proc = Path("/proc", str(pid))
    require(pid > 1 and (proc / "exe").samefile(ROOT / binary)
            and (proc / "cwd").samefile(ROOT), "not our lab process")
    return pid


def identity(row, name):
    pid = main_pid(name, "firecracker")
    ns = Path("/run/netns", row["slot"]["netns"])
    proc = Path("/proc", str(pid))
    require((proc / "ns/net").samefile(ns), "VMM not in declared slot")
    start = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
    return dict(vm=row["vm"], run=row["run"], slot=row["slot"], runtime="firecracker",
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                pid=pid, start_ticks=start)


def inventory():
    config = policy()
    a, b = config["bindings"]
    write(ROOT / "inventory.json", dict(node="lab", instances=[identity(a, "a"), identity(b, "b")]))


def receipt(name):
    return json.loads(call("./anf", "status", "-state", name + ".json.state"))


def check_retirement():
    log = []
    a, b = policy()["bindings"]
    original = identity(a, "a")
    report = dict(old=original, flows=log, passed=False)
    require(original == json.loads((ROOT / "inventory.json").read_text())["instances"][0],
            "initial process changed")
    require(len([e for e in rows("guard.log") if e.get("msg") == "ingress verified"]) == 1,
            "missing automatic readback")
    with ExitStack() as stack:
        old = Session(stack, "a", "tcp", log)
        neighbor = Session(stack, "b", "http", log)
        for flow in (old, neighbor):
            flow.exchange("before_exit")
        # Kill only our first VMM through its pinned pidfd. systemd collects it.
        fd = os.pidfd_open(original["pid"])
        stack.callback(os.close, fd)
        require(identity(a, "a") == original, "owner changed")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        for _ in range(100):
            if not Path("/proc", str(original["pid"])).exists():
                break
            time.sleep(.1)
        else:
            raise RuntimeError("VMM did not exit")
        neighbor.exchange("after_exit")
        reconcile(log)
        conn = old.data["origin_conn"]
        for _ in range(100):
            if any(r.get("conn") == conn and r["event"] == "closed" for r in rows("connections.jsonl")):
                break
            time.sleep(.05)
        else:
            raise RuntimeError("old origin connection is still open")

        # The stale assignment in a valid, higher full snapshot must stay dead.
        generation = int(call("python3", "-B", "configure.py", "restore"))
        guard = main_pid("guard", "anf")
        os.kill(guard, signal.SIGHUP)
        for _ in range(100):
            state = receipt("node")
            if state["phase"] == "active" and state["generation"] == generation:
                break
            time.sleep(.05)
        else:
            raise RuntimeError("missing late snapshot receipt")
        require([r["state"] for r in state["runs"]] == ["inactive", "active"]
                and state["audit_lost"] == 0, "late assignment became active")
        report["late"] = state
        neighbor.exchange("late_assignment")
        reconcile(log)
    write(ROOT / "retirement.json", report)


def replacement():
    old = json.loads((ROOT / "retirement.json").read_text())["old"]
    row = dict(vm=old["vm"], run="second-a", slot=old["slot"], rules={})
    new = identity(row, "replacement")
    require((new["pid"], new["start_ticks"]) != (old["pid"], old["start_ticks"]), "same process")
    write(ROOT / "replacement-inventory.json", dict(node="lab", instances=[new]))
    write(ROOT / "replacement.json", dict(generation=1, node="lab", deny=["10.250.0.0/16"],
                                          internal=[ORIGIN + "/32"], bindings=[row]))


def verify_reuse():
    report = json.loads((ROOT / "retirement.json").read_text())
    path = ROOT / "replacement.json"
    cfg = json.loads(path.read_text())
    info = identity(cfg["bindings"][0], "replacement")
    require(info["slot"] == report["old"]["slot"] and info["run"] != report["old"]["run"],
            "failed to exercise slot reuse")
    report.update(new=info, probes=[])
    for allow in (False, True):
        if allow:
            cfg["generation"] += 1
            cfg["bindings"][0]["rules"] = {"tcp": [{"cidr": ORIGIN, "port": 6379}]}
            write(path, cfg)
            os.kill(main_pid("reuse", "anf"), signal.SIGHUP)
        for _ in range(80):
            state = receipt("replacement")
            if state["phase"] == "active" and state["generation"] == cfg["generation"]:
                break
            time.sleep(.05)
        require(state["phase"] == "active" and state["generation"] == cfg["generation"] and
                state["runs"][0]["run"] == info["run"] and not state["audit_lost"], "wrong replacement")
        req = {"id": uuid.uuid4().hex, "kind": "tcp", "host": ORIGIN, "port": 6379}
        before = target_syn_count()
        res = probe(ROOT, "vsock", "replacement", req)
        require(verify_response(req, res, allow), str(res))
        syn = target_syn_count() - before
        require(syn == int(allow), "unexpected SYNs after slot reuse")
        report["probes"].append(dict(id=req["id"], syn=syn, response=res, allow=allow))
    for probe_result in report["probes"]:
        matches = [r for r in rows("origin.jsonl") if r["id"] == probe_result["id"]]
        require(len(matches) == int(probe_result["allow"]), "wrong origin count")
    events = [e for e in rows("reuse.log") if e.get("msg") == "decision" and e.get("port") == 6379]
    require([(e["event"], e["run"]) for e in events] == [("denied", "second-a"), ("relay", "second-a")],
            "wrong replacement decisions")
    require(receipt("node")["runs"][0]["state"] != "active", "old assignment revived")
    report["passed"] = True
    write(ROOT / "results-managed.json", report)
    print("PASS managed takeover, VMM exit, late policy, live neighbor and same slot reuse")


if __name__ == "__main__":
    require(ROOT.parent == Path("/opt") and ROOT.name.startswith("nglab-") and
            ROOT.stat().st_uid == os.geteuid() == 0 and not ROOT.stat().st_mode & 0o022
            and (ROOT / "lab.state").read_text().strip() == "vsock"
            and (ROOT / "disposable-managed").is_file(), "requires our disposable managed lab")
    os.umask(0o077)
    {"inventory": inventory, "exit": check_retirement, "new": replacement, "verify": verify_reuse}[sys.argv[1]]()
