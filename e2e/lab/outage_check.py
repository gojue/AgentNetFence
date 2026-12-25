#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Last manual vsock check. Use stop.sh immediately afterwards, even on failure."""
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import time

from check import ORIGIN, probe, target_syn_count
from datagram_check import _nft, _packets
from lifecycle_check import CONFIG, guard, observe, status
from managed_check import main_pid
from pressure_check import baseline, counts, owners, replace_json
from protocol_check import PORT, ROOT, fresh, now, policy, reconcile, request, require, rows


GUARD = "nglab-guard.service"
CASES = (("a", "http"), ("b", "http"), ("a", "tcp"))
NAMESPACES = {"ng-edge", "ng-target", "ng-slot-a", "ng-slot-b"}


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, timeout=5, text=True).strip()


def unit_property(name):
    result = subprocess.run(["systemctl", "show", "--property=" + name, "--value", GUARD],
                            cwd=ROOT, timeout=5, text=True, capture_output=True)
    value = result.stdout.strip()
    if name == "LoadState" and value == "not-found" and result.returncode in (0, 4):
        return value
    result.check_returncode()
    return value


def check_files():
    for name in ("lab.units", "lab.namespaces", "guard.sh", "streamorigin", "datagrams"):
        info = (ROOT / name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "unexpected lab file owner or permissions")
    require(sorted((ROOT / "lab.units").read_text().splitlines())
            == ["a", "b", "datagrams", "guard", "target"], "not our dedicated manual lab")
    recorded = (ROOT / "lab.namespaces").read_text().splitlines()
    expected = []
    for ns in sorted(NAMESPACES):
        meta = (Path("/run/netns") / ns).stat()
        expected.append(f"{ns} {meta.st_dev}:{meta.st_ino}")
        require(not command("ip", "-n", ns, "-4", "route", "show", "default"),
                "unexpected default route in isolated lab")
    require(sorted(recorded) == expected, "namespace inventory mismatch")
    return expected


def check_guard(pid):
    guard(pid)
    proc = Path("/proc", str(pid))
    require((proc / "cwd").samefile(ROOT) and not (proc / "ns/mnt").samefile("/proc/1/ns/mnt")
            and unit_property("WorkingDirectory") == str(ROOT)
            and unit_property("Transient") == "yes" and unit_property("Restart") == "no"
            and unit_property("ActiveState") == "active", "not the owned transient manual guard")
    return int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])


def check_lab(snapshot, report, guard_pid):
    require(baseline() == snapshot and check_files() == report["namespaces"],
            "lab changed during outage checks")
    guests = owners(snapshot)
    target = [main_pid("target", "streamorigin"), main_pid("datagrams", "datagrams")]
    require(guests == report["owners"] and target == report["target_pids"],
            "guest or target changed")
    expected = {"ng-edge": {guard_pid} if guard_pid else set(),
                "ng-target": set(target), "ng-slot-a": {guests[0]["pid"]},
                "ng-slot-b": {guests[1]["pid"]}}
    for ns, wanted in expected.items():
        live = set(map(int, command("ip", "netns", "pids", ns).split()))
        require(live == wanted, "unexpected namespace occupants in " + ns)


def drops(slot):
    rules = [item["rule"] for item in _nft("ng-slot-" + slot, "chain", "inet",
                                           "sg_slot", "intercept_tcp") if "rule" in item]
    require(len(rules) == 2, "missing interception chain")
    expr = rules[-1]["expr"]
    require(len(expr) == 2 and set(expr[0]) == {"counter"} and set(expr[1]) == {"drop"},
            "missing unconditional final TCP drop")
    return _packets(expr[0]["counter"])


def positive(report, phase):
    for slot, mode in CASES:
        fresh(report, phase, slot, mode)
        data = report["fresh"][-1]
        decision, = data["decisions"]
        target = f"{ORIGIN}:{PORT[mode]}"
        require(decision["dial"] == "verified" and decision["peer"] == target
                and decision["target"] == target, "missing direct positive control")
        # Close the one-shot probes before taking the guard down. The outage
        # window must contain only new attempts, not late control traffic.
        data["closed"] = observe(0, lambda r: r.get("msg") == "flow closed"
                                 and r.get("connection_id") == decision["connection_id"]
                                 and r.get("audit_session") == decision["audit_session"])
        require(data["closed"]["event"] == "closed", "control socket did not close normally")
    reconcile(report["fresh"])


def blocked(report, slot, mode):
    req = request(slot, mode)
    del req["session"]
    if mode == "http":
        req.update(method="GET", path="/session")
    event = {"id": req["id"], "expect": "deny", "start": now()}
    data = {"phase": "outage", "vm": slot, "mode": mode, "events": [event],
            "drop_before": drops(slot), "syn_before": target_syn_count()}
    report["fresh"].append(data)
    event["response"] = reply = probe(ROOT, "vsock", slot, req)
    event["end"] = now()
    data.update(drop_after=drops(slot), syn_after=target_syn_count())
    data["drops"] = data["drop_after"] - data["drop_before"]
    data["syn"] = data["syn_after"] - data["syn_before"]
    require(not reply["ok"] and reply.get("error") and not reply.get("status")
            and data["drops"] > 0 and data["syn"] == 0,
            "missing independent evidence of kernel refusal")
    reconcile([data])
    print("outage", slot, mode, "kernel drops", data["drops"], "target SYNs", data["syn"], flush=True)


def wait_collected():
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if unit_property("LoadState") == "not-found":
            return
        time.sleep(.1)
    raise RuntimeError("old transient guard has not been collected")


def recover(initial, report):
    # Only recreate the original collected transient unit. Never stop,
    # reset or replace a live unit, and never remove the checkpoint.
    wait_collected()
    check_lab(initial, report, None)
    require(int((ROOT / "guard.pid").read_text()) == report["guard_pid"],
            "guard record changed during outage")
    new = dict(initial, generation=initial["generation"] + 1)
    replace_json(CONFIG, new, validate=True)
    cursor = len(rows("guard.log"))
    require(unit_property("LoadState") == "not-found" and policy() == new,
            "another process took over recovery")
    log = str(ROOT / "guard.log")
    subprocess.run(["systemd-run", "--unit=" + GUARD, "--property=Type=exec",
                    "--property=WorkingDirectory=" + str(ROOT),
                    "--property=StandardOutput=append:" + log,
                    "--property=StandardError=append:" + log, "--collect", "--quiet",
                    shutil.which("ip"), "netns", "exec", "ng-edge",
                    shutil.which("unshare"), "--mount", "--propagation", "private",
                    "/bin/bash", str(ROOT / "guard.sh")],
                   cwd=ROOT, timeout=10, check=True)
    report["activation"] = observe(cursor, lambda r: r.get("msg") == "snapshot active"
                                   and r.get("generation") == new["generation"])
    require(report["activation"]["bindings"] == 2, "missing reactivated bindings")
    pid = main_pid("guard", "anf")
    require(pid == int(unit_property("MainPID")) and pid != report["guard_pid"],
            "missing replacement guard")
    check_lab(new, report, pid)
    replace_json(ROOT / "guard.pid", pid)
    report["recovery_pid"] = pid
    report["recovery_ticks"] = check_guard(pid)
    report["final"] = status(new)
    positive(report, "recovered")
    check_lab(new, report, pid)
    require(check_guard(pid) == report["recovery_ticks"], "recovery guard changed")
    report["restored"] = True


def run(initial, fd, report):
    pid = report["guard_pid"]
    report["guard_ticks"] = check_guard(pid)
    check_lab(initial, report, pid)
    for slot in ("a", "b"):
        drops(slot)
    positive(report, "before")
    # Require a newly sampled idle status, not the stale receipt left by a
    # stopped daemon. The guard refreshes its checkpoint every five seconds.
    previous = status(initial)["observed"]
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        idle = status(initial)
        if idle["observed"] != previous and counts(idle) == {"vm-a": 0, "vm-b": 0}:
            break
        time.sleep(.2)
    else:
        raise RuntimeError("guard did not confirm an idle lab")
    report["before"] = idle
    check_lab(initial, report, pid)
    require(check_guard(pid) == report["guard_ticks"], "original guard changed")
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    require(not poll.poll(0), "original guard already exited")
    report["signal"] = now()
    signal.pidfd_send_signal(fd, signal.SIGKILL)
    try:
        require(any(mask & select.POLLIN for _, mask in poll.poll(5000)),
                "original guard did not exit")
        report["exited"] = now()
        wait_collected()
        check_lab(initial, report, None)
        before = target_syn_count()
        for slot, mode in CASES:
            blocked(report, slot, mode)
        check_lab(initial, report, None)
        report["outage_syn"] = target_syn_count() - before
        require(report["outage_syn"] == 0, "target SYN appeared during outage")
        reconcile(report["fresh"])
    finally:
        recover(initial, report)
    # Include delayed receipts for previously denied attempts.
    reconcile(report["fresh"])
    require(len(report["fresh"]) == 3 * len(CASES), "incomplete outage controls")


def main():
    os.umask(0o077)
    initial = baseline()
    pid = int((ROOT / "guard.pid").read_text())
    require(pid > 1 and shutil.which("ip") and shutil.which("unshare") and shutil.which("systemd-run"),
            "missing manual lab prerequisites")
    with ExitStack() as stack:
        lock = os.open(ROOT / "node.json.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        stack.callback(os.close, lock)
        require(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_uid == 0,
                "unexpected snapshot lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        report = {"start": now(), "guard_pid": pid, "namespaces": check_files(),
                  "owners": owners(initial), "target_pids": [main_pid("target", "streamorigin"),
                                                            main_pid("datagrams", "datagrams")],
                  "fresh": [], "passed": False, "restored": False}
        try:
            run(initial, fd, report)
            report["passed"] = True
        except Exception as error:
            report["error"] = str(error)
            raise
        finally:
            report["end"] = now()
            replace_json(ROOT / "results-outage.json", report)
        print("PASS outage and recovery, generation", report["final"]["generation"])


if __name__ == "__main__":
    main()
