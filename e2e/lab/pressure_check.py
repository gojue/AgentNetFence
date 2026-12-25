#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Saturate only one restored manual vsock lab run. No external targets."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from copy import deepcopy
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import tempfile
import threading
import time

from check import ORIGIN, probe, target_syn_count, verify_response
from lifecycle_check import CONFIG, anf, guard, observe, revoked, start_flow, status
from managed_check import identity
from protocol_check import ROOT, fresh, now, policy, reconcile, request, require, rows, sample


ROUNDS = 3


def baseline():
    require(ROOT.parent == Path("/opt") and ROOT.name.startswith("nglab-")
            and ROOT.stat().st_uid == os.geteuid() == 0 and not ROOT.stat().st_mode & 0o022,
            "requires a dedicated root-owned /opt/nglab-* directory")
    for name in ("lab.state", "guard.pid", "guard.log", "anf", "firecracker",
                 "node.json", "node.json.state", "origin.jsonl", "connections.jsonl"):
        info = (ROOT / name).lstat()
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022
                and info.st_uid == 0, "unexpected lab file owner or permissions")
    require((ROOT / "lab.state").read_text().strip() == "vsock"
            and not (ROOT / "disposable-managed").exists(), "manual vsock lab required")
    current = policy()
    bindings = []
    for slot, domain in (("a", "alpha.test"), ("b", "beta.test")):
        require(os.readlink(ROOT / (slot + ".sock")) == f"fc-{slot}/vsock"
                and (ROOT / (slot + ".sock")).is_socket(), "wrong vsock control socket")
        bindings.append({
            "vm": "vm-" + slot, "run": "boot-" + slot,
            "slot": {"netns": "ng-slot-" + slot, "tap": "tap0", "guest_ip": "10.250.1.2",
                     "guest_mac": "02:00:00:00:01:02", "listen_port": 15001, "dns": "10.250.1.1"},
            "rules": {"tcp": [{"cidr": ORIGIN, "port": 6379}] if slot == "a" else [],
                      "internal_domains": [domain]},
        })
    require(current == {"generation": current["generation"], "deny": ["10.250.0.0/16"],
                        "internal": [ORIGIN + "/32"], "bindings": bindings,
                        "ca": {"cert": str(ROOT / "host.crt"), "key": str(ROOT / "host.key")}},
            "requires unmodified restored manual vsock baseline")
    return current


def owners(initial):
    return [identity(binding, slot) for binding, slot in zip(initial["bindings"], ("a", "b"))]


def counts(receipt):
    return {r["vm"]: r["connections"] for r in receipt["runs"]}


def elapsed_us(start):
    return (time.monotonic_ns() - start) // 1000


def replace_json(path, content, validate=False):
    with tempfile.TemporaryDirectory(dir=ROOT) as stage:
        candidate = Path(stage) / path.name
        with candidate.open("x") as output:
            json.dump(content, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        if validate:
            anf("check", "-config", str(candidate))
        os.replace(candidate, path)


class Publisher:
    def __init__(self, initial, pid, pidfd, report):
        self.current, self.pid, self.pidfd, self.report = initial, pid, pidfd, report

    def check_owner(self):
        guard(self.pid)
        require(owners(self.current) == self.report["owners"], "Firecracker ownership changed")
        require(policy() == self.current, "another publisher changed node.json")

    def publish(self, phase, content):
        # The lock is held across all rounds. Refuse to overwrite any snapshot
        # not published by this experiment, including during error recovery.
        self.check_owner()
        nxt = dict(content, generation=self.current["generation"] + 1)
        event = {"phase": phase, "generation": nxt["generation"], "start": now()}
        self.report["switches"].append(event)
        replace_json(CONFIG, nxt, validate=True)
        self.current = nxt
        guard(self.pid)
        require(policy() == nxt, "snapshot changed before signal")
        cursor = len(rows("guard.log"))
        event["signal"] = now()
        start = time.monotonic_ns()
        signal.pidfd_send_signal(self.pidfd, signal.SIGHUP)
        event["ack"] = observe(cursor, lambda r: r.get("msg") == "snapshot active"
                               and r.get("generation") == nxt["generation"])
        event["ack_observed_us"] = elapsed_us(start)
        require(event["ack"]["bindings"] == 2, "unexpected activation count")
        event["status"] = status(nxt)
        if phase == "revoke":
            done = observe(cursor, lambda r: r.get("msg") == "revocation complete"
                           and r.get("generation") == nxt["generation"])
            event["revocation"] = done
            require(done["revoked"] == 2 and done["retained"] == 2 and done["elapsed_us"] >= 0,
                    "wrong revoked or retained count")
        return event, start


def overflow(report):
    # No B request is in flight while the shared target SYN counter is sampled.
    # The 6379 grant is active, so an ordinary policy denial cannot pass.
    req = request("a", "tcp")
    del req["session"]
    before, cursor = target_syn_count(), len(rows("guard.log"))
    data = {"vm": "a", "mode": "tcp", "events": [{"id": req["id"], "expect": "deny"}]}
    report["fresh"].append(data)
    res = probe(ROOT, "vsock", "a", req)
    data["events"][0]["response"] = res
    data["warning"] = observe(cursor, lambda r: r.get("msg") == "admission denied"
                              and r.get("event") == "tcp_limit" and r.get("vm") == "vm-a"
                              and r.get("run") == "boot-a")
    data["syn"] = target_syn_count() - before
    require(verify_response(req, res, False) and data["syn"] == 0,
            "fifth connection was not independently refused at admission")
    reconcile([data])
    return req["id"]


def exercise(pub, report, initial, index):
    full = dict(initial, limits={"run": {"tcp": 4}})
    narrowed = deepcopy(full)
    narrowed["bindings"][0]["rules"]["internal_domains"] = []
    group = {"round": index}
    report["rounds"].append(group)
    pub.publish("limit", full)
    with ExitStack() as stack:
        lost = [start_flow(stack, report, "a", "http") for _ in range(2)]
        kept = [start_flow(stack, report, "a", "tcp") for _ in range(2)]
        neighbor = start_flow(stack, report, "b", "http")
        flows = lost + kept + [neighbor]
        group["connections"] = [f.data["admitted"]["connection_id"] for f in flows]
        require(len(set(group["connections"])) == 5, "expected five distinct guest sockets")
        # A new generation with unchanged grants makes the status sample
        # synchronous, without waiting for a periodic background checkpoint.
        loaded, _ = pub.publish("saturated", full)
        require(counts(loaded["status"]) == {"vm-a": 4, "vm-b": 1},
                "run was not at its configured TCP limit")
        group["overflow_id"] = overflow(report)
        neighbor.exchange("at_limit")
        ready, changed, continued, stop = (threading.Event() for _ in range(4))

        def heartbeat():
            while not stop.is_set():
                after = changed.is_set()
                neighbor.exchange("after_ack" if after else "during_change")
                (continued if after else ready).set()
                stop.wait(.03)

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(heartbeat)
            try:
                require(ready.wait(5), "neighbor stalled before revocation")
                change, start = pub.publish("revoke", narrowed)
                changed.set()
                require(counts(change["status"]) == {"vm-a": 2, "vm-b": 1},
                        "unexpected active connections after revocation")
                before, after = [{r["vm"]: r["installed"] for r in ev["status"]["runs"]}
                                 for ev in (loaded, change)]
                require(before["vm-b"] == after["vm-b"] and after["vm-a"] == change["generation"],
                        "wrong worker changed")
                for flow in lost:
                    revoked(flow)
                group["both_closes_observed_us"] = elapsed_us(start)
                group["drain_us"] = [flow.data["closed"]["drain_us"] for flow in lost]
                require(all(d >= 0 for d in group["drain_us"]), "missing stream drain time")
                for flow in kept:
                    flow.exchange("after_revoke")
                    local = flow.data["events"][0]["response"]["Local"]
                    flow.data["after"] = sample("a", "tcp", local, True)
                require(continued.wait(5), "neighbor stalled after revocation")
            finally:
                stop.set()
                worker.result()
        neighbor.exchange("still_open")
        fresh(report, "revoked", "a", "http", "deny")
        reconcile([f.data for f in flows])
        ids = [f.data["origin_conn"] for f in kept]
        require(len(set(ids)) == 2 and all(ids), "retained relays lost distinct origin sockets")
        require(not any(r["conn"] in ids and r["event"] == "closed"
                        for r in rows("connections.jsonl")), "origin closed a retained relay")
        group["retained_origin_ids"] = ids
        group["generation"] = change["generation"]
        group["elapsed_us"] = change["revocation"]["elapsed_us"]
        group["ack_observed_us"] = change["ack_observed_us"]
    # Do not carry a terminating socket into the next admission sample.
    for flow in kept + [neighbor]:
        first = flow.data["admitted"]
        flow.data["cleanup"] = observe(0, lambda r: r.get("msg") == "flow closed"
                                        and r.get("audit_session") == first["audit_session"]
                                        and r.get("connection_id") == first["connection_id"])
        require(flow.data["cleanup"]["event"] == "closed", "retained flow did not close normally")
    print("round", index, "revocation_us", group["elapsed_us"],
          "drain_us", group["drain_us"], "signal_to_ack_us", group["ack_observed_us"], flush=True)


def main():
    os.umask(0o077)
    initial = baseline()
    pid = int((ROOT / "guard.pid").read_text())
    guard(pid)
    with ExitStack() as stack:
        lock = os.open(ROOT / "node.json.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        stack.callback(os.close, lock)
        require(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_uid == 0,
                "unexpected snapshot lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        report = {"start": now(), "initial": status(initial), "owners": owners(initial),
                  "switches": [], "flows": [], "fresh": [], "rounds": [],
                  "passed": False, "restored": False}
        pub = Publisher(initial, pid, fd, report)
        pub.check_owner()
        cursor = len(rows("guard.log"))
        try:
            try:
                for index in range(1, ROUNDS + 1):
                    if index > 1:
                        # Admission warnings are rate limited per worker.
                        time.sleep(1.05)
                    exercise(pub, report, initial, index)
            finally:
                if pub.current != initial:
                    final, _ = pub.publish("restore", initial)
                    pub.check_owner()
                    report["final_generation"] = final["generation"]
                    report["restored"] = policy() == dict(initial, generation=final["generation"])
            require(report["restored"] and report["final_generation"] == initial["generation"] + 3 * ROUNDS + 1,
                    "unexpected final snapshot or generation count")
            reconcile(report["flows"] + report["fresh"])
            require(not any(r.get("event") == "audit_lost" for r in rows("guard.log")[cursor:]),
                    "audit records lost during experiment")
            report["passed"] = True
        except Exception as error:
            report["error"] = str(error)
            raise
        finally:
            attempts = [e for f in report["flows"] if f["vm"] == "b" for e in f["events"]]
            confirmed = sum(e.get("response", {}).get("OK") is True and len(e.get("receipts", [])) == 1
                            for e in attempts)
            report["neighbor"] = {"attempts": len(attempts), "confirmed": confirmed,
                                  "success_rate": confirmed / len(attempts) if attempts else None}
            report["passed"] &= bool(attempts) and confirmed == len(attempts)
            report["end"] = now()
            replace_json(ROOT / "results-pressure.json", report)
        require(report["passed"], "incomplete neighbor receipts")
        print("PASS", ROUNDS, "rounds, neighbor", confirmed, "/", len(attempts),
              "restored generation", report["final_generation"])


if __name__ == "__main__":
    main()
