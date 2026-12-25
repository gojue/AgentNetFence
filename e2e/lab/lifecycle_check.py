#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise changes in one installed vsock lab. Never launch guests or reconfigure networking."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import uuid

from check import ORIGIN, probe, target_syn_count, verify_response
from datagram_check import _nft, _packets
from protocol_check import (DOMAIN, PORT, ROOT, Session, fresh, now, policy, reconcile,
                            request, require, rows, sample)


CONFIG = ROOT / "node.json"


def anf(*args, check=True):
    return subprocess.run([str(ROOT / "anf"), *args], cwd=ROOT, check=check,
                          capture_output=True, text=True, timeout=10)


def guard(pid):
    unit = subprocess.run(["systemctl", "show", "--property=MainPID", "--value",
                           "nglab-guard.service"], check=True, capture_output=True,
                          text=True, timeout=4)
    proc = Path("/proc") / str(pid)
    require(pid > 1 and int(unit.stdout) == pid == int((ROOT / "guard.pid").read_text())
            and os.readlink(proc / "exe") == str(ROOT / "anf")
            and (proc / "ns/net").samefile("/run/netns/ng-edge")
            and (proc / "cmdline").read_bytes().split(b"\0")[1:] ==
            [b"serve", b"-config", os.fsencode(CONFIG), b""], "wrong lab guard")


def status(snapshot):
    result = json.loads(anf("status", "-state", "node.json.state").stdout)
    require(result["kind"] == "anf-node-v1" and result["phase"] == "active"
            and result["generation"] == snapshot["generation"] and result["audit_lost"] == 0
            and len(result["runs"]) == 2 and not result.get("quarantined"), str(result))
    runs = {r["vm"]: r for r in result["runs"]}
    for binding in snapshot["bindings"]:
        row = runs[binding["vm"]]
        require(row["run"] == binding["run"] and row["slot"] == binding["slot"]["netns"]
                and row["state"] == binding.get("state", "active"), str(row))
        if row["state"] == "active":
            require(0 < row["installed"] <= result["generation"], str(row))
        else:
            require(row["state"] == "paused" and row["connections"] == 0
                    and not row.get("installed"), str(row))
    return result


def observe(start, match):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        matches = [r for r in rows("guard.log")[start:] if match(r)]
        if matches:
            require(len(matches) == 1, "ambiguous guard receipt")
            return matches[0]
        time.sleep(.03)
    raise ValueError("missing guard receipt")


class Changes:
    def __init__(self, pid, pidfd, report):
        self.pid, self.pidfd, self.report = pid, pidfd, report

    def activate(self, action, old, new, **extra):
        generation = old["generation"] + 1
        require(new["generation"] == generation and policy() == new, "snapshot changed")
        record = {"action": action, "published": now(), "generation": generation,
                  "before_hup": status(old) if action != "restore" else None, **extra}
        self.report["switches"].append(record)
        anf("check", "-config", "node.json")
        start = len(rows("guard.log"))
        guard(self.pid)
        # The original pidfd pins this process even if its PID is recycled.
        signal.pidfd_send_signal(self.pidfd, signal.SIGHUP)
        record["ack"] = observe(start, lambda r: r.get("msg") == "snapshot active"
                                and r.get("generation") == generation)
        record["status"] = status(new)
        active = sum(r["state"] == "active" for r in record["status"]["runs"])
        require(record["ack"]["bindings"] == active, "active worker count mismatch")
        print(action, generation, "active", active, flush=True)
        return record

    def delta(self, action, rules=None, phase=None):
        old = policy()
        expected = deepcopy(old)
        expected["generation"] += 1
        target = expected["bindings"][0 if action == "replace" else 1]
        delta = {"base_generation": old["generation"], "generation": expected["generation"],
                 "node": old.get("node", ""), "vm": target["vm"], "run": target["run"], "op": action}
        if rules is not None:
            delta["rules"] = rules
        if action == "pause":
            target.update(state="paused", rules={})
        elif action == "resume":
            target.update(state="active", rules=rules)
        elif action == "replace":
            target.update(rules=rules)
        else:
            raise ValueError("unsupported lab operation")
        with tempfile.NamedTemporaryFile("w", dir=ROOT) as change:
            json.dump(delta, change)
            change.flush()
            args = ("update", "-config", "node.json", "-delta", change.name)
            receipt = json.loads(anf(*args).stdout)
            require(receipt == {"generation": expected["generation"], "published": True,
                                "applied": False}, str(receipt))
            event = self.activate(phase or action, old, expected, publication=receipt)
            if action == "replace":
                event["delta"] = delta
                runs = {r["vm"]: r for r in event["status"]["runs"]}
                previous = next(r for r in event["before_hup"]["runs"] if r["vm"] == "vm-b")
                require(runs["vm-a"]["installed"] == expected["generation"]
                        and runs["vm-b"]["installed"] == previous["installed"]
                        and runs["vm-b"]["connections"] >= 1, "wrong worker after replace")
                return event
            # Repeat the identical CAS after activation. No signal is sent.
            before = CONFIG.read_bytes()
            replay = anf(*args, check=False)
            require(replay.returncode == 1 and "stale base" in replay.stderr
                    and not replay.stdout and CONFIG.read_bytes() == before,
                    "replayed update was not rejected atomically")
            event["replay"] = {"rejected": True, "unchanged": True, "status": status(expected)}
            a = next(r for r in event["status"]["runs"] if r["vm"] == "vm-a")
            previous = next(r for r in event["before_hup"]["runs"] if r["vm"] == "vm-a")
            require(a["connections"] >= 1 and a["installed"] == previous["installed"],
                    "neighbor lost its worker or live session")

    def full(self, action, content):
        # Host exclusions require a whole snapshot. Use the same writer lock
        # and atomic replacement as anf update, never an in-place rewrite.
        with (ROOT / "node.json.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            old = policy()
            new = dict(content, generation=old["generation"] + 1)
            with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
                candidate = Path(tmp) / "node.json"
                candidate.write_text(json.dumps(new, indent=2) + "\n")
                anf("check", "-config", str(candidate))
                os.replace(candidate, CONFIG)
        self.activate(action, old, new, deny=new["deny"])


def start_flow(stack, report, vm, mode, target=ORIGIN):
    start = len(rows("guard.log"))
    before = target_syn_count(target)
    flow = Session(stack, vm, mode, report["flows"], target)
    flow.exchange("first")
    flow.data["initial_syn"] = target_syn_count(target) - before
    require(flow.data["initial_syn"] == 1, "missing initial SYN")

    def admitted(row):
        return (row.get("vm") == "vm-" + vm and row.get("run") == "boot-" + vm
                and row.get("port") == PORT[mode] and row.get("dial") == "verified"
                and row.get("event") == ("relay" if mode == "tcp" else "domain_forward"))

    first = observe(start, admitted)
    flow.data["admitted"] = first
    start, before = len(rows("guard.log")), target_syn_count(target)
    flow.exchange("reuse")
    flow.data["reuse_syn"] = target_syn_count(target) - before
    # Inspected HTTP creates a fresh upstream, raw TCP must retain its target socket.
    require(flow.data["reuse_syn"] == int(mode != "tcp"), "unexpected SYN on reuse")
    if mode != "tcp":
        second = observe(start, admitted)
        require(first["connection_id"] == second["connection_id"]
                and first["request_id"] != second["request_id"], "guest redialled")
        flow.data["reused"] = second
    flow.data["before"] = sample(vm, mode, flow.data["events"][0]["response"]["Local"], True, target)
    return flow


def revoked(flow):
    data = flow.data
    admitted = data["admitted"]
    data["closed"] = observe(0, lambda r: r.get("audit_session") == admitted["audit_session"]
                             and r.get("connection_id") == admitted["connection_id"]
                             and r.get("event") == "revoked" and r.get("vm") == admitted["vm"]
                             and r.get("run") == admitted["run"])
    data["after"] = sample(flow.vm, flow.mode, data["events"][0]["response"]["Local"], False, flow.target)
    flow.exchange("revoked", "closed")
    reconcile([data])
    if flow.mode == "tcp":
        for _ in range(50):
            closed = [r for r in rows("connections.jsonl") if r["conn"] == data["origin_conn"]
                      and r["event"] == "closed"]
            if closed:
                break
            time.sleep(.02)
        require(len(closed) == 1, "target TCP connection survived revocation")
        data["target_closed"] = closed[0]


def dns(report, vm, name, rcode):
    req = {"kind": "dns", "host": name, "port": 53, "id": uuid.uuid4().hex}
    start, before = len(rows("guard.log")), target_syn_count()
    reply = probe(ROOT, "vsock", vm, req)
    decision = observe(start, lambda r: r.get("vm") == "vm-" + vm and r.get("run") == "boot-" + vm
                       and r.get("msg") == "dns decision" and r.get("rcode") == rcode)
    item = {"vm": vm, "request": req, "response": reply, "decision": decision,
            "syn": target_syn_count() - before}
    report["dns"].append(item)
    valid = (not reply["ok"] and reply.get("error") == "DNS RCodeServerFailure"
             if rcode == 2 else verify_response(req, reply, rcode == 0))
    require(valid and item["syn"] == 0 and decision["dial"] == "none", str(item))


def intercept_drops():
    rules = [x["rule"] for x in _nft("ng-slot-b", "chain", "inet", "sg_slot", "intercept_tcp")
             if "rule" in x]
    expr = rules[-1]["expr"]
    require(len(expr) == 2 and set(expr[0]) == {"counter"} and set(expr[1]) == {"drop"},
            "missing final intercept drop")
    return _packets(expr[0]["counter"])


def paused_probe(report):
    # A paused run has no user-space listener and hence no proxy decision.
    # Demand an independently observed kernel drop, never a timeout alone.
    req = request("b", "http")
    del req["session"]
    req.update(method="GET", path="/session")
    before, dropped = target_syn_count(), intercept_drops()
    reply = probe(ROOT, "vsock", "b", req)
    data = {"phase": "paused", "vm": "b", "mode": "http",
            "events": [{"id": req["id"], "expect": "deny", "response": reply}],
            "syn": target_syn_count() - before, "drops": intercept_drops() - dropped}
    report["fresh"].append(data)
    require(not reply["ok"] and reply.get("error") and data["syn"] == 0
            and data["drops"] > 0, str(data))
    status(policy())


def run(changes, report, initial):
    for vm in ("a", "b"):
        dns(report, vm, DOMAIN[vm], 0)
        dns(report, vm, DOMAIN["b" if vm == "a" else "a"], 5)
    with ExitStack() as stack:
        a = start_flow(stack, report, "a", "tcp")
        b = start_flow(stack, report, "b", "http")
        changes.delta("pause")
        revoked(b)
        a.exchange("after_pause_and_replay")
        paused_probe(report)
        fresh(report, "paused", "a", "tcp")
        changes.delta("resume", initial["bindings"][1]["rules"])
        a.exchange("after_resume_and_replay")
        reconcile([a.data])
        fresh(report, "resumed", "b", "http")
        dns(report, "b", "beta.test", 0)
        b = start_flow(stack, report, "b", "http")
        active = policy()
        changes.full("add_global_deny", dict(active, deny=active["deny"] + [ORIGIN + "/32"]))
        revoked(a)
        revoked(b)
        for vm, mode in (("a", "tcp"), ("a", "http"), ("b", "http")):
            fresh(report, "global_deny", vm, mode, "deny")
        for vm in ("a", "b"):
            dns(report, vm, DOMAIN[vm], 2)
        changes.full("remove_global_deny", active)
        for vm, mode in (("a", "tcp"), ("a", "http"), ("b", "http")):
            fresh(report, "allow_again", vm, mode)
    reconcile(report["flows"] + report["fresh"])


def port_probe(report, phase, installed, port, allow, target=ORIGIN):
    req = {"kind": "tcp", "host": target, "port": port, "id": uuid.uuid4().hex}
    case = {"phase": phase, "request": req, "allow": allow}
    report["ports"].append(case)
    start, before = len(rows("guard.log")), target_syn_count(target)
    reply = probe(ROOT, "vsock", "a", req)
    case.update(response=reply, syn=target_syn_count(target) - before)
    decision = observe(start, lambda r: r.get("vm") == "vm-a" and r.get("run") == "boot-a"
                       and r.get("port") == port and r.get("event") in ("relay", "denied"))
    case["decision"] = decision
    require(decision["installed"] == installed
            and decision["event"] == ("relay" if allow else "denied")
            and decision["dial"] == ("verified" if allow else "none")
            and verify_response(req, reply, allow) and case["syn"] == int(allow)
            and (not allow or reply["body"] == req["id"]), str(case))


def port_receipts(report):
    # Include late receipts for earlier denied probes in the final check.
    receipts = {}
    for row in rows("origin.jsonl"):
        receipts.setdefault(row["id"], []).append(row)
    for case in report["ports"]:
        req = case["request"]
        matches = receipts.get(req["id"], [])
        case["receipts"] = matches
        require(len(matches) == int(case["allow"])
                and all(r["port"] == req["port"] and r["proto"] == "TCP" and r["conn"]
                        for r in matches), str(case))


def keep_flow(flow, phase):
    start, before = len(rows("guard.log")), target_syn_count(flow.target)
    flow.exchange(phase)
    event = flow.data["events"][-1]
    event["syn"] = target_syn_count(flow.target) - before
    require(event["syn"] == int(flow.mode == "http"), str(event))
    if flow.mode == "http":
        first = flow.data["admitted"]
        decision = observe(start, lambda r: r.get("event") == "domain_forward"
                           and r.get("vm") == first["vm"] and r.get("run") == first["run"]
                           and r.get("port") == first["port"])
        event["decision"] = decision
        require(all(decision[k] == first[k] for k in
                    ("audit_session", "connection_id", "installed"))
                and decision["request_id"] != first["request_id"]
                and decision["dial"] == "verified", str(decision))


# All destinations stay inside ng-target. In the CIDR step the same IP is
# inside the prefix for 6379 and outside the adjacent one for 6380.
INCREMENTAL = (
    # phase, allowed echo ports, alpha.test
    ("C022-add-6380", (6379, 6380), True),
    ("C022-remove-6380", (6379,), True),
    ("E040-deny-all", (), False),
    ("E040-first", (6379,), False),
    ("E040-second", (6380,), False),
    ("E040-both", (6379, 6380), False),
    ("E041-cidr", (6379,), False),
    ("E041-domain", (), True),
    ("E041-domain-ip", (6380,), True),
    ("E041-domain-cidr", (6379, 6380), True),
    ("E042-remove-6380", (6379,), True),
    ("E042-remove-domain", (6379,), False),
    ("E042-clear", (), False),
    ("E042-domain", (), True),
    ("E042-ports", (6379, 6380), False),
    ("E042-restore", (6379,), True),
)


def incremental(changes, report):
    report["ports"] = []
    with ExitStack() as stack:
        a = start_flow(stack, report, "a", "tcp")
        b = start_flow(stack, report, "b", "http")
        port_probe(report, "baseline", a.data["admitted"]["installed"], 6380, False)
        for phase, ports, domain in INCREMENTAL:
            cidr = ORIGIN + "/31" if phase.endswith("-cidr") else ORIGIN
            rules = {"tcp": [{"cidr": cidr, "port": port} for port in ports],
                     "internal_domains": [DOMAIN["a"]] if domain else []}
            if phase == "E041-cidr":
                rules["tcp"].append({"cidr": "10.77.0.0/31", "port": 6380})
            event = changes.delta("replace", rules, phase)
            if phase.startswith("C022-"):
                keep_flow(a, phase)
            elif phase == "E040-deny-all":
                revoked(a)
            keep_flow(b, phase)
            for port in (6379, 6380):
                port_probe(report, phase, event["generation"], port, port in ports)
            dns(report, "a", DOMAIN["a"], 0 if domain else 5)
            report["dns"][-1]["phase"] = phase
            fresh(report, phase, "a", "http", "ok" if domain else "deny")
    port_receipts(report)


def execute(output, steps, replacements=None):
    require(ROOT.parent == Path("/opt") and ROOT.name.startswith("nglab-")
            and ROOT.stat().st_uid == os.geteuid() == 0 and not ROOT.stat().st_mode & 0o022
            and (ROOT / "lab.state").read_text().strip() == "vsock", "requires an installed vsock lab")
    os.umask(0o077)
    initial = policy()
    expected = [{"tcp": [{"cidr": ORIGIN, "port": 6379}], "internal_domains": ["alpha.test"]},
                {"tcp": [], "internal_domains": ["beta.test"]}]
    require([b["rules"] for b in initial["bindings"]] == expected
            and [(b["vm"], b["run"], b["slot"]["netns"], b.get("state", "active"))
                 for b in initial["bindings"]] == [("vm-a", "boot-a", "ng-slot-a", "active"),
                                                   ("vm-b", "boot-b", "ng-slot-b", "active")]
            and initial["deny"] == ["10.250.0.0/16"] and initial["internal"] == [ORIGIN + "/32"]
            and not initial.get("resolvers"), "requires the restored baseline")
    report = {"start": now(), "initial": status(initial), "flows": [], "fresh": [],
              "switches": [], "dns": [], "passed": False, "restored": False}
    pid = int((ROOT / "guard.pid").read_text())
    guard(pid)
    with ExitStack() as stack:
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        changes = Changes(pid, fd, report)
        try:
            try:
                if replacements:
                    replacements(changes, report)
                else:
                    run(changes, report, initial)
            finally:
                final = policy()["generation"]
                # The final replace already restores the initial binding. On
                # partial failure also restore a published but unacknowledged change.
                if not replacements or final != initial["generation"] + steps or (
                        policy() != dict(initial, generation=final)
                        or not report["switches"] or "status" not in report["switches"][-1]):
                    final += 1
                    changes.full("restore", initial)
                if replacements:
                    report["final_status"] = status(policy())
                report["restored"] = policy() == dict(initial, generation=final)
                report["final_generation"] = policy()["generation"]
                require(report["restored"], "unexpected final snapshot")
            require(final == initial["generation"] + steps and len(report["switches"]) == steps,
                    "incomplete transition sequence")
            reconcile(report["flows"] + report["fresh"])
            report["passed"] = True
        except Exception as error:
            report["error"] = str(error)
            raise
        finally:
            report["end"] = now()
            (ROOT / output).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--incremental", action="store_true",
                     help="run the independent 16-step replacement sequence only")
    if cli.parse_args().incremental:
        execute("results-incremental.json", len(INCREMENTAL), incremental)
    else:
        execute("results-lifecycle.json", 5)
