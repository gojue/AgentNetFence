#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run only on the installed, isolated two-Firecracker lab. No endpoint is configurable."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
import uuid

from check import ORIGIN, probe, target_syn_count, verify_response
from datagram_check import check_datagrams


ROOT = Path(__file__).resolve().parent
PORT = {"http": 80, "auto": 443, "h2": 443, "tcp": 6379}
PROTO = {"http": "HTTP/1.1", "auto": "HTTP/1.1", "h2": "HTTP/2.0", "tcp": "TCP"}
ALPN = {"http": "", "auto": "http/1.1", "h2": "h2", "tcp": ""}
DOMAIN = {"a": "alpha.test", "b": "beta.test"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def now():
    return datetime.now(timezone.utc).isoformat()


def rows(name):
    with (ROOT / name).open() as source:
        return [json.loads(line) for line in source if line.startswith("{") and line.endswith("\n")]


def policy():
    return json.loads((ROOT / "node.json").read_text())


def switch(action, report):
    # Distinguish the manager's activation timestamp from the time the lab
    # observed the new generation. Neither proves an old flow has closed.
    old = policy()
    event = {"action": action, "start": now()}
    report["switches"].append(event)
    subprocess.run(["bash", "switch.sh", action], cwd=ROOT, timeout=20, check=True)
    event["ack"] = now()
    new = policy()
    generation = new["generation"]
    events = [r for r in rows("guard.log") if r.get("msg") == "snapshot active"
              and r.get("generation") == generation]
    require(generation == old["generation"] + 1 and len(events) == 1, "missing generation")
    changed = [b["vm"] for a, b in zip(old["bindings"], new["bindings"]) if a != b]
    event.update(generation=generation, active=events[0]["time"], changed=changed,
                 grants={b["vm"]: b["rules"] for b in new["bindings"]})
    if action in ("revoke", "remove443", "remove6379"):
        require(changed == ["vm-a"], "unexpected sibling policy change")
    return event


def request(vm, mode):
    return {"session": mode, "id": uuid.uuid4().hex, "port": PORT[mode],
            "kind": "https" if mode in ("auto", "h2") else mode,
            "host": ORIGIN if mode == "tcp" else DOMAIN[vm]}


class Session:
    """The vsock control stream owns a single non-redialling guest socket."""
    def __init__(self, stack, vm, mode, log, target=ORIGIN):
        self.vm, self.mode, self.target = vm, mode, target
        self.sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        self.sock.settimeout(8)
        self.sock.connect(str(ROOT / (vm + ".sock")))
        self.f = stack.enter_context(self.sock.makefile("rb"))
        self.sock.sendall(b"CONNECT 9000\n")
        require(self.f.readline(256).startswith(b"OK "), "vsock handshake")
        self.data = {"vm": vm, "mode": mode, "events": []}
        log.append(self.data)

    def exchange(self, phase, expect="ok"):
        events = self.data["events"]
        req = request(self.vm, self.mode)
        if self.mode == "tcp":
            req["host"] = self.target
        payload = req if not events else {"ID": req["id"], "WaitClose": expect == "closed"}
        event = {"phase": phase, "expect": expect, "start": now(), "id": req["id"]}
        events.append(event)
        self.sock.sendall((json.dumps(payload) + "\n").encode())
        res = json.loads(self.f.readline(16384))
        event.update(end=now(), response=res)
        require(res["ID"] == event["id"], "mismatched response")
        if expect == "alpn":
            require(not res["OK"] and "no application protocol" in res["Error"], str(res))
            return
        if len(events) > 1:
            require(res["Local"] == events[0]["response"]["Local"], "local port changed")
        if expect == "closed":
            require(not res["OK"] and res["Error"] and
                    (res["PeerClose"] == "EOF" or "connection reset by peer" in res["PeerClose"]), str(res))
            return
        require(res["OK"] and res["Local"] and res["Proto"] == PROTO[self.mode]
                and res["ALPN"] == ALPN[self.mode], str(res))


def fresh(report, phase, vm, mode, expect="ok"):
    """Correlate new dials with target SYNs and AgentNetFence policy decisions."""
    before = target_syn_count()
    start = len(rows("guard.log"))
    with ExitStack() as stack:
        data = {"vm": vm, "mode": mode, "events": []}
        if expect == "deny":
            # The ordinary probe distinguishes HTTP 403 from a transport failure.
            report["fresh"].append(data)
            req = request(vm, mode)
            del req["session"]
            req.update(path="/session", method="GET")
            res = probe(ROOT, "vsock", vm, req)
            data["events"].append({"id": req["id"], "expect": expect, "response": res})
            require(verify_response(req, res, False), str(res))
        else:
            s = Session(stack, vm, mode, report["fresh"])
            data = s.data
            s.exchange(phase, expect)
        data["phase"] = phase
    data["syn"] = target_syn_count() - before
    require(data["syn"] == int(expect == "ok"), str(data))
    expected = {"domain_forward"} if mode in ("http", "auto") else {"relay"}
    if expect != "ok":
        expected = {"tls_denied"} if expect == "alpn" else {"tls_denied", "denied", "domain_denied"}
    for _ in range(20):
        decisions = [r for r in rows("guard.log")[start:] if r.get("vm") == "vm-"+vm
                     and r.get("run") == "boot-"+vm and r.get("port") == PORT[mode]]
        if decisions:
            break
        time.sleep(.01)
    data["decisions"] = decisions
    require(len(decisions) == 1 and decisions[0]["event"] in expected, str(data))


def reconcile(sessions):
    receipts = {}
    for item in rows("origin.jsonl"):
        receipts.setdefault(item["id"], []).append(item)
    for data in sessions:
        mode, vm = data["mode"], data["vm"]
        conns = set()
        for event in data["events"]:
            matches = receipts.get(event["id"], [])
            event["receipts"] = matches
            require(len(matches) == int(event["expect"] == "ok"), str(event))
            for r in matches:
                require(r["proto"] == PROTO[mode] and r["port"] == PORT[mode]
                        and (mode == "tcp" or (r["host"] == DOMAIN[vm] and r["path"] == "/session")), str(r))
                conns.add(r["conn"])
        if mode in ("tcp", "h2") and conns:
            require(len(conns) == 1, "origin connection changed on relay")
            data["origin_conn"] = next(iter(conns))

def socket_state(vm, mode, local, target=ORIGIN):
    result = subprocess.run(["ip", "netns", "exec", "ng-slot-" + vm, "ss", "-Hnta"],
                            check=True, text=True, capture_output=True, timeout=3)
    addrs = {f"{target}{suffix}:{PORT[mode]}" for suffix in ("", "%tap0")}
    matches = [line.split() for line in result.stdout.splitlines()
               if len(line.split()) >= 5 and line.split()[3] in addrs and line.split()[4] == local]
    require(len(matches) <= 1, "ambiguous TCP socket")
    return {"time": now(), "state": matches[0][0] if matches else "absent",
            "peer": local, "target": f"{target}:{PORT[mode]}"}


def sample(vm, mode, local, established, target=ORIGIN):
    allowed = {"ESTAB"} if established else {
        "TIME-WAIT", "absent", "FIN-WAIT-1", "FIN-WAIT-2", "LAST-ACK", "CLOSING"}
    for _ in range(10):
        info = socket_state(vm, mode, local, target)
        if info["state"] in allowed:
            return info
        time.sleep(.01)
    raise ValueError(f"unexpected {vm} socket {info}")


# Domains serve HTTP/1 and auto TLS. In dual mode h2 runs exclusively
# under the raw 443 grant, even if the same site is also domain-authorized.
REVOKED = {"revoke": {"http", "auto"}, "remove443": {"h2"}, "remove6379": {"tcp"}}


def exercise(report, action, a_modes, b_modes):
    group = {"action": action, "flows": []}
    report["groups"].append(group)
    with ExitStack() as stack:
        a = [Session(stack, "a", m, group["flows"]) for m in a_modes]
        b = [Session(stack, "b", m, group["flows"]) for m in b_modes]
        for flow in a + b:
            flow.exchange("first")
            flow.exchange("reuse")
            local = flow.data["events"][0]["response"]["Local"]
            flow.data["socket_before"] = sample(flow.vm, flow.mode, local, True)
        lost = [flow for flow in a if flow.mode in REVOKED[action]]
        kept = [flow for flow in a + b if flow not in lost]
        require({flow.mode for flow in lost} == REVOKED[action], "missing revocation control")
        require(any(flow.vm == "a" for flow in kept), "missing same-run continuity control")
        stop = threading.Event()

        def heartbeat():
            while not stop.is_set():
                for peer in kept:
                    peer.exchange("heartbeat")
                stop.wait(.015)

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(heartbeat)
            try:
                change = switch(action, report)
                group.update(generation=change["generation"], active=change["active"])
                for flow in a + b:
                    local = flow.data["events"][0]["response"]["Local"]
                    flow.data["socket_after"] = sample(flow.vm, flow.mode, local, flow in kept)
                time.sleep(.08)
            finally:
                stop.set()
                worker.result()
        for peer in kept:
            peer.exchange("after")
        # The revoked subset must see a close before attempting a new request.
        for flow in lost:
            flow.exchange("after", "closed")
        for peer in kept:
            peer.exchange("still_open")
        reconcile(group["flows"])
        for flow in a + b:
            if "origin_conn" not in flow.data:
                continue
            conn = flow.data["origin_conn"]
            for _ in range(30):
                closed = [r for r in rows("connections.jsonl") if r["conn"] == conn and r["event"] == "closed"]
                if closed or flow in kept:
                    break
                time.sleep(.01)
            flow.data["origin_closed_before_cleanup"] = closed
            require(len(closed) == int(flow in lost), f"relay close check failed {conn}")
    print(f"{action} A closed {[f.mode for f in lost]}, "
          f"A reused {[f.mode for f in kept if f.vm == 'a']}, B reused {b_modes}", flush=True)


def live(report, mode, action):
    """Revoke while both guests have already received part of the response."""
    group = {"mode": mode, "action": action, "guests": {}}
    report["live"].append(group)
    expected = 2 if mode == "h2" else 1
    with ExitStack() as stack:
        sessions = {}
        for vm in ("b", "a"):
            s = Session(stack, vm, mode, [])
            sessions[vm] = s
            req = dict(request(vm, mode), path="/live")
            s.sock.sendall((json.dumps(req) + "\n").encode())
            observed = json.loads(s.f.readline(16384))
            group["guests"][vm] = observed
            observed["ready_time"] = now()
            require(len(observed["ready"]) == expected and observed["local"], str(observed))
            observed["socket_before"] = sample(vm, mode, observed["local"], True)
            ids = [req["id"] + str(i) for i in range(expected)]
            for st, test_id in zip(observed["ready"], ids):
                require(st["ID"] == test_id and st["Proto"] == PROTO[mode] and st["ALPN"] == ALPN[mode]
                        and st["Ticks"] == 1 and not st["Done"] and not st["Error"], str(st))
            receipts = [r for r in rows("origin.jsonl") if r["id"] in ids]
            observed["receipts"] = receipts
            require(len(receipts) == expected and {r["id"] for r in receipts} == set(ids)
                    and len({r["conn"] for r in receipts}) == 1
                    and all(r["proto"] == PROTO[mode] and r["host"] == DOMAIN[vm]
                            and r["port"] == PORT[mode] and r["path"] == "/live" for r in receipts), str(receipts))
        time.sleep(.18)
        change = switch(action, report)
        group.update(generation=change["generation"], active=change["active"])
        for vm, observed in group["guests"].items():
            observed["socket_after"] = sample(vm, mode, observed["local"], vm == "b")
            conn = observed["receipts"][0]["conn"]
            for _ in range(30):
                closed = [r for r in rows("connections.jsonl") if r["conn"] == conn and r["event"] == "closed"]
                if closed or vm == "b":
                    break
                time.sleep(.01)
            observed["origin_closed_at_check"] = closed
            require(len(closed) == int(vm == "a"), f"live origin close check failed {conn}")
        for vm in ("a", "b"):
            observed = group["guests"][vm]
            observed.update(json.loads(sessions[vm].f.readline(16384)))
            observed["end_time"] = now()
            require(len(observed["end"]) == expected, str(observed))
            # TLS can report end-of-body before another raw TCP read occurs.
            # The host socket and origin shutdown above are independent evidence.
            if vm == "b":
                require(not observed["peer_close"], str(observed))
            for first, last in zip(observed["ready"], observed["end"]):
                require(first["ID"] == last["ID"], str(last))
                if vm == "a":
                    require(1 <= last["Ticks"] < 50 and not last["Done"] and
                            ("EOF" in last["Error"] or "connection reset by peer" in last["Error"]), str(last))
                else:
                    require(last["Ticks"] == 50 and last["Done"] and not last["Error"], str(last))
    print(f"{mode} live responses per guest {expected}, A interrupted, B complete", flush=True)



def run(report):
    for vm in ("a", "b"):
        fresh(report, "baseline", vm, "h2", "alpn")
        fresh(report, "baseline", vm, "auto")
    exercise(report, "revoke", ["http", "auto", "tcp"], ["http", "auto"])
    fresh(report, "revoke", "a", "http", "deny")
    fresh(report, "revoke", "a", "auto", "deny")
    fresh(report, "revoke", "a", "tcp")
    switch("restore", report)
    fresh(report, "restored", "a", "auto")
    switch("dual", report)
    exercise(report, "remove443", ["tcp", "h2"], ["tcp", "h2"])
    fresh(report, "remove443", "a", "h2", "alpn")
    fresh(report, "remove443", "a", "auto")
    fresh(report, "remove443", "a", "tcp")
    switch("dual", report)
    fresh(report, "regranted443", "a", "h2")
    exercise(report, "remove6379", ["tcp", "h2"], ["tcp", "h2"])
    fresh(report, "remove6379", "a", "tcp", "deny")
    fresh(report, "remove6379", "a", "h2")
    switch("restore", report)
    fresh(report, "restored", "a", "tcp")
    live(report, "auto", "revoke")
    switch("dual", report)
    live(report, "h2", "remove443")
    switch("restore", report)
    for phase in ("restore", "dual"):
        if phase == "dual":
            switch("dual", report)
        check_datagrams(ROOT, phase, report["datagrams"])
        print(f"{phase} UDP, QUIC and HTTP/3 checks passed", flush=True)
    # Catch any delayed receipts for traffic expected to be blocked.
    reconcile(report["fresh"])
    for group in report["groups"]:
        reconcile(group["flows"])


def main():
    require(ROOT.parent == Path("/opt") and ROOT.name.startswith("nglab-")
            and ROOT.stat().st_uid == os.geteuid() == 0 and (ROOT / "lab.state").read_text().strip() == "vsock",
            "requires the installed vsock lab as root")
    os.umask(0o077)
    initial = policy()
    expected = [{"tcp": [{"cidr": ORIGIN, "port": 6379}], "internal_domains": ["alpha.test"]},
                {"tcp": [], "internal_domains": ["beta.test"]}]
    require([b["rules"] for b in initial["bindings"]] == expected, "expected a restored lab")
    report = {"start": now(), "initial_generation": initial["generation"], "groups": [],
              "fresh": [], "switches": [], "datagrams": [], "live": [], "passed": False}
    try:
        try:
            run(report)
        finally:
            if policy()["bindings"] != initial["bindings"]:
                switch("restore", report)
            report["restored"] = policy()["bindings"] == initial["bindings"]
            require(report["restored"], "lab restore failed")
            report["final_generation"] = policy()["generation"]
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        report["end"] = now()
        (ROOT / "results-protocols.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
