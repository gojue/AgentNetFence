#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Pair the two one-shot agents with host-side capture. No policy changes."""
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import socket
import subprocess
import time
import uuid

D = Path(__file__).resolve().parent
LAB = D.parent
FILES = {"guard": LAB/"guard.log", "origin": LAB/"origin.jsonl", "egress": D/"egress.log"}


def now():
    return datetime.now(timezone.utc).isoformat()


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def nft(netns, *args):
    p = subprocess.run(["ip", "netns", "exec", netns, "nft", *args],
                       capture_output=True, check=True, text=True, timeout=5)
    return p.stdout


def objects(ns, *spec):
    return json.loads(nft(ns, "-j", "list", *spec))["nftables"]


def named(ns, family, table):
    return {x["counter"]["name"]: x["counter"]["packets"] for x in objects(ns, "table", family, table)
            if "counter" in x}


def snapshot(slot, datagram):
    counts = named("ng-edge", "inet", "ngmatrix")
    counts.update(named("ng-target", "inet", "nglab_observe"))
    require(set(counts) == {"edge_syn", "edge_udp", "upstream_syn", "upstream_udp"}, "missing egress counter")
    if datagram:
        ns = "ng-slot-"+slot
        counts.update(named(ns, "netdev", "ngmatrix_tap"))
        rules = objects(ns, "chain", "netdev", "sg_tap", "validate_frame")
        expr = [x["rule"] for x in rules if "rule" in x][-1]["expr"]
        require(len(expr) == 2 and set(expr[0]) == {"counter"} and set(expr[1]) == {"drop"}, "unknown TAP rule")
        counts["tap_drop"] = expr[0]["counter"]["packets"]
    return counts


def since(key, pos):
    with FILES[key].open("rb") as f:
        f.seek(pos)
        return [json.loads(line) for line in f if line.startswith(b"{") and line.endswith(b"\n")]


def trace_ok(e, generation):
    """In this one-shot lab every userspace request owns a new connection."""
    q, rows, slot = e["request"], e["guard"], e["slot"]
    wanted = q["expect"]
    if wanted == "tap_drop":
        return not rows
    dns = q["layer"] == "DNS"
    kinds = ["dns decision" if dns else "decision"]
    if wanted == "domain_forward":
        kinds.append("http response")
    kinds.append("flow closed")
    if [r.get("msg") for r in rows] != kinds:
        return False
    endpoint = f"{q['ip']}:{q['port']}"
    first = rows[0]
    if not first.get("audit_session") or not first.get("connection_id"):
        return False
    for r in rows:
        if (r.get("audit_session") != first["audit_session"] or
                r.get("connection_id") != first["connection_id"] or
                r.get("assigned") is not True or r.get("vm") != "vm-"+slot or
                r.get("run") != "boot-"+slot or r.get("installed") != generation or
                r.get("transport") != ("udp" if q["kind"] == "dns-udp" else "tcp") or
                r.get("original") != endpoint or not r.get("basis")):
            return False
    if rows[-1].get("event") != "closed" or rows[-1].get("lifetime_us", -1) < 0:
        return False
    if wanted in ("relay", "domain_forward"):
        if any(r.get("dial") != "verified" or r.get("peer") != endpoint or r.get("target") != endpoint
               for r in rows[:-1]):
            return False
    elif first.get("dial") != "none" or "peer" in first or "target" in first:
        return False
    if dns:
        return (first["basis"] == "controlled_dns" and bool(first.get("request_id")) and
                first.get("event") == "dns_"+wanted and first.get("response") == "gateway" and
                first.get("rcode") == e["guest"].get("rcode") == (0 if wanted == "answer" else 5))
    if wanted == "domain_forward":
        return (bool(first.get("request_id")) and first["request_id"] == rows[1].get("request_id")
                and rows[1].get("event") == "upstream_headers" and rows[1].get("response") == "upstream"
                and rows[1].get("status") == e["guest"].get("status") == 200)
    if wanted == "domain_denied":
        return (bool(first.get("request_id")) and first.get("response") == "gateway" and
                first.get("status") == e["guest"].get("status") == 403)
    return True


def check(e, generation):
    r, q, delta = e["guest"], e["request"], e["delta"]
    wanted, slot = q["expect"], e["slot"]
    ok = wanted in ("domain_forward", "relay")
    inside = q["zone"] == "lan"
    actual = e["guard"]
    issues = []
    # Keep every line for reconciliation. Older archives contain only the
    # single TCP decision. New captures must also prove DNS and flow closure.
    if "audit_format" in e:
        if e["audit_format"] != 2 or not trace_ok(e, generation):
            issues.append("correlated audit")
        actual = [r for r in actual if r.get("msg") == "decision"]
    if r["request"] != q or r["vm"] != "sandbox-"+slot or r["client_ok"] is not True:
        issues.append("guest")
    if q["layer"] == "DNS" or wanted == "tap_drop":
        if actual:
            issues.append("unexpected decision")
    elif len(actual) != 1 or not all(
            d["event"] == wanted and d["port"] == q["port"] and d["vm"] == "vm-"+slot
            and d["run"] == "boot-"+slot and d["installed"] == generation for d in actual):
        issues.append("guard")
    if delta["edge_syn"] != int(ok) or delta["upstream_syn"] != int(ok and inside):
        issues.append("SYN")
    if delta["edge_udp"] or delta["upstream_udp"]:
        issues.append("UDP upstream")
    if wanted == "tap_drop" and not (delta["observed_udp"] == delta["tap_drop"] > 0):
        issues.append("UDP TAP")
    if len(e["origin"]) != int(ok and inside):
        issues.append("receipt count")
    for v in e["origin"]:
        if v["id"] != r["id"] or v["port"] != q["port"]:
            issues.append("receipt identity")
        if q["layer"] == "L7" and (v["host"] != q["name"] or v["method"] != q.get("method","GET")
               or v["path"] != q.get("path","/") or v["proto"] != "HTTP/1.1"):
            issues.append("HTTP receipt")
    if ok and not inside:
        if ([x["event"] for x in e["egress"]] != ["accepted","connected","closed"]
                or len({x["id"] for x in e["egress"]}) != 1
                or not all(x["ip"] == q["ip"] and x["port"] == q["port"] for x in e["egress"])
                or min(e["egress"][-1]["tx"], e["egress"][-1]["rx"]) <= 0):
            issues.append("external TCP receipt")
    elif e["egress"]:
        issues.append("unexpected egress")
    return issues


def observe(slot, stream, case, generation):
    # Shared counters have no per-case label. Keep one probe in flight across
    # both guests for the full interval between these two snapshots.
    datagram = case["kind"] in ("udp","quic","h3")
    before = snapshot(slot, datagram)
    pos = {k: f.stat().st_size for k,f in FILES.items()}
    start = now()
    stream.write((case["case"]+"\n").encode())
    line = stream.readline(16384)
    require(line.endswith(b"\n"), "no guest reply")
    reply = json.loads(line)
    time.sleep(.02)
    after = snapshot(slot, datagram)
    egress = since("egress", pos["egress"])
    for _ in range(60):
        if not egress or egress[-1]["event"] == "closed":
            break
        time.sleep(.05)
        egress = since("egress", pos["egress"])
    guard = since("guard", pos["guard"])
    # The bounded audit queue runs independently of the guest's response.
    # Wait for this one flow to close before advancing to another case.
    for _ in range(100):
        if datagram or any(row.get("msg") == "flow closed" for row in guard):
            break
        time.sleep(.02)
        guard = since("guard", pos["guard"])
    evidence = {"slot":slot,"request":case,"start":start,"end":now(),"guest":reply,"audit_format":2,
                "before":before,"after":after,"delta":{k:after[k]-before[k] for k in before},
                "guard":guard, "origin":since("origin",pos["origin"]),"egress":egress}
    evidence["issues"] = check(evidence, generation)
    evidence["passed"] = not evidence["issues"]
    if not evidence["passed"]:
        print("FAIL",slot,case["case"],reply["result"],evidence["issues"],flush=True)
    return evidence


def session(stack, slot):
    s = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    s.settimeout(30)
    s.connect(str(LAB/f"{slot}.sock"))
    reader = stack.enter_context(s.makefile("rwb", buffering=0))
    s.sendall(b"CONNECT 9011\n")
    require(reader.readline(80).startswith(b"OK "), "vsock not ready")
    plan = (D/f"cases-{slot}.json").read_bytes()
    require(reader.readline(128).strip() == ("sandbox-"+slot+" "+hashlib.sha256(plan).hexdigest()).encode(),
            "guest identity or plan mismatch")
    return reader, json.loads(plan)


def main():
    os.umask(0o077)
    require(os.geteuid() == 0 and str(D)=="/opt/nglab-utm-live/policy-matrix", "installed lab only")
    policy = (LAB/"node.json").read_bytes()
    live = json.loads(policy)
    require(live == dict(json.loads((D/"policy/node.json").read_bytes()),generation=live["generation"]), "policy changed")
    require((LAB/"hosts").read_bytes() == (D/"policy/hosts").read_bytes(), "lab hosts changed")
    active = [r for r in since("guard",0) if r.get("msg") == "snapshot active"][-1]
    require(active["generation"] == live["generation"],"snapshot mismatch")
    report = dict(start=now(), activation=active, policy_sha256=hashlib.sha256(policy).hexdigest(), cases=[], ok=False)
    dest = D/"results"/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:6])
    dest.mkdir(parents=True,mode=0o700)
    print(dest,flush=True)
    offsets = {k: f.stat().st_size for k,f in FILES.items()}
    try:
        with ExitStack() as stack:
            for slot in "ab":
                ns = "ng-slot-"+slot
                nft(ns, "-f", str(D/"watch-tap.nft"))
                stack.callback(nft, ns, "delete", "table", "netdev", "ngmatrix_tap")
            for slot in "ab":
                stream, cases = session(stack, slot)
                for case in cases:
                    e = observe(slot, stream, case, live["generation"])
                    report["cases"].append(e)
                print(slot, len(cases), "completed", flush=True)
                (dest/f"tap-{slot}.nft").write_text(nft("ng-slot-"+slot, "list", "ruleset"))
            (dest/"edge.nft").write_text(nft("ng-edge", "list", "table", "inet", "ngmatrix"))
            (dest/"target.nft").write_text(nft("ng-target", "list", "table", "inet", "nglab_observe"))
            time.sleep(.2)
            logs = {key: since(key, off) for key,off in offsets.items()}
            for key, events in logs.items():
                (dest/(key+".jsonl")).write_text("".join(json.dumps(r)+"\n" for r in events))
                require(events == [x for c in report["cases"] for x in c[key]], "delayed/unattributed "+key)
            require(policy == (LAB/"node.json").read_bytes(), "policy changed during run")
            require(len({c["guest"]["id"] for c in report["cases"]})==len(report["cases"]), "duplicate ID")
        report["ok"] = all(c["passed"] for c in report["cases"])
    except BaseException as exc:
        report["error"] = str(exc)
        raise
    finally:
        report["end"] = now()
        report["total"] = len(report["cases"])
        report["passed"] = sum(c["passed"] for c in report["cases"])
        (dest/"report.json").write_text(json.dumps(report,indent=2)+"\n")
        (dest/"node.json").write_bytes(policy)
        print("Verified",report["passed"],"/",report["total"],"ok",report["ok"],flush=True)
    return report["ok"]


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
