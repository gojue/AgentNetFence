#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Verify the two isolated lab slots and correlate unique IDs with origin receipts."""

import argparse
import json
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


ORIGIN = "10.77.0.2"
PAIRED = "10.77.0.6"
PORTS = {"tcp": 6379, "http": 80, "https": 443, "dns": 53}
PROBE_TIMEOUT = 15


def target_syn_count(target=ORIGIN):
    counter = {ORIGIN: "upstream_syn", PAIRED: "paired_syn"}[target]
    result = subprocess.run(
        ["ip", "netns", "exec", "ng-target", "nft", "-j", "list", "counter",
         "inet", "nglab_observe", counter],
        check=True, capture_output=True, timeout=5,
    )
    counters = [item["counter"] for item in json.loads(result.stdout).get("nftables", [])
                if item.get("counter", {}).get("name") == counter]
    if len(counters) != 1 or type(counters[0].get("packets")) is not int:
        raise ValueError("missing target SYN counter")
    return counters[0]["packets"]


def probe(root, mode, vm, request):
    payload = (json.dumps(request) + "\n").encode()
    if mode == "vsock":
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(PROBE_TIMEOUT)
            sock.connect(str(root / (vm + ".sock")))
            with sock.makefile("rb") as stream:
                sock.sendall(b"CONNECT 9000\n")
                reply = stream.readline(256)
                if not reply.endswith(b"\n") or reply.split()[:1] != [b"OK"]:
                    raise ValueError("missing vsock CONNECT acknowledgment")
                sock.sendall(payload)
                line = stream.readline(1 << 20)
                if not line.endswith(b"\n"):
                    raise ValueError("missing or incomplete vsock probe result")
    else:
        result = subprocess.run(
            ["ip", "netns", "exec", "ng-guest-" + vm, str(root / "agent"), "probe"],
            cwd=root, input=payload, capture_output=True, timeout=PROBE_TIMEOUT, check=True,
        )
        line = result.stdout
    response = json.loads(line)
    if not isinstance(response, dict) or type(response.get("ok")) is not bool:
        raise ValueError("probe result must include a boolean ok")
    if type(response.get("status", 0)) is not int or not isinstance(response.get("error", ""), str):
        raise ValueError("malformed probe status or error")
    return response


def verify_response(request, response, allow):
    error = response.get("error", "").lower()
    # Timeouts, failed control channels and missing probes never prove denial.
    if any(s in error for s in ("timeout", "timed out", "deadline exceeded")):
        return False
    if response["ok"] != allow:
        return False
    if not allow:
        if request["kind"] == "dns":
            return error == "dns rcoderefused"
        if request["kind"] == "http" and response.get("status") == 403:
            return True
        # A local validation error, untrusted test CA or a missing listener
        # cannot certify that a packet was stopped by the network policy.
        return any(reason in error for reason in (
            "eof", "connection reset by peer", "broken pipe",
            "remote error: tls: internal error", "remote error: tls: handshake failure",
            "remote error: tls: unrecognized name",
        ))
    if request["kind"] in ("http", "https"):
        return 200 <= response.get("status", 0) < 300
    if request["kind"] == "dns":
        return response["body"] == ORIGIN
    return True


def reconcile(root, cases):
    # Re-read the entire run once, including delayed receipts for denied probes.
    # Previous runs are ignored by ID. Malformed evidence fails the run.
    by_id = {case["request"]["id"]: case for case in cases}
    with (root / "origin.jsonl").open(encoding="utf-8") as log:
        for line in log:
            row = json.loads(line)
            case = by_id.get(row["id"])
            if case is not None:
                case["receipts"].append(row)
    for case in cases:
        case["passed"] = (case["response_ok"] and case.get("audit_ok", False)
                          and case.get("syn_ok", False)
                          and len(case["receipts"]) == case["expected_receipts"])
        if case["receipts"]:
            receipt = case["receipts"][0]
            req = case["request"]
            case["passed"] &= receipt.get("port") == req["port"]
            if req["kind"] in ("http", "https"):
                case["passed"] &= (receipt.get("method") == req["method"] and
                                   receipt.get("path") == req["path"] and
                                   receipt.get("host", "").split(":")[0] == req["host"])


def run(root, mode):
    report = {
        "mode": mode, "started": datetime.now(timezone.utc).isoformat(),
        "cases": [], "switches": [], "errors": [],
    }

    def check(phase, vm, kind, host, allow, port=None, method="", path=""):
        if kind in ("http", "https"):
            method, path = method or "GET", path or "/read"
        request = {
            "id": uuid.uuid4().hex, "kind": kind, "host": host,
            "port": port or PORTS[kind], "method": method, "path": path,
        }
        case = {
            "phase": phase, "vm": "vm-" + vm, "request": request, "allow": allow,
            "expected_receipts": int(allow and kind != "dns"), "receipts": [],
            "response_ok": False, "passed": False,
        }
        report["cases"].append(case)
        if mode == "plan":
            return
        try:
            log = root / "guard.log"
            start = log.stat().st_size
            before = target_syn_count()
            response = probe(root, mode, vm, request)
            case["response"] = response
            case["response_ok"] = verify_response(request, response, allow)
            # Sequential requests, no upstream connection pooling. DNS is local.
            case["target_syn"] = target_syn_count() - before
            case["syn_ok"] = case["target_syn"] == case["expected_receipts"]
            if kind == "dns":
                # A wire-level RCODE is mandatory even for refused queries.
                case["audit_ok"] = case["response_ok"]
            else:
                raw = kind == "tcp" or (phase == "grantip" and vm == "b" and kind == "https")
                expected = {"relay" if raw else "domain_forward"} if allow else {"denied", "tls_denied", "domain_denied"}
                # One outstanding probe per slot. Only use events emitted after
                # this case started and for this exact binding and target port.
                case["audit_ok"] = False
                for _ in range(10):
                    with log.open("rb") as stream:
                        stream.seek(start)
                        entries = [json.loads(line) for line in stream if line.startswith(b"{") and line.endswith(b"\n")]
                    matched = [row for row in entries if row.get("vm") == case["vm"]
                               and row.get("run") == "boot-" + vm and row.get("port") == request["port"]]
                    if matched:
                        case["decisions"] = matched
                        case["audit_ok"] = len(matched) == 1 and matched[0].get("event") in expected
                        break
                    time.sleep(.02)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            case["probe_error"] = str(exc)
        if not case["response_ok"]:
            print("Unexpected probe result:", phase, vm, kind, host, request["id"], flush=True)

    def switch(action):
        if mode == "plan":
            return
        event = {"action": action, "ok": False}
        report["switches"].append(event)
        try:
            subprocess.run(
                ["bash", str(root / "switch.sh"), action], cwd=root,
                capture_output=True, timeout=30, check=True,
            )
            event["ok"] = True
        except (OSError, subprocess.SubprocessError) as exc:
            event["error"] = str(exc)
            raise

    def baseline():
        for vm, own, other in (("a", "alpha.test", "beta.test"), ("b", "beta.test", "alpha.test")):
            check("baseline", vm, "tcp", ORIGIN, vm == "a")
            check("baseline", vm, "tcp", ORIGIN, False, port=6380)
            for kind in ("http", "https"):
                for method, path in (("GET", "/read"), ("POST", "/new?x=1"), ("DELETE", "/items/7")):
                    check("baseline", vm, kind, own, True, method=method, path=path)
                check("baseline", vm, kind, other, False)
                check("baseline", vm, kind, "forbidden.test", False)
            check("baseline", vm, "https", ORIGIN, False)
            for host in (own, other, "forbidden.test", "sub." + own):
                check("baseline", vm, "dns", host, host == own)

    def transitions():
        if mode != "plan" and not (root / "switch.sh").is_file():
            raise FileNotFoundError("switch.sh missing, only baseline was attempted")
        try:
            switch("revoke")
            for kind in ("http", "https", "dns"):
                check("revoke", "a", kind, "alpha.test", False)
                check("revoke", "b", kind, "beta.test", True)
            check("revoke", "a", "tcp", ORIGIN, True)
            switch("restore")
            check("restore", "a", "https", "alpha.test", True)
            check("restore", "b", "https", "alpha.test", False)
            switch("grantip")
            # The new TCP grant covers every SNI at this address on 443.
            # It must not also open HTTP, DNS or change the sibling's policy.
            check("grantip", "b", "https", ORIGIN, True)
            check("grantip", "b", "https", "alpha.test", True)
            check("grantip", "b", "https", "beta.test", True)
            check("grantip", "b", "http", "alpha.test", False)
            check("grantip", "b", "dns", "alpha.test", False)
            check("grantip", "a", "https", "beta.test", False)
        finally:
            switch("restore")
        check("final", "b", "https", ORIGIN, False)
        check("final", "b", "https", "alpha.test", False)
        check("final", "b", "https", "beta.test", True)
        check("final", "a", "https", "alpha.test", True)

    try:
        if mode != "plan":
            report["target_syn_start"] = target_syn_count()
        baseline()
        transitions()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        report["errors"].append(str(exc))
    if mode == "plan":
        if report["errors"]:
            raise ValueError(report["errors"])
        (root / "plan.json").write_text(json.dumps(report["cases"], indent=2) + "\n")
        print(f"Generated {len(report['cases'])} cases, no probes executed")
        return 0
    time.sleep(0.25)
    try:
        report["target_syn_end"] = target_syn_count()
        if report["target_syn_end"] - report["target_syn_start"] != sum(
                case["expected_receipts"] for case in report["cases"]):
            report["errors"].append("unexpected SYN count across test windows")
        reconcile(root, report["cases"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report["errors"].append("target observer or receipt error: " + str(exc))
    report["finished"] = datetime.now(timezone.utc).isoformat()
    report["total"] = len(report["cases"])
    report["passed"] = sum(case["passed"] for case in report["cases"])
    report["ok"] = not report["errors"] and report["total"] == report["passed"]
    output = root / ("results-" + mode + ".json")
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{mode}: {report['passed']}/{report['total']} passed, report {output}")
    for error in report["errors"]:
        print(error, file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--mode", choices=("vsock", "netns", "plan"), required=True)
    args = parser.parse_args()
    if not args.directory.is_absolute() or not args.directory.is_dir():
        parser.error("directory must be an existing absolute lab directory")
    sys.exit(run(args.directory, args.mode))
