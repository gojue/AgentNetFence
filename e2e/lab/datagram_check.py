# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Sequential UDP/QUIC/HTTP/3 controls for the isolated two-guest lab."""

import json
import subprocess
import time
import uuid
from pathlib import Path

from check import probe, target_syn_count


def _nft(namespace, *args):
    result = subprocess.run(
        ["ip", "netns", "exec", namespace, "nft", "-j", "list", *args],
        check=True, capture_output=True, timeout=5,
    )
    return json.loads(result.stdout)["nftables"]


def _packets(counter):
    packets = counter.get("packets") if isinstance(counter, dict) else None
    if type(packets) is not int or packets < 0:
        raise ValueError("missing or invalid nft packet counter")
    return packets


def _named(namespace, family, table, name):
    objects = _nft(namespace, "counter", family, table, name)
    counts = [item["counter"] for item in objects if item.get("counter", {}).get("name") == name]
    if len(counts) != 1:
        raise ValueError(f"expected one {name} counter in {namespace}")
    return _packets(counts[0])


def _tap_drop(namespace):
    objects = _nft(namespace, "chain", "netdev", "sg_tap", "validate_frame")
    rules = [item["rule"] for item in objects if "rule" in item]
    expr = rules[-1].get("expr", []) if rules else []
    # Only the unconditional final drop is relevant. Earlier rules can drop
    # malformed frames, spoofed source addresses and unrelated traffic.
    if len(expr) != 2 or set(expr[0]) != {"counter"} or set(expr[1]) != {"drop"}:
        raise ValueError(f"unexpected final validate_frame rule in {namespace}")
    return _packets(expr[0]["counter"])


def _target_udp():
    return _named("ng-target", "inet", "nglab_observe", "upstream_udp")


def _settled_udp():
    # The edge QUIC process may still have close packets in the veth queues.
    # Account for them in the positive window before starting either guest.
    previous = _target_udp()
    quiet = 0
    for _ in range(10):
        time.sleep(0.1)
        current = _target_udp()
        if current < previous:
            raise ValueError("target UDP counter reset")
        quiet = quiet + 1 if current == previous else 0
        if quiet == 2:
            return current
        previous = current
    raise ValueError("target UDP counter did not settle")


def _edge(root, request):
    result = subprocess.run(
        ["ip", "netns", "exec", "ng-edge", "env", f"ANF_CA={root / 'ca.pem'}",
         str(root / "datagrams"), "probe", request["kind"], request["host"], request["id"]],
        cwd=root, capture_output=True, timeout=5, check=True,
    )
    return json.loads(result.stdout)


def _receipts(root, test_id):
    with (root / "datagrams.log").open(encoding="utf-8") as log:
        # The ready line and quic-go buffer warnings are not application events.
        events = (json.loads(line) for line in log if line.lstrip().startswith("{"))
        return [event for event in events if event["id"] == test_id]


def _verified(row):
    kind, test_id = row["kind"], row["id"]
    response = row["response"]
    if (not isinstance(response, dict) or type(response.get("ok")) is not bool
            or type(response.get("status")) is not int or not isinstance(response.get("error"), str)
            or row["target_syn"] != 0):
        return False
    if row["vm"] != "edge":
        error = response["error"].lower()
        return (not response["ok"] and ("timeout" in error or "deadline exceeded" in error)
                and response["status"] == 0 and response.get("body") == "" and response.get("proto") == ""
                and row["tap_udp"] > 0 and row["tap_udp"] == row["tap_drop"]
                and row["target_udp"] == 0 and not row["receipts"])

    proto = {"udp": "UDP", "quic": "h3", "h3": "HTTP/3.0"}[kind]
    # A QUIC-only client completes the TLS handshake without sending a request.
    expected = [] if kind == "quic" else [{
        "id": test_id, "port": row["request"]["port"], "proto": proto,
        "host": "10.77.0.2" if kind == "udp" else row["request"]["host"],
    }]
    return (response["ok"] and not response["error"] and response.get("proto") == proto
            and response["status"] == (200 if kind == "h3" else 0)
            and response.get("body") == ("" if kind == "quic" else test_id)
            and row["target_udp"] > 0 and row["receipts"] == expected)


def check_datagrams(root: Path, phase: str, rows: list):
    """Append nine observations. The caller switches policies and owns the report."""
    if phase not in ("restore", "dual"):
        raise ValueError("unexpected datagram phase")
    edge_host = "alpha.test" if phase == "restore" else "beta.test"
    for kind in ("udp", "quic", "h3"):
        for vm, host in (("edge", edge_host), ("a", "alpha.test"), ("b", "beta.test")):
            test_id = uuid.uuid4().hex
            request = {"kind": kind, "host": host, "id": test_id, "port": 8443 if kind == "udp" else 443}
            row = {
                "phase": phase, "vm": vm, "kind": kind, "id": test_id,
                "request": request, "response": None, "receipts": [],
                "target_udp": None, "target_syn": None, "tap_udp": None, "tap_drop": None,
                "passed": False,
            }
            rows.append(row)
            syn_before, udp_before = target_syn_count(), _target_udp()
            if vm == "edge":
                row["response"] = _edge(root, request)
                row["target_udp"] = _settled_udp() - udp_before
            else:
                watch = ("ng-slot-" + vm, "netdev", "nglab_watch", "udp_probe")
                tap_before, drop_before = _named(*watch), _tap_drop(watch[0])
                row["response"] = probe(root, "vsock", vm, request)
                row["tap_udp"] = _named(*watch) - tap_before
                row["tap_drop"] = _tap_drop(watch[0]) - drop_before
                row["target_udp"] = _target_udp() - udp_before
            row["target_syn"] = target_syn_count() - syn_before
            row["receipts"] = _receipts(root, test_id)
            row["passed"] = _verified(row)
            if not row["passed"]:
                raise ValueError(f"datagram evidence mismatch: {phase} {vm} {kind} {test_id}")
