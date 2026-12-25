#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check two isolated IPs on TCP 6379 after ubuntu.sh paired, with both VMMs running."""
from contextlib import ExitStack

from check import ORIGIN, PAIRED, target_syn_count
from lifecycle_check import (execute, keep_flow, port_probe, port_receipts,
                             revoked, start_flow)
from protocol_check import DOMAIN, reconcile, require


BOTH = (ORIGIN, PAIRED)
STEPS = (
    ("C022-add-second", BOTH),
    ("remove-first", (PAIRED,)),
    ("add-first", BOTH),
    ("E041-first-prefix", (ORIGIN,)),
    ("E040-clear-tcp", ()),
    ("E040-first", (ORIGIN,)),
    ("E040-second", (PAIRED,)),
    ("E040-both", BOTH),
    ("restore-first", (ORIGIN,)),
)


def endpoint(decision, ip, allow):
    address = f"{ip}:6379"
    require(decision["original"] == address and decision.get("target") == (address if allow else None)
            and decision.get("peer") == (address if allow else None), str(decision))


def probes(report, phase, installed, allowed):
    for ip, other in (BOTH, BOTH[::-1]):
        before = target_syn_count(other)
        port_probe(report, phase, installed, 6379, ip in allowed, ip)
        case = report["ports"][-1]
        case["other_syn"] = target_syn_count(other) - before
        require(case["other_syn"] == 0, str(case))
        endpoint(case["decision"], ip, ip in allowed)


def exercise(changes, report):
    report["ports"] = []
    with ExitStack() as stack:
        neighbor = start_flow(stack, report, "b", "http")
        live = {}
        installed = next(r["installed"] for r in report["initial"]["runs"] if r["vm"] == "vm-a")
        for phase, allowed in (("baseline", (ORIGIN,)), *STEPS):
            if phase != "baseline":
                addresses = (ORIGIN + "/31",) if phase == "E041-first-prefix" else allowed
                rules = {"tcp": [{"cidr": ip, "port": 6379} for ip in addresses],
                         "internal_domains": [DOMAIN["a"]]}
                installed = changes.delta("replace", rules, phase)["generation"]
                keep_flow(neighbor, phase)

            # Check all previous connections before creating any new ones.
            # Only newly allowed destinations may produce a new upstream SYN.
            before = {ip: target_syn_count(ip) for ip in BOTH}
            for ip in list(live):
                if ip in allowed:
                    keep_flow(live[ip], phase)
                else:
                    revoked(live.pop(ip))
            for ip in BOTH:
                opening = ip in allowed and ip not in live
                if opening:
                    flow = start_flow(stack, report, "a", "tcp", ip)
                    flow.data.update(target=ip, phase=phase)
                    endpoint(flow.data["admitted"], ip, True)
                    require(flow.data["admitted"]["installed"] == installed, "wrong admission version")
                    live[ip] = flow
                require(target_syn_count(ip) - before[ip] == int(opening),
                        f"unexpected connection change at {phase} for {ip}")
            probes(report, phase, installed, allowed)

    reconcile(report["flows"])
    port_receipts(report)
    connections = set()
    for flow in report["flows"]:
        if flow["mode"] == "tcp":
            # Reauthorization must not revive an old target connection.
            require(flow["origin_conn"] not in connections, "old target socket reused")
            connections.add(flow["origin_conn"])
            for event in flow["events"]:
                require(all(r["host"] == flow["target"] for r in event["receipts"]), str(event))
    for case in report["ports"]:
        for row in case["receipts"]:
            require(row["host"] == case["request"]["host"] and row["conn"] not in connections,
                    "wrong target or reused probe socket")
            connections.add(row["conn"])


if __name__ == "__main__":
    # Fail before opening the writer or signalling the guard in a one-IP lab.
    target_syn_count(PAIRED)
    execute("results-paired.json", len(STEPS), exercise)
