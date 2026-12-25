#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline regression checks for attribution, response origin and legacy evidence."""
from copy import deepcopy
import unittest

from verify import check, trace_ok


class TraceTests(unittest.TestCase):
    def setUp(self):
        query = {"layer": "DNS", "kind": "dns-udp", "expect": "refused", "zone": "lan",
                 "ip": "10.250.1.1", "port": 53}
        base = {"audit_session": "one", "vm": "vm-a", "run": "boot-a", "installed": 3,
                "assigned": True, "connection_id": 7, "original": "10.250.1.1:53",
                "transport": "udp", "basis": "controlled_dns"}
        dns = dict(base, msg="dns decision", event="dns_refused", request_id=9,
                   dial="none", response="gateway", rcode=5)
        closed = dict(base, msg="flow closed", event="closed", lifetime_us=8)
        self.case = {"slot": "a", "request": query, "audit_format": 2,
                     "guest": {"request": query, "vm": "sandbox-a", "client_ok": True, "rcode": 5},
                     "delta": {k: 0 for k in ("edge_syn", "upstream_syn", "edge_udp", "upstream_udp")},
                     "guard": [dns, closed], "origin": [], "egress": []}

    def test_dns_and_legacy(self):
        self.assertEqual(check(self.case, 3), [])
        for field, value in (("vm", "vm-b"), ("connection_id", 8), ("run", "wrong"),
                             ("audit_session", "two"), ("original", "10.0.0.1:53"),
                             ("event", "revoked"), ("installed", 4)):
            broken = deepcopy(self.case)
            broken["guard"][1][field] = value
            self.assertIn("correlated audit", check(broken, 3))
        self.case["guard"].insert(0, {"msg": "decision"})
        self.assertIn("unexpected decision", check(self.case, 3))
        self.case["guard"] = []
        self.assertIn("correlated audit", check(self.case, 3))
        del self.case["audit_format"]
        self.assertEqual(check(self.case, 3), [])

    def test_http_receipt(self):
        q = self.case["request"]
        q.update(layer="L7", kind="https", expect="domain_forward", ip="10.77.0.2", port=443)
        self.case["guest"]["status"] = 200
        addr = "10.77.0.2:443"
        first, closed = self.case["guard"]
        for row in (first, closed):
            row.update(original=addr, basis="exact_https", transport="tcp")
        first.update(msg="decision", event="domain_forward", dial="verified", response="none",
                     peer=addr, target=addr, port=443)
        reply = dict(first, msg="http response", event="upstream_headers", response="upstream", status=200)
        self.case["guard"].insert(1, reply)
        self.assertTrue(trace_ok(self.case, 3))
        for field, value in (("peer", "10.0.0.2:443"), ("request_id", 8), ("response", "gateway"),
                             ("dial", "none"), ("status", 403)):
            broken = deepcopy(self.case)
            broken["guard"][1][field] = value
            self.assertFalse(trace_ok(broken, 3))
        self.case["guard"].insert(1, {"event": "audit_lost"})
        self.assertFalse(trace_ok(self.case, 3))


if __name__ == "__main__":
    unittest.main()
