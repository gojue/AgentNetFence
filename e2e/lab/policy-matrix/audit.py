#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline, policy-specific reconciliation. Supply the directory containing evidence/."""
import argparse
from collections import Counter
import csv
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from plan import checked_files
from verify import check, require

YES = {"answer","relay","domain_forward"}
LAB_BRAND = "AgentNetFence"
LAB_CA_SUFFIXES = (" lab only host", " lab service root", " lab only root")


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def policy_check(q, rules, cfg):
    # Recompute the expected verdict from this fixture's policy independently
    # of both the guest result and the recorded AgentNetFence decision.
    ip = ipaddress.ip_address(q["ip"])
    if q["layer"] == "DNS":
        domains = rules["internal_domains"] + rules["domains"]
        return "answer" if q["name"] in domains else "refused"
    if q["kind"] in {"udp","quic","h3"}:
        return "tap_drop"
    if any(ip in ipaddress.ip_network(n) for n in cfg["deny"]):
        return "denied"
    if any(ip in ipaddress.ip_network(t["cidr"]) and q["port"] == t["port"] for t in rules["tcp"]):
        return "relay"
    if q["port"] not in (80,443):
        return "denied"
    names = rules["internal_domains"] if q["zone"] == "lan" else rules["domains"]
    if q["name"] not in names or q.get("alpn") == "h2":
        return "tls_denied" if q["port"] == 443 else "domain_denied"
    if q.get("authority", q["name"]) != q["name"]:
        return "domain_denied"
    return "domain_forward"


def audit(folder, lab_brand=LAB_BRAND):
    # This command writes the reconciliation CSV. Audit a working copy when
    # the evidence directory belongs to a historical run.
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9.-]{0,63}", lab_brand), "invalid lab brand")
    d = folder/"evidence"
    raw = (d/"node.json").read_bytes()
    cfg = json.loads(raw)
    r = json.loads((d/"report.json").read_bytes())
    require(hashlib.sha256(raw).hexdigest() == r["policy_sha256"], "snapshot hash")
    fixtures = checked_files()
    require(raw == fixtures["policy/node.json"], "different policy")
    require((d/"hosts").read_bytes() == fixtures["policy/hosts"], "hosts")
    require(r["activation"]["generation"] == cfg["generation"] and r["ok"], "activation/report")
    for file in ("guard","origin","egress"):
        require(rows(d/(file+".jsonl")) == [v for c in r["cases"] for v in c[file]], file+" log")
    require(len(set(c["guest"]["id"] for c in r["cases"])) == len(r["cases"]), "duplicate IDs")
    records = []
    # Historical captures predate correlated records. Within a newly
    # generated report, all cases must share the same schema and process.
    require(len({c.get("audit_format", 1) for c in r["cases"]}) == 1, "mixed audit formats")
    if r["cases"] and r["cases"][0].get("audit_format") == 2:
        flows = [c["guard"][0] for c in r["cases"] if c["guard"]]
        require(len({row["audit_session"] for row in flows}) == 1, "audit session changed")
        require(len({row["connection_id"] for row in flows}) == len(flows), "reused connection ID")
        requests = [row["request_id"] for row in flows if "request_id" in row]
        require(len(set(requests)) == len(requests), "reused request ID")
    count = Counter()
    for slot in "ab":
        expected = json.loads(fixtures[f"cases-{slot}.json"])
        selected = [c for c in r["cases"] if c["slot"] == slot]
        require([c["request"] for c in selected] == expected, "omitted or reordered case")
        require(rows(d/f"guest-{slot}.jsonl") == [c["guest"] for c in selected], "guest log")
        binding = next(b for b in cfg["bindings"] if b["vm"] == "vm-"+slot)
        for c in selected:
            q, g, delta = c["request"], c["guest"], c["delta"]
            key, intent = q["case"], q["expect"]
            require(intent == policy_check(q, binding["rules"], cfg), key+" policy")
            require(c["passed"] and not check(c,cfg["generation"]), key+" audit")
            require(delta == {k:c["after"][k]-c["before"][k] for k in c["before"]}, key+" delta")
            if intent == "answer":
                require(g["rcode"]==0 and q["answer"]==g["answer"], key+" answer")
            if intent == "refused":
                require(g["rcode"]==5, key+" refused")
            if intent == "domain_denied":
                require(g["status"]==403, key+" Host")
            if intent == "tls_denied":
                require("ALERT" in g["alert"],key+" TLS alert")
            if intent == "domain_forward" and q["kind"]=="https":
                require(g["issuer"] == lab_brand + " lab only host", key+" TLS issuer")
            if intent == "relay" and q["zone"]=="wan":
                issuer = g["issuer"].strip()
                require(issuer and not issuer.startswith((LAB_BRAND, lab_brand))
                        and not issuer.lower().endswith(LAB_CA_SUFFIXES)
                        and g["status"]==200, key+" relay")
            if q["kind"] == "h2":
                require(g["protocol"]["proto"]=="HTTP/2.0", key+" h2")
            area = "内网" if q["zone"]=="lan" else "外网"
            outcome = "允许" if intent in YES else "拒绝"
            count[(slot,area,outcome)] += 1
            protocol = {"dns-tcp":"DNS/TCP","dns-udp":"DNS/UDP","echo":"TCP",
                        "h3":"HTTP/3","h2":"HTTP/2"}.get(q["kind"], q["kind"].upper())
            result = g["result"]
            if intent == "tap_drop":
                result = "握手前丢弃" if q["kind"]!="udp" else "入口丢弃"
            if q["case"]=="I04":
                protocol = "TCP"
            decision = c["guard"][0]["event"] if c["guard"] else (
                "sg_tap drop" if intent=="tap_drop" else "DNS "+str(g["rcode"]))
            req = ""
            if q["kind"] in ("http","https","h2","h3") and q["case"]!="I04":
                req = q.get("method","GET")+" "+q.get("path","/")
            records.append([slot.upper(),key,area,q["layer"],protocol,q["ip"],q["port"],
                            q["name"] if key!="I04" else "",q.get("authority",""),q.get("alpn",""),req,
                            outcome,decision,result,g.get("issuer",""),delta["edge_syn"],len(c["origin"]),
                            sum(t["event"]=="connected" for t in c["egress"]),delta.get("observed_udp",""),
                            delta.get("tap_drop",""),"通过",g["id"],c["start"],c["end"]])
    require(len(records)==r["total"]==r["passed"],"total")
    print("Matched", len(records), "guest results, live policy and evidence",dict(count))
    with (folder/"逐项通信结果.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["沙箱","用例","目标类别","策略层","协议","目的IPv4","端口","域名或名称参数","另设Host","强制ALPN",
                    "预定请求","预期","宿主依据","实际通讯","TLS签发者","网关出口SYN","内网回执数","公网连接数",
                    "TAP测试UDP包","实际丢弃UDP包","判定","用例请求ID","起始UTC","结束UTC"])
        w.writerows(records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--lab-brand", default=LAB_BRAND,
                        help="exact CA name prefix from the trusted certificate script for an archived run")
    args = parser.parse_args()
    audit(args.folder, args.lab_brand)
