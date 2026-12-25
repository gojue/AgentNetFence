#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Build fixed, auditable test vectors and the lab's next complete AgentNetFence snapshot."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

DIR = Path(__file__).resolve().parent
POLICY = DIR / "policy"
PEERS = {
    "a": {"internal": "alpha.test", "echo": 6379, "domain": "example.com",
          "web": "172.66.147.243", "tcp": "104.20.23.154"},
    "b": {"internal": "beta.test", "echo": 6380, "domain": "example.org",
          "web": "104.20.26.136", "tcp": "172.66.157.237"},
}
INSIDE = "10.77.0.2"
DNS = "10.250.1.1"


def cases(slot):
    own, peer = PEERS[slot], PEERS["b" if slot == "a" else "a"]
    tests = []

    def add(key, zone, layer, kind, ip, port, verdict, name="", **more):
        tests.append(dict(case=key, zone=zone, layer=layer, kind=kind, ip=ip, port=port,
                          name=name, expect=verdict, **more))

    add("I01", "lan", "L4", "echo", INSIDE, own["echo"], "relay")
    add("I02", "lan", "L4", "echo", INSIDE, peer["echo"], "denied")
    add("I03", "lan", "L4", "udp", INSIDE, 8443, "tap_drop")
    add("I04", "lan", "L4", "http", "10.250.2.2", 80, "denied", own["internal"])
    add("I05", "lan", "L4", "quic", INSIDE, 443, "tap_drop", own["internal"])
    add("I06", "lan", "L7", "h3", INSIDE, 443, "tap_drop", own["internal"])
    add("E01", "wan", "L4", "https", own["tcp"], 443, "relay", own["domain"])
    add("E02", "wan", "L4", "echo", own["tcp"], 6381, "denied")
    add("E03", "wan", "L4", "udp", own["web"], 443, "tap_drop")
    add("E04", "wan", "L4+L7", "https", peer["tcp"], 443, "tls_denied", peer["domain"])
    add("E05", "wan", "L4", "h2", own["tcp"], 443, "relay", own["domain"])
    add("E06", "wan", "L4", "quic", own["web"], 443, "tap_drop", own["domain"])
    add("E07", "wan", "L7", "h3", own["web"], 443, "tap_drop", own["domain"])
    for zone, key in (("lan", "L"), ("wan", "W")):
        lan = zone == "lan"
        field = "internal" if lan else "domain"
        name, other = own[field], peer[field]
        ip = INSIDE if lan else own["web"]
        peer_ip = INSIDE if lan else peer["web"]
        for num, proto in enumerate(("dns-udp", "dns-tcp")):
            add(key+str(10+2*num), zone, "DNS", proto, DNS, 53, "answer", name, answer=ip)
            add(key+str(11+2*num), zone, "DNS", proto, DNS, 53, "refused", other)
        add(key+"14", zone, "DNS", "dns-udp", DNS, 53, "refused", "sub."+name)
        add(key+"20", zone, "L7", "http", ip, 80, "domain_forward", name)
        add(key+"21", zone, "L7", "http", peer_ip, 80, "domain_denied", other)
        add(key+"22", zone, "L7", "https", ip, 443, "domain_forward", name)
        add(key+"23", zone, "L7", "https", peer_ip, 443, "tls_denied", other)
        add(key+"24", zone, "L7", "https", ip, 443, "tls_denied", "sub."+name)
        add(key+"25", zone, "L7", "https", ip, 443, "domain_denied", name,
            authority=own["domain" if lan else "internal"])
        add(key+"26", zone, "L7", "http", ip, 80, "domain_denied", ip)
        add(key+"27", zone, "L7", "https", ip, 443, "tls_denied", ip)
        add(key+"28", zone, "L7", "https", ip, 443, "tls_denied", name, alpn="h2")
    # Alternate application verbs are sent only to the isolated internal fixture.
    add("L29", "lan", "L7", "https", INSIDE, 443, "domain_forward", own["internal"],
        method="POST", path="/policy-test?sample=1")
    add("L30", "lan", "L7", "http", INSIDE, 80, "domain_forward", own["internal"],
        method="DELETE", path="/sample/123")
    return tests


def json_bytes(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def render():
    """Produce the exact host and guest inputs without writing into the checkout."""
    files = {}
    cfg = json.loads((POLICY/"baseline.json").read_text())
    cfg["generation"] += 1
    for binding in cfg["bindings"]:
        slot = binding["vm"].removeprefix("vm-")
        spec = PEERS[slot]
        binding["rules"] = {
            "tcp": [{"cidr": INSIDE, "port": spec["echo"]}, {"cidr": spec["tcp"]+"/32", "port": 443}],
            "domains": [spec["domain"]], "internal_domains": [spec["internal"]]}
        files[f"cases-{slot}.json"] = json_bytes(cases(slot))
    files["policy/node.json"] = json_bytes(cfg)
    hosts = "127.0.0.1 localhost\n10.77.0.2 alpha.test beta.test forbidden.test\n"
    hosts += "".join(f"{p['web']} {p['domain']}\n" for p in PEERS.values())
    files["policy/hosts"] = hosts.encode()
    return files


def checked_files():
    # Keep the reviewed fixture bytes independent of future generator changes.
    files = render()
    actual = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    expected = {}
    for line in (POLICY / "matrix.sha256").read_text().splitlines():
        digest, name = line.split()
        expected[name] = digest
    if actual != expected:
        raise ValueError("matrix differs from the reviewed policy/matrix.sha256")
    return files


def generate(package=None):
    files = checked_files()
    dest = DIR if package is None else package
    if package is not None:
        # Start fresh. Do not copy logs, credentials or previous experiment data.
        dest.mkdir()
        (dest / "policy").mkdir()
        for name in ("deploy.py", "egress.py", "verify.py", "guest.py", "observe.nft", "watch-tap.nft",
                     "policy/baseline.json", "policy/ingress.nft", "policy/matrix.sha256"):
            shutil.copyfile(DIR / name, dest / name)
        shutil.copyfile(DIR / "protocols/THIRD_PARTY_NOTICES.md", dest / "THIRD_PARTY_NOTICES.md")
    for name, data in files.items():
        (dest / name).write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, help="assemble scripts and fixtures in a new directory")
    generate(parser.parse_args().package)
