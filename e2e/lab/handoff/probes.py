# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Per-host network and guest probes for the two-host acceptance Worker."""
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import secrets
import socket
import ssl
import subprocess
import time
import uuid


A, B = "node-a", "node-b"
ALPHA, BETA = "alpha.test", "beta.test"
ORIGIN = "10.77.0.2"
INTERNAL = [ORIGIN + "/32"]
DENY = ["10.200.0.0/16", "10.250.0.0/16"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def event(name, **items):
    print(json.dumps(dict(event=name, time=datetime.now(timezone.utc).isoformat(), **items)), flush=True)


def run(*cmd, data=None, check=True):
    result = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=15)
    if check and result.returncode:
        raise RuntimeError(f"{cmd[0]} exited {result.returncode}: {result.stderr[-800:]}")
    return result


def inside(ns, *args):
    return ["ip", "netns", "exec", ns, *args]


@contextmanager
def namespace(tap=False):
    name = "anf-" + secrets.token_hex(5)
    run("ip", "netns", "add", name)
    try:
        run("ip", "-n", name, "link", "set", "lo", "up")
        run(*inside(name, "sysctl", "-qw", "net.ipv4.ip_forward=0"))
        if tap:
            run("ip", "-n", name, "tuntap", "add", "dev", "tap0", "mode", "tap", "user", "nobody")
            # A memory snapshot retains the guest's neighbor cache. Both
            # isolated slots must present the same gateway identity.
            run("ip", "-n", name, "link", "set", "tap0", "address", "02:00:00:00:01:01")
            run("ip", "-n", name, "addr", "add", "10.250.1.1/24", "dev", "tap0")
            run("ip", "-n", name, "link", "set", "tap0", "up")
        yield name
    finally:
        run("ip", "netns", "del", name)


@contextmanager
def service(ns, args, cwd, log, ready):
    with log.open("xb") as output:
        proc = subprocess.Popen(inside(ns, *args), cwd=cwd, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT)
    try:
        wait_log(log, proc, lambda line: ready in line)
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def wait_log(log, proc, accept):
    until = time.monotonic() + 8
    while proc.poll() is None and time.monotonic() < until:
        if any(accept(line) for line in log.read_text().splitlines()):
            return
        time.sleep(.04)
    raise RuntimeError(f"{log.name} readiness failed: {log.read_text()[-1300:]}")


def write(path, data):
    draft = path.with_suffix(".new")
    draft.write_text(json.dumps(data, default=str))
    draft.replace(path)


def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


def image_hashes(archive):
    result = {}
    for path in sorted(archive.iterdir()):
        with path.open("rb") as f:
            result[path.name] = hashlib.file_digest(f, "sha256").hexdigest()
    return result


@contextmanager
def channel(vm):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(7)
        sock.connect(str(vm.vsock))
        with sock.makefile("rb") as reader:
            sock.sendall(b"CONNECT 9000\n")
            require(reader.readline(256).startswith(b"OK "), "vsock unavailable")

            def send(**request):
                sock.sendall((json.dumps(request) + "\n").encode())
                return json.loads(reader.readline(16384))

            yield send


def guest(vm, kind, **args):
    with channel(vm) as send:
        return send(kind=kind, id=uuid.uuid4().hex, **args)


def guest_boot(vm):
    until = time.monotonic() + 15
    while True:
        try:
            info = guest(vm, "handoff-info")
            require(info["ok"], str(info))
            return str(uuid.UUID(info["body"].strip()))
        except (OSError, ValueError, RuntimeError):
            if time.monotonic() >= until:
                raise
            time.sleep(.12)


class Lab:
    def syns(self):
        raw = run(*inside(self.target, "nft", "-j", "list", "counter", "inet", "observe", "syns"))
        counters = [item["counter"]["packets"] for item in json.loads(raw.stdout)["nftables"]
                    if item.get("counter", {}).get("name") == "syns"]
        require(len(counters) == 1, "missing target counter")
        return counters[0]

    def receipts(self, ident):
        rows = [json.loads(line) for line in self.request_log.read_text().splitlines()]
        return [r for r in rows if r["id"] == ident]

    def verify_leaf(self, encoded, node, host):
        # Check the exact leaf the guest saw. A negative result alone could
        # be caused by malformed input, so require both positive controls.
        leaf = ssl.DER_cert_to_PEM_cert(base64.b64decode(encoded, validate=True))
        verify = ["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host]
        current = self.pki / node / "intermediate.pem"
        other = self.pki / (B if node == A else A) / "intermediate.pem"
        run(*verify, "-trusted", self.pki / "proxy-root.crt", "-untrusted", current, data=leaf)
        run(*verify, "-partial_chain", "-trusted", current, data=leaf)
        mismatch = run(*verify, "-partial_chain", "-trusted", other, data=leaf, check=False)
        require(mismatch.returncode == 2, "opposite host accepted the leaf or verifier failed")

    def drops(self, slot):
        result = run(*inside(slot, "nft", "-j", "list", "chain", "inet", "sg_slot", "intercept_tcp"))
        rules = [e["rule"] for e in json.loads(result.stdout)["nftables"] if "rule" in e]
        expr = rules[-1]["expr"]
        require(len(expr) == 2 and "drop" in expr[-1], "missing intercept drop counter")
        return expr[0]["counter"]["packets"]

    def decision(self, offset, allowed):
        expected = {"domain_forward"} if allowed else {"tls_denied", "denied", "domain_denied"}
        for _ in range(40):
            with self.log.open("rb") as log:
                log.seek(offset)
                rows = [json.loads(s) for s in log if s.startswith(b"{") and s.endswith(b"\n")]
            events = [r.get("event") for r in rows if r.get("port") == 443 and
                      all(r.get(k) == self.placement[k] for k in ("vm", "run"))]
            if events:
                require(len(events) == 1 and events[0] in expected, f"unexpected audit events: {events}")
                return events[0]
            time.sleep(.02)
        raise RuntimeError("missing decision for this run")

    def probe(self, vm, host, expect):
        inactive = expect in ("empty", "removed")
        dropped = self.drops(vm.slot) if inactive else None
        offset = self.log.stat().st_size
        before = self.syns()
        ident = uuid.uuid4().hex
        with channel(vm) as send:
            res = send(id=ident, kind="https", host=host, port=443, method="GET", path="/handoff")
        count = self.syns() - before
        hits = self.receipts(ident)
        if inactive:
            require(self.drops(vm.slot) > dropped, "no kernel drop observed in the expected slot")
            verdict = "intercept_drop"
        else:
            verdict = self.decision(offset, expect in (A, B))
        if expect in (A, B):
            require(res["ok"] and res["status"] == 200 and res["body"] == "ok\n"
                    and res.get("issuer_sha256") == self.issuers[expect], str(res))
            self.verify_leaf(res["leaf_der"], expect, host)
            require(count == 1 and len(hits) == 1 and hits[0]["host"].split(":")[0] == host and
                    hits[0]["path"] == "/handoff" and hits[0]["port"] == 443, str(hits))
        else:
            require(not res["ok"] and res["error"] and not hits and count == 0,
                    f"{host} expected {expect}: {res}, SYNs={count}, receipts={hits}")
            if expect == "unknown_ca":
                require("certificate signed by unknown authority" in res["error"], str(res))
            else:
                require("x509:" not in res["error"], "certificate failure masked a policy error")
        event("https", host=host, result=expect, generation=self.generation, id=ident,
              syns=count, verdict=verdict, conn=hits[0]["conn"] if hits else None, issuer=res.get("issuer_sha256"))
