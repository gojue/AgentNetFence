#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Single-use vsock runner or standalone client. No shell and no remote-supplied targets."""
import argparse
import datetime
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent
VM = socket.gethostname()
if VM not in ("sandbox-a", "sandbox-b"):
    raise SystemExit("run inside sandbox-a or sandbox-b")
SLOT = VM[-1]
PLAN = ROOT/f"cases-{SLOT}.json"
CA = "/usr/local/share/ca-certificates/nglab-host.crt"
TIMEOUT = 12


def public_issuer(issuer):
    # Older deployments may have left their lab CAs in the system trust store.
    name = issuer.strip().lower()
    return bool(name) and not name.endswith((" lab only host", " lab service root", " lab only root"))


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def readn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n-len(b))
        if not part:
            raise EOFError("short DNS response")
        b += part
    return b


def dns(c, o):
    qid = secrets.randbits(16)
    q = b"".join(bytes([len(label)])+label.encode() for label in c["name"].split(".")) + b"\0\0\1\0\1"
    packet = struct.pack("!6H", qid, 256, 1, 0, 0, 0) + q
    tcp = c["kind"] == "dns-tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.connect((c["ip"], c["port"]))
        o["source"] = s.getsockname()
        if tcp:
            s.sendall(struct.pack("!H", len(packet))+packet)
            answer = readn(s, struct.unpack("!H", readn(s, 2))[0])
        else:
            s.send(packet)
            answer = s.recv(4096)
    rid, flags, nq, na, _, _ = struct.unpack("!6H", answer[:12])
    need(qid == rid and flags & 0x8000 and nq == 1 and answer[12:12+len(q)] == q, "DNS question mismatch")
    o["rcode"] = flags & 15
    if c["expect"] == "refused":
        need(o["rcode"] == 5 and na == 0, "expected REFUSED")
        return "REFUSED"
    tail = answer[len(q)+12:]
    if tail.startswith(b"\xc0\x0c"):
        tail = tail[2:]
    else:
        need(tail.startswith(q[:-4]), "wrong answer name")
        tail = tail[len(q)-4:]
    typ, cls, _, length = struct.unpack("!HHIH", tail[:10])
    need(o["rcode"] == 0 and na == 1 and typ == cls == 1 and length == 4, "expected A answer")
    o["answer"] = socket.inet_ntoa(tail[10:14])
    need(o["answer"] == c["answer"], "wrong A answer")
    return o["answer"]


def tcp(c, o):
    expected = c["expect"]
    lan = c["zone"] == "lan"
    with socket.create_connection((c["ip"], c["port"]), timeout=TIMEOUT) as raw:
        o["source"] = raw.getsockname()
        if expected == "denied" or c["kind"] == "echo":
            # Deliberately send no internal data to external denial controls.
            message = (o["id"] if lan and c["kind"] == "echo" else "test").encode()+b"\n"
            try:
                raw.sendall(message)
                reply = raw.makefile("rb").readline(256)
            except (ConnectionResetError, BrokenPipeError) as e:
                need(expected == "denied", "reset on allow")
                return type(e).__name__
            if expected == "denied":
                need(reply == b"", "unexpected peer data")
                return "EOF"
            need(reply == message, "missing unique echo")
            return "echo matched"
        stream = raw
        if c["kind"] == "https":
            if expected == "relay":
                context = ssl.create_default_context()
            else:
                context = ssl.create_default_context(cafile=CA)
                context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            context.set_alpn_protocols([c.get("alpn", "http/1.1")])
            try:
                stream = context.wrap_socket(raw, server_hostname=c["name"])
            except ssl.SSLCertVerificationError:
                raise
            except ssl.SSLError as exc:
                o["alert"] = exc.reason
                alerts = {"TLSV1_ALERT_INTERNAL_ERROR", "SSLV3_ALERT_HANDSHAKE_FAILURE", "TLSV1_UNRECOGNIZED_NAME"}
                if "alpn" in c:
                    alerts = {"TLSV1_ALERT_NO_APPLICATION_PROTOCOL", "NO_APPLICATION_PROTOCOL"}
                need(expected == "tls_denied" and exc.reason in alerts, str(exc))
                return exc.reason
            peer = stream.getpeercert()
            issuer = dict(kv for group in peer["issuer"] for kv in group).get("commonName", "")
            o.update(issuer=issuer, alpn=stream.selected_alpn_protocol(), tls=stream.version(),
                     cert=hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest())
            need(expected != "tls_denied", "unexpected TLS success")
            if expected == "relay":
                need(public_issuer(issuer), "wrong public TLS issuer")
            else:
                need(issuer == "AgentNetFence lab only host", "wrong TLS issuer")
        with stream:
            method = c.get("method", "GET")
            path = c.get("path", "/")
            authority = c.get("authority", c["name"])
            req = [f"{method} {path} HTTP/1.1", f"Host: {authority}", "Connection: close"]
            if lan:
                req.append("X-Test-ID: "+o["id"])
            if method == "POST":
                req.append("Content-Length: 0")
            stream.sendall(("\r\n".join(req)+"\r\n\r\n").encode("ascii"))
            with http.client.HTTPResponse(stream, method=method) as result:
                result.begin()
                o["status"] = result.status
                body = result.read(65536)
                o["bytes"] = len(body)
                if expected == "domain_denied":
                    need(result.status == 403, "expected 403")
                else:
                    need(result.status == 200, f"HTTP {result.status}")
                    if lan:
                        need(result.getheader("X-Test-ID") == o["id"] and body == b"ok\n", "missing local receipt")
                    else:
                        need(b"Example Domain" in body, "public body mismatch")
                        o["body_sha256"] = hashlib.sha256(body).hexdigest()
                return f"HTTP {result.status}"


def probe(c):
    o = {"vm": VM, "id": uuid.uuid4().hex, "start": now(), "request": c, "client_ok": False}
    start = time.monotonic()
    try:
        if c["kind"].startswith("dns-"):
            o["result"] = dns(c, o)
        elif c["kind"] in ("quic", "h3", "h2"):
            proc = subprocess.run([str(ROOT/"protocols-arm64"), c["kind"], c["name"], o["id"]],
                                  check=True, timeout=17, capture_output=True)
            p = json.loads(proc.stdout)
            o["protocol"] = p
            need(p["ip"] == c["ip"], "probe address mismatch")
            if c["kind"] == "h2":
                need(p["ok"] and p["proto"] == "HTTP/2.0" and p["status"] == 200
                     and public_issuer(p["issuer"]), "expected verified HTTP/2 response")
                o.update(result="HTTP/2.0 200", issuer=p["issuer"], status=200)
            else:
                need(not p["ok"] and p["error"] == "context deadline exceeded" and not p["status"],
                     "unexpected QUIC result")
                o["result"] = "no handshake, requires TAP evidence"
        elif c["kind"] == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(.8)
                s.connect((c["ip"], c["port"]))
                o["source"] = s.getsockname()
                s.send(b"01")
                try:
                    s.recv(4096)
                except TimeoutError:
                    o["result"] = "no reply, requires TAP evidence"
                else:
                    raise ValueError("UDP response")
        else:
            o["result"] = tcp(c, o)
        o["client_ok"] = True
    except Exception as e:
        o["result"] = f"{type(e).__name__}: {e}"
    o["ms"] = round((time.monotonic()-start)*1000, 1)
    o["end"] = now()
    return o


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--paired", action="store_true", help="wait for one host verifier on vsock 9011")
    parser.add_argument("--case", help="standalone case ID")
    args = parser.parse_args()
    plan = PLAN.read_bytes()
    items = json.loads(plan)
    if args.case:
        need(not args.paired, "select a case only in standalone mode")
        items = [c for c in items if c["case"] == args.case]
        need(len(items) == 1, "unknown case")
    dest = ROOT/"results"
    dest.mkdir(exist_ok=True)
    path = dest/(datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:6]+".jsonl")
    def run(control=None):
        ok = 0
        with path.open("x") as output:
            for c in items:
                # The host advances a local test plan by ID. The control line
                # never supplies the destination, request payload or command.
                if control:
                    need(control.readline(64) == (c["case"]+"\n").encode(), "case out of sequence")
                row = probe(c)
                line = json.dumps(row, separators=(",", ":"))+"\n"
                output.write(line)
                output.flush()
                if control:
                    conn.sendall(line.encode())
                ok += row["client_ok"]
                print(c["case"], c["expect"], row["result"], "OK" if row["client_ok"] else "FAIL", flush=True)
        print(f"{VM} client checks {ok}/{len(items)}; host evidence required for verdict. {path}", flush=True)
        return ok == len(items)
    if not args.paired:
        return run()
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as listener:
        listener.settimeout(240)
        listener.bind((socket.VMADDR_CID_ANY, 9011))
        listener.listen(1)
        print("waiting on vsock 9011", flush=True)
        conn, addr = listener.accept()
        with conn, conn.makefile("rwb", buffering=0) as io:
            need(addr[0] == 2, "host CID required")
            conn.settimeout(120)
            conn.sendall((VM+" "+hashlib.sha256(plan).hexdigest()+"\n").encode())
            return run(io)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
