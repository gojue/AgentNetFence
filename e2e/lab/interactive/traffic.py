#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Generate isolated traffic in the Debian guests of the interactive lab.

The JSON output describes client observations only. Independently check the
host decision log, SYN counters and origin receipts before certifying a denial.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import http.client
import json
import secrets
import socket
import ssl
import struct
import sys
import time
import uuid

TARGET = "10.77.0.2"
DNS = "10.250.1.1"
TIMEOUT = 4
PROFILES = {
    "sandbox-a": ("alpha.test", "beta.test", 6379, 6380),
    "sandbox-b": ("beta.test", "alpha.test", 6380, 6379),
}


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            if data:
                raise ValueError("truncated response")
            raise EOFError("incomplete response")
        data.extend(part)
    return bytes(data)


def dns(name, tcp):
    """Ask the configured lab resolver for a single IPv4 address."""
    tx = secrets.randbits(16)
    encoded = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    question = encoded + b"\x00" + struct.pack("!HH", 1, 1)
    query = struct.pack("!6H", tx, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((DNS, 53))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            length, = struct.unpack("!H", read_exact(sock, 2))
            response = read_exact(sock, length)
        else:
            sock.sendall(query)
            response = sock.recv(4096)
    ident, flags, questions, answers, _, _ = struct.unpack("!6H", response[:12])
    if (tx != ident or not flags & 0x8000 or flags & 0x0200 or questions != 1
            or response[12:12+len(question)] != question):
        raise ValueError("invalid DNS reply")
    code = flags & 15
    if code == 5 and not answers:
        return "REFUSED"
    if code or answers != 1:
        return f"rcode={code},answers={answers}"
    rr = response[12+len(question):]
    # The lab responder emits a full owner or a pointer to this question.
    owner = b"\xc0\x0c" if rr.startswith(b"\xc0\x0c") else encoded + b"\x00"
    if not rr.startswith(owner):
        raise ValueError("unexpected answer name")
    rr = rr[len(owner):]
    kind, cls, _, size = struct.unpack("!HHIH", rr[:10])
    if (kind, cls, size) != (1, 1, 4):
        raise ValueError("unexpected record type")
    return socket.inet_ntoa(rr[10:14])


def echo_on(sock, rid):
    payload = (rid + "\n").encode("ascii")
    try:
        sock.sendall(payload)
        reply = read_exact(sock, len(payload))
    except (ConnectionResetError, BrokenPipeError, EOFError):
        return "closed"
    return "echo" if reply == payload else "wrong_echo"


def echo(port, rid):
    with socket.create_connection((TARGET, port), timeout=TIMEOUT) as sock:
        return echo_on(sock, rid)


def web_on(channel, name, rid, method, keep=False):
    connection = "keep-alive" if keep else "close"
    request = (f"{method} /anf-test HTTP/1.1\r\nHost: {name}\r\nX-Test-ID: {rid}\r\n"
               f"Content-Length: 0\r\nConnection: {connection}\r\n\r\n")
    channel.sendall(request.encode("ascii"))
    with http.client.HTTPResponse(channel) as response:
        response.begin()
        if response.status == 200:
            if response.getheader("X-Test-ID") != rid or response.read(16) != b"ok\n":
                return "invalid_receipt"
            if keep and response.will_close:
                return "keep_alive_unavailable"
        return f"http_{response.status}"


def web(name, port, rid, method):
    # Dial the synthetic address so a DNS refusal cannot hide a missing
    # HTTP Host or TLS SNI check. Never disable certificate verification.
    with socket.create_connection((TARGET, port), timeout=TIMEOUT) as raw:
        if port == 443:
            ctx = ssl.create_default_context(cafile="/etc/ng-lab/ca.pem")
            try:
                channel = ctx.wrap_socket(raw, server_hostname=name)
            except ssl.SSLCertVerificationError:
                raise
            except (ssl.SSLEOFError, ConnectionResetError):
                return "tls_closed"
            except ssl.SSLError as err:
                if err.reason in ("TLSV1_ALERT_INTERNAL_ERROR", "SSLV3_ALERT_HANDSHAKE_FAILURE",
                                  "TLSV1_UNRECOGNIZED_NAME", "TLSV1_ALERT_UNRECOGNIZED_NAME"):
                    return "tls_closed"
                raise
        else:
            channel = raw
        with channel:
            return web_on(channel, name, rid, method)


def cases(profile, suite, grant_beta=False):
    own, other, granted, refused = profile
    shared = grant_beta and other == "beta.test"
    if suite != "https":
        for proto in ("dns_udp", "dns_tcp"):
            yield proto, own, 53, TARGET, True
            yield proto, other, 53, TARGET if shared else "REFUSED", shared
        yield "tcp", TARGET, granted, "echo", True
        yield "tcp", TARGET, refused, "closed", False
        yield "GET", own, 80, "http_200", True
        yield "POST", own, 80, "http_200", True
        yield "POST", other, 80, "http_200" if shared else "http_403", shared
        yield "GET", "forbidden.test", 80, "http_403", False
    if suite != "basic":
        yield "GET", own, 443, "http_200", True
        yield "GET", other, 443, "http_200" if shared else "tls_closed", shared


def session_step(guest, phase, web_sock, tcp_sock, port):
    # Only the original two sockets are used. A must observe an actual
    # close, without sending a request that could trigger a new denial.
    lost = guest == "sandbox-a" and phase == "after"
    http_row = dict(host="beta.test", port=80, local_port=web_sock.getsockname()[1],
                    id=None if lost else uuid.uuid4().hex,
                    expected="closed" if lost else "http_200")
    tcp_row = dict(host=TARGET, port=port, local_port=tcp_sock.getsockname()[1],
                   id=uuid.uuid4().hex, expected="echo")
    if lost:
        try:
            if web_sock.recv(1):
                raise ValueError("unexpected response after revocation")
            http_row["close_reason"] = "EOF"
        except ConnectionResetError:
            http_row["close_reason"] = "reset"
        http_row["actual"] = "closed"
    else:
        http_row["actual"] = web_on(web_sock, "beta.test", http_row["id"], "GET", keep=True)
    tcp_row["actual"] = echo_on(tcp_sock, tcp_row["id"])
    for row in (http_row, tcp_row):
        row["matched"] = row["actual"] == row["expected"]
    return dict(http=http_row, tcp=tcp_row, ok=http_row["matched"] and tcp_row["matched"])


def session(guest):
    """Read one phase per line, reporting the guest side of a live revocation."""
    phase = "open"

    def emit(**fields):
        print(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(),
                              guest=guest, phase=phase, **fields)), flush=True)

    port = PROFILES[guest][2]
    with ExitStack() as stack:
        try:
            web_sock = stack.enter_context(socket.create_connection((TARGET, 80), timeout=TIMEOUT))
            tcp_sock = stack.enter_context(socket.create_connection((TARGET, port), timeout=TIMEOUT))
            while True:
                result = session_step(guest, phase, web_sock, tcp_sock, port)
                emit(**result)
                if not result["ok"]:
                    return 1
                # Do not confuse a 30-second HTTP idle timeout with a
                # revocation. Repeat "before" to refresh the positive control.
                idle_from = time.monotonic()
                command = json.loads(sys.stdin.readline(128))
                allowed = {"open": ("before",), "before": ("before", "after"), "after": ("close",)}
                if (not isinstance(command, dict) or set(command) != {"phase"}
                        or command["phase"] not in allowed[phase]):
                    raise ValueError("invalid phase transition")
                phase = command["phase"]
                if phase == "close":
                    stack.close()
                    emit(ok=True)
                    return 0
                if time.monotonic() - idle_from >= 25:
                    raise TimeoutError("control interval too long")
        except (OSError, EOFError, ValueError, http.client.HTTPException) as exc:
            emit(ok=False, error=type(exc).__name__)
            return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("basic", "https", "all"), default="basic")
    parser.add_argument("--group", choices=("allow", "deny", "all"), default="all")
    parser.add_argument("--grant-beta", action="store_true",
                        help="expect beta.test on A as well as B during the temporary grant")
    parser.add_argument("--session", action="store_true",
                        help="keep beta.test and TCP sockets across the temporary grant withdrawal")
    args = parser.parse_args()
    guest = socket.gethostname()
    if guest not in PROFILES:
        parser.error("requires sandbox-a or sandbox-b of the interactive lab")
    if args.session:
        if args.suite != "basic" or args.group != "all" or args.grant_beta:
            parser.error("run --session separately from one-shot probes")
        return session(guest)
    matched = count = 0
    for op, name, port, expected, allow in cases(PROFILES[guest], args.suite, args.grant_beta):
        if args.group != "all" and allow != (args.group == "allow"):
            continue
        rid = uuid.uuid4().hex
        start = time.monotonic()
        row = dict(time=datetime.now(timezone.utc).isoformat(), guest=guest, id=rid,
                   op=op, host=name, port=port, allow=allow, expected=expected)
        try:
            if port == 53:
                actual = dns(name, op == "dns_tcp")
            elif op == "tcp":
                actual = echo(port, rid)
            else:
                actual = web(name, port, rid, op)
        except (OSError, EOFError, ValueError, struct.error, http.client.HTTPException) as exc:
            actual = type(exc).__name__
            if isinstance(exc, ssl.SSLCertVerificationError):
                row["verify_code"] = exc.verify_code
        row.update(actual=actual, matched=(actual == expected),
                   elapsed_ms=round((time.monotonic() - start) * 1000, 2))
        print(json.dumps(row), flush=True)
        matched += row["matched"]
        count += 1
    print(f"{guest} client observations {matched}/{count}", file=sys.stderr)
    return int(not count or count != matched)


if __name__ == "__main__":
    sys.exit(main())
