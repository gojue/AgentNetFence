#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fixed TCP endpoints for the two-guest lab. Start in the host netns as root."""
import contextlib
import ctypes
import datetime
import errno
import json
import os
import pwd
import select
import signal
import socket
import sys
import threading
import time
import uuid


# Never take a destination from the client, a hostname, or a command-line option.
ENDPOINTS = (
    ("172.66.147.243", 80), ("172.66.147.243", 443),     # example.com
    ("104.20.26.136", 80), ("104.20.26.136", 443),       # example.org
    ("104.20.23.154", 443), ("172.66.157.237", 443),     # L4 controls
)
SOURCE = "10.77.0.1"
LIMIT = 12
LIFETIME = 25
CONNECT_TIMEOUT = 6
SLOTS = threading.BoundedSemaphore(LIMIT)
LOG_LOCK = threading.Lock()
STOPPING = False


def log(event, **fields):
    with LOG_LOCK:
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
        print(json.dumps(dict(event=event, time=stamp, **fields), separators=(",", ":")), flush=True)


def failure(exc, **fields):
    # Do not log payloads, headers, exception messages or traces.
    log("error", reason=type(exc).__name__, errno=getattr(exc, "errno", None), **fields)


def drop_privileges(account):
    libc = ctypes.CDLL(None, use_errno=True)
    os.chdir("/")
    os.setgroups([])
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    if (os.getresuid() != (account.pw_uid,) * 3 or os.getresgid() != (account.pw_gid,) * 3
            or os.getgroups() or libc.prctl(39, 0, 0, 0, 0) != 1):  # PR_GET_NO_NEW_PRIVS
        raise RuntimeError("privilege check")
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith(("CapEff:", "CapPrm:", "CapAmb:")) and int(line.split()[1], 16):
                raise RuntimeError("retained capabilities")


def listeners(stack):
    account = pwd.getpwnam("daemon")
    if os.geteuid() != 0 or min(account.pw_uid, account.pw_gid) <= 0:
        raise PermissionError("require root and an unprivileged daemon account")
    sockets = {}
    with contextlib.ExitStack() as namespaces:
        original = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        namespaces.callback(os.close, original)
        target = os.open("/run/netns/ng-target", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        namespaces.callback(os.close, target)
        if os.path.samestat(os.fstat(original), os.fstat(target)):
            raise RuntimeError("already in target netns")
        netns = 0x40000000  # Linux CLONE_NEWNET
        os.setns(target, netns)
        try:
            for endpoint in ENDPOINTS:
                listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"test0\0")
                listener.bind(endpoint)
                listener.setblocking(False)
                sockets[listener] = endpoint
        finally:
            os.setns(original, netns)
        if not os.path.samestat(os.stat("/proc/self/ns/net"), os.fstat(original)):
            raise RuntimeError("failed to restore network namespace")
    drop_privileges(account)
    for listener in sockets:
        listener.listen(LIMIT)
    return sockets


def pipe(client, upstream, deadline, counts):
    # One outstanding chunk per direction. A FIN follows the last delivered byte.
    dest = {client: upstream, upstream: client}
    pending = {}
    while dest:
        left = deadline - time.monotonic()
        if left <= 0 or STOPPING:
            raise TimeoutError()
        reads = [src for src in dest if src not in pending]
        writes = [dest[src] for src in pending]
        readable, writable, _ = select.select(reads, writes, [], min(left, 0.5))
        for src, dst in list(dest.items()):
            try:
                if src in readable:
                    data = src.recv(65536)
                    if data:
                        pending[src] = memoryview(data)
                    else:
                        del dest[src]
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError as exc:
                            if exc.errno != errno.ENOTCONN:
                                raise
                elif dst in writable:
                    n = dst.send(pending[src])
                    if not n:
                        raise BrokenPipeError()
                    counts["tx" if src is client else "rx"] += n
                    pending[src] = pending[src][n:]
                    if not pending[src]:
                        del pending[src]
            except BlockingIOError:
                continue


def handle(client, endpoint, info):
    counts = {"tx": 0, "rx": 0}
    try:
        with client, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
            deadline = time.monotonic() + LIFETIME
            upstream.settimeout(CONNECT_TIMEOUT)
            upstream.connect(endpoint)
            log("connected", **info)
            client.setblocking(False)
            upstream.setblocking(False)
            pipe(client, upstream, deadline, counts)
    except Exception as exc:
        failure(exc, **info)
    finally:
        SLOTS.release()
        log("closed", **info, **counts)


def accept(listener, endpoint):
    try:
        client, peer = listener.accept()
    except BlockingIOError:
        return
    info = dict(ip=endpoint[0], port=endpoint[1], id=uuid.uuid4().hex)
    log("accepted", **info)
    reason = None
    if peer[0] != SOURCE or endpoint not in ENDPOINTS or client.getsockname() != endpoint:
        reason = "forbidden"
    elif not SLOTS.acquire(blocking=False):
        reason = "busy"
    else:
        try:
            threading.Thread(target=handle, args=(client, endpoint, info), daemon=False).start()
            return
        except RuntimeError:
            SLOTS.release()
            reason = "worker"
    client.close()
    log("error", reason=reason, **info)
    log("closed", tx=0, rx=0, **info)


def stop(*_):
    global STOPPING
    STOPPING = True


def main():
    if len(sys.argv) != 1:
        raise ValueError("no arguments accepted")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with contextlib.ExitStack() as stack:
        mapping = listeners(stack)
        log("ready", uid=os.getuid(), gid=os.getgid(), endpoints=ENDPOINTS, limit=LIMIT)
        while not STOPPING:
            ready, _, _ = select.select(list(mapping), [], [], 0.5)
            for listener in ready:
                if not STOPPING:
                    accept(listener, mapping[listener])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        failure(exc)
        sys.exit(1)
