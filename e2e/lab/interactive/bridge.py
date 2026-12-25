#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run as an unprivileged, non-PTY SSH command on the two-guest lab host."""

import os
import re
import select
import socket
import sys
import time


SOCKETS = {"a": "/opt/nglab-utm-live/ssh-a/vsock",
           "b": "/opt/nglab-utm-live/ssh-b/vsock"}


def connect(peer, path, timeout=8):
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("vsock handshake timed out")
        peer.settimeout(left)

    remaining()
    peer.connect(path)
    remaining()
    peer.sendall(b"CONNECT 2222\n")
    # The SSH banner may already be queued after the terminating newline.
    line = bytearray()
    while len(line) < 14:  # "OK " + up to ten decimal digits + LF
        remaining()
        part = peer.recv(1)
        if not part:
            break
        line.extend(part)
        if part == b"\n":
            break
    match = re.fullmatch(rb"OK ([0-9]{1,10})\n", line)
    if not match or int(match[1]) > 0xffffffff:
        raise OSError("missing or malformed Firecracker vsock acknowledgment")


def relay(peer):
    """Forward at most one pending chunk per direction, including short writes."""
    peer.setblocking(False)
    os.set_blocking(0, False)
    os.set_blocking(1, False)
    fd = peer.fileno()
    destinations = {0: fd, fd: 1}
    pending = {}
    while destinations:
        readable = [src for src in destinations if src not in pending]
        writable = [destinations[src] for src in pending]
        ready, space, _ = select.select(readable, writable, [])
        for src in list(destinations):
            dst = destinations[src]
            try:
                if src in ready:
                    data = os.read(src, 65536)
                    if data:
                        pending[src] = memoryview(data)
                    else:
                        # EOF in one direction must not discard the other.
                        del destinations[src]
                        if dst == fd:
                            peer.shutdown(socket.SHUT_WR)
                        else:
                            os.close(1)
                elif dst in space:
                    written = os.write(dst, pending[src])
                    if written == 0:
                        raise BrokenPipeError("zero-byte write")
                    pending[src] = pending[src][written:]
                    if not pending[src]:
                        del pending[src]
            except BlockingIOError:
                continue


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in SOCKETS:
        sys.exit("usage: bridge.py a|b")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            connect(peer, SOCKETS[sys.argv[1]])
            relay(peer)
    except OSError as exc:
        sys.exit(f"vsock bridge: {exc}")


if __name__ == "__main__":
    main()
