#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Build a small Linux newc initramfs without cpio, root or device nodes."""

import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile


def write_archive(out, init, agent, ca, datagrams=None, *, handoff=False, next_ca=None):
    if next_ca is not None and not handoff:
        raise ValueError("next_ca requires a handoff image")
    if handoff:
        # Only one public certificate per trust anchor. Never copy an entire
        # directory, a key, or unrelated material appended to the PEM.
        for cert in (ca, next_ca) if next_ca is not None else (ca,):
            if not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+"
                                rb"-----END CERTIFICATE-----\s*", cert):
                raise ValueError("expected a single public certificate")
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=cert.decode("ascii"))
    inode = 0

    def align(boundary):
        out.write(b"\0" * (-out.tell() % boundary))

    def entry(name, mode, data=b"", major=0, minor=0):
        nonlocal inode
        inode += 1
        path = name.encode("ascii") + b"\0"
        # newc uses thirteen 8-character hexadecimal fields after the magic.
        fields = (
            inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0, len(data),
            0, 0, major, minor, len(path), 0,
        )
        out.write(b"070701" + "".join(f"{n:08x}" for n in fields).encode("ascii"))
        out.write(path)
        align(4)
        out.write(data)
        align(4)

    for directory in ("dev", "proc", "sys", "etc", "etc/ng-lab"):
        entry(directory, stat.S_IFDIR | 0o755)
    for name, major, minor, mode in (
        ("console", 5, 1, 0o600),
        ("null", 1, 3, 0o666),
        ("zero", 1, 5, 0o666),
        ("random", 1, 8, 0o666),
        ("urandom", 1, 9, 0o666),
        ("tty", 5, 0, 0o666),
    ):
        entry("dev/" + name, stat.S_IFCHR | mode, major=major, minor=minor)
    entry("init", stat.S_IFREG | 0o755, init)
    entry("agent", stat.S_IFREG | 0o755, agent)
    if datagrams:
        entry("datagrams", stat.S_IFREG | 0o755, datagrams)
    entry("etc/ng-lab/ca.pem", stat.S_IFREG | 0o644, ca)
    if handoff:
        entry("etc/ng-lab/handoff", stat.S_IFREG | 0o444, b"1\n")
        if next_ca is not None:
            entry("etc/ng-lab/next.pem", stat.S_IFREG | 0o444, next_ca)
    entry("TRAILER!!!", 0)
    align(512)


def build(root):
    # The lab directory also contains private signing keys. Never recurse.
    init, agent, ca = ((root / name).read_bytes() for name in ("guestinit", "agent", "ca.pem"))
    if not init or not agent or not ca:
        raise ValueError("empty guestinit, agent or ca.pem")
    if b"PRIVATE KEY" in ca or b"-----BEGIN CERTIFICATE-----" not in ca:
        raise ValueError("ca.pem must contain public certificates only")
    destination = root / "initrd.cpio"
    with tempfile.NamedTemporaryFile(dir=root, prefix=".initrd-", delete=False) as out:
        tmp = Path(out.name)
        try:
            helper = root / "datagrams"
            write_archive(out, init, agent, ca, helper.read_bytes() if helper.is_file() else None)
            out.flush()
            os.replace(tmp, destination)
        finally:
            if tmp.exists():
                tmp.unlink()
    print(f"{destination} ({destination.stat().st_size} bytes)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 mkinitrd.py <lab-directory>")
    try:
        build(Path(sys.argv[1]))
    except (OSError, ValueError) as error:
        sys.exit(f"mkinitrd: {error}")
