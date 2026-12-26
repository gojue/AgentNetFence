# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Verify release contents, executable formats and SHA-256 before upload."""
import hashlib
from pathlib import Path
import sys
import tarfile


COMMANDS = ("anf", "anf-policy", "anf-ingress", "anf-exit")
EXAMPLES = ("slots", "templates", "hints", "api", "credentials", "sse")
# ELF e_machine values for x86-64 and AArch64.
MACHINES = {"amd64": 62, "arm64": 183}


def verify_archive(path, name, tag, machine):
    files = {f"{name}/{cmd}" for cmd in COMMANDS}
    files.update(f"{name}/examples/{example}.json" for example in EXAMPLES)
    files.update((f"{name}/LICENSE", f"{name}/VERSION"))
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if member.isdir() and member.name in (name, f"{name}/examples"):
                continue
            if not member.isfile() or member.name not in files:
                raise ValueError(f"unexpected or duplicate entry: {member.name}")
            files.remove(member.name)
            with archive.extractfile(member) as stream:
                if member.name == f"{name}/VERSION":
                    if stream.read() != (tag + "\n").encode():
                        raise ValueError(f"wrong version in {path}")
                elif Path(member.name).name in COMMANDS:
                    header = stream.read(20)
                    if (not member.mode & 0o111 or not header.startswith(b"\x7fELF\x02\x01")
                            or int.from_bytes(header[18:20], "little") != machine):
                        raise ValueError(f"wrong architecture or mode: {member.name}")
                elif stream.read() != Path(member.name).relative_to(name).read_bytes():
                    raise ValueError(f"mismatched release file: {member.name}")
    if files:
        raise ValueError(f"missing entries: {sorted(files)}")


def verify(tag, output):
    checksums = []
    for arch, machine in MACHINES.items():
        name = f"agentnetfence-{tag}-linux-{arch}"
        path = output / f"{name}.tar.gz"
        verify_archive(path, name, tag, machine)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        checksums.append(f"{digest}  {path.name}\n")
    if (output / "SHA256SUMS").read_text(encoding="ascii") != "".join(checksums):
        raise ValueError("SHA256SUMS does not match both archives")
    print(f"Verified {tag} for Linux amd64 and arm64")


if __name__ == "__main__":
    verify(sys.argv[1], Path(sys.argv[2]))
