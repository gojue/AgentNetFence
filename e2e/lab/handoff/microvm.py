# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run one Firecracker in a lab slot and transfer a full snapshot or a cold-boot disk."""

import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mkinitrd import write_archive


def regular(path):
    # Inspect the open descriptor, even for files produced by the unprivileged VMM.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"not a regular file: {path}")
    return os.fdopen(fd, "rb")


def copy_file(src, dst, mode=0o600):
    with regular(src) as source, dst.open("xb") as target:
        shutil.copyfileobj(source, target, length=1024 * 1024)
        os.fchmod(target.fileno(), mode)


def build_image(path, bin_dir, ca, next_ca=None):
    def read(src):
        with regular(src) as file:
            return file.read()

    path.mkdir(mode=0o700, exist_ok=True)
    with (path / "initrd.cpio").open("xb") as out:
        write_archive(out, read(bin_dir / "guestinit"), read(bin_dir / "agent"),
                      read(ca), handoff=True, next_ca=read(next_ca) if next_ca else None)


class MicroVM:
    def __init__(self, work, slot, fc, kernel, cid):
        self.work, self.slot, self.fc, self.kernel, self.cid = work, slot, fc, kernel, cid
        self.api = work / "api.sock"
        self.vsock = work / "vsock"
        self.process = None

    @property
    def pid(self):
        return self.process.pid

    def __enter__(self):
        self.work.mkdir(mode=0o700)
        return self

    def __exit__(self, *exc):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def _request(self, path, data=None, method="PUT"):
        conn = http.client.HTTPConnection("localhost")
        try:
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.settimeout(60)
            conn.sock.connect(str(self.api))
            body = json.dumps(data) if data is not None else None
            conn.request(method, path, body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            result = response.read()
            if response.status != (200 if method == "GET" else 204):
                raise RuntimeError(f"{method} {path}: {response.status} {result!r}")
        finally:
            conn.close()

    def start(self, archive, restore=False):
        # The parent directories are root-only. Stage files before dropping
        # privileges, then use only relative paths inside the private cwd.
        work = self.work
        uid = pwd.getpwnam("nobody").pw_uid
        gid = Path("/dev/kvm").stat().st_gid
        disk = archive / "data.img"
        attach_disk = not restore and os.path.lexists(disk)
        copy_file(self.fc, work / "firecracker", 0o555)
        if restore:
            for name in ("vm.state", "vm.mem"):
                copy_file(archive / name, work / name, 0o444)
        else:
            copy_file(self.kernel, work / "Image", 0o444)
            copy_file(archive / "initrd.cpio", work / "initrd.cpio", 0o444)
            if attach_disk:
                copy_file(disk, work / disk.name)
                os.chown(work / disk.name, uid, gid, follow_symlinks=False)

        with (work / "firecracker.log").open("xb") as log:
            os.chown(work, uid, gid)
            self.process = subprocess.Popen([
                "ip", "netns", "exec", self.slot, "/usr/bin/setpriv", "--reuid=nobody",
                f"--regid={gid}", "--clear-groups", "--no-new-privs",
                "./firecracker", "--api-sock", self.api.name,
            ], cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
               umask=0o077)
        deadline = time.monotonic() + 10
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                self._request("/", method="GET")
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
        else:
            raise RuntimeError(f"Firecracker API unavailable, see {work}/firecracker.log")
        if not Path(f"/proc/{self.pid}/exe").samefile(work / "firecracker"):
            raise RuntimeError("expected the Firecracker process as the direct child")

        if restore:
            # The snapshot references tap0 and a relative vsock path. Both
            # now resolve inside the new slot and work directory.
            self._request("/snapshot/load", {
                "snapshot_path": "vm.state", "resume_vm": True,
                "mem_backend": {"backend_type": "File", "backend_path": "vm.mem"},
            })
            return

        self._request("/machine-config", {"vcpu_count": 1, "mem_size_mib": 256})
        self._request("/boot-source", {
            "kernel_image_path": "Image", "initrd_path": "initrd.cpio",
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init",
        })
        self._request("/entropy", {})
        if attach_disk:
            self._request("/drives/data", {
                "drive_id": "data", "path_on_host": disk.name, "is_root_device": False,
                "is_read_only": False, "cache_type": "Writeback",
            })
        self._request("/network-interfaces/eth0", {
            "iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "02:00:00:00:01:02",
        })
        self._request("/vsock", {"guest_cid": self.cid, "uds_path": self.vsock.name})
        self._request("/actions", {"action_type": "InstanceStart"})

    def save(self, archive):
        self._request("/vm", {"state": "Paused"}, method="PATCH")
        self._request("/snapshot/create", {
            "snapshot_type": "Full", "snapshot_path": "vm.state", "mem_file_path": "vm.mem",
        })
        for name in ("vm.state", "vm.mem"):
            copy_file(self.work / name, archive / name)

    def save_disk(self, archive):
        """After guest sync, freeze writes and publish only the cold-boot disk."""
        self._request("/vm", {"state": "Paused"}, method="PATCH")
        with tempfile.TemporaryDirectory(dir=archive, prefix=".data-") as staging:
            temp = Path(staging) / "data.img"
            with regular(self.work / "data.img") as source, temp.open("xb") as target:
                os.fchmod(target.fileno(), 0o600)
                shutil.copyfileobj(source, target, length=1024 * 1024)
                target.flush()
                os.fsync(target.fileno())
            os.replace(temp, archive / "data.img")
