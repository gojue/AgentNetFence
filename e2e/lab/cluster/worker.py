#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""One privileged lab worker per Ubuntu host, controlled by a pinned SSH session."""

import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import tempfile
import traceback
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "handoff"))
import probes as lab
from microvm import MicroVM, build_image, regular

require = lab.require
NODE_A, NODE_B = lab.A, lab.B
FILES = {"memory": ("vm.state", "vm.mem"), "disk": ("initrd.cpio", "data.img")}
ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def digest(path):
    with regular(path) as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def private_directory(path):
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o077,
            "expected a private root directory")


async def relay(path):
    """Transport only. The guest cannot reach this network or the node's TLS files."""
    async def pump(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write_eof()

    async def exchange(client, local):
        remote = None
        try:
            upstream, remote = await asyncio.open_unix_connection(path)
            await asyncio.wait_for(asyncio.gather(pump(client, remote), pump(upstream, local)), 12)
        except (TimeoutError, OSError):
            pass
        finally:
            local.close()
            if remote is not None:
                remote.close()

    async with await asyncio.start_server(exchange, "127.0.0.1", 8443) as server:
        print("relay ready", flush=True)
        await server.serve_forever()


@contextmanager
def enter_netns(name):
    # The worker is single threaded. Relay and origin servers are separate processes.
    with open("/proc/self/ns/net", "rb") as original, open(Path("/run/netns") / name, "rb") as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)


class RestorableVM(MicroVM):
    """Do not run restored guest code until the empty ANF guard is verified."""
    def _request(self, path, data=None, method="PUT"):
        if path == "/snapshot/load":
            data = dict(data, resume_vm=False)
        return super()._request(path, data, method)


class Worker(lab.Lab):
    def __init__(self, node, root, relay_socket, stack):
        # Reuse the existing isolated lab's probes. Publication and the policy
        # server run on the scheduler host, never on the FC hosts.
        self.node, self.root = node, root
        self.bin, self.pki = root / "bin", root / "pki"
        self.local, self.origin = self.pki / node, self.pki / "origin"
        self.archive = root / "archive"
        self.request_log = self.origin / "origin.jsonl"
        self.issuers = {n: lab.fingerprint(self.pki / n / "intermediate.pem") for n in (NODE_A, NODE_B)}
        require(self.issuers[NODE_A] != self.issuers[NODE_B], "duplicate intermediate")
        self.host_boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.events = []
        lab.event = self.report
        self.vm = self.sender = self.archive_identity = None
        self.phase = "idle"
        (root / "logs").mkdir(mode=0o700, exist_ok=True)
        self.logs = Path(tempfile.mkdtemp(prefix="session-", dir=root / "logs"))
        self.edge = stack.enter_context(lab.namespace())
        self.target = stack.enter_context(lab.namespace())
        lab.run("ip", "-n", self.edge, "link", "add", "uplink", "type", "veth",
                "peer", "name", "test0", "netns", self.target)
        for ns, ip, dev in ((self.edge, "10.77.0.1", "uplink"), (self.target, lab.ORIGIN, "test0")):
            lab.run("ip", "-n", ns, "addr", "add", ip + "/30", "dev", dev)
            lab.run("ip", "-n", ns, "link", "set", dev, "up")
        lab.run(*lab.inside(self.target, "nft", "-f", "-"), data="""
table inet observe {
    counter syns {}
    chain count {
        type filter hook input priority filter; policy accept;
        iifname "test0" tcp flags & (syn | ack) == syn counter name syns
    }
}
""")
        (self.logs / "hosts").write_text("127.0.0.1 localhost\n10.77.0.2 alpha.test beta.test forbidden.test\n")
        stack.enter_context(lab.service(self.target, [self.bin / "streamorigin"], self.origin,
                                        self.logs / "origin.log", "origin ready"))
        stack.enter_context(lab.service(self.edge, [sys.executable, "-Bu", Path(__file__).resolve(),
                                "--bridge", relay_socket], root, self.logs / "relay.log", "relay ready"))
        stack.callback(self.purge)
        # A v2 node outlives individual VM slots. VMM cleanup must precede
        # daemon shutdown, which in turn must precede management relay teardown.
        self.node_services = stack.enter_context(ExitStack())
        self.resources = stack.enter_context(ExitStack())

    def report(self, name, **fields):
        record = dict(event=name, time=datetime.now(timezone.utc).isoformat(), **fields)
        self.events.append(record)
        with (self.logs / "observations.jsonl").open("a") as out:
            print(json.dumps(record), file=out)

    def info(self):
        return dict(host_boot=self.host_boot, node=self.node, logs=str(self.logs),
                    fingerprint=lab.fingerprint(self.local / f"{self.node}.crt"),
                    issuer=self.issuers[self.node], fc_sha256=digest(self.bin / "firecracker"),
                    kernel_sha256=digest(self.bin / "Image"))

    def own_archive(self):
        require(self.archive_identity is None, "purge previous archive first")
        self.archive.mkdir(mode=0o700)
        private_directory(self.archive)
        self.archive_identity = self.archive.stat()

    def check_archive(self):
        private_directory(self.archive)
        require(self.archive_identity is not None and os.path.samestat(self.archive_identity, self.archive.stat()),
                "archive directory identity changed")

    def purge(self):
        if self.archive_identity is not None:
            self.check_archive()
            files = list(self.archive.iterdir())
            require(all(path.name in ("initrd.cpio", "vm.state", "vm.mem", "data.img")
                        for path in files), "unrecognized archive contents")
            for path in files:
                path.unlink()
            self.archive.rmdir()
            self.archive_identity = None
        require(not os.path.lexists(self.archive), "unowned archive left intact")
        return dict(purged=True)

    def launch(self, vm, run, mode, storage, restore, images):
        require(self.vm is None and ID.fullmatch(vm) and ID.fullmatch(run), "invalid run or busy worker")
        require(storage in FILES and mode in ("root", "intermediate")
                and restore is (self.node == NODE_B), "invalid mode or node")
        self.storage, self.mode = storage, mode
        self.placement = dict(node=self.node, vm=vm, run=run)
        observed = {}
        if restore:
            self.check_archive()
            require({f.name for f in self.archive.iterdir()} == set(FILES[self.storage]),
                    "unexpected incoming snapshot components")
            for path in self.archive.iterdir():
                meta = path.lstat()
                require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == 0,
                        "invalid incoming archive file")
            observed = lab.image_hashes(self.archive)
            require(images == observed, "transferred snapshot digest mismatch")
        else:
            self.own_archive()
            local = mode == "intermediate"
            anchor = self.local / "intermediate.pem" if local else self.pki / "proxy-root.crt"
            build_image(self.archive, self.bin, anchor, self.pki / NODE_B / "intermediate.pem" if local else None)
            if storage == "disk":
                with (self.archive / "data.img").open("xb") as disk:
                    disk.write(b"ANF-HANDOFF-DISK-1\n")
                    disk.truncate(1024 * 1024)
        stack = self.resources
        slot = stack.enter_context(lab.namespace(True))
        scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=self.root, prefix="vm-")))
        self.vmm_stack = stack.enter_context(ExitStack())
        vm_proc = self.vm = self.vmm_stack.enter_context(RestorableVM(
            scratch / "fc", slot, self.bin / "firecracker", self.bin / "Image", secrets.randbelow(1 << 20) + 100))
        memory_restore = restore and storage == "memory"
        vm_proc.start(self.archive, restore=memory_restore)
        pid = vm_proc.pid
        ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
        return vm_proc, ticks, observed

    def verify_guest(self, restore, observed, result):
        vm_proc = self.vm
        pid, slot = vm_proc.pid, vm_proc.slot
        if restore and self.storage == "memory":
            vm_proc._request("/vm", {"state": "Resumed"}, method="PATCH")
        self.boot = marker = lab.guest_boot(vm_proc)
        if restore and self.storage == "disk":
            response = lab.guest(vm_proc, "handoff-read")
            require(response["ok"], "disk marker missing")
            marker = str(uuid.UUID(response["body"].strip()))
        self.report("restored" if restore else "created", boot=self.boot, marker=marker,
                    host_boot=self.host_boot, pid=pid, slot=slot, **self.placement)
        return dict(result, boot=self.boot, marker=marker, pid=pid, slot=slot, images=observed)

    def decision(self, offset, allowed):
        verdict = super().decision(offset, allowed)
        with self.log.open("rb") as stream:
            stream.seek(offset)
            for line in stream:
                if not line.startswith(b"{") or not line.endswith(b"\n"):
                    continue
                row = json.loads(line)
                if (row.get("event") == verdict and row.get("port") == 443 and
                        all(row.get(k) == self.placement[k] for k in ("vm", "run"))):
                    self.report("audit", **{k: row[k] for k in ("vm", "run", "installed", "action",
                                "reason_code", "stage", "domain", "policy_id", "port") if k in row})
                    return verdict
        raise RuntimeError("missing run audit")

    def session(self, op):
        ident = uuid.uuid4().hex
        if op == "open":
            require(self.sender is None and self.phase == "active", "cannot open session")
            self.session_stack = self.resources.enter_context(ExitStack())
            self.sender = self.session_stack.enter_context(lab.channel(self.vm))
            res = self.sender(id=ident, session="https", kind="https", host=lab.ALPHA, port=443)
            self.client = res["Local"]
        else:
            require(self.sender is not None, "missing open session")
            res = self.sender(ID=ident, WaitClose=True) if op == "closed" else self.sender(ID=ident)
        require(res["ID"] == ident, "session receipt mismatch")
        hits = self.receipts(ident)
        if op == "closed":
            require(not res["OK"] and res["Error"] and not hits and (
                    res["PeerClose"] == "EOF" or "connection reset by peer" in res["PeerClose"]),
                    "session did not observe peer close")
            self.sender = None
            self.session_stack.close()
            self.report("old_flow_closed", id=ident, close=res["PeerClose"], local=self.client)
            return dict(close=res["PeerClose"])
        require(res["OK"] and res["Local"] == self.client and len(hits) == 1,
                "session lost or missing origin receipt")
        self.report("session_" + op, id=ident, local=self.client, conn=hits[0]["conn"])
        return dict(local=self.client, id=ident)

    def freeze(self, save):
        require(self.vm is not None and self.sender is None, "session probes remain open")
        require(not save or self.node == NODE_A, "only source can save")
        vm = self.vm
        if save:
            if self.storage == "memory":
                vm.save(self.archive)
                (self.archive / "initrd.cpio").unlink()
            else:
                marker = lab.guest(vm, "handoff-save")
                require(marker["ok"] and marker["body"] == self.boot, "disk marker not persisted")
                vm.save_disk(self.archive)
        else:
            vm._request("/vm", {"state": "Paused"}, method="PATCH")

    def finish(self, vm, save):
        self.vm, self.phase = None, "idle"
        images = {}
        if save:
            images = lab.image_hashes(self.archive)
            require(set(images) == set(FILES[self.storage]), "wrong archive components")
        else:
            self.purge()
        self.report("stopped", **self.placement, boot=self.boot, pid=vm.pid,
                    slot=vm.slot, images=images, saved=save)
        return dict(stopped=True, images=images, boot=self.boot)

    def dispatch(self, cmd):
        op = cmd.pop("op")
        if op == "info":
            return self.info()
        if op == "fetch":
            return self.fetch_snapshot(**cmd)
        if op == "prepare":
            # Register ownership before the first incoming byte. If the
            # scheduler disconnects before start(), ExitStack still purges it.
            require(self.node == NODE_B and self.vm is None, "destination not idle")
            self.own_archive()
            return dict(prepared=True)
        if op == "start":
            return self.start(**cmd)
        if op == "probe":
            require(cmd["host"] in (lab.ALPHA, lab.BETA, "forbidden.test", lab.ORIGIN)
                    and cmd["expect"] in ("empty", "removed", self.node, "unknown_ca", "denied", "withdrawn"),
                    "unexpected probe")
            self.probe(self.vm, cmd["host"], cmd["expect"])
            expected = cmd["expect"]
            if expected not in ("empty", "removed"):
                events = [e for e in self.events if e["event"] == "audit"]
                action, reason, stage = "deny", "DOMAIN_NOT_ALLOWED", "tls_sni"
                if expected == self.node:
                    action, reason, stage = "allow", "DOMAIN_ALLOWED", "http_forward"
                elif expected == "unknown_ca":
                    action, reason, stage = "error", "TLS_HANDSHAKE_FAILED", "tls_handshake"
                elif cmd["host"] == lab.ORIGIN:
                    reason = "SNI_INVALID"
                criteria = dict(action=action, reason_code=reason, stage=stage,
                                policy_id="sandbox-web", installed=self.generation)
                if cmd["host"] != lab.ORIGIN:
                    criteria["domain"] = cmd["host"]
                require(len(events) == 1 and all(events[0].get(k) == v for k, v in criteria.items()),
                        "audit action, reason or installed policy did not match the probe")
            return {}
        if op in ("open", "again", "closed"):
            return self.session(op)
        if op in ("save", "destroy"):
            return self.stop_run(op == "save")
        if op == "purge":
            require(self.vm is None, "cannot purge archive during a run")
            return self.purge()
        raise ValueError("unknown operation")


def main(factory=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", choices=(NODE_A, NODE_B), nargs="?")
    parser.add_argument("--relay", type=Path, default=Path.cwd().parent / "relay" / "policy.sock")
    parser.add_argument("--bridge", type=Path)
    args = parser.parse_args()
    if args.bridge:
        return asyncio.run(relay(args.bridge))
    require(factory and args.node and os.geteuid() == 0, "use the lifecycle Worker on a dedicated root lab host")

    # Unwind the ExitStack on a broken SSH transport or an orderly service stop.
    def terminate(signum, frame):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGHUP, terminate)
    signal.signal(signal.SIGTERM, terminate)
    os.umask(0o077)
    root = Path.cwd()
    private_directory(root)
    with (root / "worker.lock").open("a") as lock, ExitStack() as stack:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        worker = factory(args.node, root, args.relay, stack)
        for line in sys.stdin:
            worker.events = []
            try:
                require(len(line) <= 65536, "oversized command")
                cmd = json.loads(line)
                if cmd.get("op") == "quit":
                    stack.close()
                    print(json.dumps({"ok": True, "closed": True, "events": []}), flush=True)
                    return
                result = worker.dispatch(cmd)
                print(json.dumps(dict(ok=True, events=worker.events, **result)), flush=True)
            except Exception as exc:
                with (worker.logs / "failure.log").open("a") as log:
                    traceback.print_exc(file=log)
                error = type(exc).__name__
                print(json.dumps(dict(ok=False, error=error, events=worker.events)), flush=True)
                raise SystemExit(1)


if __name__ == "__main__":
    main()
