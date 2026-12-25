#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Prepare a NEW macOS lab and two empty Ubuntu ARM64 workers. No services start.

Pin both SSH host keys in known_hosts first. Each worker requires sudo -n.
Never copy a populated worker directory to another VM. A fresh deployment
issues a separate management identity and signing key for each worker.
"""
import argparse
import json
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import uuid

REPO = Path(__file__).resolve().parents[3]
LAB = REPO / "e2e/lab"
DARWIN_PACKAGES = ("./cmd/anf-policy", "./e2e/lab/cluster")
LINUX_PACKAGES = ("./cmd/anf", "./e2e/lab/streamorigin", "./e2e/lab/guestinit", "./e2e/lab/agent")
REMOTE = "/var/tmp/anf-v2-842d"
SSH = ["ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no",
       "-oConnectTimeout=8", "-oForwardAgent=no", "-oClearAllForwardings=yes",
       "-oControlMaster=no", "-oControlPath=none", "--"]


def remote(host, script, *args, payload=subprocess.DEVNULL):
    command = shlex.join(["sudo", "-n", "/bin/bash", "-euc", script, "setup", REMOTE, *args])
    return subprocess.run([*SSH, host, command], stdin=payload, stdout=subprocess.PIPE,
                          check=True, timeout=180).stdout.decode().strip()


def preflight(host, args):
    boot = remote(host, """
        [[ $(uname -sm) == 'Linux aarch64' && ! -e $1 && ! -L $1 ]]
        [[ -c /dev/kvm && -c /dev/net/tun && -f $2 && -x $2 && -f $3 ]]
        python3 -IB -c 'import os; assert hasattr(os, "setns")'
        cat /proc/sys/kernel/random/boot_id
    """, args.fc, args.kernel)
    return str(uuid.UUID(boot))


def build(dest, system, *packages):
    dest.mkdir()
    env = dict(os.environ, GOOS=system, CGO_ENABLED="0", GOWORK="off", GOTOOLCHAIN="local")
    if system == "linux":
        env["GOARCH"] = "arm64"
    else:
        env.pop("GOARCH", None)
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-o", str(dest) + "/", *packages], cwd=REPO, env=env, check=True)


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def deploy(args, slot, info, scratch):
    node = "node-" + slot
    other = "node-b" if slot == "a" else "node-a"
    origin = "origin" if slot == "a" else "origin-b"
    pki = scratch / "pki"
    # Only one node's private keys enter its package. The opposite issuer's
    # public certificate is needed to test chain rejection during handoff.
    with tempfile.TemporaryFile(dir=scratch) as payload:
        with tarfile.open(fileobj=payload, mode="w:gz", compresslevel=1) as bundle:
            bundle.add(scratch / "linux", "bin")
            # transport.go starts lab/cluster/worker_v2.py on the remote host.
            for script in ("cluster/worker.py", "cluster/worker_v2.py", "handoff/probes.py", "handoff/microvm.py", "mkinitrd.py"):
                bundle.add(LAB / script, "lab/" + script)
            for name in (node, "foreign", "proxy-root.crt", other + "/intermediate.pem"):
                bundle.add(pki / name, "pki/" + name)
            bundle.add(pki / origin, "pki/origin")
        payload.seek(0)
        remote(info["ssh"], """
            umask 077
            [[ $(cat /proc/sys/kernel/random/boot_id) == "$2" ]]
            mkdir -m 0711 -- "$1"
            install -d -m 0700 -o "$SUDO_UID" -g "$SUDO_GID" "$1/relay"
            mkdir -m 0700 -- "$1/node"
            cd "$1/node"
            tar --no-same-owner -xzf -
            install -m 0700 -- "$3" bin/firecracker
            install -m 0600 -- "$4" bin/Image
        """, info["boot"], args.fc, args.kernel, payload=payload)


def setup_controller(root, policy, pki, nodes, port):
    scheduler = root / "scheduler"
    shutil.move(pki / "scheduler", scheduler)
    cert = ssl.PEM_cert_to_DER_cert((scheduler / "scheduler.crt").read_text())
    scheduler_fp = hashlib.sha256(cert).hexdigest()
    catalog = policy / "catalog.json"
    records = policy / "proofs"
    records.mkdir(mode=0o700)
    write(catalog, dict(policies=[dict(tenant_id="lab", policy_id="sandbox-web",
          policy_version=1, rules=dict(tcp=[], domains=[], internal_domains=["alpha.test", "beta.test"]))]))
    write(policy / "server.json", dict(cluster_id="utm", listen=f"127.0.0.1:{port}",
          tls=dict(root=str(policy / "node-root.crt"), cert=str(policy / "service.crt"),
                   key=str(policy / "service.key")),
          nodes=[dict(node_id=n["node"], fingerprint=n["fingerprint"]) for n in nodes],
          schedulers=[dict(fingerprint=scheduler_fp, tenants=["lab"], nodes=["node-a", "node-b"],
                           policies=["sandbox-web"])],
          catalog=str(catalog), ledger=str(policy / "ledger.json"), evidence_dir=str(records),
          deny=["10.200.0.0/16", "10.250.0.0/16"], internal=["10.77.0.2/32"],
          lease_seconds=24, skew_seconds=1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    for name in ("a", "b", "fc", "kernel"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--port", type=int, default=18444)
    args = parser.parse_args()
    root = args.root
    if args.known_hosts:
        path = args.known_hosts.resolve(strict=True)
        if not path.is_file() or any(c in str(path) for c in '\n\r\t%$"\\'):
            parser.error("expected a trusted known_hosts file")
        SSH[1:1] = ["-oUserKnownHostsFile=" + json.dumps(str(path), ensure_ascii=False),
                    "-oGlobalKnownHostsFile=none"]
    if not root.is_absolute() or os.path.lexists(root) or not 1 <= args.port <= 65535:
        parser.error("use a fresh absolute --root and valid --port")
    if not all(Path(path).is_absolute() for path in (args.fc, args.kernel)):
        parser.error("--fc and --kernel must be absolute paths on both Ubuntu hosts")
    hosts = {"a": args.a, "b": args.b}
    if args.a == args.b or not all(re.fullmatch(r"[\w][\w.-]*@[\w][\w.-]*", h, re.ASCII)
                                   for h in hosts.values()):
        parser.error("specify two distinct user@host SSH destinations")
    if sys.platform != "darwin" or not subprocess.check_output(
            ["openssl", "version"]).startswith(b"OpenSSL 3."):
        parser.error("run on macOS with OpenSSL 3 on PATH")
    if not subprocess.check_output(["go", "env", "GOVERSION"], cwd=REPO,
                                   env=dict(os.environ, GOTOOLCHAIN="local")).startswith(b"go1.26."):
        parser.error("select Go 1.26.x on PATH")
    os.umask(0o077)
    config = {k: dict(ssh=h, boot=preflight(h, args)) for k, h in hosts.items()}
    if config["a"]["boot"] == config["b"]["boot"]:
        parser.error("both destinations have the same boot identity")

    root.mkdir(mode=0o700)
    (root / "evidence").mkdir()
    if args.known_hosts:
        shutil.copyfile(path, root / "known_hosts")
        for item in config.values():
            item["known_hosts"] = str(root / "known_hosts")
    binaries, policy = root / "bin", root / "policy"
    build(binaries, "darwin", *DARWIN_PACKAGES)
    (binaries / "cluster").rename(binaries / "anf-e2b-sim")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        scratch = Path(tmp)
        build(scratch / "linux", "linux", *LINUX_PACKAGES)
        pki = scratch / "pki"
        pki.mkdir()
        # Stock macOS offers shasum even without GNU coreutils.
        subprocess.run(["bash", "-ec", """
            if ! command -v sha256sum >/dev/null; then
                sha256sum() { shasum -a 256 "$@"; }
            fi
            source "$0"
        """, str(LAB / "cluster/pki.sh"), str(pki)], check=True)
        nodes = []
        for slot, info in config.items():
            node = "node-" + slot
            cert = ssl.PEM_cert_to_DER_cert((pki / node / (node + ".crt")).read_text())
            info["fingerprint"] = hashlib.sha256(cert).hexdigest()
            nodes.append(dict(node=node, fingerprint=info["fingerprint"]))
        shutil.move(pki / "policy", policy)
        server = policy / "server.json"
        setup_controller(root, policy, pki, nodes, args.port)
        for action in ("init", "check"):
            subprocess.run([binaries / "anf-policy", action, "-config", server], check=True)
        for slot, info in config.items():
            deploy(args, slot, info, scratch)
        write(root / "scheduler.json", dict(config, policy_port=args.port))
    print(f"Prepared {root} and two independent worker identities. No services started.")


if __name__ == "__main__":
    main()
