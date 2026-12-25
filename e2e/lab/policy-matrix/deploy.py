#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Install or revert this experiment only on the live, dedicated Ubuntu lab."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parent
LAB = ROOT.parent
IP = ("172.66.147.243", "104.20.26.136", "104.20.23.154", "172.66.157.237")
UNIT = "nglab-policy-egress.service"
BASE_HOSTS = b"127.0.0.1 localhost\n10.77.0.2 alpha.test beta.test forbidden.test\n"


def call(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, check=True, text=True, timeout=20).stdout.strip()


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def read(path):
    return json.loads(path.read_bytes())


def active(pid, generation):
    os.kill(pid, 0)
    return any(e.get("msg") == "snapshot active" and e.get("generation") == generation
               for e in [json.loads(s) for s in (LAB/"guard.log").read_text().splitlines()
                         if s.startswith("{") and s.endswith("}")])


def cleanup():
    state = call("systemctl","show","-p","LoadState","--value",UNIT)
    if state != "not-found":
        require(call("systemctl","show","-p","WorkingDirectory","--value",UNIT) == str(ROOT), "unit mismatch")
        call("systemctl","stop",UNIT)
    if "table inet ngmatrix" in call("ip","netns","exec","ng-edge","nft","list","tables").splitlines():
        call("ip","netns","exec","ng-edge","nft","delete","table","inet","ngmatrix")
    for ip in IP:
        if call("ip","-n","ng-edge","route","show",ip+"/32","via","10.77.0.2","dev","uplink"):
            call("ip","-n","ng-edge","route","del",ip+"/32","via","10.77.0.2","dev","uplink")
        if call("ip","-n","ng-target","-o","address","show","dev","lo","to",ip+"/32"):
            call("ip","-n","ng-target","address","del",ip+"/32","dev","lo")


def setup():
    for ip in IP:
        call("ip","-n","ng-target","address","add",ip+"/32","dev","lo")
        call("ip","-n","ng-edge","route","add",ip+"/32","via","10.77.0.2","dev","uplink")
    call("ip","netns","exec","ng-edge","nft","-f","-",data=(ROOT/"observe.nft").read_text())
    log = ROOT/"egress.log"
    start = log.stat().st_size if log.exists() else 0
    call("systemd-run","--quiet","--collect","--unit="+UNIT,"--property=Type=exec",
         "--property=WorkingDirectory="+str(ROOT),"--property=StandardOutput=append:"+str(log),
         "--property=StandardError=append:"+str(log),"/usr/bin/python3","-I","-B",str(ROOT/"egress.py"))
    for _ in range(50):
        if log.exists() and b'"event":"ready"' in log.read_bytes()[start:]:
            return
        time.sleep(.1)
    raise RuntimeError("fixed endpoint relay not ready, inspect egress.log")


def publish(pid, cfg, hosts):
    require(cfg["generation"] > read(LAB/"node.json")["generation"], "generation")
    path = ROOT/f'snapshot-{cfg["generation"]}.json'
    with path.open("x") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    print(call(str(LAB/"anf"),"check","-config",str(path)),flush=True)
    require(os.path.samefile(LAB/"hosts", f"/proc/{pid}/root/etc/hosts"), "wrong private mount")
    # Keep the original inode mounted by guard.sh. Do not replace the system hosts file.
    with (LAB/"hosts").open("r+b") as f:
        f.write(hosts)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    os.replace(path, LAB/"node.json")
    os.kill(pid, signal.SIGHUP)
    for _ in range(100):
        if active(pid, cfg["generation"]):
            print("active generation", cfg["generation"], "guard pid", pid, flush=True)
            return
        time.sleep(.1)
    raise RuntimeError("missing guard receipt")


def main(action):
    require(os.geteuid() == 0 and ROOT == Path("/opt/nglab-utm-live/policy-matrix"), "wrong lab")
    os.umask(0o077)
    pid = int((LAB/"guard.pid").read_text())
    require(str(pid) == call("systemctl","show","-p","MainPID","--value","nglab-guard"), "guard PID")
    require(os.path.samefile(f"/proc/{pid}/exe", LAB/"anf"), "guard executable")
    for line in (LAB/"lab.namespaces").read_text().splitlines():
        ns, expected = line.split()
        require(call("stat","-Lc","%d:%i","/run/netns/"+ns) == expected, ns)
    require(not call("ip","-n","ng-edge","route","show","default"), "expected isolated edge")
    current = read(LAB/"node.json")
    base = read(ROOT/"policy/baseline.json")
    proposed = read(ROOT/"policy/node.json")
    hosts = (ROOT/"policy/hosts").read_bytes()
    require(active(pid, current["generation"]), "previous policy has no receipt")
    apply = action == "apply"
    match = dict(base if apply else proposed, generation=current["generation"])
    require(current == match and (LAB/"hosts").read_bytes() == (BASE_HOSTS if apply else hosts), "unexpected live configuration")
    # Restoring the baseline also needs a fresh generation for anti-replay.
    candidate = dict(proposed if apply else base, generation=current["generation"]+1)
    if apply:
        require(call("systemctl","show","-p","LoadState","--value",UNIT) == "not-found", "unit occupied")
        require("table inet ngmatrix" not in call("ip","netns","exec","ng-edge","nft","list","tables").splitlines(), "observer occupied")
        for ip in IP:
            require(not call("ip","-n","ng-edge","route","show",ip+"/32"), "route occupied")
            require(not call("ip","-n","ng-target","-o","address","show","dev","lo","to",ip+"/32"), "address occupied")
        print(call(str(LAB/"anf"),"check","-config",str(ROOT/"policy/node.json")), flush=True)
        try:
            setup()
            publish(pid, candidate, hosts)
        except BaseException:
            cleanup()
            if read(LAB/"node.json") == current:
                (LAB/"hosts").write_bytes(BASE_HOSTS)
            raise
    else:
        publish(pid, candidate, BASE_HOSTS)
        cleanup()
    print("node SHA256", hashlib.sha256((LAB/"node.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("apply", "rollback"))
    main(parser.parse_args().action)
