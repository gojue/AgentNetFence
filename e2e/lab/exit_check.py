#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run after managed_check on the disposable replacement only. No external routing."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import uuid

from check import ORIGIN, probe, target_syn_count
from configure import write
from managed_check import ROOT, call, identity, main_pid, receipt, require, rows


def run():
    require(ROOT.parent == Path("/opt") and ROOT.name.startswith("nglab-")
            and ROOT.stat().st_uid == os.geteuid() == 0 and not ROOT.stat().st_mode & 0o022
            and (ROOT / "disposable-managed").is_file(), "requires our managed test lab")
    os.umask(0o077)
    config = ROOT / "replacement.json"
    cfg = json.loads(config.read_text())
    binding, = cfg["bindings"]
    require(identity(binding, "replacement") == json.loads((ROOT / "results-managed.json").read_text())["new"],
            "unknown guest")
    pid = main_pid("reuse", "anf")
    report = {"events": [], "passed": False}

    def reload():
        cfg["generation"] += 1
        write(config, cfg)
        require(main_pid("reuse", "anf") == pid, "unexpected guard")
        os.kill(pid, signal.SIGHUP)
        for _ in range(100):
            s = receipt("replacement")
            if s["phase"] == "active" and s["generation"] == cfg["generation"]:
                require(s["audit_lost"] == 0 and s["runs"][0]["state"] == "active", "missing evidence")
                return
            time.sleep(.05)
        raise RuntimeError("exit change failed")

    def attempt(label, path, allowed, method="GET"):
        before = target_syn_count()
        req = dict(kind="https", port=443, host="alpha.test", method=method, path=path, id=uuid.uuid4().hex)
        start = len(rows("reuse.log"))
        res = probe(ROOT, "vsock", "replacement", req)
        syn = target_syn_count() - before
        require(res["status"] == (200 if allowed else 403) and res["ok"] == allowed and syn == int(allowed),
                f"{label}: response {res}, SYNs {syn}")
        if allowed:
            require(res["body"] == "ok\n", "wrong response")
        for _ in range(50):
            audit = [e for e in rows("reuse.log")[start:] if e.get("msg") == "decision"
                     and e.get("vm") == "vm-a" and e.get("run") == "second-a"]
            if audit:
                break
            time.sleep(.02)
        expected = ("domain_forward" if label == "direct" else "exit_forward") if allowed else "exit_denied"
        require(len(audit) == 1 and audit[0]["event"] == expected and audit[0]["exit"] == route["name"]
                and audit[0]["installed"] == cfg["generation"], str(audit))
        if allowed:
            require(audit[0]["peer"] == ORIGIN + ":443" and audit[0]["dial"] == "verified", "missing peer")
        rec = [x for x in rows("origin.jsonl") if x["id"] == req["id"]]
        require(len(rec) == int(label == "direct"), "unexpected guest header at exit")
        report["events"].append(dict(label=label, syn=syn, event=audit[0], result=res))

    end = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
    rules = {"internal_domains": ["alpha.test"]}
    binding.update(expires_at=end, rules=rules)
    route = dict(name="primary", node="lab", vm="vm-a", run="second-a", source="10.77.0.1",
                 mode="direct", rules=rules, expires_at=end)
    cfg["ca"] = {"cert": str(ROOT / "host.crt"), "key": str(ROOT / "host.key")}
    cfg["exits"] = [route]
    reload()
    attempt("direct", "/read", True)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        sock = Path(tmp) / "egress.sock"
        route.update(name="mediated", mode="delegate", socket=str(sock),
                     targets=[{"url": "https://alpha.test/read", "ip": ORIGIN}])
        authority = dict(node="lab", socket=str(sock), routes=[route], internal=cfg["internal"], deny=cfg["deny"])
        write(Path(tmp) / "authority.json", authority)
        env = dict(os.environ, SSL_CERT_FILE=str(ROOT / "origin-ca.crt"))
        exit_proc = subprocess.Popen(["ip", "netns", "exec", "ng-edge", str(ROOT / "anf-exit"),
                                      "serve", "-config", str(Path(tmp) / "authority.json")], env=env)
        try:
            for _ in range(100):
                if sock.is_socket() or exit_proc.poll() is not None:
                    break
                time.sleep(.025)
            require(sock.is_socket(), "exit failed to start")
            reload()
            attempt("mediated", "/read", True)
            attempt("unknown_path", "/write", False)
            attempt("unapproved_method", "/read", False, "POST")
        finally:
            exit_proc.terminate()
            require(exit_proc.wait(timeout=5) == 0, "unclean exit")
        attempt("unavailable", "/read", False)
    report["passed"] = True
    write(ROOT / "results-exits.json", report)
    print("PASS direct, trusted last hop, rejected path/method and no direct fallback")


if __name__ == "__main__":
    run()
