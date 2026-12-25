#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""One platform Worker on a dedicated v2 Ubuntu host. ANF owns all network authority."""

import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import stat
import time

from worker import ID, NODE_A, NODE_B, Worker, enter_netns, lab, main, require


class LifecycleWorker(Worker):
    def info(self):
        # Start a real node daemon with no inventory. The scheduler only
        # supplies its run intent. Process and slot evidence stay on this host.
        if not hasattr(self, "guard_proc"):
            self.state = self.local / "v2.state"
            self.log = self.logs / "anf-v2.log"
            self.socket = self.local / "worker.sock"
            bootstrap = self.local / "bootstrap-v2.json"
            lab.write(bootstrap, dict(
                node=self.node, url="https://127.0.0.1:8443/v2/current", min_generation=1,
                tls=dict(root=self.local / "service-root.crt", cert=self.local / f"{self.node}.crt",
                         key=self.local / f"{self.node}.key"),
                ca=dict(cert=self.local / "intermediate.pem", key=self.local / "intermediate.key",
                        trust=self.local / "authorization.json"),
                deny=lab.DENY, internal=lab.INTERNAL))
            # Receive newly mounted slot namespaces from the host without
            # propagating the private /etc/hosts bind back to the host.
            args = ["unshare", "--mount", "--propagation", "slave", "sh", "-ec",
                    'mount --bind "$1" /etc/hosts && shift && exec "$@"', "guard", self.logs / "hosts",
                    "env", f"SSL_CERT_FILE={self.origin / 'ca.crt'}", "GODEBUG=netdns=go",
                    self.bin / "anf", "serve", "-remote", bootstrap, "-state", self.state,
                    "-worker-socket", self.socket, "-takeover", "-audit-domain", "plain"]
            self.guard_proc = self.node_services.enter_context(lab.service(
                self.edge, args, self.local, self.log, "worker ready"))
        self.check_daemon()
        return dict(super().info(), guard_pid=self.guard_proc.pid)

    def check_daemon(self):
        require(self.guard_proc.poll() is None, "node daemon stopped")
        meta = self.socket.lstat()
        require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o077,
                "node control socket is not private")

    def local_call(self, action, data):
        self.check_daemon()
        path = "/v2/runs/" + self.placement["run"]
        if action != "attach":
            path += "/" + action
        deadline = time.monotonic() + 8
        while True:
            conn = http.client.HTTPConnection("localhost")
            try:
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.settimeout(25)
                conn.sock.connect(str(self.socket))
                conn.request("PUT" if action == "attach" else "POST", path,
                             json.dumps(data), {"Content-Type": "application/json"})
                res = conn.getresponse()
                body = res.read(4097)
            finally:
                conn.close()
            # Exit observation via pidfd can follow Popen.wait(). Only retry
            # the identical detach and never reuse the slot without its 204.
            if res.status == 409 and action == "detach" and time.monotonic() < deadline:
                time.sleep(.1)
                continue
            require(res.status == 204 and not body, f"node {action} returned HTTP {res.status}")
            self.report("local_" + action, operation_id=data["operation_id"],
                        placement_epoch=data["placement_epoch"], status=res.status, **self.placement)
            return

    def start(self, vm, run, mode, storage, restore, operation_id, placement_epoch, images=None):
        self.check_daemon()
        require(self.phase == "idle" and ID.fullmatch(operation_id) and
                type(placement_epoch) is int and placement_epoch > 0, "invalid operation")
        proc, ticks, observed = self.launch(vm, run, mode, storage, restore, images)
        self.identity = dict(tenant_id="lab", sandbox_id=vm, placement_epoch=placement_epoch)
        payload = dict(self.identity, operation_id=operation_id, runtime="firecracker",
                       boot_id=self.host_boot, pid=proc.pid, start_ticks=ticks,
                       slot=dict(netns=proc.slot, tap="tap0", guest_ip="10.250.1.2",
                                 guest_mac="02:00:00:00:01:02", listen_port=15001, dns="10.250.1.1"))
        self.local_call("attach", payload)
        # In-memory restore stays frozen until attach has verified the slot.
        # No caller can send a normal probe until the active status is checked.
        self.phase, self.generation, self.unknown_ca = "preparing", 0, False
        return self.verify_guest(restore, observed, dict(phase=self.phase))

    def status(self):
        self.check_daemon()
        proc = lab.run(self.bin / "anf", "status", "-state", self.state)
        status = json.loads(proc.stdout)
        require(status["node"] == self.node and status["audit_lost"] == 0 and status.get("rejected", 0) == 0,
                "wrong node status or lost audit")
        return status["runs"]

    def current_run(self):
        runs = self.status()
        require(len(runs) == 1 and self.vm.process.poll() is None, "expected one live run")
        item = runs[0]
        require(item["tenant_id"] == self.identity["tenant_id"]
                and item["vm"] == self.placement["vm"] and item["run"] == self.placement["run"]
                and item["slot"] == self.vm.slot
                and item["placement_epoch"] == self.identity["placement_epoch"],
                "wrong tenant, run, slot or placement epoch")
        if item["state"] == "active":
            require(item["policy_id"] == "sandbox-web" and item["policy_version"] > 0
                    and 0 < item["installed"] <= item["generation"], "invalid active installation")
        return item

    def sync(self, state, after=0):
        require(state in ("active", "warm", "isolated") and type(after) is int and after >= 0,
                "unknown state or generation")
        if after:
            self.guard_proc.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 45
        while True:
            row = self.current_run()
            if row["state"] == state and (not after or row["generation"] > after):
                break
            require(row["state"] not in ("failed", "expired") and time.monotonic() < deadline,
                    f"expected {state} after {after}, observed {row['state']}")
            time.sleep(.12)
        self.phase = state
        self.generation = row["installed"] or row["generation"]
        result = dict(phase=state, generation=row["generation"], installed=self.generation,
                      policy_version=row.get("policy_version", 0), audit_lost=0)
        self.report("checkpoint", **self.placement, **result, placement_epoch=row["placement_epoch"],
                    slot=row["slot"], pid=self.vm.pid)
        return result

    def decision(self, offset, allowed):
        verdict = super().decision(offset, allowed)
        # Equivalent renewals can keep the installed audit generation even
        # when a newer transport snapshot has been acknowledged.
        event = self.events[-1]
        observed = self.current_run()
        require(event["event"] == "audit" and observed["state"] == "active"
                and self.generation <= event["installed"] <= observed["installed"],
                "decision outside the installed generation range")
        self.generation = event["installed"]
        return verdict

    def isolate(self, operation_id):
        require(ID.fullmatch(operation_id) and self.vm is not None, "invalid isolation request")
        self.release = dict(self.identity, operation_id=operation_id)
        self.local_call("isolate", self.release)
        return self.sync("isolated")

    def stop_run(self, save):
        require(self.phase == "isolated" and self.current_run()["state"] == "isolated",
                "must confirm isolation before releasing a run")
        proc = self.vm
        self.freeze(save)
        self.vmm_stack.close()
        require(proc.process.poll() is not None, "VMM is still alive")
        # Keep the namespace and the default-deny ingress until detach. A
        # stopped VMM alone does not prove that ANF has released its resources.
        self.local_call("detach", self.release)
        require(self.status() == [], "detached run still registered")
        self.resources.close()
        require(not (Path("/run/netns") / proc.slot).exists(), "slot still present")
        return self.finish(proc, save)

    def trust(self):
        require(self.node == NODE_B and self.mode == "intermediate" and self.unknown_ca
                and self.current_run()["state"] == "active" and self.sender is None,
                "expected a rejected old trust anchor on the destination")
        # An isolated run cannot be reactivated in v2. The platform therefore
        # seals the only upstream interface during the vsock trust change.
        # On failure leave the fence in place until teardown of this netns.
        lab.run(*lab.inside(self.edge, "nft", "-f", "-"), data="""
table inet rotate_trust {
    chain gate {
        type filter hook output priority -50; policy accept;
        oifname "uplink" drop
    }
}
""")
        response = lab.guest(self.vm, "handoff-trust")
        require(response["ok"] and response["body"] == "replaced", "guest anchor replacement failed")
        lab.run(*lab.inside(self.edge, "nft", "delete", "table", "inet", "rotate_trust"))
        self.unknown_ca = False
        self.report("trust_replaced", node=self.node, issuer=self.issuers[self.node], fenced=True)
        return dict(replaced=True)

    def fetch_snapshot(self, attack="", receipt=None):
        require(attack in ("", "query", "header", "foreign", "receipt", "scheduler"),
                "unexpected control-plane test")
        other = NODE_B if self.node == NODE_A else NODE_A
        role = "foreign" if attack == "foreign" else self.node
        path, body = "/v2/current", None
        headers = {}
        if attack == "query":
            path += f"?node_id={other}"
        elif attack == "header":
            headers["X-Node-ID"] = other
        elif attack == "receipt":
            require(isinstance(receipt, dict) and receipt["tenant_id"] == "lab",
                    "missing negative receipt")
            path = "/v2/receipts"
            body = json.dumps(receipt)
        elif attack == "scheduler":
            path = "/v2/tenants/lab/sandboxes/fake/operations"
            body = json.dumps(dict(action="create", operation_id="spoof-create", node_id=self.node,
                                   run_id="unowned", expected_epoch=0, policy_id="sandbox-web"))
        if body is not None:
            headers["Content-Type"] = "application/json"

        tls = ssl.create_default_context(cafile=str(self.local / "service-root.crt"))
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(self.pki / role / f"{role}.crt", self.pki / role / f"{role}.key")
        with enter_netns(self.edge):
            conn = http.client.HTTPSConnection("127.0.0.1", 8443, context=tls, timeout=8)
            try:
                conn.request("GET" if body is None else "POST", path, body, headers)
                res = conn.getresponse()
                data = res.read((8 << 20) + 1)
            finally:
                conn.close()
        return self.check_response(attack, res.status, res.getheader("Cache-Control"), data)

    def check_response(self, attack, status, cache, data):
        require(len(data) <= 8 << 20, "oversized policy response")
        obj = json.loads(data)
        if attack:
            require(status >= 400 and set(obj) == {"code", "retryable"} and
                    type(obj["retryable"]) is bool and ID.fullmatch(obj["code"]),
                    "negative request accepted or disclosed unexpected data")
            return dict(http=status, code=obj["code"], audience="", generation=0, bindings=[])
        require(status == 200 and cache == "no-store"
                and set(obj) == {"node_id", "generation", "deny", "bindings"}
                and type(obj["generation"]) is int and obj["generation"] > 0
                and isinstance(obj["deny"], list) and isinstance(obj["bindings"], list)
                and obj["node_id"] == self.node, "wrong, incomplete or cacheable node snapshot")
        for item in obj["bindings"]:
            require(item["tenant_id"] == "lab" and item["state"] in ("warm", "active", "paused", "retired"),
                    "wrong tenant or binding state")
            if item["state"] != "active":
                require(not {"rules", "policy_id", "policy_version", "credential_refs"} & item.keys(),
                        "inactive binding disclosed access")
            require(not item.get("credential_refs"), "unexpected credential reference in test policy")
        return dict(http=status, audience=obj["node_id"], generation=obj["generation"],
                    bindings=obj["bindings"])

    def dispatch(self, cmd):
        op = cmd["op"]
        if op == "sync":
            return self.sync(cmd["state"], cmd.get("after", 0))
        if op == "isolate":
            return self.isolate(cmd["operation_id"])
        if op == "trust":
            return self.trust()
        if op == "probe":
            expected = cmd["expect"]
            phase = {"removed": "isolated", "empty": "warm"}.get(expected, "active")
            require(self.phase == phase and self.current_run()["state"] == phase,
                    "wrong phase for probe")
            result = super().dispatch(cmd)
            if expected == "unknown_ca":
                self.unknown_ca = True
            return result
        require(op in ("info", "fetch", "prepare", "start", "open", "again", "closed",
                       "save", "destroy", "purge"), "unsupported v2 operation")
        return super().dispatch(cmd)


if __name__ == "__main__":
    main(LifecycleWorker)
