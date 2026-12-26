#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run the same unprivileged PR checks on Linux and macOS."""

import io
import ipaddress
import json
import os
import runpy
import select
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "e2e" / "lab"
COVERAGE = runpy.run_path(str(ROOT / "e2e/coverage.py"))
go_test = COVERAGE["go_test"]
MATRIX = go_test("internal/proxy", "TestLabMatrix")
REMOTE = go_test("cmd/anf", "TestRemotePolicyE2E")


def require(condition, reason):
    # Never disable checks when a caller runs Python with optimization enabled.
    if not condition:
        raise RuntimeError(reason)


def image_checks(work):
    write = runpy.run_path(str(LAB / "mkinitrd.py"))["write_archive"]
    root, host, key = [(work / name).read_bytes() for name in ("root.crt", "host.crt", "host.key")]

    def image(ca, **options):
        archive = io.BytesIO()
        write(archive, b"init", b"agent", ca, **options)
        return archive.getvalue()

    require(b"etc/ng-lab/handoff" not in image(host), "regular guest enables handoff commands")
    shared = image(root, handoff=True)
    require(root in shared and host not in shared and b"etc/ng-lab/next.pem" not in shared,
            "shared image contains unexpected trust material")
    pinned = image(host, handoff=True, next_ca=host)
    require(root not in pinned and pinned.count(host) == 2 and b"etc/ng-lab/next.pem" in pinned,
            "host-only image contents")
    for ca, extra in ((root + host, None), (key, None), (host, host + key)):
        try:
            image(ca, handoff=True, next_ca=extra)
        except ValueError:
            continue
        raise RuntimeError("handoff image accepted an ambiguous or private anchor")
    print("PASS lab initramfs trust separation and private-key rejection")


def fixtures(work):
    # configure.py writes beside itself. Only its private copy may run.
    shutil.copyfile(LAB / "configure.py", work / "configure.py")
    subprocess.run(["bash", LAB / "certs.sh", work], cwd=work, check=True)
    subprocess.run([sys.executable, work / "configure.py", "fixtures"], cwd=work,
                   check=True, stdout=subprocess.DEVNULL)
    # Plan generation needs no live policy switching or lab processes.
    subprocess.run([sys.executable, LAB / "check.py", work, "--mode", "plan"],
                   cwd=work, check=True)
    plan = json.loads((work / "plan.json").read_text())
    require(len(plan) == 53, "unexpected simulation plan size")
    return plan


def cli_checks(work, plan):
    binary = work / "anf"
    subprocess.run(["go", "build", "-mod=readonly", "-buildvcs=false",
                    "-o", binary, "./cmd/anf"], cwd=ROOT, check=True)

    def cli(*args):
        return subprocess.check_output([binary, *args], cwd=work, text=True, timeout=10)

    usage = subprocess.run([binary], cwd=work, capture_output=True, timeout=10)
    require(usage.returncode == 1 and not usage.stdout, "missing command must fail on stderr")
    event = json.loads(usage.stderr)
    require(event["msg"] == "anf" and event["error"].startswith("usage: anf "),
            "unexpected CLI name in usage or structured log")

    summary = json.loads(cli("check", "-config", "baseline.json"))
    require(summary["policy_valid"] and summary["bindings"] == 2, "invalid CLI summary")
    require(json.loads(cli("check", "--config", "baseline.json")) == summary,
            "standard and legacy config flags disagree")
    for args in [("--help",), ("check", "--help"), ("help", "check")]:
        help_result = subprocess.run([binary, *args], cwd=work, capture_output=True, text=True, timeout=10)
        require(help_result.returncode == 0 and not help_result.stderr and "check" in help_result.stdout,
                f"missing CLI help for {args}")
        if "check" in args:
            require("--config" in help_result.stdout and "--takeover" not in help_result.stdout,
                    "check help must list its own flags")
    marker = "synthetic-private-value"
    for args in [("unknown", "--config", marker), ("check", "--unknown=" + marker),
                 ("check", "--config", "baseline.json", marker)]:
        result = subprocess.run([binary, *args], cwd=work, capture_output=True, text=True, timeout=10)
        require(result.returncode == 1 and not result.stdout and marker not in result.stderr,
                "invalid command accepted or argument exposed")
        failure = json.loads(result.stderr)
        require(failure["msg"] == "anf" and failure["error"], "missing structured CLI error")
    print("PASS Cobra help, standard and legacy flags, and structured argument errors")

    rules = cli("rules", "-config", "baseline.json", "-vm", "vm-a")
    require("tproxy ip to :15001" in rules and "hook forward priority filter; policy drop;" in rules,
            "missing interception or forward protection")
    for row in plan:
        req = row["request"]
        address = "10.77.0.2"
        if req["kind"] == "dns":
            # The CLI routes a query to DNS inspection. The Go matrix verifies its RCODE.
            address, expect = "10.250.1.1", "inspect_query"
        elif not row["allow"]:
            expect = "deny"
        elif req["kind"] == "tcp" or (row["phase"] == "grantip" and row["vm"] == "vm-b"):
            expect = "allow_tcp"
        else:
            expect = "allow_domain"
        result = json.loads(cli("decide", "-config", row["phase"] + ".json", "-vm", row["vm"],
                                "-dst", f"{address}:{req['port']}", "-domain", req["host"],
                                "-answers", address))
        require(result["offline"] and result["decision"] == expect,
                f"{row['phase']} {row['vm']} {req['kind']} expected {expect}")

    wildcard = work / "wildcard.json"
    config = json.loads((ROOT / "examples/slots.json").read_text())
    config["bindings"][1]["rules"] = {"domains": ["*.Example.Org."]}
    wildcard.write_text(json.dumps(config))
    require(json.loads(cli("check", "-config", wildcard))["policy_valid"], "invalid wildcard")
    for vm, host, expect in [
            ("vm-b", "api.example.org", "allow_domain"),
            ("vm-b", "api.eu.example.org", "allow_domain"),
            ("vm-b", "example.org", "deny"),
            ("vm-b", "badexample.org", "deny"),
            ("vm-c", "api.example.org", "deny")]:
        result = json.loads(cli("decide", "-config", wildcard, "-vm", vm, "-dst", "8.8.8.8:443",
                                "-domain", host, "-answers", "8.8.8.8"))
        require(result["decision"] == expect, f"wildcard {vm} {host} expected {expect}")
    print("PASS wildcard subdomains, suffix boundaries and VM isolation")

    current, delta = work / "edit.json", work / "delta.json"
    current.write_bytes((work / "baseline.json").read_bytes())
    current.chmod(0o600)
    delta.write_text(json.dumps({"base_generation": summary["generation"],
                                "generation": summary["generation"] + 1, "vm": "vm-a",
                                "run": "boot-a", "op": "pause"}))
    publication = json.loads(cli("update", "-config", current, "-delta", delta))
    require(publication == {"generation": summary["generation"] + 1, "published": True, "applied": False},
            "publication must not claim activation")
    before = current.read_bytes()
    replay = subprocess.run([binary, "update", "-config", current, "-delta", delta],
                            cwd=work, capture_output=True, timeout=10)
    require(replay.returncode == 1 and not replay.stdout and current.read_bytes() == before,
            "delta replay changed published snapshot")
    change = json.loads(cli("diff", "-config", "baseline.json", "-candidate", current))
    require(len(change["changes"]) == 1 and change["changes"][0]["vm"] == "vm-a"
            and change["changes"][0]["after"]["state"] == "paused", "unexpected pause scope")
    print("PASS single-run delta, replay rejection, publication and diff")
    example = ROOT / "examples/templates.json"
    hints = ROOT / "examples/hints.json"
    report = json.loads(cli("preview", "-config", example, "-hints", hints))
    a, b = report["bindings"]
    require(report["offline"] and not report["host_interfaces_checked"] and
            a["tenant"] == "engineering" and a["template"] == "reader" and
            len(a["coverage"]) == 2 and not b["tcp"] and not b["domains"],
            "incorrect source or implicit template grants")
    require({"wide_cidr", "raw_web", "shared_ip", "domain_overlap", "resolver", "relay", "excluded"}
            <= {w["code"] for w in a["warnings"]}, "missing TCP risk warnings")
    tcp = a["tcp"][0]
    require(tcp["arbitrary_bytes"] and tcp["excluded"] == ["10.60.2.3/32"]
            and a["domains"][0]["selected"] == "10.60.2.2", "incorrect exclusions or hints")
    for addr in ipaddress.ip_network(tcp["cidr"]):
        allowed = any(addr in ipaddress.ip_network(net) for net in tcp["effective"])
        result = json.loads(cli("decide", "-config", example, "-vm", "vm-a", "-dst", f"{addr}:443"))
        require(result["decision"] == ("allow_tcp" if allowed else "deny"),
                f"preview and decision disagree on {addr}")
    filtered = json.loads(cli("preview", "-config", example, "-vm", "vm-a"))
    require(len(filtered["bindings"]) == 1 and
            filtered["bindings"][0]["domains"][0]["resolution"] == "unknown",
            "unobserved DNS answers must be unknown")
    # Invalid data in a different VM invalidates the whole snapshot.
    invalid = work / "invalid.json"
    for field, value, reason in [
            ("rules", {"tcp": [{"cidr": "10.60.0.0/16", "port": 443}]}, "template"),
            ("rules", {"tcp": [{"cidr": "10.60.2.1", "port": 80}]}, "tenant"),
            ("template", "unregistered", "template")]:
        cfg = json.loads(example.read_text())
        cfg["bindings"][1][field] = value
        invalid.write_text(json.dumps(cfg))
        for command in (["check"], ["preview", "-vm", "vm-a"]):
            outcome = subprocess.run([binary, *command, "-config", invalid], cwd=work,
                                     capture_output=True, timeout=10)
            require(outcome.returncode == 1 and not outcome.stdout and
                    reason in json.loads(outcome.stderr)["error"], "missing ceiling denial reason")
    print("PASS template ceilings, offline risk preview and all 8 TCP decisions")

    environment = ROOT / "examples/environment.json"
    report = json.loads(cli("preview", "-config", environment))
    a, b = report["bindings"]
    exception, relay = a["tcp"]
    require(report["offline"] and not report["host_interfaces_checked"] and
            (a["vm"], a["run"], a["state"], a["environment"]) ==
            ("vm-a", "run-101", "active", "production") and not a["expired"] and
            exception["effective"] == ["10.60.1.10/32"] and exception["port"] == 6379 and
            relay["excluded"] == ["93.184.216.34/32"] and not relay["effective"] and
            a["domains"][0]["internal"] and a["domains"][0]["name"] == "docs.example.test",
            "environment preview lost the approved exception or platform exclusions")
    require((b["vm"], b["run"], b["state"], b["environment"]) ==
            ("vm-b", "run-102", "warm", "production") and not b["tcp"] and not b["domains"],
            "warm slot has permissions")
    for vm, address, expect in (
            ("vm-a", "10.60.1.10:6379", "allow_tcp"),
            ("vm-a", "10.60.1.11:6379", "deny"),
            ("vm-a", "10.60.1.10:6380", "deny"),
            ("vm-a", "93.184.216.34:443", "deny"),
            ("vm-b", "10.60.1.10:6379", "deny")):
        result = json.loads(cli("decide", "-config", environment, "-vm", vm, "-dst", address))
        require(result["offline"] and result["decision"] == expect and
                (vm != "vm-b" or result["route"] == "warm"),
                f"environment decision for {vm} {address} expected {expect}")
    print("PASS environment preview, exact TCP exception, relay exclusion and warm slot")

    # A service, an exit and an ordinary domain can share the same answers.
    # Offline tools must never claim to have completed an online check.
    restricted = work / "restricted.json"
    for check in ("service_check", "exit_check"):
        cfg = json.loads(environment.read_text())
        a = cfg["bindings"][0]
        cfg["bindings"] = [a]
        site, address = "docs.example.test", "10.60.1.10"
        a["rules"] = {"internal_domains": [site]}
        if check == "service_check":
            a.update(online_only=True, credential_refs=["ack"])
            cfg["services"] = [dict(vm=a["vm"], run=a["run"], ref="ack", host=site,
                                    scope="submit-ack", token_file=str(work / "absent"),
                                    response="ack-v1", check="allow")]
        else:
            cfg["exits"] = [dict(vm=a["vm"], run=a["run"], name="reader", node=cfg["node"],
                                 expires_at=a["expires_at"], source="10.60.1.1", mode="delegate",
                                 rules=a["rules"], socket=str(work / "absent.sock"),
                                 targets=[dict(url="https://" + site + "/read", ip=address)])]
        restricted.write_text(json.dumps(cfg))
        view, = json.loads(cli("preview", "-config", restricted))["bindings"]
        require(view["required_check"] == check and view["domains"][0]["ports"] == [443],
                "restricted preview omitted the online check or allowed plaintext")
        for port, expected in ((80, "deny"), (443, "await_" + check)):
            result = json.loads(cli("decide", "-config", restricted, "-vm", a["vm"],
                                    "-dst", f"{address}:{port}", "-domain", site, "-answers", address))
            require(result["offline"] and result["decision"] == expected,
                    f"{check} decision for port {port} expected {expected}")
    print("PASS restricted HTTPS previews require service and exit checks without accessing secrets")

    api = ROOT / "examples/api.json"
    preview = cli("preview", "-config", api)
    a, b = json.loads(preview)["bindings"]
    require(a["api"][0]["allow"] == [{"method": "GET", "path_prefix": "/v1/products"}]
            and b["managed"][0]["injection"] == "x-api-key" and b["managed"][0]["response"] == "api-v1"
            and b["required_check"] == "service_check" and "orders.json" not in preview,
            "API preview lost the service boundary or disclosed a private file")
    for vm, host, method, path, expected in [
            ("vm-a", "catalog", "", "", "await_api_check"),
            ("vm-a", "catalog", "GET", "/v1/products/42", "allow_domain"),
            ("vm-a", "catalog", "DELETE", "/v1/products/42", "deny"),
            ("vm-a", "catalog", "GET", "/v1/products-old", "deny"),
            ("vm-b", "orders", "POST", "/v1/orders", "await_service_check"),
            ("vm-b", "orders", "GET", "/v1/orders", "deny"),
            ("vm-b", "orders", "POST", "/v1/orders/42", "deny")]:
        flags = ["-method", method, "-path", path] if method else []
        result = json.loads(cli("decide", "-config", api, "-vm", vm, "-dst", "8.8.8.8:443",
                                "-domain", host + ".example.test", "-answers", "8.8.8.8", *flags))
        require(result["offline"] and result["decision"] == expected, f"{vm} API expected {expected}")
    print("PASS per-site methods and paths, managed API preview and offline service gate")

    sse = ROOT / "examples/sse.json"
    summary = json.loads(cli("check", "-config", sse))
    require(summary["policy_valid"] and summary["serve_requires_ca"], "SSE requires verified TLS")
    preview = cli("preview", "-config", sse)
    view, = json.loads(preview)["bindings"]
    service, = view["managed"]
    path = "/v1/chat/completions"
    require(service["response"] == "sse-v1" and service["injection"] == "bearer"
            and service["api"] == [{"method": "POST", "path": path}]
            and view["required_check"] == "service_check" and view["domains"][0]["ports"] == [443]
            and "token_file" not in preview and "llm.json" not in preview,
            "SSE preview lost the managed API boundary or disclosed a credential file")
    for port, method, target, expected in [
            (443, "POST", path, "await_service_check"),
            (443, "GET", path, "deny"),
            (443, "POST", "/v1/models", "deny"),
            (80, "POST", path, "deny")]:
        result = json.loads(cli("decide", "-config", sse, "-vm", "vm-a", "-dst", f"8.8.8.8:{port}",
                                "-domain", "llm.example.test", "-answers", "8.8.8.8",
                                "-method", method, "-path", target))
        require(result["offline"] and result["decision"] == expected, f"SSE {method} {target} expected {expected}")
    unscoped = json.loads(sse.read_text())
    del unscoped["services"][0]["api"]
    invalid.write_text(json.dumps(unscoped))
    for command in ("check", "preview"):
        outcome = subprocess.run([binary, command, "-config", invalid], cwd=work,
                                 capture_output=True, timeout=10)
        require(outcome.returncode == 1 and not outcome.stdout and b"llm.json" not in outcome.stderr,
                f"SSE {command} accepted an unscoped service or exposed the credential path")
    print("PASS SSE service preview, explicit API scope and HTTPS-only offline decisions")

    bad = work / "duplicate.json"
    bad.write_text('{"generation":1,"generation":2,"bindings":[]}')
    error = subprocess.run([binary, "check", "-config", bad], cwd=work,
                           capture_output=True, timeout=10)
    require(error.returncode == 1 and not error.stdout, "invalid config must fail on stderr")
    event = json.loads(error.stderr)
    require(event["level"].lower() == "error" and event["time"], "missing error log")
    print("PASS anf usage, check, rules, 53 decisions, invalid snapshot and structured stderr")


def serve_checks(work):
    # Empty bindings exercise real signal handling without touching TAP or opening listeners.
    path = work / "empty.json"

    def publish(generation):
        staged = path.with_suffix(".next")
        staged.write_text(json.dumps({"generation": generation, "bindings": []}))
        staged.replace(path)

    def status(generation, phase):
        raw = subprocess.check_output([work / "anf", "status", "-state", str(path) + ".state"],
                                      cwd=work, timeout=10)
        receipt = json.loads(raw)
        require(receipt["kind"] == "anf-node-v1" and receipt["generation"] == generation and
                receipt["phase"] == phase and receipt["observed"] and receipt["runs"] == [] and
                receipt["audit_lost"] == 0 and "retired" not in receipt,
                f"bad status for generation {generation}, expected {phase}")

    command = [work / "anf", "serve", "-config", path]

    def serve(*generations):
        publish(generations[0])
        with subprocess.Popen(command, cwd=work, stderr=subprocess.PIPE,
                              stdout=subprocess.PIPE) as process:
            try:
                for index, generation in enumerate(generations):
                    if index:
                        publish(generation)
                        process.send_signal(signal.SIGHUP)
                    ready, _, _ = select.select([process.stderr], [], [], 10)
                    require(ready, "timed out waiting for snapshot acknowledgment")
                    event = json.loads(os.read(process.stderr.fileno(), 65536))
                    require(event["msg"] == "snapshot active" and event["generation"] == generation
                            and event["bindings"] == 0 and event["time"], "bad snapshot acknowledgment")
                    status(generation, "active")
                process.terminate()
                out, _ = process.communicate(timeout=10)
                require(process.returncode == 0 and not out, "serve did not shut down cleanly")
            finally:
                if process.poll() is None:
                    process.kill()
        status(generations[-1], "stopped")

    serve(1, 2)
    print("PASS serve startup, SIGHUP, snapshot acknowledgment and SIGTERM")
    replay = subprocess.run(command, cwd=work, capture_output=True, timeout=10)
    require(replay.returncode == 1 and not replay.stdout and
            "generation must strictly increase across restarts" in json.loads(replay.stderr)["error"],
            "restart did not reject the previously installed generation")
    status(2, "stopped")
    serve(3)
    print("PASS active and stopped receipts, restart replay rejection and higher generation recovery")


def matrix_checks():
    tests = subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", "test_trace", "test_plan"],
                           cwd=LAB / "policy-matrix", text=True, stderr=subprocess.PIPE, timeout=30)
    print(tests.stderr, end="", file=sys.stderr)
    tests.check_returncode()
    require("skipped" not in tests.stderr, "policy matrix test skipped")
    for name in ("test_dns_and_legacy", "test_http_receipt", "test_matrix_package", "test_matrix_drift"):
        require(any(line.startswith(name + " ") and line.endswith(" ... ok")
                    for line in tests.stderr.splitlines()), f"missing policy matrix test: {name}")
    print("PASS policy matrix packaging, audit trace correlation, legacy evidence and HTTP response origin")


def go_checks(work, plan):
    passed = set()
    for module in (ROOT, LAB / "datagrams", LAB / "policy-matrix/protocols"):
        tests = subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-json", "./..."],
                               cwd=module, text=True, stdout=subprocess.PIPE)
        for line in tests.stdout.splitlines():
            event = json.loads(line)
            if tests.returncode and "Output" in event:
                print(event["Output"], end="", file=sys.stderr)
            if "Test" in event:
                key = (event["Package"], event["Test"])
                require(event["Action"] != "skip", f"test skipped: {key}")
                if event["Action"] == "pass":
                    passed.add(key)
        tests.check_returncode()
    # A filtered Go run may succeed while selecting only part of the matrix.
    require(MATRIX in passed, f"missing mandatory end-to-end test: {MATRIX}")
    records = json.loads((work / "memory-results.json").read_text())
    require(len(records) == len(plan), "missing proxy results")
    for index, (row, record) in enumerate(zip(plan, records)):
        req = row["request"]
        suffix = f"{index:02d}_{row['phase']}_{row['vm']}_{req['kind']}"
        require((MATRIX[0], MATRIX[1] + "/" + suffix) in passed, f"missing test: {suffix}")
        require(record["passed"] is True and record["case"]["Request"]["ID"] == req["id"]
                and record["allowed"] is row["allow"]
                and record["upstream_dials"] == record["receipts"] == row["expected_receipts"],
                f"missing or inconsistent proxy evidence for {suffix}")
    print(f"PASS {len(records)} in-memory proxy cases with upstream receipt checks")
    require(REMOTE in passed, f"missing mandatory end-to-end test: {REMOTE}")
    for package, name in (
        ("cmd/anf", "TestTakeoverAdmission"),
        ("internal/takeover", "TestManagedIngress"),
        ("internal/ingress", "TestInstallAndVerifySlot"),
        ("internal/ingress", "TestVerifyRejectsDriftWithoutReinstall"),
        ("internal/node", "TestManagedReadbackBeforeActivation"),
    ):
        require(go_test(package, name) in passed, f"missing ingress check: {name}")
    print("PASS takeover admission, simulated kernel readback and drift checks")
    for name in ("TestSessionsSelectiveRevoke", "TestSessionsHTTPRecheck",
                 "TestSessionsTLSRevoke", "TestSessionsHTTPRevokesMixedAnswerInFlight",
                 "TestCancelPendingAuthorization", "TestQueuedFlowRevokedBeforeDispatch"):
        require(go_test("internal/proxy", name) in passed, f"missing revocation test: {name}")
    require(go_test("internal/node", "TestSelectiveReload") in passed,
            "missing live node reload test")
    print("PASS selective revocation on in-memory connections, queued work and TLS reload")
    for package, names in {
        "node": ["TestAcceptBackoffAndRevocation", "TestAcceptFailureIsolation",
                 "TestIsolatedListenerRecovery", "TestIsolationDuringRenewal", "TestBudgetAuditThrottling",
                 "TestTCPQuotaIsolationAndRevocation", "TestUDPQuotaReleaseAndListenerIsolation",
                 "TestTemplateReload", "TestTemplateFailureClosesOldPermissions",
                 "TestWildcardRollout", "TestWildcardSplitDNSIsolation", "TestWildcardManagedAudience",
                 "TestAPIRolloutAndTrial"],
        "budget": ["TestHierarchy", "TestTrafficWindow", "TestSharedBuffersAndReload", "TestAPIResponseBudget"],
        "proxy": ["TestHandshakeInputAndTimeout", "TestRevocationUnderHandshakeLoad",
                  "TestFragmentedTLSAndHTTP", "TestHTTPHeaderBounds", "TestHTTPOverloadBeforeDial",
                  "TestDNSBudgetAndDatagramTraffic", "TestMeteredRelay",
                  "TestDNSWildcard", "TestHTTP2WildcardAuthority", "TestSessionsHTTPWildcardRecheck"],
        "policy": ["TestCatalogCeilingsAndIsolation", "TestCatalogCIDRCoverage",
                   "TestPreviewAgainstRoute", "TestPreviewHints", "TestPreviewIndexedBindings",
                   "TestPreviewComparisonBudget", "TestPreviewMergedExclusions",
                   "TestWildcardDomains", "TestWildcardCeilings", "TestPreviewWildcardHints",
                   "TestAPISiteAdmission", "TestAPICeiling", "TestAPIMethodPath", "TestAPIAmbiguousRequests"],
    }.items():
        for name in names:
            require(go_test("internal/" + package, name) in passed, f"missing test: {name}")
    print("PASS listener isolation, resource limits, template revocation and preview checks")
    for package, names in {
        "cmd/anf": ["TestCommandHelp", "TestCommandFlags", "TestPollRecovery", "TestPollVersions", "TestLocalReload", "TestRolloutCLI", "TestLifecycleDispatch", "TestStatusFormats"],
        "cmd/anf-policy": ["TestPolicyCLIRejectsInvalidInput", "TestPolicyCLI", "TestPolicyCommandHelp"],
        "internal/source": ["TestAvailabilityClassification", "TestV2SnapshotBoundary", "TestV2CurrentRequiresPrivateTransport", "TestV2TemplateSummary"],
        "internal/hostv2": ["TestV2JournalReplay", "TestV2LocalIdentity", "TestV2RejectedReleaseSurvivesRestart",
                            "TestV2WorkerOptions", "TestV2DisconnectBoundary"],
        "internal/statefile": ["TestCheckpoint"],
        "internal/logging": ["TestDomainDisclosure", "TestDecisionReasons", "TestBoundedQueueAndLoss", "TestTrafficQueue", "TestAuditSinkFailure",
                             "TestControlQueuePriorityAndLoss", "TestControlQueueConcurrentClose",
                             "TestControlQueueWriteFailure"],
        "internal/proxy": ["TestRelayHalfClose", "TestManagedTLS", "TestManagedCheck", "TestManagedResponseContract",
                           "TestManagedCredentialBoundary", "TestManagedAPITLS", "TestAPISessionRevocation",
                           "TestManagedSSETLS", "TestManagedSSEFraming", "TestManagedSSEEcho",
                           "TestManagedSSEReject", "TestManagedSSERecheck", "TestManagedSSELifetime",
                           "TestManagedAPIResponse", "TestManagedAPIResponseDenials", "TestAPIContractAdmission",
                           "TestHTTP2DefaultAndCompatibility",
                           "TestHTTP2InvalidAuthorityAndScheme",
                           "TestHTTP2Streams", "TestHTTP2Revocation", "TestHTTP2RejectCleartext",
                           "TestHTTP2UpstreamALPN", "TestResolverGatewayE2E", "TestAuditDNSQueries", "TestAuditHTTPReuse", "TestPeerBoundaryAndAudit",
                           "TestQueuedRevocationReceipt", "TestRelayAuditOnRevocation",
                           "TestRevocationUnderAuditLoad"],
        "internal/authority": ["TestScheduleBoundaries", "TestLeaseHandoff",
                               "TestLostPolicyState", "TestPolicyServerE2E", "TestV2LifecycleLedger", "TestV2ProofAndRetirement", "TestV2LeaseAndApproval",
                               "TestV2RequestScope", "TestV2ConcurrentOwnership", "TestV2DestroyInterruptedPause"],
        "e2e/lab/cluster": ["TestSchedulerV2Contract", "TestSchedulerInventoryRejectsProtocolSelector",
                        "TestPrivateApprovalFixture", "TestLocalExperimentAPI", "TestManualActionsAreSerialized",
                        "TestDistinctHostIdentities", "TestSchedulerOwnsOnlyDedicatedIdleSchedule",
                        "TestGrantLifecycle", "TestReadAuthorization", "TestRestoreEvidence",
                        "TestWorkerCloseRequiresCleanupReceipt", "TestTransportPins",
                        "TestSnapshotPair", "TestSnapshotTransport"],
        "cmd/anf-ingress": ["TestIngressRequiresConfiguration", "TestIngressCLI"],
        "cmd/anf-exit": ["TestExitRequiresAuthority", "TestExitCLI"],
        "internal/publication": ["TestPublicationE2E"],
        "internal/egress": ["TestExitAdmission", "TestExitE2E", "TestExitCancelDuringDial"],
        "internal/resolver": ["TestResolverConfig", "TestResolverE2E"],
        "internal/node": ["TestAuditPolicyID", "TestRenewalPreservesOnlyEquivalentLiveGrant",
                          "TestManagedServiceBinding", "TestManagedServiceRejectsMismatch", "TestExitReload", "TestSharedCatalog", "TestSharedCatalogRejections",
                          "TestCatalogRetirement", "TestDeltaPublication", "TestDeltaManagedPause", "TestResolverBinding", "TestRolloutDiff",
                          "TestCandidateTrial", "TestRolloutBatch", "TestManagerAuditPressure", "TestCheckpointLifecycle", "TestCheckpointFailure",
                          "TestCleanupQuarantine", "TestOfflineDeadline", "TestTrustMonitor", "TestTrustFailureBeforeRenewal",
                          "TestEnvironmentException", "TestEnvironmentRejectsEscalation",
                          "TestEnvironmentActivation", "TestEnvironmentResolutionAndPreview",
                          "TestEnvironmentExclusionsOverrideApproval", "TestControlledDNSPreview"],
        "internal/issuer": ["TestTrustFileAdmission", "TestTrustRotationAndKeyIdentity",
                            "TestVerifyHostTrust", "TestIssuerTrustHandoffE2E"],
        "internal/ingress": ["TestV2RecoverReadOnly", "TestVerifiedDropCounters", "TestDropCountersFailClosed"],
        "internal/takeover": ["TestConcurrentDropReports", "TestDropReportsArePerSlotAndBounded"],
        "internal/runtimeid": ["TestOwnerPinRetainsAssignment"],
    }.items():
        for name in names:
            require(go_test(package, name) in passed, f"missing test: {package}.{name}")
    for case in ("shared_before_stop", "shared_after_restore", "pin_a_before_stop", "pin_a_on_b",
                 "pin_b_after_restore", "pin_b_rejects_a", "other_domain", "wrong_hostname"):
        require(go_test("internal/issuer", "TestIssuerTrustHandoffE2E/" + case) in passed,
                f"missing CA handoff handshake: {case}")
    print("PASS offline scheduler lifecycle, host separation and snapshot transport")
    print("PASS 8 TLS handshakes across shared-root and host-only trust modes")
    print("PASS remote policy service, checkpoints, outage handling, trust, environment and audit")
    if sys.platform.startswith("linux"):
        for name in ("TestHandoffCommands", "TestHandoffSector", "TestHandoffHTTPSIssuer"):
            require(go_test("e2e/lab/agent", name) in passed, f"missing lab guest check: {name}")
        require(go_test("internal/takeover", "TestIngressReadbackSizeLimit") in passed,
                "missing Linux ingress readback size limit test")
        for name in ("TestV2WorkerBoundary", "TestV2LiveOwnerBlocksDetach", "TestV2DisconnectRecovery"):
            require(go_test("internal/hostv2", name) in passed, f"missing v2 worker check: {name}")
        for name in ("TestWatchProcessExit", "TestWatchRejectsStaleBinding",
                     "TestVerifyOwnerRejectsStaleAndWrongNamespace"):
            require(go_test("internal/runtimeid", name) in passed,
                    f"missing Linux process check: {name}")
        print("PASS Linux pidfd process exit, isolation and stale identities")
    COVERAGE["check_coverage"](passed)
    print(f"PASS {sum('/' not in name for _, name in passed)} Go tests including remote policy E2E")


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="anf-e2e-") as tmp:
        work = Path(tmp).resolve()
        os.environ.setdefault("GOCACHE", str(work / "go-build"))
        os.environ.update(GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
                          GOFLAGS="", ANF_LAB_FIXTURES=str(work))
        subprocess.run([sys.executable, "-B", "-m", "unittest", "test_coverage"],
                       cwd=ROOT / "e2e", check=True)
        subprocess.run([sys.executable, "-B", "-m", "unittest", "test_renewal", "test_remote_check"],
                       cwd=ROOT / "e2e" / "approval", check=True)
        print("PASS lab lease publication and verification recovery")
        subprocess.run([sys.executable, "-B", "-m", "unittest", "test_worker_v2"],
                       cwd=LAB / "cluster", check=True)
        print("PASS v2 platform Worker checks")
        plan = fixtures(work)
        image_checks(work)
        cli_checks(work, plan)
        serve_checks(work)
        matrix_checks()
        go_checks(work, plan)


if __name__ == "__main__":
    main()
