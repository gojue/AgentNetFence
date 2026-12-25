# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline lease model for approval, file safety, expiry and recovery regression tests."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile


INTERVAL = 8
LEASE = 27
LIMIT = 8 << 20
IDENT = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}")
SCHEDULE = {"nodes", "placements", "grants", "deny", "internal"}
APPROVAL = SCHEDULE | {"revision", "approved_until"}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def positive(value):
    return type(value) is int and 0 < value < 1 << 64


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(data):
    raw = (json.dumps(data, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
    require(len(raw) <= LIMIT, "oversized document")
    return raw


def trusted(meta):
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o022, "untrusted file")


def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        trusted(os.fstat(stream.fileno()))
        raw = stream.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "missing or oversized document")
    return raw


def load(path):
    obj = json.loads(read(path).decode(), object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected JSON object")
    return obj


def replace(path, raw):
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
            candidate = Path(scratch) / "new"
            with candidate.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(candidate, path)
            os.fsync(directory)
    finally:
        os.close(directory)


@contextmanager
def writer(path):
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and not parent.st_mode & 0o077,
            "schedule requires a private directory")
    lock = path.with_name(path.name + ".renew.lock")
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(lock, flags | os.O_CREAT | os.O_EXCL, 0o600)
        new = True
    except FileExistsError:
        fd = os.open(lock, flags)
        new = False
    try:
        trusted(os.fstat(fd))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield new
    finally:
        os.close(fd)


def verify_owner(instance):
    """Tests inject process liveness. No access to the host is permitted here."""
    raise RuntimeError("offline test requires a simulated owner")


def inventory(bootstrap):
    cfg = load(bootstrap)
    owner = cfg["node"]
    require(IDENT.fullmatch(owner) and positive(cfg["min_generation"]), "invalid launch record")
    instances = {v["vm"]: v for v in cfg["instances"]}
    require(instances and len(instances) == len(cfg["instances"]) == len(
        {v["pid"] for v in instances.values()}) == len({v["slot"]["netns"] for v in instances.values()}),
        "empty or duplicate inventory")
    for vm, v in instances.items():
        require(IDENT.fullmatch(vm) and IDENT.fullmatch(v["run"]), "invalid VM or run")
    pem = read(Path(cfg["tls"]["cert"])).decode("ascii")
    identity = {"node": owner, "fingerprint": digest(ssl.PEM_cert_to_DER_cert(pem))}
    return instances, identity, cfg["min_generation"]


def check_approval(approval, instances, identity, now):
    require(approval.keys() == APPROVAL and positive(approval["revision"])
            and all(isinstance(approval[k], list) for k in SCHEDULE), "invalid approval format")
    require(approval["nodes"] == [identity], "unapproved node certificate")
    iso = approval["approved_until"]
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", iso),
            "approval requires an absolute UTC timestamp")
    until = datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    require(until > now, "approval expired")
    placements = {}
    for p in approval["placements"]:
        vm = p["vm"]
        require(vm in instances and vm not in placements and p == {
            "node": identity["node"], "vm": vm, "run": instances[vm]["run"]}, "invalid placement")
        placements[vm] = p
    seen = set()
    for grant in approval["grants"]:
        vm = grant["vm"]
        require(vm in placements and vm not in seen and all(
            grant[k] == value for k, value in placements[vm].items()), "invalid grant owner")
        require(grant.keys() <= {"node", "vm", "run", "rules", "state", "credential_refs", "policy_id"}
                and ("policy_id" not in grant or IDENT.fullmatch(grant["policy_id"]))
                and isinstance(grant["rules"], dict), "invalid grant fields")
        seen.add(vm)
    # The authoritative policy compiler checks rules, references and network
    # boundaries again. This helper cannot sign a new owner or pick a deadline.
    return until


class Publisher:
    """Reserve the next version durably before the policy service can read it."""
    def __init__(self, schedule, bootstrap, new):
        self.schedule = schedule
        self.state = schedule.with_name(schedule.name + ".renew.json")
        self.instances, self.identity, self.floor = inventory(bootstrap)
        self.pin = digest(encode([self.identity, self.instances]))
        self.next_due = 0
        if new:
            require(not self.state.exists() and not schedule.exists(), "unowned publisher files")
            self.record = dict(generation=self.floor - 1, revision=0, retired=[], observed=0)
        else:
            saved = load(self.state)
            require(set(saved) == {"generation", "revision", "retired", "observed",
                                   "inventory", "approval", "schedule"}
                    and saved["inventory"] == self.pin and positive(saved["generation"])
                    and positive(saved["revision"]) and saved["observed"] > 0
                    and set(saved["retired"]) <= self.instances.keys()
                    and digest(read(schedule)) == saved["schedule"],
                    "untrusted checkpoint or interrupted publication")
            self.record = saved

    def publish(self, approval, now, force=False):
        expiry = check_approval(approval, self.instances, self.identity, now)
        previous = self.record
        require(now >= previous["observed"], "system clock rolled back")
        signature = digest(encode(approval))
        revision = approval["revision"]
        require(revision > previous["revision"] or revision == previous["revision"]
                and previous["approval"] == signature, "stale or conflicting approval")
        # Omission after installation or loss of a process retires that run.
        # No subsequent file update can reassign a recycled PID to that run.
        retired = set(previous["retired"])
        retired.update(vm for vm, v in self.instances.items() if vm not in retired and not verify_owner(v))
        if not previous["revision"]:
            require(not retired, "missing VMM on first start")
        if (not force and now < self.next_due and revision == previous["revision"]
                and sorted(retired) == previous["retired"]):
            return None
        if previous["revision"]:
            require(digest(read(self.schedule)) == previous["schedule"] and load(self.state) == previous,
                    "publisher state changed outside the writer")
        generation = max(self.floor, previous["generation"] + 1)
        require(positive(generation), "generation out of range")
        deadline = datetime.fromtimestamp(min(expiry, now + LEASE), timezone.utc).isoformat()
        document = {k: approval[k] for k in SCHEDULE}
        document["generation"] = generation
        document["placements"] = [p for p in approval["placements"] if p["vm"] not in retired]
        document["grants"] = [dict(g, expires_at=deadline) for g in approval["grants"]
                              if g["vm"] not in retired]
        if previous["revision"]:
            old = load(self.schedule)["grants"]
            live = {g["vm"] for g in document["grants"]}
            retired.update(g["vm"] for g in old if g["vm"] not in live)
        retired.update(g["vm"] for g in document["grants"] if g.get("state") == "retired")
        raw = encode(document)
        record = dict(generation=generation, revision=revision, retired=sorted(retired),
                      inventory=self.pin, approval=signature, schedule=digest(raw), observed=now)
        replace(self.state, encode(record))
        replace(self.schedule, raw)
        self.record = record
        self.next_due = now + INTERVAL
        return dict(generation=generation, revision=revision, grants=len(document["grants"]),
                    expires_at=deadline, retired=len(retired))
