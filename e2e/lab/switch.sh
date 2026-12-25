#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in revoke|restore|grantip|dual|remove443|remove6379) ;; *) exit 2 ;; esac
pid=$(cat guard.pid)
test "$pid" = "$(systemctl show --property=MainPID --value nglab-guard.service)"
test "$(readlink "/proc/$pid/exe")" = "$PWD/anf"
generation=$(python3 configure.py "$1")
./anf check -config node.json >/dev/null
offset=$(stat -c %s guard.log)
kill -HUP "$pid"
# Decode only new, complete events. JSON member order varies by logger.
python3 - "$pid" "$generation" "$offset" <<'PY'
import json
import os
import sys
import time

pid, generation, offset = map(int, sys.argv[1:])
deadline = time.monotonic() + 8
with open("guard.log", "rb") as log:
    log.seek(offset)
    while time.monotonic() < deadline:
        pos = log.tell()
        line = log.readline()
        if not line.endswith(b"\n"):
            log.seek(pos)
            os.kill(pid, 0)
            time.sleep(0.1)
            continue
        if not line.startswith(b"{"):
            continue
        event = json.loads(line)
        if event.get("msg") == "snapshot active" and event.get("generation") == generation:
            sys.exit(0)
raise SystemExit("missing policy activation receipt")
PY
