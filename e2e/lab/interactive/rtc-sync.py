#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Correct a lagging Firecracker lab guest after a pause using its virtual RTC."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import socket
import time


def correct():
    rtc = int(Path("/sys/class/rtc/rtc0/since_epoch").read_text())
    lag = rtc - time.time()
    # The RTC is whole seconds. Never rewind time or trust a reset device.
    if lag < -3 or lag > 86400:
        raise RuntimeError("unsafe RTC offset, verify VM time with the host")
    if lag > 2:
        time.clock_settime(time.CLOCK_REALTIME, rtc)
    return dict(lag_before=round(lag, 3), lag_after=round(rtc - time.time(), 3))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", action="store_true")
    args = parser.parse_args()
    if socket.gethostname() not in ("sandbox-a", "sandbox-b") or os.geteuid():
        parser.error("only for root in the two interactive Firecracker guests")
    with open("/run/anf-rtc.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        first = True
        while True:
            delta = correct()
            if first or delta["lag_before"] > 2:
                print(json.dumps(delta), flush=True)
            if not args.watch:
                break
            time.sleep(30)
            first = False
