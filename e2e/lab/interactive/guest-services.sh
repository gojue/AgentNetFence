#!/bin/bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# sshd listens only on guest loopback. No inbound port on eth0 or the host.
set -eu
/usr/sbin/sshd -t
supervise() {
    while true; do
        "$@" || true
        echo "Restarting $1" >&2
        sleep 2
    done
}
if [[ -f /usr/local/sbin/anf-rtc-sync && -r /sys/class/rtc/rtc0/since_epoch ]]; then
    supervise /usr/bin/python3 -B /usr/local/sbin/anf-rtc-sync --watch &
fi
supervise /agent serve &
supervise /usr/sbin/sshd -D -e &
supervise /usr/bin/socat VSOCK-LISTEN:2222,fork,max-children=16 TCP4:127.0.0.1:22 &
echo "nglab services started for $(hostname)"
wait
