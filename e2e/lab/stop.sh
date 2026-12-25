#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Only remove the lab-owned units and namespaces. Retain logs and credentials locally.
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD =~ ^/opt/nglab-[a-zA-Z0-9_.-]+$ && -f lab.state && $(stat -c %u .) == 0 ]] || exit 1
for name in replacement reuse a b guard datagrams target; do
    if grep -Fxq "$name" lab.units && [[ $(systemctl show -p WorkingDirectory --value "nglab-$name.service") == "$PWD" ]];then
        systemctl stop "nglab-$name.service"
    fi
done
# Names can be reused. Remove only the recorded device/inode pair once empty.
while read -r ns identity; do
    [[ $ns =~ ^ng-(slot-a|slot-b|guest-a|guest-b|target|edge)$ ]] || exit 1
    [[ -e /run/netns/$ns ]] || continue
    [[ $(stat -Lc '%d:%i' "/run/netns/$ns") == "$identity" ]] || exit 1
    [[ -z $(ip netns pids "$ns") ]] || exit 1
    ip netns delete "$ns"
done < lab.namespaces
