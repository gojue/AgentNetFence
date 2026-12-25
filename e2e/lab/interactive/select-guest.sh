#!/bin/bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Switch one disposable guest without touching the gateway, its policy or the TAP.
set -euo pipefail
umask 077
cd /opt/nglab-utm-live
[[ $EUID == 0 && $PWD == /opt/nglab-utm-live && $(stat -c %u .) == 0 ]]
slot=$1
mode=$2
[[ $slot == a || $slot == b ]]
case "$mode" in
    interactive) config=interactive-$slot.json; dir=ssh-$slot; test -s "ssh-$slot.ext4";;
    original) config=firecracker-$slot.json; dir=fc-$slot; test -s initrd.cpio;;
    *) exit 2;;
esac
test -f "$config"
test "$(cat lab.state)" = vsock
unit=nglab-$slot.service
ns=ng-slot-$slot
grep -Fxq "$ns $(stat -Lc '%d:%i' /run/netns/$ns)" lab.namespaces
[[ $(systemctl show -p MainPID --value nglab-guard.service) == "$(cat guard.pid)" ]]
ip netns exec "$ns" nft list chain netdev sg_tap validate_frame >/dev/null
ip netns exec "$ns" nft list chain inet sg_slot intercept_tcp | grep -q 'tproxy ip to :15001'
[[ $(cat /sys/class/misc/kvm/dev) != '' ]]
if [[ $(systemctl show -p LoadState --value "$unit") != not-found ]]; then
    [[ $(systemctl show -p WorkingDirectory --value "$unit") == "$PWD" ]]
    pid=$(systemctl show -p MainPID --value "$unit")
    test "$(readlink /proc/"$pid"/exe)" = "$PWD/firecracker"
    test "$(stat -Lc '%d:%i' /proc/"$pid"/ns/net)" = "$(stat -Lc '%d:%i' /run/netns/"$ns")"
    if tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx "$PWD/$config" >/dev/null; then
        echo "Already selected"
        exit 3
    fi
    systemctl stop "$unit"
    for i in {1..50}; do
        [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] && break
        sleep .1
    done
fi
[[ $(systemctl show -p LoadState --value "$unit") == not-found ]]
[[ ! -L $dir ]]
install -d -m 700 -o nobody -g kvm "$dir"
if [[ -S $dir/vsock && ! -L $dir/vsock ]]; then unlink "$dir/vsock"; fi
[[ ! -L $dir/vsock && ! -e $dir/vsock ]]
base=$PWD
log=$base/$slot-$mode.log
# The same slot may have started before. A previous boot's ready line
# must never publish a new vsock endpoint.
offset=0
if [[ -f $log ]]; then offset=$(stat -c %s "$log"); fi
systemd-run --unit="$unit" --property=Type=exec --property="WorkingDirectory=$base" \
    --property="StandardOutput=append:$log" --property="StandardError=append:$log" \
    --collect --quiet "$(command -v ip)" netns exec "$ns" "$(command -v setpriv)" \
    --reuid=nobody --regid="$(stat -c %g /dev/kvm)" --clear-groups --no-new-privs \
    "$base/firecracker" --no-api --config-file "$base/$config"
for i in {1..120}; do
    if [[ -S $dir/vsock ]] && tail -c "+$((offset+1))" "$log" | grep -F 'agent ready on vsock' >/dev/null; then
        if [[ $mode == interactive ]]; then
            chgrp user1 "$dir/vsock" "$dir"
            chmod 620 "$dir/vsock"
            chmod 710 "$dir"
        fi
        ln -s "$dir/vsock" "$slot.next-socket"
        mv -Tf "$slot.next-socket" "$slot.sock"
        echo "$unit $mode ready"
        exit 0
    fi
    systemctl is-active --quiet "$unit" || break
    sleep .25
done
tail -12 "$log"
exit 1
