#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Dedicated, disposable Ubuntu ARM64 lab only. Does not use any external interface.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base=$PWD
[[ $EUID == 0 && $(uname -s) == Linux && $(uname -m) == aarch64 ]] || { echo 'Ubuntu Linux arm64 root required'; exit 1; }
[[ $base == /opt/nglab-* && $base =~ ^/opt/nglab-[a-zA-Z0-9_.-]+$ && $(stat -c %u .) == 0 ]] || { echo 'requires an isolated root-owned /opt/nglab-* directory'; exit 1; }
for bin in nft systemd-run python3 openssl ip unshare setpriv sysctl; do command -v "$bin" >/dev/null; done
mode=${1:-vsock}
managed=false
paired=false
if [[ $mode == managed ]]; then
    managed=true
    mode=vsock
    test -f managed_check.py
elif [[ $mode == paired ]]; then
    paired=true
    mode=vsock
    test -f paired_check.py
fi
[[ $mode == vsock || $mode == netns ]] || exit 2
test ! -e lab.state
sha256sum --check --strict SHA256SUMS
chmod 755 firecracker anf agent guestinit streamorigin datagrams
if [[ $mode == vsock ]]; then
    python3 - <<'PY'
import os,fcntl
fd=os.open("/dev/kvm",os.O_RDWR)
assert fcntl.ioctl(fd,0xae00,0)==12,"unexpected KVM interface"
os.close(fd)
PY
    test -c /dev/net/tun
    ./firecracker --version
    test -r Image
fi
for name in ng-slot-a ng-slot-b ng-edge ng-target ng-guest-a ng-guest-b; do
    if [[ -e /run/netns/$name || -e /etc/netns/$name ]]; then echo "name in use: $name"; exit 1; fi
done
for u in target datagrams guard a b replacement reuse; do
    [[ $(systemctl show -p LoadState --value "nglab-$u.service") == not-found ]] || exit 1
done
chmod 755 .
bash certs.sh "$base"
python3 configure.py init
./anf check -config node.json
if [[ $mode == vsock ]]; then
    python3 mkinitrd.py "$base"
    chmod 644 Image initrd.cpio firecracker-?.json
fi
printf '127.0.0.1 localhost\n10.77.0.2 alpha.test beta.test forbidden.test\n' > hosts
echo "$mode" > lab.state
# No default route from ng-edge. All application destinations are synthetic.
newns(){
    ip netns add "$1"
    printf '%s %s\n' "$1" "$(stat -Lc '%d:%i' "/run/netns/$1")" >> lab.namespaces
    ip -n "$1" link set lo up
}
unit(){
    local name=$1
    shift
    systemd-run --unit="nglab-$name" --property=Type=exec --property="WorkingDirectory=$base" \
        --property="StandardOutput=append:$base/$name.log" --property="StandardError=append:$base/$name.log" \
        --collect --quiet "$@"
    echo "$name" >> lab.units
}
wait_for(){
    for _ in $(seq 1 120); do
        if grep -Fq "$1" "$2" 2>/dev/null;then return;fi
        sleep .25
    done
    tail -12 "$2" >&2 || true
    return 1
}
newns ng-edge
newns ng-target
ip -n ng-edge link add uplink type veth peer name test0 netns ng-target
ip -n ng-edge addr add 10.77.0.1/30 dev uplink
ip -n ng-target addr add 10.77.0.2/30 dev test0
ip -n ng-edge link set uplink up
ip -n ng-target link set test0 up
# Passive observer in the isolated target. It has no drop/redirect verdicts.
ip netns exec ng-target nft -f - <<'NFT'
table inet nglab_observe {
    counter upstream_syn {}
    counter upstream_udp {}
    chain observe {
        type filter hook input priority filter; policy accept;
        iifname "test0" ip daddr 10.77.0.2 tcp flags & (syn | ack) == syn counter name upstream_syn
        iifname "test0" ip daddr 10.77.0.2 udp dport { 443, 8443 } counter name upstream_udp
    }
}
NFT
if $paired; then
    # A second local destination for raw TCP only. Preserve the original
    # host table, address pair, and counters used by all baseline checks.
    ip -n ng-target addr add 10.77.0.6/32 dev test0
    ip -n ng-edge route add 10.77.0.6/32 via 10.77.0.2 dev uplink
    ip netns exec ng-target nft -f - <<'NFT'
add counter inet nglab_observe paired_syn
add rule inet nglab_observe observe iifname "test0" ip daddr 10.77.0.6 tcp flags & (syn | ack) == syn counter name paired_syn
NFT
    unit target "$(command -v ip)" netns exec ng-target "$base/streamorigin" paired
else
    unit target "$(command -v ip)" netns exec ng-target "$base/streamorigin"
fi
wait_for 'origin ready' target.log
unit datagrams "$(command -v ip)" netns exec ng-target "$base/datagrams" serve
wait_for 'datagrams ready' datagrams.log
for x in a b; do
    ns=ng-slot-$x
    newns "$ns"
    ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=0
    if [[ $mode == vsock ]]; then
        ip -n "$ns" tuntap add dev tap0 mode tap user nobody
    else
        newns "ng-guest-$x"
        ip -n "$ns" link add tap0 type veth peer name eth0 netns "ng-guest-$x"
    fi
    ip -n "$ns" addr add 10.250.1.1/24 dev tap0
    ip -n "$ns" link set tap0 up
    if $managed; then continue; fi
    ip -n "$ns" route add local 0.0.0.0/0 dev lo table 1047
    ip -n "$ns" rule add pref 1047 fwmark 0x4e47/0xffffffff lookup 1047
    ./anf rules -config node.json -vm "vm-$x" > "$x.nft"
    ip netns exec "$ns" nft -c -f "$x.nft"
    ip netns exec "$ns" nft -f "$x.nft"
    # Observe test datagrams before sg_tap. The normal policy still runs at -500.
    ip netns exec "$ns" nft -f - <<'NFT'
table netdev nglab_watch {
    counter udp_probe {}
    chain observe {
        type filter hook ingress device "tap0" priority -510; policy accept;
        ip daddr 10.77.0.2 udp dport { 443, 8443 } counter name udp_probe
    }
}
NFT
    ip netns exec "$ns" nft list ruleset > "$x.rules"
done
start_guard(){
    # Private mount namespace: the machine's /etc/hosts and system CA store are never edited.
    unit guard "$(command -v ip)" netns exec ng-edge "$(command -v unshare)" --mount --propagation private \
        /bin/bash "$base/guard.sh" "$@"
    wait_for '"msg":"snapshot active"' guard.log
    systemctl show -p MainPID --value nglab-guard.service > guard.pid
    test "$(readlink "/proc/$(cat guard.pid)/exe")" = "$base/anf"
}
if ! $managed; then start_guard; fi
for x in a b; do
    if [[ $mode == vsock ]]; then
        install -d -m 0700 -o nobody -g "$(stat -c %g /dev/kvm)" "fc-$x"
        ln -s "fc-$x/vsock" "$x.sock"
        unit "$x" "$(command -v ip)" netns exec "ng-slot-$x" "$(command -v setpriv)" --reuid=nobody --regid="$(stat -c %g /dev/kvm)" --clear-groups --no-new-privs \
            "$base/firecracker" --no-api --config-file "$base/firecracker-$x.json"
    else
        guest=ng-guest-$x
        ip -n "$guest" link set eth0 address 02:00:00:00:01:02
        ip -n "$guest" addr add 10.250.1.2/24 dev eth0
        ip -n "$guest" link set eth0 up
        ip -n "$guest" route add default via 10.250.1.1
    fi
done
if [[ $mode == vsock ]];then
    for x in a b; do wait_for 'agent ready on vsock' "$x.log";done
fi
if $managed; then
    # The trusted guest agent has no external requests until both VMMs have
    # been pinned and all sockets and routes read back by the guard.
    touch disposable-managed
    python3 -B managed_check.py inventory
    start_guard managed
fi
ANF_CA="$base/ca.pem" python3 check.py "$base" --mode "$mode"


if $managed; then
    python3 -B managed_check.py exit
    # Recreate the dedicated, now empty slot. Never edit an existing policy
    # namespace in place. Keep the original guard running for the neighbor.
    ns=ng-slot-a
    identity=$(stat -Lc '%d:%i' "/run/netns/$ns")
    grep -Fxq "$ns $identity" lab.namespaces
    test -z "$(ip netns pids "$ns")"
    ip netns delete "$ns"
    grep -Fvx "$ns $identity" lab.namespaces > lab.next
    mv lab.next lab.namespaces
    newns "$ns"
    ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=0
    ip -n "$ns" tuntap add dev tap0 mode tap user nobody
    ip -n "$ns" addr add 10.250.1.1/24 dev tap0
    ip -n "$ns" link set tap0 up
    install -d -m 0700 -o nobody -g "$(stat -c %g /dev/kvm)" fc-replacement
    sed 's@/fc-a/vsock@/fc-replacement/vsock@g' firecracker-a.json > firecracker-replacement.json
    chmod 644 firecracker-replacement.json
    ln -s fc-replacement/vsock replacement.sock
    unit replacement "$(command -v ip)" netns exec "$ns" "$(command -v setpriv)" --reuid=nobody \
        --regid="$(stat -c %g /dev/kvm)" --clear-groups --no-new-privs \
        "$base/firecracker" --no-api --config-file "$base/firecracker-replacement.json"
    wait_for 'agent ready on vsock' replacement.log
    python3 -B managed_check.py new
    unit reuse "$(command -v ip)" netns exec ng-edge "$(command -v unshare)" --mount --propagation private \
        /bin/bash "$base/guard.sh" replacement
    wait_for '"msg":"snapshot active"' reuse.log
    python3 -B managed_check.py verify
fi
