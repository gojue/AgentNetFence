#!/bin/bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Run once, as root in the isolated lab. Never import host credentials.
set -euo pipefail
umask 077
base=/opt/nglab-utm-live
cd "$base/build-login"
[[ $EUID == 0 && $PWD == "$base/build-login" && -f root/etc/debian_version ]]
grep -q 'Base system installed successfully' bootstrap.log
test "$(chroot root dpkg --print-architecture)" = arm64
chroot root /usr/bin/socat -V | grep -q 'define WITH_VSOCK'
test -x root/usr/bin/tini
test -x root/usr/sbin/sshd
test -x root/usr/bin/node
test -x root/usr/bin/python3
for slot in a b; do
    [[ ! -e "disk-$slot" && ! -e "$base/ssh-$slot.ext4" ]]
    ssh-keygen -lf "nglab-vsock-$slot.pub" | grep -q '(ED25519)'
done
# No host name resolution, host CA keys, password database or private SSH keys
# are copied into the image. The bootstrap tree is a fresh Debian install.
for slot in a b; do
    target=disk-$slot
    mkdir -m 755 "$target"
    cp -a --reflink=auto root/. "$target/"
    r=$PWD/$target
    test ! -L "$r/etc/hostname"
    echo sandbox-"$slot" > "$r/etc/hostname"
    printf '127.0.0.1 localhost\n127.0.1.1 sandbox-%s\n::1 localhost ip6-localhost\n' "$slot" > "$r/etc/hosts"
    if test -L "$r/etc/resolv.conf"; then unlink "$r/etc/resolv.conf"; fi
    printf 'nameserver 10.250.1.1\noptions timeout:2 attempts:1 no-aaaa\n' > "$r/etc/resolv.conf"
    chmod 644 "$r/etc/"{hostname,hosts,resolv.conf}
    if test -L "$r/etc/machine-id"; then unlink "$r/etc/machine-id"; fi
    openssl rand -hex 16 > "$r/etc/machine-id"
    chmod 444 "$r/etc/machine-id"
    install -m 755 guest-init.sh "$r/usr/local/sbin/nglab-init"
    install -m 755 rtc-sync.py "$r/usr/local/sbin/anf-rtc-sync"
    install -m 755 guest-services.sh "$r/usr/local/sbin/nglab-services"
    install -m 755 "$base/agent" "$base/datagrams" "$r/"
    install -d -m 755 "$r/etc/ng-lab"
    install -m 644 "$base/ca.pem" "$r/etc/ng-lab/ca.pem"
    install -m 644 "$base/host.crt" "$r/usr/local/share/ca-certificates/nglab-host.crt"
    install -m 644 "$base/origin-ca.crt" "$r/usr/local/share/ca-certificates/nglab-target.crt"
    chroot "$r" /usr/sbin/update-ca-certificates >/dev/null
    install -m 600 sshd_config "$r/etc/ssh/sshd_config"
    for old in "$r"/etc/ssh/ssh_host_*; do
        if test -f "$old"; then unlink "$old"; fi
    done
    ssh-keygen -q -N '' -t ed25519 -C "sandbox-$slot" -f "$r/etc/ssh/ssh_host_ed25519_key"
    cp "$r/etc/ssh/ssh_host_ed25519_key.pub" "host-$slot.pub"
    install -d -m 700 "$r/root/.ssh"
    install -m 600 "nglab-vsock-$slot.pub" "$r/root/.ssh/authorized_keys"
    # OpenSSH rejects locked accounts with UsePAM=no. Use a discarded random secret.
    openssl rand -base64 48 | openssl passwd -6 -stdin | sed 's/^/root:/' | chroot "$r" /usr/sbin/chpasswd -e
    mkdir -p "$r/run/sshd"
    chmod 755 "$r/run/sshd"
    chroot "$r" /usr/sbin/sshd -t
    find "$r/var/cache/apt/archives" -maxdepth 1 -type f -name '*.deb' -delete
    img="$base/ssh-$slot.ext4"
    truncate -s 3G "$img"
    mkfs.ext4 -q -m 1 -L "sandbox-$slot" -d "$r" "$img"
    e2fsck -fn "$img"
    chown nobody:kvm "$img"
    chmod 600 "$img"
    python3 - "$slot" "$base" "$img" <<'PY'
import json, sys
from pathlib import Path
slot, base, image = sys.argv[1:]
base = Path(base)
config = json.loads((base/f"firecracker-{slot}.json").read_text())
config["boot-source"] = dict(kernel_image_path=str(base/"Image"),
    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rootfstype=ext4 rw rootwait init=/usr/local/sbin/nglab-init")
config["drives"] = [dict(drive_id="rootfs", path_on_host=image, is_root_device=True, is_read_only=False)]
config["vsock"]["uds_path"] = str(base/f"ssh-{slot}/vsock")
dest = base / f"interactive-{slot}.json"
with dest.open("x") as out:
    json.dump(config, out, indent=2)
dest.chmod(0o644)
PY
    echo "disk $slot ready"
done
