#!/bin/bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Minimal init for the two isolated Debian guests. devtmpfs is kernel-mounted.
set -eu
mount -t proc -o nosuid,nodev,noexec proc /proc
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
mount -t tmpfs -o nosuid,nodev,mode=0755 tmpfs /run
mkdir -p /dev/pts /dev/shm /run/sshd /run/lock
mount -t devpts -o gid=5,mode=0620,ptmxmode=0666,nosuid,noexec devpts /dev/pts
mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /dev/shm
ln -sfn /proc/self/fd /dev/fd
ln -sfn /proc/self/fd/0 /dev/stdin
ln -sfn /proc/self/fd/1 /dev/stdout
ln -sfn /proc/self/fd/2 /dev/stderr
hostname "$(cat /etc/hostname)"
ip link set lo up
test "$(cat /sys/class/net/eth0/address)" = 02:00:00:00:01:02
ip addr add 10.250.1.2/24 dev eth0
ip link set dev eth0 up
ip route add default via 10.250.1.1 dev eth0
exec /usr/bin/tini -- /usr/local/sbin/nglab-services
