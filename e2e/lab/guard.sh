#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Invoked by ubuntu.sh only after entering the isolated edge and mount namespaces.
set -euo pipefail
test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
test "$(stat -Lc '%d:%i' /proc/self/ns/net)" = "$(stat -Lc '%d:%i' /run/netns/ng-edge)"
mount --bind "$PWD/hosts" /etc/hosts
export SSL_CERT_FILE="$PWD/origin-ca.crt" GODEBUG=netdns=go
case "${1:-}" in
    managed) exec ./anf serve -config "$PWD/node.json" -takeover -inventory "$PWD/inventory.json" ;;
    replacement) exec ./anf serve -config "$PWD/replacement.json" -takeover -inventory "$PWD/replacement-inventory.json" ;;
    "") exec ./anf serve -config "$PWD/node.json" ;;
    *) exit 2 ;;
esac
