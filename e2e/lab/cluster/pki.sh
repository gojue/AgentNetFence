#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Issue once in a private staging directory. Distribute each role separately.
# No root signing keys leave this directory. Never install a lab root globally.
set -euo pipefail
umask 077
if [[ $# != 1 || ! -d $1 || -L $1 ]]; then
    echo 'usage: bash pki.sh <empty private directory>' >&2
    exit 2
fi
cd -- "$1"
shopt -s dotglob nullglob
entries=(*)
if (( ${#entries[@]} )) || [[ $(python3 -c 'import os;print("%o" % (os.stat(".").st_mode & 0o777))') != 700 || ! -O . ]]; then
    echo 'expected an empty directory owned by the caller with mode 0700' >&2
    exit 2
fi

# Stage everything under the isolated directory. Only the designated public
# roots and endpoint credentials leave the staging area, never the root keys.
work=$(mktemp -d ./.cluster-pki.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
(
    cd -- "$work"
    mkdir -p out/{policy,node-a,node-b,foreign,origin,origin-b,scheduler}
    new_key() {
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$1"
    }

    create_root() {
        local role=$1 depth=$2
        openssl rand -hex 32 > "$role.pass"
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -aes-256-cbc \
            -pass "file:$role.pass" -out "$role.key"
        openssl req -new -x509 -sha256 -days 8 -key "$role.key" -passin "file:$role.pass" \
            -subj "/CN=ANF cluster lab $role root" -out "$role.crt" \
            -addext "basicConstraints=critical,CA:TRUE,pathlen:$depth" \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -addext 'subjectKeyIdentifier=hash'
    }

    # One ephemeral CSR and one fresh key per certificate, including the
    # separate management and signing identities of the same host.
    issue() {
        local role=$1 name=$2 key=$3 cert=$4
        new_key "$key"
        openssl req -new -sha256 -key "$key" -subj "/CN=$name" -out current.csr
        openssl req -in current.csr -noout -verify
        openssl x509 -req -sha256 -days 7 -in current.csr -extfile current.ext \
            -CA "$role.crt" -CAkey "$role.key" -passin "file:$role.pass" \
            -set_serial "0x$(openssl rand -hex 16)" -out "$cert"
    }

    create_root proxy 1
    create_root service 0
    create_root node 0
    cp proxy.crt out/proxy-root.crt
    cp node.crt out/policy/node-root.crt

    cat > current.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
    for node in node-a node-b; do
        dir="out/$node"
        issue proxy "ANF cluster lab $node" "$dir/intermediate.key" "$dir/intermediate.pem"
        openssl verify -trusted proxy.crt "$dir/intermediate.pem"
        end=$(openssl x509 -in "$dir/intermediate.pem" -noout -enddate)
        until_utc=$(python3 -c 'import sys,time,ssl;print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ssl.cert_time_to_seconds(sys.argv[1]))))' "${end#notAfter=}")
        fp=$(openssl x509 -in "$dir/intermediate.pem" -outform DER | sha256sum | cut -d' ' -f1)
        printf '{"node":"%s","fingerprint":"%s","expires_at":"%s","revoked":false}\n' \
            "$node" "$fp" "$until_utc" > "$dir/authorization.json"
    done

    issue_leaf() {
        local role=$1 name=$2 dest=$3 usage=$4 san=$5
        printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
            'keyUsage=critical,digitalSignature' "extendedKeyUsage=$usage" \
            "subjectAltName=$san" > current.ext
        issue "$role" "$name" "$dest.key" "$dest.crt"
    }
    # foreign has a valid ClientAuth chain but must never be registered with the controller.
    # It has no proxy intermediate and cannot sign any guest certificates.
    for node in node-a node-b foreign scheduler; do
        cp service.crt "out/$node/service-root.crt"
        issue_leaf node "$node" "out/$node/$node" clientAuth "DNS:$node"
        openssl verify -trusted node.crt -purpose sslclient "out/$node/$node.crt"
    done
    # Both ends of the tunnel use loopback. The ports need not match.
    issue_leaf service service out/policy/service serverAuth IP:127.0.0.1
    openssl verify -trusted service.crt -purpose sslserver -verify_ip 127.0.0.1 out/policy/service.crt
    # Each synthetic origin has an independent root and private key. Install
    # the corresponding directory as "origin" on the destination machine.
    for origin in origin origin-b; do
        create_root "$origin" 0
        dir="out/$origin"
        cp "$origin.crt" "$dir/ca.crt"
        issue_leaf "$origin" alpha.test "$dir/origin" serverAuth \
            DNS:alpha.test,DNS:beta.test,DNS:forbidden.test
        for host in alpha.test beta.test forbidden.test; do
            openssl verify -trusted "$dir/ca.crt" -purpose sslserver -verify_hostname "$host" "$dir/origin.crt"
        done
    done
)
mv -- "$work"/out/* .
