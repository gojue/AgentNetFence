#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Isolated Ubuntu lab only. Never add these CAs to a real trust store.
set -euo pipefail
umask 077

if [[ $# != 1 && ( $# != 2 || $2 != --interactive ) || ! -d $1 || -L $1 ]]; then
    echo 'usage: bash certs.sh <new lab directory> [--interactive]' >&2
    exit 2
fi
# The long-lived interactive lab opts in explicitly. Ordinary E2E keeps
# the original short fixture lifetimes and does not inherit an environment flag.
root_days=3 host_days=2 origin_days=1
if [[ ${2:-} == --interactive ]]; then
    root_days=32 host_days=30 origin_days=30
fi
cd -- "$1"
files=(root.crt host.crt host.key origin-ca.crt origin.crt origin.key ca.pem)
for file in "${files[@]}"; do
    if [[ -e $file || -L $file ]]; then
        echo "refusing to replace $file" >&2
        exit 1
    fi
done

# Keep the temporary root signing key private and never publish it.
work=$(mktemp -d ./.lab-pki.XXXXXXXX)
trap 'rm -f -- "$work"/*; rmdir -- "$work"' EXIT
(
    cd -- "$work"
    # Go's x509 parser needs a named curve. LibreSSL may default to explicit parameters.
    keyopts=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes -sha256)
    openssl req -new -x509 "${keyopts[@]}" -days "$root_days" -set_serial 1 \
        -subj '/CN=AgentNetFence lab only root' -keyout root.key -out root.crt \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign'
    openssl req -new -x509 "${keyopts[@]}" -days "$root_days" -set_serial 4 \
        -subj '/CN=AgentNetFence lab service root' -keyout origin-ca.key -out origin-ca.crt \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign'

    cat > host.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
    cat > origin.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:alpha.test,DNS:beta.test,DNS:forbidden.test,IP:10.77.0.2
EOF
    for role in host origin; do
        openssl req -new "${keyopts[@]}" -subj "/CN=AgentNetFence lab only $role" \
            -keyout "$role.key" -out "$role.csr"
        chmod 0600 "$role.key"
    done
    openssl x509 -req -sha256 -in host.csr -CA root.crt -CAkey root.key \
        -days "$host_days" -set_serial 2 -extfile host.ext -out host.crt
    openssl x509 -req -sha256 -in origin.csr -CA origin-ca.crt -CAkey origin-ca.key \
        -days "$origin_days" -set_serial 3 -extfile origin.ext -out origin.crt
    openssl verify -CAfile root.crt host.crt
    openssl verify -CAfile origin-ca.crt origin.crt
    # Direct TCP relay tests require the origin root as well as the host
    # intermediate used for intercepted HTTPS. This bundle is lab-only.
    cat origin-ca.crt host.crt > ca.pem
)

# Hard links within this directory also fail if a destination appeared
# after preflight. GNU ln -T refuses to follow a directory as the target.
for file in "${files[@]}"; do
    if [[ $(uname -s) == Linux ]]; then
        ln -T -- "$work/$file" "$file"
    else
        ln -- "$work/$file" "$file"
    fi
done
