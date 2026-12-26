#!/usr/bin/env bash
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
export LC_ALL=C
umask 022

version='^[vV](0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ $# != 2 || ! $1 =~ $version || -z $2 ]]; then
    echo "Usage: bash scripts/package-release.sh <vX.Y.Z|VX.Y.Z> <empty-output-dir>" >&2
    exit 2
fi

tag=$1
mkdir -p -- "$2"
out=$(cd -- "$2" && pwd -P)
shopt -s dotglob nullglob
contents=("$out"/*)
if (( ${#contents[@]} )); then
    echo "Output directory must be empty" >&2
    exit 1
fi

stage=$(mktemp -d "$out/.package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
for arch in amd64 arm64; do
    name="agentnetfence-$tag-linux-$arch"
    dir="$stage/$name"
    mkdir -p "$dir/examples"
    GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
        go build -mod=readonly -trimpath -buildvcs=false -o "$dir/" \
        ./cmd/anf ./cmd/anf-policy ./cmd/anf-ingress ./cmd/anf-exit
    cp LICENSE "$dir/"
    printf '%s\n' "$tag" > "$dir/VERSION"
    cp examples/{slots,templates,hints,api,credentials,sse}.json "$dir/examples/"
    COPYFILE_DISABLE=1 tar -czf "$stage/$name.tar.gz" -C "$stage" "$name"
done

cd "$stage"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum *.tar.gz > SHA256SUMS
else
    shasum -a 256 *.tar.gz > SHA256SUMS
fi
mv *.tar.gz SHA256SUMS "$out/"
