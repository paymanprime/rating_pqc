#!/bin/sh
# Fetch the pinned Typst release and check it against its SHA-256 before
# anything runs it. Usage: fetch-typst.sh ARCH DEST
#   ARCH: x86_64 (CI tests) or aarch64 (the worker image)
#   DEST: where to put the typst binary
set -eu
VERSION=0.15.1
case "$1" in
  x86_64)  SUM=a6d077d0a95eed5a2eba715b2dae06be954f624ccbf85758a03f389ded33118c ;;
  aarch64) SUM=5aa8d74a3d906e60ea12a66ac2f37f8eef1b14cbad7182a745e393a10c23dcee ;;
  *) echo "usage: $0 x86_64|aarch64 DEST" >&2; exit 2 ;;
esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
name="typst-$1-unknown-linux-musl"
curl -fsSL --retry 3 -o "$dir/typst.tar.xz" "https://github.com/typst/typst/releases/download/v${VERSION}/${name}.tar.xz"
echo "${SUM}  $dir/typst.tar.xz" | sha256sum -c -
tar -xJf "$dir/typst.tar.xz" -C "$dir"
mkdir -p "$(dirname "$2")"
install -m 0555 "$dir/${name}/typst" "$2"
"$2" --version 2>/dev/null || true
