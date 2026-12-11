#!/bin/sh
# Build a static OpenSSL 3.6 command-line tool for the prober image: V1(b)'s
# reference client (Stage 2 plan, "Field agreement, V1(b)"). The release
# tarball is checked against the SHA-256 OpenSSL publishes before anything
# from it runs. Usage: build-openssl-static.sh ARCH DEST
#   ARCH: aarch64 (the prober image, cross-compiled) or x86_64 (local checks)
#   DEST: where to put the binary (cmd/prober/kodata/openssl lands at /var/run/ko/openssl)
# The V1(b) harness connects to an address, so the static binary never needs
# glibc's NSS for name lookups.
set -eu
VERSION=3.6.5
SUM=a2157c2830efdec3788939b00c9b0638306d3f0bbb76dc4832ee503bb397df98
case "$1" in
  aarch64) target=linux-aarch64; prefix=aarch64-linux-gnu- ;;
  x86_64)  target=linux-x86_64;  prefix= ;;
  *) echo "usage: $0 aarch64|x86_64 DEST" >&2; exit 2 ;;
esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
curl -fsSL --retry 3 -o "$dir/openssl.tgz" "https://github.com/openssl/openssl/releases/download/openssl-${VERSION}/openssl-${VERSION}.tar.gz"
echo "${SUM}  $dir/openssl.tgz" | sha256sum -c -
mkdir "$dir/src"
tar -xzf "$dir/openssl.tgz" -C "$dir/src" --strip-components=1
cd "$dir/src"
./Configure "$target" ${prefix:+--cross-compile-prefix=$prefix} no-shared no-dso no-engine no-tests no-docs -static --openssldir=/var/run/ko >/dev/null
make -j"$(nproc)" build_programs >/dev/null 2>&1 || make -j"$(nproc)" >/dev/null
"${prefix}strip" apps/openssl
cd - >/dev/null
mkdir -p "$(dirname "$2")"
install -m 0555 "$dir/src/apps/openssl" "$2"
file "$2" 2>/dev/null || true
