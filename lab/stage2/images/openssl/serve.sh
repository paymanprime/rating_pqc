#!/bin/sh
# s_server serves one connection at a time, which is enough: labrun probes a
# configuration's hellos one after another.
set -e
echo "OpenSSL $(openssl version) s_server, groups ${OSSL_GROUPS}"
exec openssl s_server -accept 443 -cert /cert.pem -key /key.pem -www -quiet -groups "${OSSL_GROUPS}"
