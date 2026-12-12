#!/bin/sh
# s_server serves one connection at a time, which is enough: labrun probes a
# configuration's hellos one after another.
set -e
# OSSL_SERVERPREF set: the server's order decides within a group tuple
# (SSL_OP_CIPHER_SERVER_PREFERENCE), for the Stage 4 configuration cases.
echo "OpenSSL $(openssl version) s_server, groups ${OSSL_GROUPS}${OSSL_SERVERPREF:+, server preference}"
exec openssl s_server -accept 443 -cert /cert.pem -key /key.pem -www -quiet -groups "${OSSL_GROUPS}" ${OSSL_SERVERPREF:+-serverpref}
