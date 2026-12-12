# OpenSSL s_server from a pinned release (lab configurations 1 to 5 and 18).
# The tarball's SHA-256 is checked against the value in compose.yaml, which
# matches the .sha256 file OpenSSL publishes with the release.
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${BASE} AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/openssl.tgz "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  /tmp/openssl.tgz" | sha256sum -c - \
 && mkdir /src && tar -xzf /tmp/openssl.tgz -C /src --strip-components=1 \
 && cd /src && ./Configure --prefix=/opt/openssl --libdir=lib no-tests no-docs >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install_sw install_ssldirs >/dev/null

FROM ${BASE}
COPY --from=build /opt/openssl /opt/openssl
ENV PATH=/opt/openssl/bin:$PATH LD_LIBRARY_PATH=/opt/openssl/lib
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null
COPY serve.sh /serve.sh
ENTRYPOINT ["/serve.sh"]
