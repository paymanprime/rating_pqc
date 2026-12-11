# BoringSSL's bssl test server from a pinned release (lab configuration 16).
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${BASE} AS build
ARG BSSL_VERSION=0.20261208.0
ARG BSSL_SHA256=422f8e945310dfb2100521335623739108501440eb2ebdefc0bb68f060a695f6
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake ninja-build perl curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/bssl.tgz "https://github.com/google/boringssl/releases/download/${BSSL_VERSION}/boringssl-${BSSL_VERSION}.tar.gz" \
 && echo "${BSSL_SHA256}  /tmp/bssl.tgz" | sha256sum -c - \
 && mkdir /src && tar -xzf /tmp/bssl.tgz -C /src --strip-components=1 \
 && cmake -S /src -B /build -GNinja -DCMAKE_BUILD_TYPE=Release >/dev/null && ninja -C /build bssl >/dev/null

FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null && cat /key.pem /cert.pem > /server.pem
COPY --from=build /build/bssl /usr/local/bin/bssl
ENTRYPOINT ["bssl", "server", "-accept", "443", "-key", "/server.pem", "-curves", "X25519MLKEM768:X25519:P-256:P-384", "-loop"]
