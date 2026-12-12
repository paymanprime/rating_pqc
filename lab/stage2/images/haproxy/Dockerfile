# HAProxy from a pinned tag, built against a pinned OpenSSL 3.5 release (lab
# configurations 8 and 9). The tag's commit is checked.
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${BASE} AS build
ARG HAPROXY_TAG=v3.4.0
ARG HAPROXY_COMMIT=64a335366dc1bb5431e28a75e3a22e4226ac9b8f
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl curl ca-certificates git \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/openssl.tgz "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  /tmp/openssl.tgz" | sha256sum -c - \
 && mkdir /src && tar -xzf /tmp/openssl.tgz -C /src --strip-components=1 \
 && cd /src && ./Configure --prefix=/opt/openssl --libdir=lib no-tests no-docs >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install_sw >/dev/null
RUN git clone --depth 1 --branch "${HAPROXY_TAG}" https://github.com/haproxy/haproxy /haproxy \
 && test "$(git -C /haproxy rev-parse HEAD)" = "${HAPROXY_COMMIT}" \
 && cd /haproxy && make -j"$(nproc)" TARGET=linux-glibc USE_OPENSSL=1 SSL_INC=/opt/openssl/include SSL_LIB=/opt/openssl/lib \
      USE_PCRE2= USE_LUA= >/dev/null && cp haproxy /opt/haproxy

FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null && cat /cert.pem /key.pem > /combined.pem
COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /opt/haproxy /usr/local/sbin/haproxy
ENV LD_LIBRARY_PATH=/opt/openssl/lib
COPY serve.sh /serve.sh
ENTRYPOINT ["/serve.sh"]
