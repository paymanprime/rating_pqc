# nginx built against a pinned OpenSSL 3.5 release (lab configurations 6 and 7).
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${BASE} AS build
ARG NGINX_VERSION=1.31.11
ARG NGINX_SHA256=70a9423c0adb82c6092ce2aed7b724c0fb5a50ca15749b1be36f5d76eb19915e
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl curl ca-certificates libpcre2-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/nginx.tgz "https://github.com/nginx/nginx/releases/download/release-${NGINX_VERSION}/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  /tmp/nginx.tgz" | sha256sum -c - \
 && curl -fsSL -o /tmp/openssl.tgz "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  /tmp/openssl.tgz" | sha256sum -c - \
 && mkdir -p /src/nginx /src/openssl && tar -xzf /tmp/nginx.tgz -C /src/nginx --strip-components=1 \
 && tar -xzf /tmp/openssl.tgz -C /src/openssl --strip-components=1 \
 && cd /src/nginx && ./configure --prefix=/opt/nginx --with-http_ssl_module --with-openssl=/src/openssl \
      --with-openssl-opt="no-tests no-docs" >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null

FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssl libpcre2-8-0 zlib1g && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null
COPY --from=build /opt/nginx /opt/nginx
COPY serve.sh /serve.sh
ENTRYPOINT ["/serve.sh"]
