# Envoy with BoringSSL (lab configurations 10 and 11). The image tag is pinned
# in compose.yaml; the certificate comes from a Debian stage.
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS cert
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null && chmod 644 /key.pem /cert.pem
FROM ${ENVOY_IMAGE}
COPY --from=cert /cert.pem /key.pem /
COPY envoy-*.yaml /etc/envoy/
ENV ENVOY_UID=0
