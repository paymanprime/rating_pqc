# Envoy with BoringSSL (lab configurations 10 and 11). The image tag is pinned
# in compose.yaml; the certificate comes from a Debian stage.
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39.6
FROM debian:trixie-slim AS cert
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null && chmod 644 /key.pem /cert.pem
FROM ${ENVOY_IMAGE}
COPY --from=cert /cert.pem /key.pem /
COPY envoy-*.yaml /etc/envoy/
ENV ENVOY_UID=0
