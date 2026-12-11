# Caddy built with the pinned Go 1.27.5 (lab configurations 12 and 13). The
# module version is pinned and verified against the Go checksum database.
ARG GO_IMAGE=golang:1.27.5-trixie
FROM ${GO_IMAGE} AS build
ARG CADDY_VERSION=v2.11.9
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN go install "github.com/caddyserver/caddy/v2/cmd/caddy@${CADDY_VERSION}" && /go/bin/caddy version

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null
COPY --from=build /go/bin/caddy /usr/local/bin/caddy
COPY Caddyfile.* /etc/caddy/
ENTRYPOINT ["sh", "-c", "exec caddy run --adapter caddyfile --config /etc/caddy/Caddyfile.${CADDY_MODE}"]
