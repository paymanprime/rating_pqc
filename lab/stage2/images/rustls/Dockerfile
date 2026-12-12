# rustls's tlsserver-mio example from a pinned tag, with rustls's default
# provider and groups (lab configuration 17). The tag's commit is checked.
ARG RUST_IMAGE=rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
FROM ${RUST_IMAGE} AS build
ARG RUSTLS_TAG=v/0.23.49
ARG RUSTLS_COMMIT=b2228364e2f5165f81be82d9d1e8f871a22cf190
RUN apt-get update && apt-get install -y --no-install-recommends git cmake clang build-essential ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "${RUSTLS_TAG}" https://github.com/rustls/rustls /rustls \
 && test "$(git -C /rustls rev-parse HEAD)" = "${RUSTLS_COMMIT}" \
 && cd /rustls && LOCK=$([ -f Cargo.lock ] && echo --locked) \
 && cargo build $LOCK --release -p rustls-examples --bin tlsserver-mio && cp target/release/tlsserver-mio /tlsserver-mio

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /key.pem -out /cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null
COPY --from=build /tlsserver-mio /usr/local/bin/tlsserver-mio
ENTRYPOINT ["tlsserver-mio", "--certs", "/cert.pem", "--key", "/key.pem", "--port", "443", "http"]
