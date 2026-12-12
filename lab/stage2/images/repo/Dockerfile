# The code under test: labrun (the runner), lab (chain and drop
# configurations 19 and 21 to 31) and labgo (14, 15, 40), built from this
# repository with the pinned toolchain. Context: the repository root.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go version && go build -trimpath -o /out/ ./cmd/lab ./cmd/labgo ./cmd/labrun

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=build /out/ /usr/local/bin/
