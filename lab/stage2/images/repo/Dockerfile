# The code under test: labrun (the runner), lab (chain and drop
# configurations 19 and 21 to 31) and labgo (14, 15, 40), built from this
# repository with the pinned toolchain. Context: the repository root.
ARG GO_IMAGE=golang:1.27.5-trixie
FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go version && go build -trimpath -o /out/ ./cmd/lab ./cmd/labgo ./cmd/labrun

FROM debian:trixie-slim
COPY --from=build /out/ /usr/local/bin/
