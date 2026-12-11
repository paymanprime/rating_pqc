ARG GO_IMAGE=golang:1.23.12-bookworm@sha256:167053a2bb901972bf2c1611f8f52c44d5fe7e762e5cab213708d82c421614db
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod main.go ./
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN go version && go build -o /go123 .
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=build /go123 /usr/local/bin/go123
ENTRYPOINT ["go123"]
