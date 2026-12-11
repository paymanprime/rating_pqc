ARG GO_IMAGE=golang:1.23.12-bookworm
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod main.go ./
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN go version && go build -o /go123 .
FROM debian:trixie-slim
COPY --from=build /go123 /usr/local/bin/go123
ENTRYPOINT ["go123"]
