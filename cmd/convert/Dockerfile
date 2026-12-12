# The converter's image (Stage 3 plan, "Uploads"): Poppler's command-line
# tools on Debian, and from Stage 4 LibreOffice without its GUI, for Word,
# Excel and PowerPoint files (macros off: convert/office.go), with the Go
# binary built outside (CGO_ENABLED=0) and copied in. The base is pinned by digest and the packages by a Debian
# snapshot date, both refreshed weekly by the refresh-pins workflow, so a
# rebuild from the same commit installs the same packages.
#
# Build (CI): go build -trimpath -o cmd/convert/convert ./cmd/convert, then
#   docker buildx build --platform linux/arm64 -f cmd/convert/Dockerfile cmd/convert
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG SNAPSHOT=20261207T000000Z
RUN set -eux; \
    rm -f /etc/apt/sources.list.d/*; \
    printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s trixie-security main\n' \
      "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends poppler-utils libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui; \
    apt-get purge -y --auto-remove; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man; \
    pdftoppm -v; \
    soffice --version

COPY convert /usr/local/bin/convert

# No shell needed at run time; the task definition also sets a read-only
# root file system, drops every capability and gives /tmp its own volume.
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/convert"]
