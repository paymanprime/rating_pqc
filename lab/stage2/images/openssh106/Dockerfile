# OpenSSH 10.6p1 from a pinned tag with a post-quantum host key (lab
# configuration 35). The key type is the first ML-DSA type the build lists.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build
ARG OPENSSH_TAG=V_10_6_P1
ARG OPENSSH_COMMIT=a8c72b842423f0774f542d3c2197247c3dd28d74
RUN apt-get update && apt-get install -y --no-install-recommends build-essential autoconf automake git ca-certificates libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "${OPENSSH_TAG}" https://github.com/openssh/openssh-portable /src \
 && test "$(git -C /src rev-parse HEAD)" = "${OPENSSH_COMMIT}" \
 && cd /src && autoreconf -i >/dev/null && ./configure --prefix=/opt/openssh --sysconfdir=/etc/ssh >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install-nokeys >/dev/null

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 zlib1g && rm -rf /var/lib/apt/lists/* \
 && useradd -r -d /var/empty -s /usr/sbin/nologin sshd && mkdir -p /var/empty /etc/ssh
COPY --from=build /opt/openssh /opt/openssh
COPY --from=build /etc/ssh /etc/ssh
RUN t=$(/opt/openssh/bin/ssh -Q key | grep -i mldsa | head -1) && test -n "$t" \
 && /opt/openssh/bin/ssh-keygen -q -t "$t" -N '' -f /etc/ssh/ssh_host_pq_key \
 && /opt/openssh/bin/ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key && echo "host key type: $t"
ENTRYPOINT ["/opt/openssh/sbin/sshd", "-D", "-e", "-o", "HostKey=/etc/ssh/ssh_host_pq_key", "-o", "HostKey=/etc/ssh/ssh_host_ed25519_key"]
