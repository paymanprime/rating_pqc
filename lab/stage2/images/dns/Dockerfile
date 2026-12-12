# BIND serving lab.test signed with one DNSSEC algorithm (lab configurations
# 38 and 39: 13 is ECDSA P-256 with SHA-256, 14 is ECDSA P-384 with SHA-384).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG DNSSEC_ALG=13
RUN apt-get update && apt-get install -y --no-install-recommends bind9 bind9-dnsutils && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /zones && cd /zones \
 && printf '$TTL 300\n@ IN SOA ns.lab.test. hostmaster.lab.test. 1 3600 600 86400 300\n@ IN NS ns.lab.test.\nns IN A 192.0.2.53\nwww IN A 192.0.2.80\n' > lab.test.db \
 && case "$DNSSEC_ALG" in 13) a=ECDSAP256SHA256;; 14) a=ECDSAP384SHA384;; *) exit 1;; esac \
 && dnssec-keygen -q -a "$a" -f KSK lab.test >/dev/null && dnssec-keygen -q -a "$a" lab.test >/dev/null \
 && for k in Klab.test.*.key; do echo "\$INCLUDE $k" >> lab.test.db; done \
 && dnssec-signzone -q -S -o lab.test lab.test.db >/dev/null \
 && printf 'options { directory "/zones"; listen-on { any; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; };\nzone "lab.test" { type primary; file "lab.test.db.signed"; };\n' > /etc/bind/named.conf \
 && chown -R bind /zones
ENTRYPOINT ["named", "-g", "-u", "bind", "-c", "/etc/bind/named.conf"]
