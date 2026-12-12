# Postfix 3.10 from Debian trixie, linked to its OpenSSL 3.5 (lab configurations
# 36 and 37); STARTTLS on port 25.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /etc/postfix/key.pem -out /etc/postfix/cert.pem \
      -days 365 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test 2>/dev/null \
 && postconf -e myhostname=lab.test smtpd_tls_cert_file=/etc/postfix/cert.pem smtpd_tls_key_file=/etc/postfix/key.pem \
      smtpd_tls_security_level=may maillog_file=/dev/stdout
ENTRYPOINT ["sh", "-c", "[ -n \"$TLS_GROUPS\" ] && postconf -e \"tls_eecdh_auto_curves=$TLS_GROUPS\" tls_ffdhe_auto_groups=; postconf mail_version; exec postfix start-fg"]
