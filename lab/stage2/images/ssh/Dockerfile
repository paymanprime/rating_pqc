# OpenSSH from Debian trixie (10.0p1) for lab configurations 32 to 34. Their
# probes arrive in R1; Stage 2 builds them so the R1 gate can start at once.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd && ssh-keygen -A
ENTRYPOINT ["sh", "-c", "sshd -V 2>&1 | head -1; exec /usr/sbin/sshd -D -e ${SSH_KEX:+-o KexAlgorithms=$SSH_KEX}"]
