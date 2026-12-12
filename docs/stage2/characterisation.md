# Characterised lab results awaiting C's sign-off

Observed in CI lab run 48902180474 (commit f0faafd, 11 December 2026), all
configurations 1 to 31 passing. A characterised result is frozen only after
an independent check with OpenSSL 3.6 `s_client` and C's sign-off
(`manual-steps.md`, "Characterisation sign-off"). Fields already in the
expected file gate now; the others do not gate until C records them.

| Config | Server | P1a group | P4 class | P2 supported groups | Independent check so far |
|---|---|---|---|---|---|
| 2 | OpenSSL 3.6.5, `X25519MLKEM768:X25519` (one tuple) | X25519MLKEM768 | client-led | X25519MLKEM768, X25519 | `s_client` 3.6.5 with H1's to H3's offers agrees (locally, 11 Dec) |
| 5 | OpenSSL 3.5.5, `DEFAULT:-X448` | X25519MLKEM768 | client-led | X25519MLKEM768, X25519, P-256, P-384, P-521, ffdhe2048, ffdhe3072 | `s_client` 3.6.5 agrees (locally, 11 Dec). The defect flattens the default tuples, so the server never retries (H3 gets X25519); the same setting on 3.6.5 retries for the hybrid |
| 6 | nginx 1.31.11, OpenSSL 3.5.10, `X25519MLKEM768:X25519` | X25519MLKEM768 | client-led | X25519MLKEM768, X25519 | To do |
| 8 | HAProxy 3.4.0, OpenSSL 3.5.10, `X25519MLKEM768:X25519` | X25519MLKEM768 | prefers-hybrid | X25519MLKEM768, X25519 | To do. Differs from 6 on the same library; HAProxy sets server preference by default |
| 10 | Envoy 1.39.6 (BoringSSL), `X25519MLKEM768, X25519` | X25519MLKEM768 | retries-for-hybrid | X25519MLKEM768, X25519 | To do |
| 12 | Caddy 2.11.9 (Go 1.27.5), defaults | (specified) | (specified) | X25519MLKEM768, X25519, P-256 | To do. Caddy's default list leaves out P-384 |
| 16 | BoringSSL 0.20261208.0 `bssl server`, `X25519MLKEM768:X25519:P-256:P-384` | X25519MLKEM768 | retries-for-hybrid | X25519MLKEM768, X25519, P-256, P-384 | To do |
| 17 | rustls 0.23.49 `tlsserver-mio`, defaults | X25519MLKEM768 | retries-for-hybrid | X25519MLKEM768, X25519, P-256, P-384 | To do |

Configurations 2 and 5 already carry these values in their expected files;
for 6, 8, 10, 12, 16 and 17 the fields in `characterise` are still open.
