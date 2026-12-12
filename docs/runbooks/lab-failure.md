# Runbook: the lab fails

The lab workflow (`lab, configurations 1 to 40`; `1 to 31` before Stage 3) runs on every pull request
that touches what it tests, on pushes to main and nightly. A failure on a
pull request blocks it; a nightly failure with no change of ours means
something outside moved.

1. Read the runner's lines in the job log: `FAIL` with the field, the
   expected value and the observed one, or `error:` when a server could not
   be reached. Every observation is in the `lab-observed` artifact.
2. **A server did not start** (`lab not ready after 5m0s: [labNN:443]`): the
   "Server logs" step shows why. A configuration error in an image is ours;
   fix the image.
3. **The image build failed**: a pinned source moved or vanished. Each source
   is pinned by checksum or commit; a mismatch is never fixed by updating the
   checksum without finding out why the published file changed.
4. **A specified result changed**: our prober or classifier changed
   behaviour. Treat it as a regression until shown otherwise.
5. **A characterised result changed**: the server software behaves
   differently (a base image refresh, for example). A frozen file changes
   only with a written reason in the pull request and C's review, after the
   new value is checked with OpenSSL 3.6 `s_client` (manual steps,
   "Characterisation sign-off"). Never regenerate the file.
6. **Configurations 32 to 40** build only nightly and do not gate until R1.
