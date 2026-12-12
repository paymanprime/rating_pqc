# Stage 1 decisions

Where the build differs from the Stage 1 plan, or settles something the plan
left open, and why.

## Libraries

- **One third-party module: `github.com/lib/pq` (v1.12.3), for PostgreSQL.**
  Stage 0 used the standard library only because the Go module proxy was not
  reachable. Modules on GitHub can be fetched directly; `lib/pq` has no
  dependencies of its own, and CI verifies its checksum against
  sum.golang.org. `pgx` (and so River) needs `golang.org/x/...` modules,
  which cannot be fetched from the build workspace, and River needs Go 1.26.
- **A job queue of our own (`internal/jobq`) in place of River.** It gives
  the property the plan relies on: a handler's database changes and the
  job's completion commit in one transaction. Jobs are unique by kind and
  key (every enqueue is idempotent), claimed with `FOR UPDATE SKIP LOCKED`
  under a lease, retried with backoff, and can snooze or fail permanently.
  Tested against PostgreSQL, including two workers running 60 jobs exactly
  once.
- **A migration runner of our own (`store`) in place of goose.** Numbered SQL
  files, each in its own transaction, under an advisory lock.
- **IDNA of our own (`discovery/idna`) in place of `golang.org/x/net/idna`.**
  An RFC 3492 codec, checked against RFC 3492's and IANA's test names and
  fuzzed. It is stricter than UTS #46: compatibility characters (ligatures,
  enclosed and mathematical letters, presentation forms) and invisible
  characters are refused with a reason rather than mapped; fullwidth ASCII
  and the ideographic full stops are mapped. Labels are not NFC-normalised
  and the bidi and contextual rules are not applied: a name typed in an
  unusual form maps to a name that does not resolve, and is reported as not
  found. Nothing unsafe can come of it, because addresses are guarded.
- **Our own DNS client (`discovery/dnsq`).** The standard resolver returns
  only the final canonical name; the plan keeps the whole CNAME chain,
  where CDNs often show.

## Classifier

- **Constraint sets.** All the plan's kinds are evaluated. Browser-version
  bounds are evaluated for Chrome 164 for both the paths valid now and those
  valid at the cutoff, as the plan says; missing version components count as
  zero, so "164" is below "164.0.7000". SCT times come from the leaf's
  embedded list and from the handshake; SCT signatures are not checked (a CA
  would have to embed false SCTs in a certificate it signed). The MTC serial
  bounds are ignored for classical anchors, as `root_store.proto` says.
- **Review.** An endpoint goes to review when the enumeration reaches a
  bound, and also when a path runs through an anchor that is outside its
  validity (now or at the cutoff) without `enforce_anchor_expiry`, or that
  carries X.509 constraints without `enforce_anchor_constraints`: Chrome and
  Go could judge those paths differently.
- **Issuer fetches.** Probe hosts hold no root store, so the classifier
  decides which endpoints need a fetch and sends one fetch group through a
  probe host (one round per check, at most two fetches per endpoint). The
  group carries the SHA-256 of every anchor subject, so the prober chases a
  fetched certificate's own issuer URL only while that issuer is not an
  anchor. Fetched certificates are used only if no served path is valid now;
  a path that needs one earns INC.
- **Several chains.** Every distinct chain an endpoint served is classified,
  and the endpoint takes the highest priority: B, then D, then C, then E,
  then A. The plan orders B, D, C and A; E is placed above A because an
  address that serves no valid chain today matters more than one that is
  fine.
- **PQF** needs the browser-like probe to fail from both regions while the
  classical control succeeds, as planned, or the browser-like probe to fail
  with a TLS alert (an alert is the server's deliberate answer and is not
  retried, so a second region never tries).
- **CTD** compares the issuing-CA key of the newest certificate logged for
  the host with the issuing CA actually served.

## Probes

- **Every binary pins `tlsdemote256ecc=0`, and the prober checks it.** Go
  1.27 moves P-384 ahead of X25519 and P-256 in every hello and in every
  server's preference, unless a binary carries `//go:debug
  tlsdemote256ecc=0`. Stage 0 pinned it only in the golden test. Each command
  under `cmd/` now has a `godebug_go127.go`, and so does every test package
  that makes handshakes. `TestEveryBinaryPins` fails if one is missing. At
  start-up the prober captures its own hellos with `tlsconfig.CheckOrder` and
  refuses to run if their order differs from the reviewed table, and so does
  `selfcheck`. The mutation check in CI proves `CheckOrder` catches a missing
  pin.
- **`ConnectionState.HelloRetryRequest`** arrived in Go 1.26 and
  `ConnectionState.CurveID` in Go 1.25; both are behind build tags, and the
  transcript parser gives the same facts independently on any release. A
  disagreement is recorded with the observation.
- **The large-hello proxy for PQF must drop hellos over about 1 KB, not
  1,500 bytes.** Go's P1a hello is 1,488 bytes on the wire (P1c is 266), so a
  1,500-byte threshold would let it through. The tests use 1,024.
- **FIFO queues, grouped by address.** The plan sends each address group to
  one probe host per region so that one limiter sees all traffic to an
  address. With two hosts reading a shared queue, a FIFO queue whose message
  group is the destination address gives exactly that: SQS hands an
  address's groups to one consumer at a time. The deduplication ID is the
  group and attempt, so a resend after a crash is dropped.
- **Rate limits as spacing.** The limiter keeps minimum gaps (1 s per
  virtual host, 100 ms per address, 20 ms per CDN address), reserved only
  while the in-flight permit is held and measured from the moment each
  connection starts. That is stricter than a token bucket with a burst.
- **The prober learns its source address from instance metadata** (one
  daemon definition serves every host); `PQR_SOURCE_ADDR` overrides it.
- **Our own VPC ranges** (10.40.0.0/16 for the application, 10.50 and
  10.51 for the probes) are refused by every guard, in addition to the
  special-purpose ranges, which already contain them.

## Discovery

- **Budget.** Planning reserves two pages a domain against the hour's
  whole-domain budget (the plan's estimate, to be confirmed by the Stage 0
  smoke run); each discover job then corrects the hour's count with the
  pages it actually fetched. The budget and the 24-hour cache are in the
  database, shared by both workers; each worker's own limiter takes half the
  API's per-second and per-minute rates.
- **Ranking needs answers.** Hosts are taken in score order and resolved
  lazily, so a name that does not resolve does not take a place; the issuer
  coverage takes the best-scored host of each issuer that does resolve. At
  most 150 lookups a domain.
- **The 500 cap** keeps at least five hosts a domain and shares the rest in
  proportion to the hosts each domain kept (at most 25), largest remainder
  first.
- **A stale deny list in the application** does not stop discovery: the
  probe hosts hold their own copy and refuse to probe without a current one.
  Discovery uses the list only to skip names early.
- **Opted-out names.** A typed host or domain on the deny list is listed as
  not measured ("opted out"); other discovered names on it are skipped.

## Pipeline and web

- **Tokens.** Verification tokens are 32 random bytes. Status and report
  tokens are HMAC-SHA256 of the check ID under a secret key: they are just
  as unguessable, and can be derived again for the redirect after
  verification and for a retried or corrected email, so nothing but their
  SHA-256 is ever stored.
- **Corrected reports.** `admin rerun` raises the check's revision, so
  rendering and delivery run again under new job keys; the link stays the
  same. `admin review resolve` records who resolved an endpoint and reruns
  the report.
- **Migrations before code.** The plan runs migrations as a one-off task
  before the services update. Doing that from the deploy would make the
  reviewed plan stale, so each web and worker task instead starts with a
  short init container from the admin image that applies the migrations
  (idempotent, advisory-locked). Every task therefore finds the schema it
  needs; migrations stay additive.
- **The canary is a job.** Each hour the worker judges the previous canary
  against the lab matrix and our own site (class A, hybrid), publishes
  `CanaryFailed` and `CanaryClassChanged`, and starts the next. The deploy
  runs `admin canary` after the services settle and rolls web and worker
  back to their previous task definitions if it fails.
- **Report downloads.** The stored page links its files as `?download=pdf`
  (and so on), so it does not need to know its own token; `/r/TOKEN.pdf`
  works too. The status page refreshes with a `Refresh` header, since pages
  run no script.
- **Ten POSTs a minute per address** (IPv6 by /64) on top of the plan's
  quotas, against form floods.
- **PDF fonts.** IBM Plex Sans (SIL Open Font License) is vendored in
  `report/assets/fonts`; Typst runs with no system fonts, no package
  cache, a fresh directory and a 30-second limit. `PQR_PDF_OPTIONAL=true`
  (the first item in the plan's cut order) delivers HTML, CSV and JSON if
  the PDF fails, and says so in the report.
- **Typst in the worker image.** The build fetches the pinned release
  (checksum-verified, `scripts/fetch-typst.sh`) into the worker's `kodata`;
  ko places it at `/var/run/ko/typst`.

## Infrastructure

- **Probe-jobs queues use SQS-managed encryption** (they live in each probe
  region, away from the application key, and carry no requester data).
  So does the results-events queue, which S3 writes to.
- **Requester data is gone within 31 days.** The reports and results
  buckets expire objects after 30 days and old versions after one day; the
  purge job deletes a check's objects on day 30.
- **The lab host** is in the first probe region's VPC with its own ECS
  cluster, admitting only the probe hosts' addresses through a managed
  prefix list. Its PKI is kept on the host so a restart serves the same
  certificates; it publishes its roots to `results/lab/anchors.pem`.
- **Dead-letter alarms for the probe-jobs queues** are not created: they
  would need an alarm topic in each probe region. A group that fails five
  receives is also silent, and the watchdog resends or abandons it.
- **The Stage 0 placeholder `probe-jobs` queue** (standard, primary region)
  is removed; nothing used it.
- **Site certificate.** The Stage 0 `certrenew` job renews the site's P-384
  certificate in the application account (`CERT_PREFIX=site`, DNS-01 in the
  product zone, TXT records named `_acme-challenge` only).
