# Stage 6 decisions

Where the build differs from the Stage 6 plan
(`pqc_rating_stage6_enterprise_data_api.tex`) or its starter kit, or
settles something they left open, and why. The earlier stages' decisions
still hold.

## Custom profiles (T-1)

- **A custom profile is named `custom/<tenant>/<name>`** and each version
  is a row (`1.0.0`, `1.1.0`, ...). The tenant's profile names the active
  version, so every rating made under it recomputes by name and hash, as
  the published profiles do. The database refuses a tenant's use of
  another tenant's profile, or of a draft.
- **Approval needs a second owner and a stored preview.** The author
  cannot approve; the database refuses an activation without both, and an
  active version's body never changes. A later version retires it.
- **The preview runs in the worker** on the tenant's own portfolio, under
  the tenant's method, and records Kendall's tau, the mean change and the
  band changes. The plan's thresholds are shown, not enforced: an owner may
  approve a profile that moves bands, having seen it.

## Directory sync (T-2)

- **The owner never types a directory's identifier.** Linking lists the
  directories of the organisation the tenant's single sign-on connection
  belongs to at the broker, and links the active one. A tenant cannot link
  another organisation's directory, and an event whose organisation is not
  the directory's is skipped.
- **One Events API cursor per stack**, not per directory: the broker's
  events are the environment's, and each is routed to its tenant by
  directory (`dsync_routes`, which also leaves out tenants that have moved
  to the other stack). A directory linked late is seeded by a listing at
  once (its earlier events went past the cursor).
- **The mirror is kept apart from its effect.** The directory's users,
  groups and memberships are mirrored as the broker reports them, each
  with the time of its last event; a pass then compares each mirrored
  person's role with the tenant's user and grants, changes or removes
  through two database functions only the worker may call. The kit's
  reconciler is kept for the mirror, with three changes: group names are
  kept, a membership counts only while its group exists (so a late
  "added" to a deleted group grants nothing), and a group first named by
  a membership event exists.
- **Mass removal: more than a fifth of the tenant's users, and at least
  three**, losing access in one pass pauses removals; below three, a small
  tenant's single leaver would pause it. Losing every mapped group counts
  as a removal, as being suspended does. Held people keep their access
  until an owner applies the removals; anyone the directory gives a role
  again leaves the hold by itself. A deleted directory still applies.
- **Removal revokes personal API keys for everyone, not only through the
  directory.** The `user_removed` trigger now revokes the keys a removed
  user made, unless they are service keys. Service keys are new: chosen
  when a key is made, or a personal key converted by an owner; a service
  key keeps working when its maker leaves (`api_key_lookup`).
- **People who were there before the directory stay** ("people not in
  your directory" on the page); an owner may remove them. With a directory
  linked, invites and role changes are refused, and single sign-on
  provisions nobody: it signs in the users the directory (or the tenant)
  already has, with their role.
- **After a directory is unlinked, or deleted at the broker**, single
  sign-on provisions from claims again, as before linking: the identity
  provider still decides who may sign in, and the tenant's owners manage
  roles on the users page.
- **A role downgrade does not revoke keys**: a key's scope was granted
  when it was made, and the owner sees each key's maker on the API page.
- **The nightly comparison is the drift check**: it lists the directory's
  users (with their groups) and groups, and applies the differences as
  events dated at the listing, under the same rules. A pass that fails for
  one tenant is retried once and then skipped so the others go on
  (`DsyncTenantFailures`); the comparison repairs it.

## The audit log (T-3)

- **The canonical form has nine fields**: the plan's eight and `detail`,
  so the export carries every field the portal shows and an edited detail
  breaks the chain.
- **The Stage 3 log is closed, not migrated.** Its head is in
  `audit.legacy`, signed once by the checkpoint job (as tenant
  `ffffffff-ffff-ffff-ffff-ffffffffffff`), and each chain's first record
  names it. A tenant's Stage 3 records download as before
  (`/app/audit/stage3.csv`).
- **Supplier and staff records go to a platform chain** (the nil tenant),
  readable by each supplier for its own records.
- **Checkpoints carry Ed25519 beside ML-DSA-65**, from a KMS key only the
  signing service may use, so a verifier without ML-DSA can check them.
  The published verifier accepts either.
- **Delivery to a customer's bucket is daily**, under
  `pqr-audit/<tenant>/`, with the checkpoints covering each delivery. The
  bucket policy the screen gives admits our worker under the tenant's own
  prefix only, so naming another organisation's bucket delivers nothing.
  The worker may put objects in buckets outside our account under
  `pqr-audit/` and nowhere else outside it.
- **Parquet is cut** (the plan's cut order, item 1): the export is OCSF
  JSON lines.
- **Tenant moves carry the chain verbatim** (an import mode only the
  owner role may use), with its checkpoints; the stack the tenant left
  purges them in a purge mode allowed only once the directory says the
  tenant lives elsewhere.

## The data API (D-1, D-2)

- **A separate grant table, `platform_grant`,** rather than Stage 3's
  `release_grant` extended: the buyer-facing policies that read release
  grants stay as they were, and a platform's grant can never be read as a
  buyer's.
- **The role is `pqr_platform`**, not the kit's `platform_api`. The
  application may switch to it for a request (`GRANT ... WITH INHERIT
  FALSE, SET TRUE`) and holds none of its rights otherwise. It reads chosen
  columns of `supplier`, `grade_queue`, `artefact`, `endpoint`, `target`,
  `observation`, `observation_state`, `platform_grant` and `platform`, and
  nothing else; the policies decide which rows.
- **Graded evidence is `grade_queue` rows in state `graded`**; a grade's
  "kind" is its question. The passage relied on, the reason and who graded
  are not readable. A document is served only under a grant that names it,
  as page images, as the buyer portal serves it. An all-evidence grant
  names no document.
- **Observations need an all-evidence grant**, and only of endpoints that
  are public or that the supplier declared; never one a buyer attributed.
- **The API is under `/data/v1/` on the main host**, with its own keys
  (`pqd_...`, two live a platform) and its own specification
  (`/data/v1/openapi.json`). Platforms are registered per stack by staff
  (`admin platform`), after the licence is signed.
- **Changes feed**: new grants (refetch that supplier), new grades and
  endpoints' latest observations, in time order with an opaque cursor. A
  feed with nothing new returns the same cursor.
- **Metering counts successful requests only**, by the platform's
  `Idempotency-Key` (or ours), in the same transaction as the reads. A
  batch with no records is marked sent without calling Stripe (Stripe
  refuses a zero value).
- **Stripe's v2 meter events** carry the batch ID as the identifier and
  the cut time as the timestamp; the reconciliation reads v1 meter
  summaries for the month. Neither was called: the tests use a meter that,
  like Stripe, refuses an identifier seen within 24 hours.
- **A supplier purged from a stack** (its last listing tenant moved away)
  loses its licences there: platforms are registered per stack, so it
  licenses them again where it lives.

## The on-premises verifier (O-1)

- **The batch's challenges are a table of their own**, `offline_challenge`,
  kept until the upload deadline (up to 21 days); Stage 4's `challenge`
  table keeps its 24-hour limit.
- **Signing is the worker's**, through the signing service, as for packs:
  the web service makes the batch (state `signing`) and the worker signs
  it within a minute. The upload check verifies the signature again with
  the published keys, and compares the batch with our copy.
- **A refused upload records why** on the batch (and how many were
  refused), in a transaction apart from the check, so nothing is spent.
- **Results are handshake evidence** (checker `e4tls-offline/1`), one row
  per endpoint at the worst group any attempt negotiated; an endpoint
  where no attempt completed is stored as refused, "unreachable".
- **A supplier's own run is E3 and is not counted in ratings.** Only E4
  (our container, which Stage 4 grades so, and a buyer's run) stands in
  for an observation. Feeding E3 into the attested part would change the
  method, which needs a back-test and 30 days' notice.
- **The bundle is `cmd/pqr-onprem`**, a ko image like the evidence
  container, signed with the image key; operators verify it offline.

## SOC 2 Type II (S-1)

- **The period checker is the kit's**, with loaders for the compliance
  platform's export (instances, events, holidays) and `admin controls
  period`. Event controls carry their deadline in the matrix (`sla`), and
  the matrix check refuses an event control without one.

## Operations (A-1, G-1)

- **Availability is measured from outside**, by Route 53 health checks on
  `/healthz/deep` (through the web task to the database), with burn-rate
  alarms at one hour (14.4 times the month's rate) and six hours (six
  times), and a daily one. The plan's "a week's budget burning faster than
  the month's" is met by the six-hour alarm, which fires well before a
  week's budget is gone.
- **Freshness is reported hourly** (`ObservedWithin26hPercent`,
  `SuppliersMonitored`), with an alarm below 99.5% for three hours.
- **Observations are not partitioned yet.** The migrations are expand-only
  and `observation` has an identity key that a partitioned table cannot
  keep; at 288,000 handshakes a day the table grows by about 105 million
  rows a year, which PostgreSQL 16 serves with the existing index. The
  conversion (a new partitioned table filled month by month, then a
  switch) is a maintenance-window migration for the first quarter of 2028.
- **Toolchain**: CI stays on Go 1.27.5 until Go 1.29 is released; the
  plan's move to 1.29 by 1 October, and 1.30 in CI from its first release
  candidate, are manual steps. The build uses the standard library and
  `lib/pq` only.
