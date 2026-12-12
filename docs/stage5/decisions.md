# Stage 5 decisions

Where the build differs from the Stage 5 plan
(`pqc_rating_stage5_assurance_europe.tex`) or its starter kit, or settles
something they left open, and why. The earlier stages' decisions still hold.

## Method 1.1

- **Assets are their own resampling pool in dimension 2.** Token-signing
  and DNSSEC key sets are drawn separately from endpoints, so a snapshot
  without assets draws exactly what 1.0 draws, and 1.0 ratings recompute
  bit for bit. Methods 0.9 and 1.0 ignore assets and say so
  (`ASSETSUNSCORED`).
- **A DNSSEC zone counts only when it says something about quantum
  readiness**: a disallowed algorithm lowers the score, a post-quantum one
  raises it, and every other algorithm is reported as neutral
  (`DNSSECNEUTRAL`). Counting every signed zone at its algorithm's level
  would lower scores for signing with P-256 (66 of 88 signed zones in the
  synthetic back-test), which M-2 forbids.
- **The observed and attested parts are split as Stage 4 built them**:
  dimension 4's observed response items count as observed. The kit counts
  all of dimensions 3 to 6 as attested. The score is the same either way.
- **The NIST profile is `nist-ir8547` 1.1.0**, on IR 8547 as finally
  published. The provisional `nist-transition` is superseded: ratings made
  with it still recompute (its file and hash are unchanged), and a buyer
  who has it keeps it, but no one can choose it anew.
- **The back-test's synthetic portfolio is our own generator**
  (`validation.Portfolio11`) with the plan's proportions; the V5 generator
  is unchanged. Its numbers (Kendall's tau 0.974 from 1.0 to 1.1; no signed
  zone lowered) are close to, but not, the plan's table, which came from
  the kit's generator. The real run on the 30 April portfolio replaces both.
- **Suppliers get letters only through buyers who have written to them.**
  A buyer's notice lists every supplier the change moves; a supplier gets
  its before-and-after only through a buyer that has sent it a campaign.
  Which buyers monitor a supplier is confidential, so a supplier no buyer
  has contacted gets no letter that would tell it it is monitored.
- **SAML metadata is read only from the supplier's own domains**, over
  HTTPS, at most 1 MiB, one entity (federation files are not expanded), so
  a declared or discovered provider cannot make us fetch from an arbitrary
  host. Metadata elsewhere (on a hosted identity service's domain) is
  refused, and the check records why. OpenID providers' keys are read from
  their published configuration, wherever it is.
- **MTC detection is configured, not built in.** The TLS extension's code
  point and the MTC CAs' trust anchor IDs are not yet assigned, so they are
  configuration (`PQR_MTC`, `stage5.mtc` in `infra/config.json`), and
  detection is off until they are set. MTCs are reported from 1.1
  (`MTCAVAILABLE`) and earn no credit.
- **Visibility of identity-provider observations is by host.** A buyer or
  supplier sees a provider's observations if it sees any provider or
  endpoint on that host (`pqr.target_visible`), as for endpoints.

## Europe

- **The EU stack is a separate root stack** (`infra/eu`), with its own
  state, keys, database and services, rather than a region inside
  `infra/app`. A mistake in one cannot change the other, and residency is
  visible in the code's layout.
- **Only observations and the region directory cross.** They live in their
  own schemas (`obs`, `directory`), published by table name and subscribed
  with `origin = none`; replicated observations land in an inbox that
  monitoring applies. The guard (`residency.violations()`) fails on any
  other table, any tenant or personal column, any reference out of the
  shared schemas, any forwarding subscription, and any table the
  replication role can read outside them. It runs after every migration,
  hourly, and in CI.
- **Probing is not doubled.** The US stack defers to the EU stack's probes
  for hosts the EU observed (`PQR_DEFER_TO`), so each host is probed once
  and the observation is shared.
- **API keys name their region in the identifier**, so a key used on the
  wrong stack is answered 421 with the right base URL before any lookup.
  The portal redirects a GET and refuses other methods.
- **The EU agent uses Bedrock's EU geographic inference profile** in
  eu-central-1 through a VPC endpoint and its task role, rather than a model
  API key, and the organisation's policy allows model calls outside our
  regions only through an EU profile.
- **The replication path is VPC peering, with a database-only route in the
  EU.** The EU database subnets have their own route table with only the
  peering route; each database admits the other's subnets on 5432 only. The
  US side follows the peering connection's state through a data lookup, so
  the US stack can be applied before and after the EU stack without
  editing. Checkov's CKV2_AWS_44 is skipped for the US route table, which
  carries the peering route beside NAT.
- **EU images are run only once `stage5.eu.applied` is true.** Registry
  replication copies only pushes made after it is turned on, so the EU
  stack's first apply creates the repositories and replication, the next
  build fills them, and the deploy verifies the replicated images'
  signatures before using them.
- **A tenant move copies, switches and purges** in three steps; the copy is
  checked table by table on both sides, and a test fails for any tenant
  table a move neither copies nor names with a reason. Webhook deliveries
  in flight end at the switch; the move's own record stays in the source.
- **The dispute log is not copied.** A moved supplier's disputes and their
  corrections move with their documents; the log of each dispute's state
  changes stays in the source and is purged with it. If the log must follow
  the tenant, it is a small addition to the move's step list.
- **The audit chain is redacted, not deleted.** At the purge, a moved
  tenant's audit entries in the source keep their place in the hash chain
  with their contents redacted, so the chain still verifies.
- **A connector's client secret does not move.** It is sealed under a key
  derived from each stack's own application secret, so after a move the
  buyer enters it again in the new region; the move stops the connector at
  the switch.

## Connector

- **ServiceNow first**, through its Table API, as the plan proposes. The
  issue table, its fields and its open and closed states are configuration
  per tenant, because instances differ.
- **Reads page to `X-Total-Count`, never to a short page**, because access
  controls remove rows after the page limit is applied; writes are
  find-then-update keyed by vendor and source, so a replay never
  duplicates; every value put into an encoded query is checked first.
- **A pass uses at most half of the instance's hourly limit** where it
  sends `X-RateLimit-Limit`; a 429 waits for `Retry-After`, and 5xx answers
  back off.
- **A global kill switch** (`connectors`) stops every connector at once,
  beside the per-tenant flag (`connector`).

## People

- **Double grading reuses V3's run `double`**, continuing after V3, for the
  analysts' grades only: a picked grade becomes a pair there, and a signer
  who did not grade it grades it again in V3's blind view, which no longer
  shows the first grader on that run. Only a grader's own session can add
  the pair, and only for an item it graded or approved in the last hour.
- **Agreement is judged on rubric and grade separately**, each at 0.80 with
  a bootstrap interval; the joint 15-level scale is kept in the report for
  continuity, and V3 is restated the same way.
- **An analyst's band-moving grade is held** until a signer approves it or
  returns it with a reason; analysts grade the queue and nothing else.

## Operations

- **The production drill restores to a quiet time, not a named point.**
  RDS point-in-time restore takes a time, not a PostgreSQL restore point,
  so `admin drill point` records the checksums with the services stopped
  and prints the time to restore to; `admin drill compare` checks the
  restored instance against it and then runs the application's checks.
  The rehearsal uses a real named restore point on PostgreSQL 16.
- **Control evidence comes from the compliance platform's export.** The
  matrix and its checker are in the repository; freshness is computed from
  the platform's export file (`admin controls stale`), so no platform API
  key is held by the application.
- **The weekly Chrome check runs on the lab**, in-process, with the lab's
  roots trusted in a throwaway NSS database. It fails only when Chrome's
  behaviour changes from the recorded expectation, not when the date
  passes, and a refused control chain is an error, not a result.
- **The site publishes a disclosure policy and `security.txt`** whether the
  private bounty or the disclosure-programme fallback runs, so SOC-22 has a
  public route either way.
