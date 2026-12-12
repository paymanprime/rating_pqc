-- Stage 3 (R1): tenancy, sign-in, suppliers, evidence, monitoring and ratings.
--
-- Isolation is enforced in the database (Stage 3 plan, "How isolation is
-- enforced"). The application connects as pqr_app, which owns nothing, is not
-- a superuser and cannot bypass row security. Everything here is owned by
-- pqr_owner, which cannot log in; migrations run as a member of it. Every
-- table has row security enabled and forced. The signer's tools connect as
-- pqr_grader, which can read the grading queue and queued artefacts and
-- nothing else.
--
-- Each transaction first sets its context, local to the transaction:
--   SELECT set_config('app.tenant_id', $1, true), set_config('app.supplier_id', $2, true),
--          set_config('app.role', $3, true), set_config('app.user_id', $4, true),
--          set_config('app.actor', $5, true);
-- Roles: owner, analyst, viewer (a buyer's users); supplier (a supplier
-- contact); system (the worker, for one tenant); service (the worker's
-- cross-tenant monitoring, with no tenant or supplier). Missing context means
-- no rows: every policy compares with NULL and fails closed.
--
-- Cross-tenant steps the worker and sign-in need (finding due campaigns,
-- consuming a sign-in link, recording a conversion) are security-definer
-- functions that do one thing each. They run as pqr_owner, which has a
-- policy of its own on the tables they touch.
--
-- Expand-only: nothing here changes or drops a Stage 0 to 2 object.

-- Roles are cluster-wide, so they may already exist (another database on the
-- same server, or a test database). Creating them is idempotent.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['pqr_owner', 'pqr_app', 'pqr_grader'] LOOP
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
        IF r = 'pqr_owner' THEN
          EXECUTE format('CREATE ROLE %I NOLOGIN', r);
        ELSE
          EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', r);
        END IF;
      END IF;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END;
  END LOOP;
END $$;

-- The migrating user may act as the owner. On RDS the master user created the
-- roles and holds ADMIN on them, so it may grant itself membership.
DO $$
BEGIN
  IF NOT pg_has_role(current_user, 'pqr_owner', 'MEMBER') THEN
    EXECUTE format('GRANT pqr_owner TO %I', current_user);
  END IF;
EXCEPTION WHEN unique_violation OR duplicate_object THEN NULL;
END $$;

-- The application uses Stage 1 and 2's tables too (the free check), so it
-- gets ordinary privileges on them. It owns none of them.
GRANT USAGE ON SCHEMA public TO pqr_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pqr_app;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO pqr_app;
REVOKE INSERT, UPDATE, DELETE ON schema_migration FROM pqr_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pqr_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO pqr_app;

CREATE SCHEMA pqr AUTHORIZATION pqr_owner;
GRANT USAGE ON SCHEMA pqr TO pqr_app, pqr_grader;
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- ---------------------------------------------------------------- context

CREATE FUNCTION cur_tenant() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;
CREATE FUNCTION cur_supplier() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.supplier_id', true), '')::uuid $$;
CREATE FUNCTION cur_role() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.role', true), '') $$;
CREATE FUNCTION cur_user() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
CREATE FUNCTION cur_actor() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT coalesce(NULLIF(current_setting('app.actor', true), ''), 'unknown') $$;
-- A buyer's reader: any of the tenant's roles, or the worker acting for it.
-- Function bodies name everything with its schema: a SQL function's body is
-- resolved with the caller's search path, and public holds Stage 1's tables.
CREATE FUNCTION buyer_reads() RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT pqr.cur_tenant() IS NOT NULL AND pqr.cur_supplier() IS NULL
            AND pqr.cur_role() IN ('owner', 'analyst', 'viewer', 'system') $$;
CREATE FUNCTION buyer_writes() RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT pqr.cur_tenant() IS NOT NULL AND pqr.cur_supplier() IS NULL
            AND pqr.cur_role() IN ('owner', 'analyst', 'system') $$;
CREATE FUNCTION supplier_writes() RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT pqr.cur_supplier() IS NOT NULL AND pqr.cur_tenant() IS NULL AND pqr.cur_role() = 'supplier' $$;
CREATE FUNCTION is_service() RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT pqr.cur_role() = 'service' AND pqr.cur_tenant() IS NULL AND pqr.cur_supplier() IS NULL $$;

-- ---------------------------------------------------------------- tables

CREATE TABLE tenant (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name         text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  profile      text NOT NULL DEFAULT 'cnsa-aligned',     -- scoring profile (score.Profiles)
  horizon_z    numeric NOT NULL DEFAULT 10 CHECK (horizon_z > 0),  -- triage planning horizon, years
  required_by  date,                                     -- the buyer's own required date for post-quantum key establishment
  campaign_from text                                     -- display name on campaign mail; defaults to name
);

-- Per-tenant feature flags (Stage 3 plan, "Release": each feature has one).
CREATE TABLE tenant_flag (
  tenant_id  uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  flag       text NOT NULL CHECK (flag IN ('import', 'campaigns', 'monitoring', 'ratings')),
  enabled    boolean NOT NULL,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, flag)
);

-- Public reference data: one row per registrable domain. Visible to a buyer
-- only while it is on the buyer's own list.
CREATE TABLE supplier (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name       text NOT NULL,
  domain     text NOT NULL UNIQUE CHECK (domain = lower(domain)),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Users: a buyer's (tenant set) or a supplier contact (supplier set).
CREATE TABLE app_user (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email       text NOT NULL CHECK (email = lower(email) AND position('@' IN email) > 1),
  name        text NOT NULL DEFAULT '',
  tenant_id   uuid REFERENCES tenant ON DELETE CASCADE,
  supplier_id uuid REFERENCES supplier,
  role        text NOT NULL CHECK (role IN ('owner', 'analyst', 'viewer', 'supplier')),
  invited_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  last_signin timestamptz,
  removed_at  timestamptz,
  CHECK ((tenant_id IS NOT NULL AND supplier_id IS NULL AND role <> 'supplier')
      OR (tenant_id IS NULL AND supplier_id IS NOT NULL AND role = 'supplier'))
);
CREATE UNIQUE INDEX app_user_tenant_email ON app_user (tenant_id, email) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX app_user_supplier_email ON app_user (supplier_id, email) WHERE supplier_id IS NOT NULL;
CREATE INDEX app_user_email ON app_user (email);

-- Sign-in links and sessions: reached only through the functions below.
CREATE TABLE signin_token (
  hash         bytea PRIMARY KEY,          -- SHA-256 of the 32 random bytes in the link
  email        text NOT NULL,
  browser_hash bytea NOT NULL,             -- SHA-256 of the cookie set on the browser that asked
  user_id      uuid REFERENCES app_user,   -- a scoped link (an invitation or a campaign) names its user
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz
);
CREATE INDEX signin_token_expires ON signin_token (expires_at);

CREATE TABLE session (
  hash       bytea PRIMARY KEY,            -- SHA-256 of the cookie value
  email      text NOT NULL,
  user_id    uuid NOT NULL REFERENCES app_user,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen  timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX session_by_user ON session (user_id);

-- Which suppliers a buyer monitors: buyer-private.
CREATE TABLE tenant_supplier (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id uuid NOT NULL REFERENCES supplier,
  tier        int NOT NULL CHECK (tier BETWEEN 1 AND 4),
  label       text NOT NULL DEFAULT '',     -- the buyer's own name for the supplier
  service_kind text NOT NULL DEFAULT 'software' CHECK (service_kind IN ('software', 'hardware', 'mixed')),  -- for applicability
  required_by date,                         -- overrides the tenant's
  added_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, supplier_id)
);
CREATE INDEX tenant_supplier_supplier ON tenant_supplier (supplier_id, tenant_id);

-- Endpoints. tenant_id NULL: discovered, a public fact about the supplier;
-- set: declared by that buyer, private to it.
CREATE TABLE endpoint (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id   uuid NOT NULL REFERENCES supplier,
  tenant_id     uuid REFERENCES tenant ON DELETE CASCADE,
  host          text NOT NULL CHECK (host = lower(host)),
  port          int NOT NULL CHECK (port BETWEEN 1 AND 65535),
  protocol      text NOT NULL CHECK (protocol IN ('tls', 'ssh', 'smtp')),
  role          text NOT NULL DEFAULT 'data' CHECK (role IN ('data', 'auth', 'portal', 'admin', 'mail', 'marketing')),
  source        text NOT NULL CHECK (source IN ('buyer', 'supplier', 'discovered')),
  attribution   text NOT NULL CHECK (attribution IN ('declared', 'own', 'alias', 'shared')),
  edge          boolean NOT NULL DEFAULT false,
  browser_facing boolean NOT NULL DEFAULT true,
  origin_leg    int NOT NULL DEFAULT 0 CHECK (origin_leg BETWEEN 0 AND 4),
  evidence      jsonb NOT NULL DEFAULT '{}',  -- discovery's evidence: DNS records, certificate names, alias chain (V2)
  created_at    timestamptz NOT NULL DEFAULT now(),
  removed_at    timestamptz,
  CHECK ((tenant_id IS NULL) = (source <> 'buyer')),
  CHECK ((source = 'buyer') = (attribution = 'declared'))
);
CREATE UNIQUE INDEX endpoint_unique ON endpoint (supplier_id, tenant_id, host, port, protocol) NULLS NOT DISTINCT;
CREATE INDEX endpoint_tenant_supplier ON endpoint (tenant_id, supplier_id);
CREATE INDEX endpoint_target ON endpoint (host, port, protocol);

-- A buyer's data flows to an endpoint (triage T1) and exclusions, with a reason.
CREATE TABLE data_flow (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  endpoint_id uuid NOT NULL REFERENCES endpoint ON DELETE CASCADE,
  x_years     numeric NOT NULL CHECK (x_years >= 0),
  PRIMARY KEY (tenant_id, endpoint_id)
);
CREATE TABLE endpoint_exclusion (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  endpoint_id uuid NOT NULL REFERENCES endpoint ON DELETE CASCADE,
  reason      text NOT NULL CHECK (length(reason) > 0),
  excluded_by uuid NOT NULL,
  excluded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, endpoint_id)
);

-- Campaigns: one buyer's request to one supplier.
CREATE TABLE campaign (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id    uuid NOT NULL REFERENCES supplier,
  tier           int NOT NULL CHECK (tier BETWEEN 1 AND 4),
  from_name      text NOT NULL,              -- the buyer as the supplier sees it: copied at creation, so the portal never reads tenant
  contact_email  text NOT NULL,
  contact_user   uuid REFERENCES app_user,
  time_zone      text NOT NULL DEFAULT 'America/New_York',
  send_at        timestamptz NOT NULL,       -- 09:00 in the recipient's time zone, by default
  due_at         timestamptz NOT NULL,
  created_by     uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  sent_at        timestamptz,
  reminded_7_at  timestamptz,
  reminded_14_at timestamptz,
  submitted_at   timestamptz,
  cancelled_at   timestamptz,
  bounced_at     timestamptz,
  complained_at  timestamptz,
  message_id     text
);
CREATE INDEX campaign_tenant_supplier ON campaign (tenant_id, supplier_id);
CREATE INDEX campaign_supplier ON campaign (supplier_id) WHERE sent_at IS NOT NULL;
CREATE INDEX campaign_due ON campaign (send_at) WHERE sent_at IS NULL AND cancelled_at IS NULL;

CREATE TABLE campaign_item (
  campaign_id uuid NOT NULL REFERENCES campaign ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id uuid NOT NULL REFERENCES supplier,
  question_id text NOT NULL,
  PRIMARY KEY (campaign_id, question_id)
);

-- Uploads, owned by the supplier. The original stays in quarantine; people
-- only ever see the converted page images and text.
CREATE TABLE artefact (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id     uuid NOT NULL REFERENCES supplier,
  filename        text NOT NULL,
  declared_type   text NOT NULL DEFAULT '',
  size            bigint,
  sha256          text,
  detected_type   text,
  state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'quarantine', 'converted', 'rejected', 'needs-pdf')),
  pages           int,
  error           text,
  uploaded_by     uuid,
  created_at      timestamptz NOT NULL DEFAULT now(),
  uploaded_at     timestamptz,
  converted_at    timestamptz
);
CREATE INDEX artefact_supplier ON artefact (supplier_id);

-- Answers, owned by the supplier: one per question, shared by every buyer the
-- supplier releases them to.
CREATE TABLE answer (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id  uuid NOT NULL REFERENCES supplier,
  question_id  text NOT NULL,
  body         text NOT NULL DEFAULT '',
  status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'submitted')),
  not_applicable boolean NOT NULL DEFAULT false,
  na_reason    text NOT NULL DEFAULT '',
  no_action    boolean NOT NULL DEFAULT false,   -- claims "not affected" or "no action needed"
  dated_at     date,
  signed_by    text NOT NULL DEFAULT '',
  scope        text[] NOT NULL DEFAULT '{}',
  artefact_id  uuid REFERENCES artefact,
  prefill_confirmed boolean,                     -- the supplier confirmed (true) or corrected (false) what we observed
  updated_at   timestamptz NOT NULL DEFAULT now(),
  submitted_at timestamptz,
  UNIQUE (supplier_id, question_id)
);

-- A correction that contradicts an observation: C resolves it.
CREATE TABLE contradiction (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  answer_id   uuid NOT NULL REFERENCES answer ON DELETE CASCADE,
  question_id text NOT NULL,
  observed    text NOT NULL,
  claimed     text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  resolution  text,
  resolved_by text
);
CREATE INDEX contradiction_supplier ON contradiction (supplier_id);

-- Release grants: the supplier decides which buyer sees what. artefact_id
-- NULL releases the supplier's answers.
CREATE TABLE release_grant (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  artefact_id uuid REFERENCES artefact,
  granted_by  uuid,
  granted_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at  timestamptz
);
CREATE UNIQUE INDEX release_grant_live ON release_grant (supplier_id, tenant_id, artefact_id) NULLS NOT DISTINCT
  WHERE revoked_at IS NULL;
CREATE INDEX release_grant_tenant ON release_grant (tenant_id, supplier_id) WHERE revoked_at IS NULL;

-- The signer's queue: an item, the supplier's answer and its artefact's
-- converted pages. No tenant.
CREATE TABLE grade_queue (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id  uuid NOT NULL REFERENCES supplier,
  answer_id    uuid NOT NULL REFERENCES answer ON DELETE CASCADE,
  artefact_id  uuid REFERENCES artefact,
  question_id  text NOT NULL,
  queued_at    timestamptz NOT NULL DEFAULT now(),
  state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'graded', 'superseded')),
  rubric       numeric CHECK (rubric IN (0, 0.5, 1)),
  grade        int CHECK (grade BETWEEN 0 AND 2),       -- E0 to E2 in January; E3 and E4 arrive with Stage 4
  passage      text,                                    -- page and line relied on
  reason       text,
  graded_by    text,
  graded_at    timestamptz,
  band_change_confirmed boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX grade_queue_open ON grade_queue (answer_id) WHERE state = 'queued';
CREATE INDEX grade_queue_supplier ON grade_queue (supplier_id, question_id, graded_at);

-- Dated ecosystem events (the watch feed): reference data.
CREATE TABLE event (
  id        text PRIMARY KEY,
  title     text NOT NULL,
  announced timestamptz NOT NULL,
  enforced  timestamptz,
  scope     text[] NOT NULL,
  source    text NOT NULL DEFAULT ''
);

-- Monitoring: targets are what the probes connect to, shared by every buyer
-- that monitors them. Observations are facts about a target; a buyer sees
-- them through an endpoint it can see.
CREATE TABLE target (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  host       text NOT NULL,
  port       int NOT NULL,
  protocol   text NOT NULL CHECK (protocol IN ('tls', 'ssh', 'smtp', 'dnssec', 'oidc')),
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_wanted timestamptz NOT NULL DEFAULT now(),   -- the last sync that found an endpoint for it
  UNIQUE (host, port, protocol)
);

CREATE TABLE mon_job (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  target_id  bigint NOT NULL REFERENCES target,
  day        date NOT NULL,
  probe      text NOT NULL,
  region     text NOT NULL,
  arg        text NOT NULL DEFAULT '',
  at         timestamptz NOT NULL,
  conns      int NOT NULL,
  reprobe    boolean NOT NULL DEFAULT false,
  state      text NOT NULL DEFAULT 'planned' CHECK (state IN ('planned', 'sent', 'done', 'skipped', 'expired')),
  sent_at    timestamptz,
  done_at    timestamptz,
  result_key text,
  UNIQUE (target_id, day, probe, region, arg, reprobe)
);
CREATE INDEX mon_job_due ON mon_job (at) WHERE state = 'planned';

CREATE TABLE observation (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  target_id  bigint NOT NULL REFERENCES target,
  job_id     bigint REFERENCES mon_job,
  region     text NOT NULL,
  probe      text NOT NULL,
  at         timestamptz NOT NULL,
  outcome    text NOT NULL,              -- ok, or the failure (timeout, refused, alert, protocol_error, ...)
  class      text,                       -- hybrid, classical, failed: what the majority is taken over
  detail     jsonb NOT NULL DEFAULT '{}' -- group, version, chain keys, SSH offer and host key, mail and DNSSEC facts
);
CREATE INDEX observation_target ON observation (target_id, probe, at DESC);

CREATE TABLE observation_state (
  target_id    bigint PRIMARY KEY REFERENCES target,
  majority     jsonb,                     -- the confirmed majority observation behind ratings
  worst        jsonb,                     -- the worst recent region's result, shown beside it
  class        text,
  confirmed_at timestamptz,
  pending      text,                      -- a class change awaiting confirmation by re-probe
  pending_since timestamptz,
  observed_at  timestamptz                -- the latest observation counted
);

-- Dispatch-time limits shared by every worker in every region (Stage 3 plan,
-- Appendix "Scheduling and dispatch").
CREATE TABLE bucket (key text PRIMARY KEY, tokens double precision NOT NULL, at timestamptz NOT NULL);

-- Ratings: the buyer's; a supplier sees those of buyers that have contacted it.
CREATE TABLE rating_snapshot (
  id          text PRIMARY KEY,             -- tenant, supplier and as-of, so recomputation is addressable
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id uuid NOT NULL REFERENCES supplier,
  body        jsonb NOT NULL,               -- score.Snapshot, exactly as scored
  sha256      text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rating_snapshot_ts ON rating_snapshot (tenant_id, supplier_id);

CREATE TABLE rating (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id   uuid NOT NULL REFERENCES supplier,
  score         numeric NOT NULL,
  lo            numeric NOT NULL,
  hi            numeric NOT NULL,
  band          text NOT NULL,
  coverage      numeric NOT NULL,
  covered       int NOT NULL,
  applicable    int NOT NULL,
  s             jsonb NOT NULL,
  neff          numeric NOT NULL,
  findings      jsonb NOT NULL DEFAULT '[]',
  bits          text NOT NULL,                -- score, lo and hi as IEEE 754 bits, for recomputation
  method        text NOT NULL,
  profile       text NOT NULL,
  profile_hash  text NOT NULL,
  snapshot      text NOT NULL REFERENCES rating_snapshot,
  triage_class  text NOT NULL,
  triage_reason text NOT NULL DEFAULT '',
  priority      numeric NOT NULL,
  as_of         timestamptz NOT NULL,
  computed_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rating_latest ON rating (tenant_id, supplier_id, computed_at DESC);

-- Append-only, hash-chained audit log.
CREATE TABLE audit_log (
  seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at          timestamptz NOT NULL DEFAULT now(),
  tenant_id   uuid,
  supplier_id uuid,
  actor       text NOT NULL,
  action      text NOT NULL,
  object      text NOT NULL,
  detail      text NOT NULL DEFAULT '',
  prev        bytea NOT NULL,
  hash        bytea NOT NULL
);
CREATE INDEX audit_log_tenant ON audit_log (tenant_id, seq);
CREATE INDEX audit_log_supplier ON audit_log (supplier_id, seq);

-- Every table here is under forced row security.
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['tenant', 'tenant_flag', 'supplier', 'app_user', 'signin_token', 'session',
                           'tenant_supplier', 'endpoint', 'data_flow', 'endpoint_exclusion', 'campaign',
                           'campaign_item', 'artefact', 'answer', 'contradiction', 'release_grant',
                           'grade_queue', 'event', 'target', 'mon_job', 'observation', 'observation_state',
                           'bucket', 'rating_snapshot', 'rating', 'audit_log'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  END LOOP; END $$;

-- ---------------------------------------------------------------- privileges

GRANT SELECT, UPDATE (name, profile, horizon_z, required_by, campaign_from) ON tenant TO pqr_app;
GRANT SELECT ON tenant_flag, supplier, event TO pqr_app;
GRANT SELECT, INSERT, UPDATE (name, role, removed_at) ON app_user TO pqr_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_supplier, endpoint, data_flow, endpoint_exclusion,
  campaign, campaign_item, artefact, answer, release_grant TO pqr_app;
GRANT SELECT, INSERT ON contradiction TO pqr_app;
GRANT SELECT, INSERT ON grade_queue TO pqr_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON target, mon_job, observation, observation_state, bucket TO pqr_app;
GRANT SELECT, INSERT ON rating_snapshot, rating TO pqr_app;
GRANT SELECT, INSERT ON audit_log TO pqr_app;     -- never UPDATE, DELETE or TRUNCATE
GRANT SELECT, UPDATE (state, rubric, grade, passage, reason, graded_by, graded_at, band_change_confirmed) ON grade_queue TO pqr_grader;
GRANT SELECT ON artefact, answer TO pqr_grader;
GRANT SELECT, UPDATE (resolved_at, resolution, resolved_by) ON contradiction TO pqr_grader;
GRANT INSERT ON audit_log TO pqr_grader;

-- ---------------------------------------------------------------- policies

-- The owner (migrations, staff tools run as it, and the definer functions)
-- reaches every row. Forcing row security keeps that explicit, table by table.
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['tenant', 'tenant_flag', 'supplier', 'app_user', 'signin_token', 'session',
                           'tenant_supplier', 'endpoint', 'data_flow', 'endpoint_exclusion', 'campaign',
                           'campaign_item', 'artefact', 'answer', 'contradiction', 'release_grant',
                           'grade_queue', 'event', 'target', 'mon_job', 'observation', 'observation_state',
                           'bucket', 'rating_snapshot', 'rating', 'audit_log'] LOOP
    EXECUTE format('CREATE POLICY owner_all ON %I FOR ALL TO pqr_owner USING (true) WITH CHECK (true)', t);
  END LOOP; END $$;

CREATE POLICY t_read ON tenant FOR SELECT TO pqr_app USING (id = cur_tenant() AND buyer_reads());
CREATE POLICY t_upd ON tenant FOR UPDATE TO pqr_app USING (id = cur_tenant() AND cur_role() = 'owner')
  WITH CHECK (id = cur_tenant());
CREATE POLICY tf_read ON tenant_flag FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());

-- Which suppliers our customers monitor is itself confidential: a buyer sees
-- only its own suppliers, a supplier contact only its own supplier.
CREATE POLICY s_read ON supplier FOR SELECT TO pqr_app USING (
  (id = cur_supplier() AND cur_role() = 'supplier')
  OR (buyer_reads() AND EXISTS (SELECT 1 FROM tenant_supplier ts
       WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = supplier.id))
  OR is_service());

-- Users: a tenant's users see each other; only an owner invites, changes roles
-- or removes. A supplier contact sees its colleagues.
CREATE POLICY u_read ON app_user FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads() AND cur_role() <> 'system')
  OR (supplier_id = cur_supplier() AND supplier_writes()));
CREATE POLICY u_ins ON app_user FOR INSERT TO pqr_app WITH CHECK (
  tenant_id = cur_tenant() AND cur_role() = 'owner' AND role IN ('owner', 'analyst', 'viewer'));
CREATE POLICY u_upd ON app_user FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'owner')
  WITH CHECK (tenant_id = cur_tenant() AND role IN ('owner', 'analyst', 'viewer'));

CREATE POLICY ts_read ON tenant_supplier FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY ts_ins ON tenant_supplier FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes());
CREATE POLICY ts_upd ON tenant_supplier FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes())
  WITH CHECK (tenant_id = cur_tenant());
CREATE POLICY ts_del ON tenant_supplier FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes());

-- Endpoints: discovered ones are visible to buyers that monitor the supplier
-- and to the supplier; declared ones only to the buyer that declared them.
-- The worker (system, for one tenant) records discovered endpoints of that
-- tenant's suppliers.
CREATE POLICY e_read ON endpoint FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (tenant_id IS NULL AND supplier_id = cur_supplier() AND cur_role() = 'supplier')
  OR (tenant_id IS NULL AND buyer_reads() AND EXISTS (SELECT 1 FROM tenant_supplier ts
       WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = endpoint.supplier_id))
  OR is_service());
CREATE POLICY e_ins ON endpoint FOR INSERT TO pqr_app WITH CHECK (
  (tenant_id = cur_tenant() AND buyer_writes() AND EXISTS (SELECT 1 FROM tenant_supplier ts
     WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = endpoint.supplier_id))
  OR (tenant_id IS NULL AND cur_role() = 'system' AND cur_tenant() IS NOT NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts
     WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = endpoint.supplier_id)));
CREATE POLICY e_upd ON endpoint FOR UPDATE TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_writes())
  OR (tenant_id IS NULL AND cur_role() = 'system' AND cur_tenant() IS NOT NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts
     WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = endpoint.supplier_id)))
  WITH CHECK ((tenant_id = cur_tenant() AND buyer_writes())
    OR (tenant_id IS NULL AND cur_role() = 'system' AND cur_tenant() IS NOT NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts
       WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = endpoint.supplier_id)));
CREATE POLICY e_del ON endpoint FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes());

CREATE POLICY df_read ON data_flow FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY df_ins ON data_flow FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes());
CREATE POLICY df_upd ON data_flow FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes())
  WITH CHECK (tenant_id = cur_tenant());
CREATE POLICY df_del ON data_flow FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes());
CREATE POLICY ex_read ON endpoint_exclusion FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY ex_ins ON endpoint_exclusion FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes());
CREATE POLICY ex_upd ON endpoint_exclusion FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes())
  WITH CHECK (tenant_id = cur_tenant() AND buyer_writes());
CREATE POLICY ex_del ON endpoint_exclusion FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes());

-- Campaigns: the buyer's; the supplier sees those sent to it.
CREATE POLICY c_read ON campaign FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (supplier_id = cur_supplier() AND cur_role() = 'supplier' AND sent_at IS NOT NULL));
CREATE POLICY c_ins ON campaign FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes()
  AND EXISTS (SELECT 1 FROM tenant_supplier ts WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = campaign.supplier_id));
CREATE POLICY c_upd ON campaign FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes())
  WITH CHECK (tenant_id = cur_tenant());
CREATE POLICY c_del ON campaign FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes() AND sent_at IS NULL);

CREATE POLICY ci_read ON campaign_item FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (supplier_id = cur_supplier() AND cur_role() = 'supplier' AND EXISTS (SELECT 1 FROM campaign c
       WHERE c.id = campaign_item.campaign_id AND c.sent_at IS NOT NULL)));
CREATE POLICY ci_ins ON campaign_item FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes()
  AND EXISTS (SELECT 1 FROM campaign c WHERE c.id = campaign_item.campaign_id AND c.tenant_id = cur_tenant()
              AND c.supplier_id = campaign_item.supplier_id));
CREATE POLICY ci_del ON campaign_item FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes());

-- Supplier-owned tables. A buyer reads only what an unrevoked grant releases.
-- A supplier records an upload; only the sandbox's result (artefact_converted)
-- moves it past quarantine.
CREATE POLICY a_read ON artefact FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY a_ins ON artefact FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND state = 'pending' AND sha256 IS NULL AND pages IS NULL AND converted_at IS NULL);
CREATE POLICY a_upd ON artefact FOR UPDATE TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes()
  AND state IN ('pending', 'quarantine'))
  WITH CHECK (supplier_id = cur_supplier() AND state IN ('pending', 'quarantine') AND pages IS NULL AND converted_at IS NULL);
CREATE POLICY a_del ON artefact FOR DELETE TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes()
  AND NOT EXISTS (SELECT 1 FROM release_grant g WHERE g.artefact_id = artefact.id));
CREATE POLICY a_buyer ON artefact FOR SELECT TO pqr_app USING (buyer_reads() AND EXISTS (SELECT 1 FROM release_grant g
  WHERE g.tenant_id = cur_tenant() AND g.artefact_id = artefact.id AND g.supplier_id = artefact.supplier_id
    AND g.revoked_at IS NULL));
CREATE POLICY a_grader ON artefact FOR SELECT TO pqr_grader USING (EXISTS (SELECT 1 FROM grade_queue q
  WHERE q.artefact_id = artefact.id));

CREATE POLICY an_own ON answer FOR ALL TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes())
  WITH CHECK (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY an_buyer ON answer FOR SELECT TO pqr_app USING (buyer_reads() AND status = 'submitted'
  AND EXISTS (SELECT 1 FROM release_grant g WHERE g.tenant_id = cur_tenant() AND g.supplier_id = answer.supplier_id
              AND g.artefact_id IS NULL AND g.revoked_at IS NULL));
CREATE POLICY an_grader ON answer FOR SELECT TO pqr_grader USING (EXISTS (SELECT 1 FROM grade_queue q
  WHERE q.answer_id = answer.id));

CREATE POLICY co_read ON contradiction FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY co_ins ON contradiction FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND resolved_at IS NULL AND resolution IS NULL AND resolved_by IS NULL);
CREATE POLICY co_buyer ON contradiction FOR SELECT TO pqr_app USING (buyer_reads() AND EXISTS (SELECT 1 FROM release_grant g
  WHERE g.tenant_id = cur_tenant() AND g.supplier_id = contradiction.supplier_id AND g.artefact_id IS NULL
    AND g.revoked_at IS NULL));
CREATE POLICY co_grader ON contradiction FOR ALL TO pqr_grader USING (true) WITH CHECK (true);

CREATE POLICY g_own ON release_grant FOR ALL TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes())
  WITH CHECK (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY g_buyer ON release_grant FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads()
  AND revoked_at IS NULL);

-- Grades: the signer's. The supplier sees its own; a buyer those on answers
-- released to it. A supplier's submission queues its answers.
CREATE POLICY q_grader ON grade_queue FOR ALL TO pqr_grader USING (true) WITH CHECK (true);
CREATE POLICY q_own ON grade_queue FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY q_queue ON grade_queue FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND state = 'queued' AND rubric IS NULL AND grade IS NULL AND graded_by IS NULL
  AND EXISTS (SELECT 1 FROM answer a WHERE a.id = grade_queue.answer_id AND a.supplier_id = cur_supplier()));
CREATE POLICY q_buyer ON grade_queue FOR SELECT TO pqr_app USING (buyer_reads() AND EXISTS (SELECT 1 FROM release_grant g
  WHERE g.tenant_id = cur_tenant() AND g.supplier_id = grade_queue.supplier_id AND g.artefact_id IS NULL
    AND g.revoked_at IS NULL));

CREATE POLICY ev_read ON event FOR SELECT TO pqr_app USING (cur_role() IS NOT NULL);

-- Monitoring: the worker's service context writes; a buyer or supplier reads
-- a target's facts through an endpoint it can see.
-- Not a definer function: the endpoint's own policy decides what is visible.
CREATE FUNCTION target_visible(p_host text, p_port int, p_protocol text) RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = p_port
                       AND e.protocol = p_protocol AND e.removed_at IS NULL) $$;
CREATE POLICY tg_service ON target FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY tg_read ON target FOR SELECT TO pqr_app USING (target_visible(host, port, protocol));
CREATE POLICY mj_service ON mon_job FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY ob_service ON observation FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY ob_read ON observation FOR SELECT TO pqr_app USING (EXISTS (SELECT 1 FROM target t
  WHERE t.id = observation.target_id AND target_visible(t.host, t.port, t.protocol)));
CREATE POLICY os_service ON observation_state FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY os_read ON observation_state FOR SELECT TO pqr_app USING (EXISTS (SELECT 1 FROM target t
  WHERE t.id = observation_state.target_id AND target_visible(t.host, t.port, t.protocol)));
CREATE POLICY bk_service ON bucket FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());

CREATE POLICY rs_read ON rating_snapshot FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY rs_ins ON rating_snapshot FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
CREATE POLICY r_read ON rating FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (supplier_id = cur_supplier() AND cur_role() = 'supplier' AND EXISTS (SELECT 1 FROM campaign c
      WHERE c.tenant_id = rating.tenant_id AND c.supplier_id = rating.supplier_id AND c.sent_at IS NOT NULL)));
CREATE POLICY r_ins ON rating FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');

CREATE POLICY l_ins ON audit_log FOR INSERT TO pqr_app WITH CHECK (
  (tenant_id IS NOT DISTINCT FROM cur_tenant()) AND (supplier_id IS NOT DISTINCT FROM cur_supplier())
  AND (cur_tenant() IS NOT NULL OR cur_supplier() IS NOT NULL));
CREATE POLICY l_read ON audit_log FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND cur_role() = 'owner') OR (supplier_id = cur_supplier() AND cur_role() = 'supplier'));
CREATE POLICY l_grader ON audit_log FOR INSERT TO pqr_grader WITH CHECK (tenant_id IS NULL AND supplier_id IS NOT NULL
  AND actor LIKE 'signer:%');

-- ---------------------------------------------------------------- audit chain

-- Each row's hash covers the previous row's hash and its own content, with
-- the time in one fixed UTC form, so the chain verifies whatever TimeZone a
-- reader's session has. The trigger runs as the owner so it can read the
-- previous row whoever inserts; an edit by anyone breaks the chain there.
CREATE FUNCTION audit_canonical(seq bigint, at timestamptz, tenant_id uuid, supplier_id uuid,
  actor text, action text, object text, detail text) RETURNS text LANGUAGE sql IMMUTABLE
  AS $$ SELECT concat_ws('|', seq, to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                         coalesce(tenant_id::text, ''), coalesce(supplier_id::text, ''),
                         actor, action, object, detail) $$;
CREATE FUNCTION audit_chain() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE p bytea;
BEGIN
  PERFORM pg_advisory_xact_lock(4242);
  SELECT hash INTO p FROM audit_log ORDER BY seq DESC LIMIT 1;
  NEW.prev := coalesce(p, '\x'::bytea);
  NEW.hash := sha256(NEW.prev || convert_to(audit_canonical(NEW.seq, NEW.at, NEW.tenant_id, NEW.supplier_id,
                                                            NEW.actor, NEW.action, NEW.object, NEW.detail), 'UTF8'));
  RETURN NEW;
END $$;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_chain();

-- audit_verify returns the first sequence number whose link does not verify,
-- or NULL. It reads the whole chain, so it is the owner's (staff tools).
CREATE FUNCTION audit_verify() RETURNS bigint LANGUAGE plpgsql STABLE SET search_path = pqr, pg_catalog AS $$
DECLARE r record; p bytea := '\x'::bytea;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY seq LOOP
    IF r.prev <> p OR r.hash <> sha256(p || convert_to(audit_canonical(r.seq, r.at, r.tenant_id, r.supplier_id,
                                                             r.actor, r.action, r.object, r.detail), 'UTF8')) THEN
      RETURN r.seq;
    END IF;
    p := r.hash;
  END LOOP;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION audit_verify() FROM PUBLIC;

-- ---------------------------------------------------------------- functions

-- Import: returns the supplier's id whether or not the row existed, and raises
-- nothing that differs between the two cases.
CREATE FUNCTION supplier_ensure(p_domain text, p_name text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE sid uuid;
BEGIN
  IF NOT buyer_writes() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO supplier (name, domain) VALUES (p_name, lower(p_domain)) ON CONFLICT (domain) DO NOTHING;
  SELECT id INTO sid FROM supplier WHERE domain = lower(p_domain);
  RETURN sid;
END $$;

-- A campaign's contact: a supplier user, created if new. Only for a supplier
-- on the caller's list.
CREATE FUNCTION supplier_contact_ensure(p_supplier uuid, p_email text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE uid uuid;
BEGIN
  IF NOT buyer_writes() OR NOT EXISTS (SELECT 1 FROM tenant_supplier
      WHERE tenant_id = cur_tenant() AND supplier_id = p_supplier) THEN
    RAISE EXCEPTION 'not allowed';
  END IF;
  INSERT INTO app_user (email, supplier_id, role) VALUES (lower(p_email), p_supplier, 'supplier')
    ON CONFLICT (supplier_id, email) WHERE supplier_id IS NOT NULL DO NOTHING;
  SELECT id INTO uid FROM app_user WHERE supplier_id = p_supplier AND email = lower(p_email);
  UPDATE app_user SET removed_at = NULL WHERE id = uid AND removed_at IS NOT NULL;
  RETURN uid;
END $$;

-- Sign-in. A link is 32 random bytes stored as SHA-256, single use, valid 15
-- minutes, bound to the browser that asked for it. The answer does not say
-- whether the address is known: the caller shows the same page either way.
CREATE FUNCTION signin_request(p_email text, p_token_hash bytea, p_browser_hash bytea, p_user uuid DEFAULT NULL)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  DELETE FROM signin_token WHERE expires_at < now() - interval '1 day';
  IF NOT EXISTS (SELECT 1 FROM app_user WHERE email = lower(p_email) AND removed_at IS NULL
                 AND (p_user IS NULL OR id = p_user)) THEN
    RETURN false;
  END IF;
  INSERT INTO signin_token (hash, email, browser_hash, user_id, expires_at)
    VALUES (p_token_hash, lower(p_email), p_browser_hash, p_user, now() + interval '15 minutes');
  RETURN true;
END $$;

-- Consuming a link opens a session for the link's user, or for the address's
-- most recently used membership. Returns the user, or NULL.
CREATE FUNCTION signin_consume(p_token_hash bytea, p_browser_hash bytea, p_session_hash bytea)
  RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE tok signin_token; uid uuid;
BEGIN
  SELECT * INTO tok FROM signin_token WHERE hash = p_token_hash FOR UPDATE;
  IF NOT FOUND OR tok.used_at IS NOT NULL OR tok.expires_at < now() OR tok.browser_hash <> p_browser_hash THEN
    RETURN NULL;
  END IF;
  UPDATE signin_token SET used_at = now() WHERE hash = p_token_hash;
  SELECT id INTO uid FROM app_user
    WHERE email = tok.email AND removed_at IS NULL AND (tok.user_id IS NULL OR id = tok.user_id)
    ORDER BY last_signin DESC NULLS LAST, created_at LIMIT 1;
  IF uid IS NULL THEN RETURN NULL; END IF;
  UPDATE app_user SET last_signin = now() WHERE id = uid;
  INSERT INTO session (hash, email, user_id) VALUES (p_session_hash, tok.email, uid);
  RETURN uid;
END $$;

-- A session expires after 12 hours idle or 7 days in all, and dies with its
-- user. Returns who the session acts as.
CREATE FUNCTION session_principal(p_session_hash bytea)
  RETURNS TABLE (user_id uuid, email text, tenant_id uuid, supplier_id uuid, role text, org_name text)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE s session;
BEGIN
  SELECT * INTO s FROM session WHERE hash = p_session_hash;
  IF NOT FOUND OR s.revoked_at IS NOT NULL OR s.last_seen < now() - interval '12 hours'
     OR s.created_at < now() - interval '7 days' THEN
    RETURN;
  END IF;
  IF s.last_seen < now() - interval '1 minute' THEN
    UPDATE session SET last_seen = now() WHERE hash = p_session_hash;
  END IF;
  RETURN QUERY SELECT u.id, u.email, u.tenant_id, u.supplier_id, u.role, coalesce(t.name, sp.name)
    FROM app_user u LEFT JOIN tenant t ON t.id = u.tenant_id LEFT JOIN supplier sp ON sp.id = u.supplier_id
    WHERE u.id = s.user_id AND u.removed_at IS NULL;
END $$;

-- The memberships a session's address holds, to switch between.
CREATE FUNCTION session_memberships(p_session_hash bytea)
  RETURNS TABLE (user_id uuid, role text, org_name text, is_supplier boolean)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT u.id, u.role, coalesce(t.name, sp.name), u.supplier_id IS NOT NULL
    FROM session s JOIN app_user u ON u.email = s.email AND u.removed_at IS NULL
    LEFT JOIN tenant t ON t.id = u.tenant_id LEFT JOIN supplier sp ON sp.id = u.supplier_id
   WHERE s.hash = p_session_hash AND s.revoked_at IS NULL
   ORDER BY 3, 2 $$;

CREATE FUNCTION session_switch(p_session_hash bytea, p_user uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  UPDATE session s SET user_id = p_user FROM app_user u
   WHERE s.hash = p_session_hash AND s.revoked_at IS NULL AND u.id = p_user AND u.email = s.email
     AND u.removed_at IS NULL;
  RETURN FOUND;
END $$;

CREATE FUNCTION session_revoke(p_session_hash bytea) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE session SET revoked_at = now() WHERE hash = p_session_hash AND revoked_at IS NULL $$;

-- Removing a user revokes its sessions in the same transaction.
CREATE FUNCTION user_removed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.removed_at IS NOT NULL AND OLD.removed_at IS NULL THEN
    UPDATE session SET revoked_at = now() WHERE user_id = NEW.id AND revoked_at IS NULL;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER user_removed AFTER UPDATE OF removed_at ON app_user FOR EACH ROW EXECUTE FUNCTION user_removed();

-- A supplier's submission marks the campaigns addressed to it as answered.
CREATE FUNCTION campaign_submitted() RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE n int;
BEGIN
  IF NOT supplier_writes() THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE campaign SET submitted_at = now()
   WHERE supplier_id = cur_supplier() AND sent_at IS NOT NULL AND submitted_at IS NULL AND cancelled_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

-- A campaign email's link lands here before sign-in. The application checks
-- the link's HMAC first; this returns only what the landing page shows.
CREATE FUNCTION campaign_landing(p_campaign uuid)
  RETURNS TABLE (contact_email text, contact_user uuid, supplier_name text, from_name text, due_at timestamptz)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT c.contact_email, c.contact_user, s.name, c.from_name, c.due_at FROM campaign c JOIN supplier s ON s.id = c.supplier_id
   WHERE c.id = p_campaign AND c.sent_at IS NOT NULL AND c.cancelled_at IS NULL $$;

-- The worker's cross-tenant steps, each returning only what it needs.
CREATE FUNCTION due_campaigns(p_now timestamptz) RETURNS TABLE (campaign_id uuid, tenant_id uuid, kind text)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT id, tenant_id, 'send' FROM campaign
   WHERE is_service() AND sent_at IS NULL AND cancelled_at IS NULL AND send_at <= p_now
  UNION ALL
  SELECT id, tenant_id, 'remind-7' FROM campaign
   WHERE is_service() AND sent_at IS NOT NULL AND submitted_at IS NULL AND cancelled_at IS NULL
     AND reminded_7_at IS NULL AND bounced_at IS NULL AND sent_at + interval '7 days' <= p_now
  UNION ALL
  SELECT id, tenant_id, 'remind-14' FROM campaign
   WHERE is_service() AND sent_at IS NOT NULL AND submitted_at IS NULL AND cancelled_at IS NULL
     AND reminded_14_at IS NULL AND bounced_at IS NULL AND sent_at + interval '14 days' <= p_now $$;

-- A delivery event (bounce or complaint) by SES message id.
CREATE FUNCTION campaign_mail_event(p_message_id text, p_kind text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE cid uuid;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE campaign SET bounced_at = CASE WHEN p_kind = 'bounce' THEN coalesce(bounced_at, now()) ELSE bounced_at END,
                      complained_at = CASE WHEN p_kind = 'complaint' THEN coalesce(complained_at, now()) ELSE complained_at END
   WHERE message_id = p_message_id RETURNING id INTO cid;
  RETURN cid;
END $$;

-- A conversion result from the sandbox, by artefact id.
CREATE FUNCTION artefact_converted(p_id uuid, p_state text, p_sha256 text, p_size bigint, p_type text,
  p_pages int, p_error text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE sid uuid;
BEGIN
  IF NOT is_service() OR p_state NOT IN ('converted', 'rejected', 'needs-pdf') THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE artefact SET state = p_state, sha256 = p_sha256, size = p_size, detected_type = p_type, pages = p_pages,
                      error = p_error, converted_at = now()
   WHERE id = p_id AND state IN ('pending', 'quarantine') RETURNING supplier_id INTO sid;
  RETURN sid;
END $$;

-- The monitoring targets: every live endpoint of a monitored supplier, once,
-- however many buyers watch it. Returns how many targets are wanted.
CREATE FUNCTION monitor_sync() RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE n int;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  -- Wanted: a live endpoint of a supplier some buyer monitors, unless every
  -- such buyer has excluded it.
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, e.port, e.protocol FROM endpoint e
     WHERE e.removed_at IS NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f
             ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
           WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
             AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

-- Which tenants and suppliers a changed target touches, for re-scoring.
CREATE FUNCTION target_tenants(p_target bigint) RETURNS TABLE (tenant_id uuid, supplier_id uuid)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT ts.tenant_id, ts.supplier_id FROM target t
    JOIN endpoint e ON e.host = t.host AND e.port = t.port AND e.protocol = t.protocol AND e.removed_at IS NULL
    JOIN tenant_supplier ts ON ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
   WHERE is_service() AND t.id = p_target $$;

-- Every tenant with a flag on, for jobs that run per tenant.
CREATE FUNCTION tenants_with(p_flag text) RETURNS TABLE (tenant_id uuid)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT tenant_id FROM tenant_flag WHERE is_service() AND flag = p_flag AND enabled ORDER BY tenant_id $$;

-- Dispatch: a job takes one token from each of its buckets (virtual host,
-- address, and CDN address if any) in one transaction, or none. Rows are
-- locked in key order so two jobs that share buckets cannot deadlock.
CREATE FUNCTION take(keys text[], rates double precision[], bursts double precision[])
RETURNS TABLE (wait_s double precision, granted_at timestamptz) LANGUAGE plpgsql
  SET search_path = pqr, pg_catalog AS $$
DECLARE
  n int := array_length(keys, 1);
  now_ts timestamptz := clock_timestamp();
  t double precision[] := '{}';
  wait double precision := 0;
  i int; tok double precision; last timestamptz; ord int[];
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  SELECT array_agg(j ORDER BY keys[j]) INTO ord FROM generate_series(1, n) AS j;
  FOREACH i IN ARRAY ord LOOP
    INSERT INTO bucket VALUES (keys[i], bursts[i], now_ts) ON CONFLICT (key) DO NOTHING;
    SELECT b.tokens, b.at INTO tok, last FROM bucket b WHERE b.key = keys[i] FOR UPDATE;
    t[i] := LEAST(bursts[i], tok + rates[i] * EXTRACT(epoch FROM now_ts - last));
    IF t[i] < 1 THEN wait := GREATEST(wait, (1 - t[i]) / rates[i]); END IF;
  END LOOP;
  FOR i IN 1..n LOOP
    UPDATE bucket SET tokens = t[i] - CASE WHEN wait = 0 THEN 1 ELSE 0 END, at = now_ts WHERE key = keys[i];
  END LOOP;
  -- wait_s 0: go now, and granted_at is the instant the tokens were counted;
  -- otherwise the seconds to wait before asking again.
  RETURN QUERY SELECT wait, now_ts;
END $$;

DO $$ DECLARE f text; BEGIN
  FOREACH f IN ARRAY ARRAY['supplier_ensure(text,text)', 'supplier_contact_ensure(uuid,text)',
     'campaign_submitted()', 'campaign_landing(uuid)', 'signin_request(text,bytea,bytea,uuid)', 'signin_consume(bytea,bytea,bytea)', 'session_principal(bytea)',
     'session_memberships(bytea)', 'session_switch(bytea,uuid)', 'session_revoke(bytea)',
     'due_campaigns(timestamptz)', 'campaign_mail_event(text,text)',
     'artefact_converted(uuid,text,text,bigint,text,int,text)', 'monitor_sync()', 'target_tenants(bigint)',
     'tenants_with(text)', 'take(text[],double precision[],double precision[])'] LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO pqr_app', f);
  END LOOP; END $$;

-- The watch feed's first event (Stage 3 plan; 5 December plan, "Observed
-- response"): Chrome's announcement that chains with P-256 CA keys will be
-- blocked from 15 March 2027.
INSERT INTO event (id, title, announced, enforced, scope, source) VALUES
  ('chrome-p256-ca', 'Chrome blocks certificate chains that include P-256 CA keys',
   '2026-12-03T00:00:00Z', '2027-03-15T00:00:00Z', ARRAY['ca-key:ecdsa-p256'],
   'https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o');

RESET ROLE;
RESET search_path;
