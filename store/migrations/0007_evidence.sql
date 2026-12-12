-- Stage 4, verified evidence (R2): one-time challenges and signed-handshake
-- evidence (E4), verifier results (E3), the extraction agent's proposals,
-- disputes and corrections, API keys and webhooks, regulator-pack exports,
-- single sign-on and passkeys, buyers' role confirmations (method 1.0),
-- V3's double grading. Expand-only: R1 runs on this schema unchanged.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- ---------------------------------------------------------------- flags

-- R2's features turn on per tenant (Stage 4 plan, "Release R2"): evidence
-- and disputes on a buyer's pages (R2a), signed-handshake requests, regulator
-- packs, the API and single sign-on (R2b), and ratings by method 1.0 (R2).
ALTER TABLE tenant_flag DROP CONSTRAINT tenant_flag_flag_check;
ALTER TABLE tenant_flag ADD CONSTRAINT tenant_flag_flag CHECK (flag IN ('import', 'campaigns', 'monitoring', 'ratings',
  'evidence', 'handshake', 'exports', 'api', 'sso', 'method10'));

-- ---------------------------------------------------------------- grades from verifiers

-- A grade now says where it came from. The signer grades E0 to E2; E3 comes
-- only from a deterministic verifier and E4 from a verifier that reproduces a
-- result or from a named independent assessor (Stage 4 plan, "How evidence
-- reaches a grade").
ALTER TABLE grade_queue DROP CONSTRAINT grade_queue_grade_check;
ALTER TABLE grade_queue ADD COLUMN source text NOT NULL DEFAULT 'signer' CHECK (source IN ('signer', 'verifier', 'assessor'));
ALTER TABLE grade_queue ADD COLUMN verifier text;               -- cbom/1, config/1, cmvp/1, e4tls/1, ...
ALTER TABLE grade_queue ADD COLUMN verification_id uuid;
ALTER TABLE grade_queue ADD COLUMN assessor text;               -- the named independent assessor, for E4 by assessment
ALTER TABLE grade_queue ADD COLUMN review_sample boolean NOT NULL DEFAULT false; -- the signer's 10% sample of applied grades
ALTER TABLE grade_queue ADD COLUMN proposal_id uuid;            -- the agent's proposal the signer started from
ALTER TABLE grade_queue ADD COLUMN reviewed_by text;            -- the signer who reviewed a sampled grade
ALTER TABLE grade_queue ADD COLUMN reviewed_at timestamptz;
ALTER TABLE grade_queue ADD CONSTRAINT grade_queue_grade CHECK (grade BETWEEN 0 AND 4);
ALTER TABLE grade_queue ADD CONSTRAINT grade_queue_grade_source CHECK (grade IS NULL OR grade <= 2 OR source <> 'signer');
ALTER TABLE grade_queue ADD CONSTRAINT grade_queue_verifier CHECK (source <> 'verifier' OR (verifier IS NOT NULL AND verification_id IS NOT NULL));
ALTER TABLE grade_queue ADD CONSTRAINT grade_queue_assessor CHECK (source <> 'assessor' OR coalesce(assessor, '') <> '');

-- A supplier queues items for the signer only.
DROP POLICY q_queue ON grade_queue;
CREATE POLICY q_queue ON grade_queue FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND state = 'queued' AND rubric IS NULL AND grade IS NULL AND graded_by IS NULL AND source = 'signer'
  AND verifier IS NULL AND verification_id IS NULL AND assessor IS NULL AND NOT review_sample
  AND EXISTS (SELECT 1 FROM answer a WHERE a.id = grade_queue.answer_id AND a.supplier_id = cur_supplier()));

-- The signer may confirm or decline a verifier's proposal, never change it.
CREATE FUNCTION grade_queue_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF current_user = 'pqr_grader' AND OLD.source <> 'signer'
     AND (NEW.grade IS DISTINCT FROM OLD.grade OR NEW.rubric IS DISTINCT FROM OLD.rubric) THEN
    RAISE EXCEPTION 'a verified or assessed grade is confirmed or declined, not edited';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER grade_queue_guard BEFORE UPDATE ON grade_queue FOR EACH ROW EXECUTE FUNCTION grade_queue_guard();

-- ---------------------------------------------------------------- challenges and E4

-- One-time challenges (Stage 4 plan, "Challenges"): drawn from crypto/rand by
-- the API, bound to a supplier, an endpoint and a protocol, alive at most 24
-- hours, spent once. 32 bytes for a TLS ClientHello random, 16 for an SSH
-- KEXINIT cookie. A buyer may ask for one on a supplier on its list; the
-- scheduler issues them at random times so E4 stays fresh.
CREATE TABLE challenge (
  value       bytea PRIMARY KEY,
  supplier_id uuid NOT NULL REFERENCES supplier,
  tenant_id   uuid REFERENCES tenant ON DELETE CASCADE,  -- the buyer that asked, if any
  endpoint    text NOT NULL CHECK (endpoint = lower(endpoint) AND length(endpoint) BETWEEN 1 AND 300),
  protocol    text NOT NULL CHECK (protocol IN ('tls', 'ssh')),
  scheduled   boolean NOT NULL DEFAULT false,            -- issued by us at a random time
  issued_by   text NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '24 hours'),
  CHECK ((protocol = 'tls' AND length(value) = 32) OR (protocol = 'ssh' AND length(value) = 16))
);
CREATE INDEX challenge_supplier ON challenge (supplier_id, issued_at DESC);

-- What a checked record proved, or why it was refused. "Capability on this
-- endpoint at this time": compared with outside probes wherever we can reach
-- the endpoint, and renewed on random challenges.
CREATE TABLE handshake_evidence (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id  uuid NOT NULL REFERENCES supplier,
  tenant_id    uuid REFERENCES tenant ON DELETE CASCADE,  -- the buyer whose challenge it answered, if any
  protocol     text NOT NULL CHECK (protocol IN ('tls', 'ssh')),
  endpoint     text NOT NULL,
  host         text NOT NULL,
  port         int NOT NULL CHECK (port BETWEEN 1 AND 65535),
  checked_at   timestamptz NOT NULL DEFAULT now(),
  passed       boolean NOT NULL,
  reason       text NOT NULL DEFAULT '',
  checker      text NOT NULL,                             -- e4tls/1, e4ssh/1
  kex          text,                                      -- TLS group or SSH method used
  suite        int,
  retried      boolean,
  offer        text[] NOT NULL DEFAULT '{}',              -- SSH: the signed key-exchange offer
  chain        jsonb NOT NULL DEFAULT '[]',               -- key of each certificate, leaf first
  leaf_sha256  text,
  host_key     text,                                      -- SSH host-key type and fingerprint
  record_key   text NOT NULL,                             -- the upload, in the results bucket
  record_sha256 text NOT NULL,
  observation  jsonb,                                     -- the snapshot's endpoint observation (monitor.Obs)
  outside      text,                                      -- the class our probes hold for the endpoint, if they reach it
  agrees       boolean,                                   -- false: the handshake disagrees with outside probes
  CHECK (NOT passed OR observation IS NOT NULL)
);
CREATE INDEX handshake_evidence_supplier ON handshake_evidence (supplier_id, endpoint, checked_at DESC);

-- ---------------------------------------------------------------- E3 verifiers

-- One verifier run on one structured upload or claim.
CREATE TABLE verification (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id   uuid NOT NULL REFERENCES supplier,
  artefact_id   uuid REFERENCES artefact,
  answer_id     uuid REFERENCES answer ON DELETE CASCADE,
  question_id   text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('cbom', 'config', 'cmvp', 'pqcmm')),
  verifier      text NOT NULL,                            -- cbom/1, ...
  input_sha256  text NOT NULL,
  passed        boolean NOT NULL,                         -- earns the grade below
  grade         int CHECK (grade IN (3, 4)),
  rubric        numeric CHECK (rubric IN (0, 0.5, 1)),
  contradictions int NOT NULL DEFAULT 0,
  findings      jsonb NOT NULL DEFAULT '[]',
  summary       text NOT NULL DEFAULT '',
  endpoint      text,                                     -- the endpoint a CBOM or export describes
  cmvp_cert     int CHECK (cmvp_cert > 0),                -- the certificate a cmvp verification checked
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK (NOT passed OR (grade IS NOT NULL AND rubric IS NOT NULL))
);
CREATE INDEX verification_supplier ON verification (supplier_id, question_id, created_at DESC);

-- NIST CMVP certificate pages, as fetched, with when: the weekly re-check
-- re-scores a supplier whose certificate moved to historical.
CREATE TABLE cmvp_certificate (
  cert         int PRIMARY KEY CHECK (cert > 0),
  status       text NOT NULL,
  vendor       text NOT NULL,
  module       text NOT NULL,
  standard     text NOT NULL DEFAULT '',
  algorithms   text[] NOT NULL DEFAULT '{}',
  sunset_date  date,
  page_sha256  text NOT NULL,
  source       text NOT NULL,
  fetched_at   timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- extraction agent

-- One model run over one converted document: model, prompt version and the
-- SHA-256 of input and output are logged (rule 5 of the 5 December plan).
CREATE TABLE agent_run (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id   uuid REFERENCES supplier,                 -- NULL for corpus runs
  artefact_id   uuid REFERENCES artefact,
  model         text NOT NULL,
  prompt        text NOT NULL,                            -- prompt version
  input_sha256  text NOT NULL,
  output_sha256 text,
  accepted      int NOT NULL DEFAULT 0,
  rejected      int NOT NULL DEFAULT 0,
  rejections    jsonb NOT NULL DEFAULT '[]',
  input_tokens  int,
  output_tokens int,
  error         text,
  corpus        text,                                     -- the adversarial or bake-off case, for corpus runs
  started_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX agent_run_artefact ON agent_run (artefact_id);

-- What passed the guard, for the signer: never a grade until a person decides.
CREATE TABLE agent_proposal (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id        uuid NOT NULL REFERENCES agent_run ON DELETE CASCADE,
  supplier_id   uuid NOT NULL REFERENCES supplier,
  artefact_id   uuid NOT NULL REFERENCES artefact,
  question_id   text NOT NULL,
  rubric        numeric NOT NULL CHECK (rubric IN (0, 0.5, 1)),
  grade         int NOT NULL CHECK (grade BETWEEN 0 AND 2),
  quotes        jsonb NOT NULL DEFAULT '[]',
  reason        text NOT NULL DEFAULT '',
  state         text NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed', 'accepted', 'edited', 'rejected')),
  decided_by    text,
  decided_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK ((state = 'proposed') = (decided_at IS NULL))
);
CREATE INDEX agent_proposal_artefact ON agent_proposal (artefact_id, question_id);

-- ---------------------------------------------------------------- disputes

-- Five states and their clocks (Stage 4 plan, "Disputes"). The two rules are
-- in the table: an observation is re-measured before it is decided, and an
-- upheld dispute is corrected before it closes.
CREATE TABLE dispute (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id   uuid NOT NULL REFERENCES supplier,
  opened_by     uuid NOT NULL,                            -- the supplier contact
  subject       text NOT NULL CHECK (subject IN ('observation', 'grade', 'attribution', 'other')),
  finding       text NOT NULL CHECK (length(finding) BETWEEN 1 AND 500),
  endpoint      text,                                     -- for an observation: host:port/protocol
  reason        text NOT NULL CHECK (length(reason) BETWEEN 1 AND 4000),
  artefact_id   uuid REFERENCES artefact,
  state         text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'remeasured', 'decided', 'corrected', 'closed')),
  opened_at     timestamptz NOT NULL DEFAULT now(),
  clock_start   timestamptz NOT NULL,                     -- 09:00 next business day if opened outside business hours
  ack_due       timestamptz NOT NULL,
  decide_due    timestamptz NOT NULL,
  acked_at      timestamptz,
  acked_by      text,
  remeasure_due timestamptz,
  remeasured_at timestamptz,
  remeasure_result jsonb,
  decided_at    timestamptz,
  decided_by    text,
  outcome       text CHECK (outcome IN ('upheld', 'partly upheld', 'rejected')),
  decision      text,
  corrected_at  timestamptz,
  closed_at     timestamptz,
  CHECK (state = 'open' OR acked_at IS NOT NULL),
  CHECK (state NOT IN ('decided', 'corrected', 'closed') OR (decided_at IS NOT NULL AND outcome IS NOT NULL AND coalesce(decision, '') <> '')),
  CHECK (subject <> 'observation' OR decided_at IS NULL OR remeasured_at IS NOT NULL),
  CHECK (state <> 'closed' OR outcome = 'rejected' OR corrected_at IS NOT NULL),
  CHECK (subject <> 'observation' OR endpoint IS NOT NULL)
);
CREATE INDEX dispute_supplier ON dispute (supplier_id, opened_at DESC);
CREATE INDEX dispute_open ON dispute (state) WHERE state NOT IN ('closed');

CREATE TABLE dispute_log (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dispute_id uuid NOT NULL REFERENCES dispute ON DELETE CASCADE,
  supplier_id uuid NOT NULL REFERENCES supplier,
  at         timestamptz NOT NULL DEFAULT now(),
  actor      text NOT NULL,
  state      text NOT NULL,
  note       text NOT NULL DEFAULT ''
);
CREATE INDEX dispute_log_dispute ON dispute_log (dispute_id, id);

-- An upheld dispute's correction: the re-score and the notice to every buyer
-- that saw the finding follow from it.
CREATE TABLE correction (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  dispute_id  uuid NOT NULL UNIQUE REFERENCES dispute,
  supplier_id uuid NOT NULL REFERENCES supplier,
  finding     text NOT NULL,
  description text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  notified_at timestamptz
);

-- ---------------------------------------------------------------- method 1.0: confirmed roles

-- A buyer confirms the role of an endpoint discovery found; until then its
-- role weight is at most 0.3 (method 1.0, from the V7 pre-run).
CREATE TABLE endpoint_role (
  tenant_id    uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  endpoint_id  uuid NOT NULL REFERENCES endpoint ON DELETE CASCADE,
  role         text NOT NULL CHECK (role IN ('data', 'auth', 'portal', 'admin', 'mail', 'marketing')),
  confirmed_by uuid NOT NULL,
  confirmed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, endpoint_id)
);

-- The observed and attested parts of each rating, shown side by side.
ALTER TABLE rating ADD COLUMN observed_part double precision;
ALTER TABLE rating ADD COLUMN attested_part double precision;

-- ---------------------------------------------------------------- API keys and webhooks

-- pqr_<24 hex>_<43 base64url>: the identifier is the primary key; only the
-- SHA-256 of the secret is kept.
CREATE TABLE api_key (
  id            text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{24}$'),
  tenant_id     uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  scopes        text[] NOT NULL CHECK (scopes <@ ARRAY['read', 'write']::text[] AND cardinality(scopes) > 0),
  secret_sha256 bytea NOT NULL CHECK (length(secret_sha256) = 32),
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz,
  revoked_at    timestamptz,
  last_used_at  timestamptz
);
CREATE INDEX api_key_tenant ON api_key (tenant_id);

CREATE TABLE webhook (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  url         text NOT NULL CHECK (url LIKE 'https://%' AND length(url) <= 2000),
  events      text[] NOT NULL CHECK (cardinality(events) > 0),
  secret      bytea NOT NULL CHECK (length(secret) = 32),
  old_secret  bytea CHECK (old_secret IS NULL OR length(old_secret) = 32), -- still signing during a rotation
  rotated_at  timestamptz,
  created_by  uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE INDEX webhook_tenant ON webhook (tenant_id);

CREATE TABLE webhook_delivery (
  id          text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9_-]{1,64}$'),
  webhook_id  uuid NOT NULL REFERENCES webhook ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  event       text NOT NULL,
  body        bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  attempts    int NOT NULL DEFAULT 0,
  next_at     timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  failed_at   timestamptz,                               -- gave up after 24 hours
  last_status int,
  last_error  text
);
CREATE INDEX webhook_delivery_due ON webhook_delivery (next_at) WHERE delivered_at IS NULL AND failed_at IS NULL;
CREATE INDEX webhook_delivery_tenant ON webhook_delivery (tenant_id, created_at DESC);

-- ---------------------------------------------------------------- regulator packs

CREATE TABLE export (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  as_of        date NOT NULL,
  requested_by uuid NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'ready', 'failed')),
  prefix       text,                                     -- where the files and the signed manifest are
  manifest_sha256 text,
  files        int,
  bytes        bigint,
  error        text,
  ready_at     timestamptz
);
CREATE INDEX export_tenant ON export (tenant_id, requested_at DESC);

-- ---------------------------------------------------------------- single sign-on and passkeys

-- A broker connection belongs to one tenant; users are provisioned on first
-- sign-in with the role their group claim names, and only from the tenant's
-- verified email domains.
CREATE TABLE sso_connection (
  id              text PRIMARY KEY,                       -- the broker's connection id
  tenant_id       uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  broker          text NOT NULL DEFAULT 'workos',
  organization_id text NOT NULL,
  role_groups     jsonb NOT NULL DEFAULT '{}',            -- group name -> owner, analyst or viewer
  default_role    text NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('analyst', 'viewer')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  disabled_at     timestamptz
);
CREATE INDEX sso_connection_tenant ON sso_connection (tenant_id);

CREATE TABLE tenant_domain (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  domain      text NOT NULL CHECK (domain = lower(domain)),
  token       text NOT NULL,                             -- the DNS TXT value that proves control
  added_by    uuid NOT NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  verified_at timestamptz,
  PRIMARY KEY (tenant_id, domain)
);
CREATE UNIQUE INDEX tenant_domain_verified ON tenant_domain (domain) WHERE verified_at IS NOT NULL;

-- A passkey belongs to a person (an email address), so it serves every
-- membership a sign-in can switch between.
CREATE TABLE passkey (
  id           bytea PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 1023),
  email        text NOT NULL CHECK (email = lower(email)),
  public_key   bytea NOT NULL,                          -- COSE_Key
  alg          int NOT NULL CHECK (alg IN (-7, -8, -257)), -- ES256, EdDSA, RS256
  sign_count   bigint NOT NULL DEFAULT 0,
  name         text NOT NULL DEFAULT 'passkey',
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX passkey_email ON passkey (email);

CREATE TABLE webauthn_challenge (
  challenge  bytea PRIMARY KEY CHECK (length(challenge) = 32),
  email      text NOT NULL,
  purpose    text NOT NULL CHECK (purpose IN ('register', 'assert')),
  session_hash bytea NOT NULL,
  expires_at timestamptz NOT NULL
);

-- A session that has proved a passkey: owners and signers must.
ALTER TABLE session ADD COLUMN passkey_at timestamptz;

-- ---------------------------------------------------------------- V3

-- 200 claim-and-evidence pairs graded twice, blind (Stage 4 plan, "V3").
CREATE TABLE v3_pair (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run         text NOT NULL,
  queue_id    uuid NOT NULL REFERENCES grade_queue,
  stratum     text NOT NULL,
  position    int NOT NULL,
  UNIQUE (run, queue_id),
  UNIQUE (run, position)
);
CREATE TABLE v3_grade (
  pair_id   uuid NOT NULL REFERENCES v3_pair ON DELETE CASCADE,
  grader    text NOT NULL,
  rubric    numeric NOT NULL CHECK (rubric IN (0, 0.5, 1)),
  grade     int NOT NULL CHECK (grade BETWEEN 0 AND 4),
  note      text NOT NULL DEFAULT '',
  graded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (pair_id, grader)
);

-- ---------------------------------------------------------------- row security

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['challenge', 'handshake_evidence', 'verification', 'cmvp_certificate', 'agent_run',
                           'agent_proposal', 'dispute', 'dispute_log', 'correction', 'endpoint_role', 'api_key',
                           'webhook', 'webhook_delivery', 'export', 'sso_connection', 'tenant_domain', 'passkey',
                           'webauthn_challenge', 'v3_pair', 'v3_grade'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY owner_all ON %I FOR ALL TO pqr_owner USING (true) WITH CHECK (true)', t);
  END LOOP; END $$;

-- A supplier's released answers: the rule Stage 3's answers and grades follow.
CREATE FUNCTION released_to_buyer(p_supplier uuid) RETURNS boolean LANGUAGE sql STABLE
  SET search_path = pqr, pg_catalog AS $$
  SELECT buyer_reads() AND EXISTS (SELECT 1 FROM release_grant g WHERE g.tenant_id = cur_tenant()
     AND g.supplier_id = p_supplier AND g.artefact_id IS NULL AND g.revoked_at IS NULL) $$;
CREATE FUNCTION on_list(p_supplier uuid) RETURNS boolean LANGUAGE sql STABLE
  SET search_path = pqr, pg_catalog AS $$
  SELECT buyer_reads() AND EXISTS (SELECT 1 FROM tenant_supplier ts WHERE ts.tenant_id = cur_tenant()
     AND ts.supplier_id = p_supplier) $$;
CREATE FUNCTION is_owner() RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT pqr.cur_tenant() IS NOT NULL AND pqr.cur_supplier() IS NULL AND pqr.cur_role() = 'owner' $$;

-- Challenges: the supplier sees its own; a buyer the ones it asked for. They
-- are issued and spent through the functions below.
CREATE POLICY ch_own ON challenge FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY ch_buyer ON challenge FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY ch_service ON challenge FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());

-- Evidence: the supplier's own; a buyer's own challenges' results; and the
-- supplier's other results once it has released its answers to that buyer.
CREATE POLICY he_own ON handshake_evidence FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY he_buyer ON handshake_evidence FOR SELECT TO pqr_app USING ((tenant_id = cur_tenant() AND buyer_reads())
  OR (tenant_id IS NULL AND released_to_buyer(supplier_id) AND on_list(supplier_id)));
CREATE POLICY he_service ON handshake_evidence FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY he_grader ON handshake_evidence FOR SELECT TO pqr_grader USING (true);

-- The verifiers (the service) read the answers and uploads they check, and
-- record the contradictions they find for C to resolve.
CREATE POLICY an_service ON answer FOR SELECT TO pqr_app USING (is_service());
CREATE POLICY a_service ON artefact FOR SELECT TO pqr_app USING (is_service());
CREATE POLICY co_service ON contradiction FOR INSERT TO pqr_app WITH CHECK (is_service());
CREATE POLICY vf_own ON verification FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY vf_buyer ON verification FOR SELECT TO pqr_app USING (released_to_buyer(supplier_id));
CREATE POLICY vf_service ON verification FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY vf_grader ON verification FOR SELECT TO pqr_grader USING (true);

CREATE POLICY cm_read ON cmvp_certificate FOR SELECT TO pqr_app USING (cur_role() IS NOT NULL);
CREATE POLICY cm_service ON cmvp_certificate FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY cm_grader ON cmvp_certificate FOR SELECT TO pqr_grader USING (true);

-- The agent's runs and proposals are for the signer and the worker only.
CREATE POLICY ar_service ON agent_run FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY ar_grader ON agent_run FOR SELECT TO pqr_grader USING (true);
CREATE POLICY ap_service ON agent_proposal FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY ap_grader ON agent_proposal FOR SELECT TO pqr_grader USING (true);
CREATE POLICY ap_grader_upd ON agent_proposal FOR UPDATE TO pqr_grader USING (state = 'proposed') WITH CHECK (state <> 'proposed');

-- Disputes: the supplier opens and follows its own; a buyer sees that a
-- finding about a supplier on its list is disputed; the signer moves them.
CREATE POLICY di_own ON dispute FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY di_open ON dispute FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND opened_by = cur_user() AND state = 'open' AND acked_at IS NULL AND decided_at IS NULL AND outcome IS NULL
  AND corrected_at IS NULL AND closed_at IS NULL AND remeasured_at IS NULL
  AND (artefact_id IS NULL OR EXISTS (SELECT 1 FROM artefact a WHERE a.id = dispute.artefact_id AND a.supplier_id = cur_supplier())));
CREATE POLICY di_buyer ON dispute FOR SELECT TO pqr_app USING (on_list(supplier_id));
CREATE POLICY di_service ON dispute FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY di_grader ON dispute FOR SELECT TO pqr_grader USING (true);
CREATE POLICY di_grader_upd ON dispute FOR UPDATE TO pqr_grader USING (true) WITH CHECK (true);

CREATE POLICY dl_own ON dispute_log FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY dl_open ON dispute_log FOR INSERT TO pqr_app WITH CHECK (supplier_id = cur_supplier() AND supplier_writes()
  AND state = 'open' AND EXISTS (SELECT 1 FROM dispute d WHERE d.id = dispute_log.dispute_id AND d.supplier_id = cur_supplier()));
CREATE POLICY dl_service ON dispute_log FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY dl_grader ON dispute_log FOR SELECT TO pqr_grader USING (true);
CREATE POLICY dl_grader_ins ON dispute_log FOR INSERT TO pqr_grader WITH CHECK (true);

CREATE POLICY cr_own ON correction FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY cr_buyer ON correction FOR SELECT TO pqr_app USING (on_list(supplier_id));
CREATE POLICY cr_service ON correction FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY cr_grader ON correction FOR ALL TO pqr_grader USING (true) WITH CHECK (true);

-- Role confirmations: the buyer's own, for endpoints it can see.
CREATE POLICY er_read ON endpoint_role FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY er_write ON endpoint_role FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND buyer_writes()
  AND cur_role() <> 'system')
  WITH CHECK (tenant_id = cur_tenant() AND buyer_writes() AND cur_role() <> 'system' AND confirmed_by = cur_user()
    AND EXISTS (SELECT 1 FROM endpoint e WHERE e.id = endpoint_role.endpoint_id));

-- API keys and webhooks: the tenant's owners manage them. The service reads
-- keys and secrets only through the functions below.
-- Any of the tenant's owners may revoke or rotate what another made.
CREATE POLICY ak_owner ON api_key FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY ak_make ON api_key FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND created_by = cur_user());
CREATE POLICY ak_change ON api_key FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY wh_owner ON webhook FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY wh_make ON webhook FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND created_by = cur_user());
CREATE POLICY wh_change ON webhook FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY wh_service ON webhook FOR SELECT TO pqr_app USING (is_service());
CREATE POLICY wh_system ON webhook FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system');
CREATE POLICY wd_owner ON webhook_delivery FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY wd_system ON webhook_delivery FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system'
  AND attempts = 0 AND delivered_at IS NULL AND failed_at IS NULL
  AND EXISTS (SELECT 1 FROM webhook w WHERE w.id = webhook_delivery.webhook_id AND w.tenant_id = cur_tenant()));
CREATE POLICY wd_service ON webhook_delivery FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());

-- Exports: the tenant's people read them; owners and analysts ask for them;
-- the worker builds them.
CREATE POLICY xp_read ON export FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY xp_ask ON export FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND buyer_writes()
  AND cur_role() <> 'system' AND requested_by = cur_user() AND state = 'queued' AND prefix IS NULL);
CREATE POLICY xp_system ON export FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');

CREATE POLICY sc_owner ON sso_connection FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY sc_service ON sso_connection FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY td_owner ON tenant_domain FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND added_by = cur_user() AND verified_at IS NULL);
CREATE POLICY td_service ON tenant_domain FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());

-- Passkeys: a person's own. Sign-in reads them through the functions below.
CREATE FUNCTION cur_email() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog
  AS $$ SELECT email FROM app_user WHERE id = cur_user() AND removed_at IS NULL $$;
CREATE POLICY pk_own ON passkey FOR ALL TO pqr_app USING (email = cur_email())
  WITH CHECK (email = cur_email());
-- webauthn_challenge: functions only.

-- V3: the signers' tool; each grader sees only their own grades until both
-- grades are in (the blind view).
CREATE POLICY v3p_grader ON v3_pair FOR SELECT TO pqr_grader USING (true);
CREATE POLICY v3p_service ON v3_pair FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY v3g_grader ON v3_grade FOR SELECT TO pqr_grader USING (grader = cur_actor());
CREATE POLICY v3g_grader_ins ON v3_grade FOR INSERT TO pqr_grader WITH CHECK (grader = cur_actor());
CREATE POLICY v3g_service ON v3_grade FOR SELECT TO pqr_app USING (is_service());
-- The draw copies each item's original queue grade in, as grader 'queue'.
CREATE POLICY v3g_queue ON v3_grade FOR INSERT TO pqr_app WITH CHECK (is_service() AND grader = 'queue');

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON challenge, handshake_evidence, verification, cmvp_certificate, agent_run,
  agent_proposal, correction, webhook_delivery, export, sso_connection, tenant_domain TO pqr_app;
GRANT SELECT, INSERT, UPDATE ON dispute, dispute_log, v3_pair TO pqr_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON endpoint_role, passkey TO pqr_app;
GRANT SELECT, INSERT, UPDATE (name, revoked_at, last_used_at, expires_at) ON api_key TO pqr_app;
GRANT SELECT (id, tenant_id, url, events, rotated_at, created_by, created_at, disabled_at), INSERT,
  UPDATE (url, events, secret, old_secret, rotated_at, disabled_at) ON webhook TO pqr_app;
GRANT SELECT, INSERT ON v3_grade TO pqr_app;
GRANT SELECT ON handshake_evidence, verification, cmvp_certificate, agent_run, v3_pair TO pqr_grader;
GRANT SELECT, UPDATE (state, decided_by, decided_at) ON agent_proposal TO pqr_grader;
GRANT SELECT, UPDATE (state, acked_at, acked_by, remeasure_due, decided_at, decided_by, outcome, decision,
  corrected_at, closed_at) ON dispute TO pqr_grader;
GRANT SELECT, INSERT ON dispute_log, correction, v3_grade TO pqr_grader;
GRANT UPDATE (assessor, proposal_id, reviewed_by, reviewed_at) ON grade_queue TO pqr_grader;

-- ---------------------------------------------------------------- functions

-- Issue a challenge. The caller draws the value; the supplier for itself, a
-- buyer for a supplier on its list, or the scheduler.
CREATE FUNCTION challenge_issue(p_value bytea, p_supplier uuid, p_endpoint text, p_protocol text, p_ttl interval)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE exp timestamptz := clock_timestamp() + p_ttl; ten uuid := NULL; who text := cur_actor();
BEGIN
  IF supplier_writes() AND cur_supplier() = p_supplier THEN
    NULL;
  ELSIF buyer_writes() AND cur_role() <> 'system' AND EXISTS (SELECT 1 FROM tenant_supplier
      WHERE tenant_id = cur_tenant() AND supplier_id = p_supplier) THEN
    ten := cur_tenant();
  ELSIF NOT is_service() THEN
    RAISE EXCEPTION 'not allowed';
  END IF;
  INSERT INTO challenge (value, supplier_id, tenant_id, endpoint, protocol, scheduled, issued_by, issued_at, expires_at)
    VALUES (p_value, p_supplier, ten, lower(p_endpoint), p_protocol, is_service(), who, clock_timestamp(), exp);
  RETURN exp;
END $$;

-- Spend a challenge (the checker, as the service). Returns its binding, or no
-- row if it is unknown, used, expired or bound to another endpoint. One
-- UPDATE: two concurrent callers cannot both succeed.
CREATE FUNCTION challenge_spend(p_value bytea, p_endpoint text)
RETURNS TABLE (supplier_id uuid, tenant_id uuid, protocol text, issued_at timestamptz)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE challenge c SET used_at = clock_timestamp()
   WHERE is_service() AND c.value = p_value AND c.endpoint = lower(p_endpoint)
     AND c.used_at IS NULL AND c.expires_at > clock_timestamp()
  RETURNING c.supplier_id, c.tenant_id, c.protocol, c.issued_at $$;

-- Apply a verifier's grade (the worker, as the service). An open item for the
-- answer is superseded; with p_queue the grade waits for the signer instead,
-- because it moves a band.
CREATE FUNCTION grade_verified(p_verification uuid, p_queue boolean, p_sample boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE v verification; q uuid;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  SELECT * INTO v FROM verification WHERE id = p_verification;
  IF v.id IS NULL OR NOT v.passed OR v.answer_id IS NULL THEN RAISE EXCEPTION 'verification % does not earn a grade', p_verification; END IF;
  IF p_queue THEN
    UPDATE grade_queue SET source = 'verifier', verifier = v.verifier, verification_id = v.id, rubric = v.rubric,
        grade = v.grade, reason = v.summary
      WHERE answer_id = v.answer_id AND state = 'queued' RETURNING id INTO q;
    IF q IS NULL THEN
      INSERT INTO grade_queue (supplier_id, answer_id, artefact_id, question_id, source, verifier, verification_id, rubric, grade, reason)
        VALUES (v.supplier_id, v.answer_id, v.artefact_id, v.question_id, 'verifier', v.verifier, v.id, v.rubric, v.grade, v.summary)
        RETURNING id INTO q;
    END IF;
    RETURN q;
  END IF;
  UPDATE grade_queue SET state = 'superseded' WHERE answer_id = v.answer_id AND state = 'queued';
  INSERT INTO grade_queue (supplier_id, answer_id, artefact_id, question_id, state, source, verifier, verification_id,
      rubric, grade, reason, graded_by, graded_at, review_sample)
    VALUES (v.supplier_id, v.answer_id, v.artefact_id, v.question_id, 'graded', 'verifier', v.verifier, v.id,
      v.rubric, v.grade, v.summary, 'verifier:' || v.verifier, clock_timestamp(), p_sample)
    RETURNING id INTO q;
  RETURN q;
END $$;

-- An API key by its identifier, for authorisation (the API, as the service).
-- A key acts as the person who made it, so it stops when they leave.
CREATE FUNCTION api_key_lookup(p_id text)
RETURNS TABLE (tenant_id uuid, scopes text[], secret_sha256 bytea, expires_at timestamptz, revoked_at timestamptz,
  created_by uuid, creator_ok boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT k.tenant_id, k.scopes, k.secret_sha256, k.expires_at, k.revoked_at, k.created_by,
    EXISTS (SELECT 1 FROM app_user u WHERE u.id = k.created_by AND u.tenant_id = k.tenant_id AND u.removed_at IS NULL
      AND u.role IN ('owner', 'analyst'))
    FROM api_key k WHERE is_service() AND k.id = p_id $$;
CREATE FUNCTION api_key_used(p_id text) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE api_key SET last_used_at = now() WHERE is_service() AND id = p_id
     AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') $$;

-- A webhook's signing secrets, for the sender (the service).
CREATE FUNCTION webhook_secrets(p_id uuid) RETURNS TABLE (url text, secret bytea, old_secret bytea)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT w.url, w.secret, CASE WHEN w.rotated_at > now() - interval '24 hours' THEN w.old_secret END
    FROM webhook w WHERE is_service() AND w.id = p_id AND w.disabled_at IS NULL $$;

-- V3's draw: the signer's graded items, without their content (the
-- validation tool, as the service).
CREATE FUNCTION v3_candidates() RETURNS TABLE (id uuid, question_id text, has_artefact boolean, rubric numeric, grade int)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT q.id, q.question_id, q.artefact_id IS NOT NULL, q.rubric, q.grade FROM grade_queue q
   WHERE is_service() AND q.state = 'graded' AND q.source = 'signer' AND q.rubric IS NOT NULL AND q.grade IS NOT NULL $$;

-- An owner rotates a webhook's secret: the old one keeps signing for 24
-- hours (webhook_secrets), so receivers can move over. The application may
-- not read secrets, so the copy is made here.
CREATE FUNCTION webhook_rotate(p_id uuid, p_secret bytea) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE webhook SET old_secret = secret, secret = p_secret, rotated_at = now()
   WHERE id = p_id AND tenant_id = cur_tenant() AND is_owner() AND disabled_at IS NULL AND length(p_secret) = 32
  RETURNING true $$;

-- The webhooks an event about a supplier goes to: those of every tenant
-- with the supplier on its list (the worker, as the service). A published
-- event goes to every webhook that asked for it.
CREATE FUNCTION webhook_targets(p_supplier uuid, p_event text) RETURNS TABLE (webhook_id uuid, tenant_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT w.id, w.tenant_id FROM webhook w JOIN tenant_supplier ts ON ts.tenant_id = w.tenant_id
   WHERE is_service() AND ts.supplier_id = p_supplier AND w.disabled_at IS NULL AND p_event = ANY (w.events)
   ORDER BY w.tenant_id, w.id $$;
CREATE FUNCTION webhook_targets_all(p_event text) RETURNS TABLE (webhook_id uuid, tenant_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT w.id, w.tenant_id FROM webhook w WHERE is_service() AND w.disabled_at IS NULL AND p_event = ANY (w.events)
   ORDER BY w.tenant_id, w.id $$;

-- Passkeys for sign-in: the credentials of the session's user, and the
-- counter's update (the web service, as the service).
CREATE FUNCTION passkey_for(p_id bytea) RETURNS TABLE (email text, public_key bytea, alg int, sign_count bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.email, p.public_key, p.alg, p.sign_count FROM passkey p WHERE is_service() AND p.id = p_id $$;
CREATE FUNCTION passkeys_of(p_email text) RETURNS TABLE (id bytea)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.id FROM passkey p WHERE is_service() AND p.email = lower(p_email) ORDER BY p.created_at $$;
CREATE FUNCTION passkey_used(p_id bytea, p_count bigint, p_session bytea) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE e text;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  -- A counter that does not grow (when the authenticator keeps one) is a cloned key.
  UPDATE passkey SET sign_count = p_count, last_used_at = now()
   WHERE id = p_id AND (p_count = 0 AND sign_count = 0 OR p_count > sign_count) RETURNING email INTO e;
  IF e IS NULL THEN RETURN false; END IF;
  UPDATE session SET passkey_at = now() WHERE hash = p_session AND email = e AND revoked_at IS NULL;
  RETURN true;
END $$;
CREATE FUNCTION webauthn_challenge_put(p_challenge bytea, p_email text, p_purpose text, p_session bytea) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  DELETE FROM webauthn_challenge WHERE expires_at < now();
  INSERT INTO webauthn_challenge SELECT p_challenge, lower(p_email), p_purpose, p_session, now() + interval '5 minutes'
   WHERE is_service() $$;
CREATE FUNCTION webauthn_challenge_take(p_challenge bytea, p_purpose text, p_session bytea) RETURNS TABLE (email text)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  DELETE FROM webauthn_challenge c WHERE is_service() AND c.challenge = p_challenge AND c.purpose = p_purpose
     AND c.session_hash = p_session AND c.expires_at > now() RETURNING c.email $$;

-- Single sign-on: the connection's tenant and roles, and just-in-time
-- provisioning from a verified domain (the web service, as the service).
CREATE FUNCTION sso_provision(p_connection text, p_organization text, p_email text, p_name text, p_groups text[], p_session bytea)
RETURNS TABLE (user_id uuid, tenant_id uuid, role text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
#variable_conflict use_column
DECLARE c sso_connection; r text; u uuid; e text := lower(p_email); dom text := lower(split_part(p_email, '@', 2));
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  SELECT * INTO c FROM sso_connection WHERE id = p_connection AND disabled_at IS NULL;
  IF c.id IS NULL OR c.organization_id <> p_organization THEN RETURN; END IF;
  IF NOT EXISTS (SELECT 1 FROM tenant_domain d WHERE d.tenant_id = c.tenant_id AND d.domain = dom AND d.verified_at IS NOT NULL) THEN
    RETURN;  -- an email domain the tenant has not verified
  END IF;
  -- The highest role any of the user's groups names.
  SELECT x.role INTO r FROM (SELECT c.role_groups->>g AS role FROM unnest(p_groups) g) x
   WHERE x.role IN ('owner', 'analyst', 'viewer')
   ORDER BY array_position(ARRAY['owner', 'analyst', 'viewer'], x.role) LIMIT 1;
  r := coalesce(r, c.default_role);
  INSERT INTO app_user (email, name, tenant_id, role) VALUES (e, p_name, c.tenant_id, r)
    ON CONFLICT (tenant_id, email) WHERE tenant_id IS NOT NULL DO UPDATE SET role = EXCLUDED.role, removed_at = NULL,
      name = CASE WHEN app_user.name = '' THEN EXCLUDED.name ELSE app_user.name END
    RETURNING id INTO u;
  UPDATE app_user SET last_signin = now() WHERE id = u;
  INSERT INTO session (hash, email, user_id) VALUES (p_session, e, u);
  RETURN QUERY SELECT u, c.tenant_id, r;
END $$;

-- The connection that serves an email domain: a verified domain of a
-- tenant with an active connection (the sign-in page, as the service).
CREATE FUNCTION sso_for_domain(p_domain text) RETURNS TABLE (connection_id text, organization_id text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT c.id, c.organization_id FROM tenant_domain d JOIN sso_connection c ON c.tenant_id = d.tenant_id AND c.disabled_at IS NULL
   WHERE is_service() AND d.domain = lower(p_domain) AND d.verified_at IS NOT NULL ORDER BY c.created_at LIMIT 1 $$;

-- When a session last proved a passkey (owners must have).
CREATE FUNCTION session_passkey(p_session bytea) RETURNS timestamptz
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT passkey_at FROM session WHERE hash = p_session AND revoked_at IS NULL $$;

-- Disputes: the open ones the clocks look at, and the buyers a correction
-- is sent to (the worker, as the service).
CREATE FUNCTION correction_recipients(p_supplier uuid) RETURNS TABLE (tenant_id uuid, email text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT u.tenant_id, u.email FROM tenant_supplier ts JOIN app_user u ON u.tenant_id = ts.tenant_id
   WHERE is_service() AND ts.supplier_id = p_supplier AND u.role IN ('owner', 'analyst') AND u.removed_at IS NULL
   ORDER BY u.tenant_id, u.email $$;

-- A supplier's contacts, for the evidence requests the scheduler sends (the service).
CREATE FUNCTION supplier_contact_emails(p_supplier uuid) RETURNS TABLE (email text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT email FROM app_user WHERE is_service() AND supplier_id = p_supplier AND removed_at IS NULL ORDER BY email $$;

DO $$ DECLARE f text; BEGIN
  FOREACH f IN ARRAY ARRAY['supplier_contact_emails(uuid)', 'challenge_issue(bytea, uuid, text, text, interval)', 'challenge_spend(bytea, text)',
      'grade_verified(uuid, boolean, boolean)', 'api_key_lookup(text)', 'api_key_used(text)', 'webhook_secrets(uuid)',
      'webhook_targets(uuid, text)', 'webhook_targets_all(text)', 'webhook_rotate(uuid, bytea)', 'v3_candidates()',
      'passkey_for(bytea)', 'passkeys_of(text)', 'passkey_used(bytea, bigint, bytea)', 'webauthn_challenge_put(bytea, text, text, bytea)',
      'webauthn_challenge_take(bytea, text, bytea)', 'sso_provision(text, text, text, text, text[], bytea)',
      'sso_for_domain(text)', 'session_passkey(bytea)',
      'correction_recipients(uuid)', 'released_to_buyer(uuid)', 'on_list(uuid)', 'is_owner()', 'cur_email()'] LOOP
    EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM PUBLIC';
    EXECUTE 'GRANT EXECUTE ON FUNCTION ' || f || ' TO pqr_app';
  END LOOP; END $$;

-- E4 by a named independent assessor (bank item X2): the signer records who
-- assessed and what the report states, and only then may the grade be E4.
-- The report's check (verify/pqcmm) is kept as a verification. A
-- self-assessment is at most E2, graded by the signer.
CREATE FUNCTION grade_assessed(p_queue uuid, p_assessor text, p_rubric numeric, p_reason text, p_by text, p_level int, p_findings jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE q grade_queue; v uuid;
BEGIN
  IF coalesce(trim(p_assessor), '') = '' OR coalesce(trim(p_by), '') = '' THEN RAISE EXCEPTION 'name the assessor and the signer'; END IF;
  IF p_level NOT BETWEEN 0 AND 5 THEN RAISE EXCEPTION 'a PQCMM level is 0 to 5'; END IF;
  SELECT * INTO q FROM grade_queue WHERE id = p_queue AND state = 'queued' AND question_id = 'X2' AND source = 'signer' FOR UPDATE;
  IF q.id IS NULL THEN RETURN false; END IF;
  INSERT INTO verification (supplier_id, artefact_id, answer_id, question_id, kind, verifier, input_sha256, passed, grade, rubric,
      findings, summary)
    VALUES (q.supplier_id, q.artefact_id, q.answer_id, 'X2', 'pqcmm', 'pqcmm/1', coalesce((SELECT sha256 FROM artefact WHERE id = q.artefact_id), ''),
      true, 4, p_rubric, coalesce(p_findings, '[]'), format('PQCMM level %s, assessed by %s', p_level, trim(p_assessor)))
    RETURNING id INTO v;
  UPDATE grade_queue SET source = 'assessor', assessor = trim(p_assessor), grade = 4, rubric = p_rubric, reason = p_reason,
      graded_by = p_by, graded_at = clock_timestamp(), state = 'graded', verification_id = v
   WHERE id = p_queue;
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION grade_assessed(uuid, text, numeric, text, text, int, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION grade_assessed(uuid, text, numeric, text, text, int, jsonb) TO pqr_grader;

-- The signer declines a verifier's or an assessor's grade (a proposal, or a
-- sampled grade already applied): it is superseded, and the answer goes back
-- to the signer's queue to be graded by hand, E0 to E2.
CREATE FUNCTION grade_declined(p_queue uuid, p_by text, p_reason text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE q grade_queue; n uuid;
BEGIN
  IF coalesce(trim(p_by), '') = '' OR coalesce(trim(p_reason), '') = '' THEN RAISE EXCEPTION 'give the signer and a reason'; END IF;
  SELECT * INTO q FROM grade_queue WHERE id = p_queue AND source <> 'signer'
     AND (state = 'queued' OR (state = 'graded' AND review_sample AND reviewed_at IS NULL)) FOR UPDATE;
  IF q.id IS NULL THEN RETURN NULL; END IF;
  UPDATE grade_queue SET state = 'superseded', reviewed_by = trim(p_by), reviewed_at = clock_timestamp(),
      reason = left(coalesce(reason, '') || ' | declined: ' || trim(p_reason), 600)
   WHERE id = p_queue;
  INSERT INTO grade_queue (supplier_id, answer_id, artefact_id, question_id)
    VALUES (q.supplier_id, q.answer_id, q.artefact_id, q.question_id)
    ON CONFLICT (answer_id) WHERE state = 'queued' DO NOTHING
    RETURNING id INTO n;
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION grade_declined(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION grade_declined(uuid, text, text) TO pqr_grader;

RESET ROLE;
RESET search_path;

-- Global switches for what runs on every supplier's uploads, off until R2a
-- and R2b (admin flag set NAME true).
INSERT INTO flag (name, value, changed_by) VALUES ('verifiers', 'false', 'migration 0007'), ('agent', 'false', 'migration 0007'),
  ('signed_handshake', 'false', 'migration 0007'), ('office_conversion', 'false', 'migration 0007')
  ON CONFLICT (name) DO NOTHING;
