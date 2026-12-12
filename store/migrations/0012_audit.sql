-- Stage 6, the Enterprise audit log (plan, "Enterprise tier: the audit log
-- and its export"; T-3, X-03). Stage 3's chain is one sequence for every
-- tenant, its hash input joins fields with concat_ws (which skips NULLs), and
-- a tenant cannot verify its own records without the others'. From here each
-- tenant has its own chain, built in the database by a trigger over a
-- canonical form any receiver can rebuild: every field as its byte length, a
-- colon, the value and a semicolon; the time in UTC with microseconds. The
-- Stage 3 log is closed: its head is recorded here, signed once by the
-- checkpoint job, and each tenant's new chain starts by naming it.
--
-- Records that concern no tenant (a supplier contact's actions, the signer's
-- grades) form one more chain, the platform chain, under the nil UUID.
CREATE SCHEMA audit AUTHORIZATION pqr_owner;
GRANT USAGE ON SCHEMA audit TO pqr_app, pqr_grader;

SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = audit, pqr, pg_catalog;

CREATE TABLE audit.head (
  tenant_id uuid PRIMARY KEY,
  seq       bigint NOT NULL,
  hash      bytea  NOT NULL
);

CREATE TABLE audit.log (
  tenant_id   uuid        NOT NULL,   -- 00000000-0000-0000-0000-000000000000: the platform chain
  seq         bigint      NOT NULL,
  at          timestamptz NOT NULL,
  supplier_id uuid,
  actor       text        NOT NULL CHECK (length(actor) <= 300),
  action      text        NOT NULL CHECK (length(action) <= 100),
  object      text        NOT NULL CHECK (length(object) <= 1000),
  detail      text        NOT NULL DEFAULT '' CHECK (length(detail) <= 4000),
  prev        bytea       NOT NULL CHECK (length(prev) = 32),
  hash        bytea       NOT NULL CHECK (length(hash) = 32),
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX log_supplier ON audit.log (supplier_id, at) WHERE supplier_id IS NOT NULL;
CREATE INDEX log_at ON audit.log (tenant_id, at);

-- Signed statements that a chain had a head: hourly, by the signing
-- service (ML-DSA-65 under its own context, and Ed25519 beside it), with
-- keys outside the database. An export carries them.
CREATE TABLE audit.checkpoint (
  tenant_id uuid        NOT NULL,
  seq       bigint      NOT NULL,
  hash      bytea       NOT NULL CHECK (length(hash) = 32),
  signed_at timestamptz NOT NULL,
  alg       text        NOT NULL CHECK (alg IN ('ML-DSA-65', 'Ed25519')),
  key_id    text        NOT NULL CHECK (length(key_id) <= 200),
  sig       bytea       NOT NULL CHECK (length(sig) <= 8000),
  PRIMARY KEY (tenant_id, seq, alg)
);

-- The Stage 3 log's head when it closed, and its signatures.
CREATE TABLE audit.legacy (
  one       boolean PRIMARY KEY DEFAULT true CHECK (one),
  seq       bigint  NOT NULL,
  hash      bytea   NOT NULL,
  closed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE audit.legacy_checkpoint (
  alg       text        PRIMARY KEY CHECK (alg IN ('ML-DSA-65', 'Ed25519')),
  key_id    text        NOT NULL,
  sig       bytea       NOT NULL,
  signed_at timestamptz NOT NULL
);

-- A moved tenant's Stage 3 entries, copied verbatim from the stack it left
-- (the Stage 3 log is closed there and here): each still hashes as it did.
CREATE TABLE audit.legacy_moved (
  tenant_id   uuid NOT NULL,
  seq         bigint NOT NULL,
  at          timestamptz NOT NULL,
  supplier_id uuid,
  actor       text NOT NULL,
  action      text NOT NULL,
  object      text NOT NULL,
  detail      text NOT NULL,
  prev        bytea NOT NULL,
  hash        bytea NOT NULL,
  from_stack  text NOT NULL CHECK (from_stack IN ('us', 'eu')),
  PRIMARY KEY (tenant_id, seq)
);

-- ---------------------------------------------------------------- the chain

CREATE FUNCTION audit.field(v text) RETURNS bytea LANGUAGE sql IMMUTABLE AS
$$ SELECT convert_to(octet_length(coalesce(v, ''))::text || ':' || coalesce(v, '') || ';', 'UTF8') $$;

CREATE FUNCTION audit.ts(t timestamptz) RETURNS text LANGUAGE sql IMMUTABLE AS
$$ SELECT to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') $$;

-- The canonical bytes: pqr-audit/1, seq, time, tenant, supplier, actor,
-- action, object and detail. (The plan's form, with detail last: Stage 3's
-- records carry a detail, such as a reason, that must not change unseen.)
CREATE FUNCTION audit.canon(seq bigint, at timestamptz, tenant uuid, supplier uuid, actor text, action text, object text, detail text)
RETURNS bytea LANGUAGE sql IMMUTABLE AS $$
  SELECT audit.field('pqr-audit/1') || audit.field(seq::text) || audit.field(audit.ts(at)) || audit.field(tenant::text)
      || audit.field(supplier::text) || audit.field(actor) || audit.field(action) || audit.field(object) || audit.field(detail)
$$;

CREATE FUNCTION audit.genesis() RETURNS bytea LANGUAGE sql IMMUTABLE AS
$$ SELECT '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea $$;

-- The application's own login roles: they may never import or purge.
CREATE FUNCTION audit.privileged() RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT session_user NOT IN ('pqr_app', 'pqr_grader') $$;

CREATE FUNCTION audit.chain() RETURNS trigger LANGUAGE plpgsql
  SECURITY DEFINER SET search_path = audit, pg_temp AS $$
DECLARE h audit.head;
BEGIN
  -- The row lock serialises a tenant's writers until commit, so seq order is
  -- commit order and a rolled-back write leaves no gap. Writers of different
  -- tenants never wait for each other. The head row is made once.
  SELECT * INTO h FROM audit.head WHERE tenant_id = NEW.tenant_id FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO audit.head VALUES (NEW.tenant_id, 0, audit.genesis()) ON CONFLICT DO NOTHING;
    SELECT * INTO h FROM audit.head WHERE tenant_id = NEW.tenant_id FOR UPDATE;
  END IF;
  IF current_setting('pqr.audit_import', true) = 'on' AND audit.privileged() THEN
    -- A tenant move continues the chain verbatim in the new stack: each
    -- record must extend the head exactly, with its own hash.
    IF NEW.seq <> h.seq + 1 OR NEW.prev <> h.hash OR NEW.hash <> sha256(h.hash
        || audit.canon(NEW.seq, NEW.at, NEW.tenant_id, NEW.supplier_id, NEW.actor, NEW.action, NEW.object, NEW.detail)) THEN
      RAISE EXCEPTION 'audit import: record % does not extend tenant %''s chain', NEW.seq, NEW.tenant_id;
    END IF;
  ELSE
    NEW.seq  := h.seq + 1;
    NEW.at   := clock_timestamp();
    NEW.prev := h.hash;
    NEW.hash := sha256(h.hash || audit.canon(NEW.seq, NEW.at, NEW.tenant_id, NEW.supplier_id, NEW.actor, NEW.action, NEW.object, NEW.detail));
  END IF;
  UPDATE audit.head SET seq = NEW.seq, hash = NEW.hash WHERE tenant_id = NEW.tenant_id;
  RETURN NEW;
END $$;
CREATE TRIGGER chain BEFORE INSERT ON audit.log FOR EACH ROW EXECUTE FUNCTION audit.chain();

-- Append-only, against the table's owner too. The one exception is the
-- purge of a tenant that has moved to the other stack (the directory names
-- it there), by a privileged session that names the tenant: its rows leave
-- this stack, as residency requires. The head stays, so the chain can never
-- restart here.
CREATE FUNCTION audit.refuse() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = audit, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' AND audit.privileged() AND current_setting('pqr.audit_purge', true) = OLD.tenant_id::text
     AND EXISTS (SELECT 1 FROM directory.tenant_region d WHERE d.tenant_id = OLD.tenant_id AND d.region <> residency.stack()) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'audit.log is append-only (% refused)', TG_OP;
END $$;
CREATE TRIGGER no_update BEFORE UPDATE OR DELETE ON audit.log FOR EACH ROW EXECUTE FUNCTION audit.refuse();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON audit.log FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse();
CREATE TRIGGER no_update BEFORE UPDATE OR DELETE ON audit.checkpoint FOR EACH ROW EXECUTE FUNCTION audit.refuse();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON audit.checkpoint FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse();

-- Verification inside the database: records, and the first bad seq or NULL.
CREATE FUNCTION audit.verify(t uuid) RETURNS TABLE (records bigint, first_bad bigint) LANGUAGE sql STABLE
  SET search_path = audit, pg_catalog AS $$
  WITH r AS (
    SELECT seq, hash, prev,
           lag(hash, 1, audit.genesis()) OVER w AS want_prev,
           lag(seq, 1, 0::bigint) OVER w AS prev_seq,
           sha256(prev || audit.canon(seq, at, tenant_id, supplier_id, actor, action, object, detail)) AS want_hash
    FROM audit.log WHERE tenant_id = t WINDOW w AS (ORDER BY seq))
  SELECT count(*), min(seq) FILTER (WHERE hash <> want_hash OR prev <> want_prev OR seq <> prev_seq + 1) FROM r
$$;

-- The export: one OCSF API Activity event (class 6003, category 6) per
-- line, declaring OCSF 1.1.0. The chained fields travel under unmapped, so a
-- receiver can recompute every hash; time is truncated to the millisecond,
-- as receivers do (rounding disagreed with Go's UnixMilli).
CREATE FUNCTION audit.ocsf(l audit.log) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'class_uid', 6003, 'category_uid', 6,
    'activity_id', a.id, 'type_uid', 600300 + a.id, 'severity_id', 1, 'status_id', 1,
    'time', floor(extract(epoch FROM l.at) * 1000)::bigint,
    'message', l.detail,
    'metadata', jsonb_build_object('version', '1.1.0', 'uid', l.tenant_id || ':' || l.seq, 'sequence', l.seq,
                                   'log_name', 'tenant-audit', 'product', jsonb_build_object('name', 'PQR platform', 'vendor_name', 'PQR')),
    'actor', jsonb_build_object('user', jsonb_build_object('uid', l.actor)),
    'api', jsonb_build_object('operation', l.action),
    'resources', jsonb_build_array(jsonb_build_object('uid', l.object)),
    'unmapped', jsonb_build_object('pqr_audit', jsonb_build_object(
        'v', 'pqr-audit/1', 'seq', l.seq, 'at', audit.ts(l.at), 'tenant_id', l.tenant_id, 'supplier_id', l.supplier_id,
        'actor', l.actor, 'action', l.action, 'object', l.object, 'detail', l.detail,
        'prev', encode(l.prev, 'hex'), 'hash', encode(l.hash, 'hex'))))::text
  FROM (SELECT CASE
      WHEN l.action LIKE '%.create' OR l.action LIKE '%.grant' OR l.action LIKE '%.add' THEN 1
      WHEN l.action LIKE '%.read' OR l.action LIKE '%.export' OR l.action LIKE '%.download' THEN 2
      WHEN l.action LIKE '%.update' OR l.action LIKE '%.approve' THEN 3
      WHEN l.action LIKE '%.delete' OR l.action LIKE '%.revoke' OR l.action LIKE '%.remove' THEN 4
      ELSE 99 END AS id) a
$$;

-- ---------------------------------------------------------------- access

ALTER TABLE audit.log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.log FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.log FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
-- A principal appends to its own chain: a tenant's (its users and the worker
-- acting for it) or, for a supplier contact, the platform chain under its
-- supplier. The values the trigger sets cannot be supplied (column grants).
CREATE POLICY l_ins ON audit.log FOR INSERT TO pqr_app WITH CHECK (
  (cur_tenant() IS NOT NULL AND cur_supplier() IS NULL AND tenant_id = cur_tenant() AND supplier_id IS NULL)
  OR (cur_supplier() IS NOT NULL AND cur_tenant() IS NULL AND tenant_id = '00000000-0000-0000-0000-000000000000'
      AND supplier_id = cur_supplier()));
CREATE POLICY l_grader ON audit.log FOR INSERT TO pqr_grader WITH CHECK (tenant_id = '00000000-0000-0000-0000-000000000000'
  AND supplier_id IS NOT NULL AND (actor LIKE 'signer:%' OR actor LIKE 'analyst:%'));
-- A tenant's owners read its chain, and the worker acting for it (the daily
-- export); a supplier contact its own records in the platform chain.
CREATE POLICY l_read ON audit.log FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND cur_supplier() IS NULL AND cur_role() IN ('owner', 'system'))
  OR (tenant_id = '00000000-0000-0000-0000-000000000000' AND supplier_id = cur_supplier() AND cur_role() = 'supplier'));
GRANT INSERT (tenant_id, supplier_id, actor, action, object, detail) ON audit.log TO pqr_app, pqr_grader;
GRANT SELECT ON audit.log TO pqr_app;

ALTER TABLE audit.checkpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.checkpoint FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.checkpoint FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY c_read ON audit.checkpoint FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND cur_supplier() IS NULL AND cur_role() IN ('owner', 'system'))
  OR (tenant_id = '00000000-0000-0000-0000-000000000000' AND cur_role() = 'supplier'));
GRANT SELECT ON audit.checkpoint TO pqr_app;

ALTER TABLE audit.head ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.head FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.head FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
ALTER TABLE audit.legacy ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.legacy FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.legacy FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY lg_read ON audit.legacy FOR SELECT TO pqr_app USING (true);
GRANT SELECT ON audit.legacy TO pqr_app;
ALTER TABLE audit.legacy_checkpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.legacy_checkpoint FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.legacy_checkpoint FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY lc_read ON audit.legacy_checkpoint FOR SELECT TO pqr_app USING (true);
GRANT SELECT ON audit.legacy_checkpoint TO pqr_app;
ALTER TABLE audit.legacy_moved ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.legacy_moved FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON audit.legacy_moved FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY lm_read ON audit.legacy_moved FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() IN ('owner', 'system'));
GRANT SELECT ON audit.legacy_moved TO pqr_app;

-- The checkpoint job (the service) reads the heads that have moved since
-- their last checkpoint, and stores a checkpoint only for a head the chain
-- really has: a signature over anything else is refused.
CREATE FUNCTION audit.due() RETURNS TABLE (tenant_id uuid, seq bigint, hash bytea) LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = audit, pqr, pg_catalog AS $$
  SELECT h.tenant_id, h.seq, h.hash FROM audit.head h
   WHERE pqr.is_service() AND h.seq > 0
     AND EXISTS (SELECT 1 FROM audit.log l WHERE l.tenant_id = h.tenant_id AND l.seq = h.seq)  -- not a tenant moved away
     AND NOT EXISTS (SELECT 1 FROM audit.checkpoint c WHERE c.tenant_id = h.tenant_id AND c.seq = h.seq)
   ORDER BY h.tenant_id $$;
CREATE FUNCTION audit.checkpoint_add(p_tenant uuid, p_seq bigint, p_hash bytea, p_signed_at timestamptz, p_alg text, p_key text, p_sig bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = audit, pqr, pg_catalog AS $$
BEGIN
  IF NOT pqr.is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.log l WHERE l.tenant_id = p_tenant AND l.seq = p_seq AND l.hash = p_hash) THEN
    RAISE EXCEPTION 'checkpoint for tenant % seq % names a hash the chain does not have', p_tenant, p_seq;
  END IF;
  INSERT INTO audit.checkpoint (tenant_id, seq, hash, signed_at, alg, key_id, sig)
    VALUES (p_tenant, p_seq, p_hash, p_signed_at, p_alg, p_key, p_sig) ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;
CREATE FUNCTION audit.legacy_due() RETURNS TABLE (seq bigint, hash bytea) LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = audit, pqr, pg_catalog AS $$
  SELECT l.seq, l.hash FROM audit.legacy l WHERE pqr.is_service() AND NOT EXISTS (SELECT 1 FROM audit.legacy_checkpoint) $$;
CREATE FUNCTION audit.legacy_sign(p_alg text, p_key text, p_sig bytea, p_signed_at timestamptz) RETURNS void LANGUAGE plpgsql
  SECURITY DEFINER SET search_path = audit, pqr, pg_catalog AS $$
BEGIN
  IF NOT pqr.is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO audit.legacy_checkpoint (alg, key_id, sig, signed_at) VALUES (p_alg, p_key, p_sig, p_signed_at) ON CONFLICT DO NOTHING;
END $$;
-- The nightly check: every chain whole, in the database.
CREATE FUNCTION audit.broken() RETURNS TABLE (tenant_id uuid, records bigint, first_bad bigint) LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = audit, pqr, pg_catalog AS $$
  SELECT h.tenant_id, v.records, v.first_bad FROM audit.head h CROSS JOIN LATERAL audit.verify(h.tenant_id) v
   WHERE pqr.is_service() AND (v.first_bad IS NOT NULL OR v.records <> h.seq)
     -- a tenant moved to the other stack and purged here keeps only its head
     AND NOT (v.records = 0 AND EXISTS (SELECT 1 FROM directory.tenant_region d WHERE d.tenant_id = h.tenant_id AND d.region <> residency.stack())) $$;
REVOKE ALL ON FUNCTION audit.due(), audit.checkpoint_add(uuid, bigint, bytea, timestamptz, text, text, bytea), audit.legacy_due(),
  audit.legacy_sign(text, text, bytea, timestamptz), audit.broken() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.due(), audit.checkpoint_add(uuid, bigint, bytea, timestamptz, text, text, bytea), audit.legacy_due(),
  audit.legacy_sign(text, text, bytea, timestamptz), audit.broken() TO pqr_app;

-- ---------------------------------------------------------------- delivery

-- Where an Enterprise tenant's chain is written daily (audit_export flag):
-- a bucket of the customer's own, which grants our worker role PutObject
-- under pqr-audit/. Each delivery is the JSON lines since the last, and the
-- checkpoints covering them.
CREATE TABLE pqr.audit_destination (
  tenant_id   uuid PRIMARY KEY REFERENCES pqr.tenant ON DELETE CASCADE,
  bucket      text NOT NULL CHECK (bucket ~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' AND bucket !~ '\.\.'),
  prefix      text NOT NULL DEFAULT 'pqr-audit/' CHECK (prefix ~ '^pqr-audit/([A-Za-z0-9_-]{1,40}/)?$'),
  last_seq    bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
  last_at     timestamptz,
  last_error  text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
  created_by  uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
ALTER TABLE pqr.audit_destination ENABLE ROW LEVEL SECURITY;
ALTER TABLE pqr.audit_destination FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON pqr.audit_destination FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY ad_owner ON pqr.audit_destination FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
CREATE POLICY ad_make ON pqr.audit_destination FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND created_by = cur_user());
CREATE POLICY ad_change ON pqr.audit_destination FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'))
  WITH CHECK (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
GRANT SELECT, INSERT ON pqr.audit_destination TO pqr_app;
GRANT UPDATE (bucket, prefix, last_seq, last_at, last_error, disabled_at) ON pqr.audit_destination TO pqr_app;
-- The deliveries due (the service): destinations of tenants with the flag on.
CREATE FUNCTION pqr.audit_destinations_due() RETURNS TABLE (tenant_id uuid, bucket text, prefix text, last_seq bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT d.tenant_id, d.bucket, d.prefix, d.last_seq FROM audit_destination d
   WHERE is_service() AND d.disabled_at IS NULL
     AND EXISTS (SELECT 1 FROM tenant_flag f WHERE f.tenant_id = d.tenant_id AND f.flag = 'audit_export' AND f.enabled)
   ORDER BY d.tenant_id $$;
REVOKE ALL ON FUNCTION pqr.audit_destinations_due() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pqr.audit_destinations_due() TO pqr_app;

-- API keys may carry the audit scope: a SIEM's key reads the audit export
-- and nothing else (the API checks the audit_export flag).
ALTER TABLE pqr.api_key DROP CONSTRAINT api_key_scopes_check;
ALTER TABLE pqr.api_key ADD CONSTRAINT api_key_scopes_check CHECK (scopes <@ ARRAY['read', 'write', 'audit']::text[] AND cardinality(scopes) > 0);

-- ---------------------------------------------------------------- closing Stage 3's log

-- Its head, then no more writes: the application's roles lose INSERT, and a
-- trigger refuses anyone else's.
INSERT INTO audit.legacy (seq, hash)
  SELECT coalesce(max(seq), 0), coalesce((SELECT hash FROM pqr.audit_log ORDER BY seq DESC LIMIT 1), audit.genesis()) FROM pqr.audit_log;
REVOKE INSERT ON pqr.audit_log FROM pqr_app, pqr_grader;
CREATE FUNCTION pqr.audit_log_closed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'pqr.audit_log closed in Stage 6: write audit.log'; END $$;
CREATE TRIGGER audit_log_closed BEFORE INSERT ON pqr.audit_log FOR EACH ROW EXECUTE FUNCTION pqr.audit_log_closed();

-- Each tenant's new chain, and the platform chain, start by naming the
-- closed log's head.
INSERT INTO audit.log (tenant_id, actor, action, object, detail)
  SELECT t.id, 'migration 0012', 'audit.chain-continued', encode(l.hash, 'hex'), 'Stage 3 log closed at seq ' || l.seq
  FROM (SELECT id FROM pqr.tenant UNION ALL SELECT '00000000-0000-0000-0000-000000000000'::uuid) t CROSS JOIN audit.legacy l
  ORDER BY t.id;

RESET ROLE;
RESET search_path;
