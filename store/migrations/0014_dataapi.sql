-- Stage 6: the data API for rating and risk platforms (plan, "The data API
-- for platforms"; D-1, D-2, X-04, X-05). Expand-only.
--
-- A platform reads a supplier's graded evidence and the observations of its
-- public and declared endpoints only while that supplier's grant to it is
-- active; never a buyer's data. The API service authenticates the
-- platform's key as the service, then runs each request in a transaction
-- as the role pqr_platform with the platform set for that transaction only;
-- the policies below are all that role can see by. Each request is metered
-- once by its request ID; the worker cuts the usage into hourly batches and
-- sends each to Stripe as one meter event whose identifier is the batch.

-- The platform role: no login, no inheritance. The application may switch
-- to it (SET ROLE) for a platform's request, and holds none of its rights
-- otherwise.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqr_platform') THEN
    CREATE ROLE pqr_platform NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;
GRANT pqr_platform TO pqr_app WITH INHERIT FALSE, SET TRUE;
GRANT USAGE ON SCHEMA pqr TO pqr_platform;

SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

CREATE TABLE platform (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name            text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
  description     text NOT NULL DEFAULT '' CHECK (length(description) <= 500), -- what suppliers read before granting
  stripe_customer text NOT NULL DEFAULT '' CHECK (stripe_customer = '' OR stripe_customer ~ '^cus_[A-Za-z0-9]{1,60}$'),
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  disabled_at     timestamptz
);

-- Two keys at a time, so a platform rotates without downtime; stored hashed.
CREATE TABLE platform_key (
  id            text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{24}$'),
  platform_id   uuid NOT NULL REFERENCES platform,
  secret_sha256 bytea NOT NULL CHECK (length(secret_sha256) = 32),
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  last_used_at  timestamptz
);
CREATE INDEX platform_key_platform ON platform_key (platform_id) WHERE revoked_at IS NULL;
CREATE FUNCTION platform_key_two() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF (SELECT count(*) FROM platform_key k WHERE k.platform_id = NEW.platform_id AND k.revoked_at IS NULL) > 2 THEN
    RAISE EXCEPTION 'a platform has at most two live keys: revoke the older one first';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER platform_key_two AFTER INSERT OR UPDATE ON platform_key FOR EACH ROW EXECUTE FUNCTION platform_key_two();

-- A supplier's grant to a platform: all its graded evidence and the
-- observations of its public and declared endpoints (artefact_id NULL), or
-- one document and the grades that rely on it.
CREATE TABLE platform_grant (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  platform_id uuid NOT NULL REFERENCES platform,
  artefact_id uuid REFERENCES artefact,
  granted_by  uuid NOT NULL,
  granted_at  timestamptz NOT NULL DEFAULT now(),
  revoked_by  uuid,
  revoked_at  timestamptz,
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE UNIQUE INDEX platform_grant_live ON platform_grant (supplier_id, platform_id, artefact_id) NULLS NOT DISTINCT WHERE revoked_at IS NULL;
CREATE INDEX platform_grant_platform ON platform_grant (platform_id, supplier_id);
CREATE INDEX platform_grant_revoked ON platform_grant (platform_id, revoked_at) WHERE revoked_at IS NOT NULL;
-- Only the revocation changes after a grant is made.
CREATE FUNCTION platform_grant_fixed() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL OR (NEW.id, NEW.supplier_id, NEW.platform_id, NEW.artefact_id, NEW.granted_by, NEW.granted_at)
       IS DISTINCT FROM (OLD.id, OLD.supplier_id, OLD.platform_id, OLD.artefact_id, OLD.granted_by, OLD.granted_at) THEN
    RAISE EXCEPTION 'a grant is revoked, never changed';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER platform_grant_fixed BEFORE UPDATE ON platform_grant FOR EACH ROW EXECUTE FUNCTION platform_grant_fixed();

-- One row per metered request: the platform's idempotency key (or ours) is
-- the key, so a retried request is counted once.
CREATE TABLE platform_usage (
  platform_id uuid NOT NULL REFERENCES platform,
  request_id  text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9_.:-]{1,100}$'),
  at          timestamptz NOT NULL DEFAULT now(),
  route       text NOT NULL CHECK (length(route) <= 60),
  records     int NOT NULL CHECK (records >= 0),
  batch_id    uuid,
  PRIMARY KEY (platform_id, request_id)
);
CREATE INDEX platform_usage_unbatched ON platform_usage (platform_id) WHERE batch_id IS NULL;
CREATE INDEX platform_usage_by_batch ON platform_usage (batch_id) WHERE batch_id IS NOT NULL;

-- An hour's usage of one platform, sent to Stripe as one meter event whose
-- identifier is the batch's ID.
CREATE TABLE platform_usage_batch (
  id          uuid PRIMARY KEY,
  platform_id uuid NOT NULL REFERENCES platform,
  requests    int NOT NULL CHECK (requests >= 0),
  records     bigint NOT NULL CHECK (records >= 0),
  cut_at      timestamptz NOT NULL DEFAULT now(),
  sent_at     timestamptz,
  attempts    int NOT NULL DEFAULT 0,
  last_error  text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500)
);
CREATE INDEX platform_usage_batch_unsent ON platform_usage_batch (cut_at) WHERE sent_at IS NULL;

-- ---------------------------------------------------------------- row security

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['platform', 'platform_key', 'platform_grant', 'platform_usage', 'platform_usage_batch'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY owner_all ON %I FOR ALL TO pqr_owner USING (true) WITH CHECK (true)', t);
  END LOOP; END $$;

-- The platform the transaction acts for; set by the API service, for one
-- transaction, after it switches to pqr_platform. Only that role's
-- policies read it.
CREATE FUNCTION cur_platform() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.platform_id', true), '')::uuid $$;

-- What the current platform's grants cover. They run as the owner, so the
-- platform role never reads another platform's grants; a disabled
-- platform is covered by nothing.
CREATE FUNCTION platform_sees_supplier(p_supplier uuid) RETURNS boolean LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT EXISTS (SELECT 1 FROM platform_grant g JOIN platform p ON p.id = g.platform_id AND p.disabled_at IS NULL
                  WHERE g.platform_id = cur_platform() AND g.supplier_id = p_supplier AND g.revoked_at IS NULL) $$;
CREATE FUNCTION platform_sees_all(p_supplier uuid) RETURNS boolean LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT EXISTS (SELECT 1 FROM platform_grant g JOIN platform p ON p.id = g.platform_id AND p.disabled_at IS NULL
                  WHERE g.platform_id = cur_platform() AND g.supplier_id = p_supplier AND g.revoked_at IS NULL AND g.artefact_id IS NULL) $$;
CREATE FUNCTION platform_sees_artefact(p_supplier uuid, p_artefact uuid) RETURNS boolean LANGUAGE sql STABLE
  SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p_artefact IS NOT NULL AND EXISTS (SELECT 1 FROM platform_grant g JOIN platform p ON p.id = g.platform_id AND p.disabled_at IS NULL
                  WHERE g.platform_id = cur_platform() AND g.supplier_id = p_supplier AND g.revoked_at IS NULL AND g.artefact_id = p_artefact) $$;
REVOKE ALL ON FUNCTION platform_sees_supplier(uuid), platform_sees_all(uuid), platform_sees_artefact(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cur_platform(), platform_sees_supplier(uuid), platform_sees_all(uuid), platform_sees_artefact(uuid, uuid) TO pqr_platform;

-- What the platform role may read, column by column; the policies say
-- which rows. Nothing a buyer wrote (attributions, lists, answers'
-- text, ratings, profiles) is among them.
GRANT SELECT (id, name, domain) ON supplier TO pqr_platform;
CREATE POLICY pl_supplier ON supplier FOR SELECT TO pqr_platform USING (platform_sees_supplier(id));

-- Graded evidence: graded, and covered by a grant to all of the supplier's
-- evidence or to the document the grade relies on.
GRANT SELECT (id, supplier_id, artefact_id, question_id, state, rubric, grade, graded_at, source, verifier) ON grade_queue TO pqr_platform;
CREATE POLICY pl_evidence ON grade_queue FOR SELECT TO pqr_platform
  USING (state = 'graded' AND grade IS NOT NULL AND rubric IS NOT NULL
         AND (platform_sees_all(supplier_id) OR platform_sees_artefact(supplier_id, artefact_id)));

-- A document: only under a grant that names it.
GRANT SELECT (id, supplier_id, filename, detected_type, size, sha256, pages, converted_at) ON artefact TO pqr_platform;
CREATE POLICY pl_artefact ON artefact FOR SELECT TO pqr_platform
  USING (state = 'converted' AND platform_sees_artefact(supplier_id, id));

-- Endpoints the supplier declared or that are public; never a buyer's.
GRANT SELECT (id, supplier_id, host, port, protocol, role, source, created_at) ON endpoint TO pqr_platform;
CREATE POLICY pl_endpoint ON endpoint FOR SELECT TO pqr_platform
  USING (tenant_id IS NULL AND source <> 'buyer' AND removed_at IS NULL AND platform_sees_all(supplier_id));

-- Observations: only through a visible endpoint.
GRANT SELECT (id, host, port, protocol) ON target TO pqr_platform;
CREATE POLICY pl_target ON target FOR SELECT TO pqr_platform
  USING (EXISTS (SELECT 1 FROM endpoint e WHERE e.host = target.host AND e.port = target.port AND e.protocol = target.protocol));
GRANT SELECT (id, target_id, region, probe, at, outcome, class, detail) ON observation TO pqr_platform;
CREATE POLICY pl_observation ON observation FOR SELECT TO pqr_platform
  USING (EXISTS (SELECT 1 FROM target t WHERE t.id = observation.target_id));
GRANT SELECT (target_id, majority, class, confirmed_at, observed_at) ON observation_state TO pqr_platform;
CREATE POLICY pl_observation_state ON observation_state FOR SELECT TO pqr_platform
  USING (EXISTS (SELECT 1 FROM target t WHERE t.id = observation_state.target_id));

-- Its own grants, revoked ones included (the revocation feed).
GRANT SELECT (id, supplier_id, platform_id, artefact_id, granted_at, revoked_at) ON platform_grant TO pqr_platform;
CREATE POLICY pl_grant ON platform_grant FOR SELECT TO pqr_platform USING (platform_id = cur_platform());
GRANT SELECT (id, name) ON platform TO pqr_platform;
CREATE POLICY pl_self ON platform FOR SELECT TO pqr_platform USING (id = cur_platform() AND disabled_at IS NULL);

-- The supplier grants and revokes in its portal; it sees the platforms it
-- may grant to.
CREATE POLICY p_supplier ON platform FOR SELECT TO pqr_app USING (disabled_at IS NULL AND supplier_writes());
CREATE POLICY p_service ON platform FOR SELECT TO pqr_app USING (is_service());
GRANT SELECT (id, name, description, disabled_at) ON platform TO pqr_app;
CREATE POLICY pgr_own ON platform_grant FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes());
CREATE POLICY pgr_make ON platform_grant FOR INSERT TO pqr_app
  WITH CHECK (supplier_id = cur_supplier() AND supplier_writes() AND granted_by = cur_user() AND revoked_at IS NULL
              AND (artefact_id IS NULL OR EXISTS (SELECT 1 FROM artefact a WHERE a.id = artefact_id AND a.supplier_id = cur_supplier())));
CREATE POLICY pgr_revoke ON platform_grant FOR UPDATE TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes())
  WITH CHECK (supplier_id = cur_supplier() AND revoked_by = cur_user());
GRANT SELECT, INSERT ON platform_grant TO pqr_app;
GRANT UPDATE (revoked_at, revoked_by) ON platform_grant TO pqr_app;

-- ---------------------------------------------------------------- functions

-- A platform key, for authentication (the API service, as the service).
CREATE FUNCTION platform_key_lookup(p_id text)
RETURNS TABLE (platform_id uuid, secret_sha256 bytea, revoked boolean, platform_ok boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT k.platform_id, k.secret_sha256, k.revoked_at IS NOT NULL, p.disabled_at IS NULL
    FROM platform_key k JOIN platform p ON p.id = k.platform_id WHERE is_service() AND k.id = p_id $$;
CREATE FUNCTION platform_key_used(p_id text) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE platform_key SET last_used_at = now() WHERE is_service() AND id = p_id
     AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') $$;

-- Registering platforms and their keys (the admin task, as the service).
CREATE FUNCTION platform_add(p_name text, p_description text, p_customer text, p_by text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE i uuid;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO platform (name, description, stripe_customer, created_by) VALUES (p_name, p_description, p_customer, p_by) RETURNING id INTO i;
  RETURN i;
END $$;
CREATE FUNCTION platform_key_add(p_platform uuid, p_id text, p_hash bytea, p_by text) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO platform_key (id, platform_id, secret_sha256, created_by) VALUES (p_id, p_platform, p_hash, p_by);
END $$;
CREATE FUNCTION platform_key_revoke(p_id text) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE platform_key SET revoked_at = now() WHERE id = p_id AND revoked_at IS NULL;
  RETURN FOUND;
END $$;
CREATE FUNCTION platform_disable(p_platform uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE platform SET disabled_at = now() WHERE id = p_platform AND disabled_at IS NULL;
  RETURN FOUND;
END $$;
CREATE FUNCTION platform_list() RETURNS TABLE (id uuid, name text, stripe_customer text, disabled boolean, live_keys bigint, grants bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.id, p.name, p.stripe_customer, p.disabled_at IS NOT NULL,
         (SELECT count(*) FROM platform_key k WHERE k.platform_id = p.id AND k.revoked_at IS NULL),
         (SELECT count(*) FROM platform_grant g WHERE g.platform_id = p.id AND g.revoked_at IS NULL)
    FROM platform p WHERE is_service() ORDER BY p.name $$;

-- Metering one request (the platform's transaction): counted once by its
-- request ID. It reports whether this request was new.
CREATE FUNCTION platform_meter(p_request text, p_route text, p_records int) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE p uuid := cur_platform();
BEGIN
  IF p IS NULL THEN RAISE EXCEPTION 'no platform for this request'; END IF;
  INSERT INTO platform_usage (platform_id, request_id, route, records) VALUES (p, p_request, p_route, p_records) ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION platform_meter(text, text, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_meter(text, text, int) TO pqr_platform;

-- The sender (the worker, as the service): cut a platform's uncounted rows
-- into a batch (rows arriving meanwhile wait for the next), list the
-- batches not yet sent, and mark one sent or failed. Read with
-- SELECT * FROM f(), which evaluates f once.
CREATE FUNCTION platform_usage_cut(p_platform uuid) RETURNS TABLE (id uuid, platform_id uuid, requests int, records bigint, cut_at timestamptz)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
#variable_conflict use_column
DECLARE b uuid := gen_random_uuid(); n bigint; r int;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  WITH c AS (UPDATE platform_usage u SET batch_id = b WHERE u.platform_id = p_platform AND u.batch_id IS NULL RETURNING u.records)
  SELECT coalesce(sum(c.records), 0), count(*) INTO n, r FROM c;
  IF r = 0 THEN RETURN; END IF;
  INSERT INTO platform_usage_batch (id, platform_id, requests, records) VALUES (b, p_platform, r, n);
  RETURN QUERY SELECT x.id, x.platform_id, x.requests, x.records, x.cut_at FROM platform_usage_batch x WHERE x.id = b;
END $$;
CREATE FUNCTION platform_usage_due() RETURNS TABLE (platform_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT u.platform_id FROM platform_usage u WHERE is_service() AND u.batch_id IS NULL ORDER BY 1 $$;
CREATE FUNCTION platform_usage_unsent() RETURNS TABLE (id uuid, platform_id uuid, stripe_customer text, records bigint, cut_at timestamptz, attempts int)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT b.id, b.platform_id, p.stripe_customer, b.records, b.cut_at, b.attempts FROM platform_usage_batch b JOIN platform p ON p.id = b.platform_id
   WHERE is_service() AND b.sent_at IS NULL ORDER BY b.cut_at, b.id $$;
CREATE FUNCTION platform_usage_mark(p_batch uuid, p_sent boolean, p_error text) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE platform_usage_batch SET sent_at = CASE WHEN p_sent THEN now() END, attempts = attempts + 1, last_error = left(coalesce(p_error, ''), 500)
   WHERE is_service() AND id = p_batch AND sent_at IS NULL $$;
-- A month's totals per platform, by the time each batch was cut (the
-- timestamp its meter event carries), for the reconciliation.
CREATE FUNCTION platform_usage_month(p_from timestamptz, p_to timestamptz)
RETURNS TABLE (platform_id uuid, name text, stripe_customer text, batches bigint, unsent bigint, records numeric)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.id, p.name, p.stripe_customer, count(b.id), count(b.id) FILTER (WHERE b.sent_at IS NULL), coalesce(sum(b.records), 0)
    FROM platform p LEFT JOIN platform_usage_batch b ON b.platform_id = p.id AND b.cut_at >= p_from AND b.cut_at < p_to
   WHERE is_service() GROUP BY p.id, p.name, p.stripe_customer ORDER BY p.name $$;

REVOKE ALL ON FUNCTION platform_key_lookup(text), platform_key_used(text), platform_add(text, text, text, text), platform_key_add(uuid, text, bytea, text),
  platform_key_revoke(text), platform_disable(uuid), platform_list(), platform_usage_cut(uuid), platform_usage_due(), platform_usage_unsent(),
  platform_usage_mark(uuid, boolean, text), platform_usage_month(timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_key_lookup(text), platform_key_used(text), platform_add(text, text, text, text), platform_key_add(uuid, text, bytea, text),
  platform_key_revoke(text), platform_disable(uuid), platform_list(), platform_usage_cut(uuid), platform_usage_due(), platform_usage_unsent(),
  platform_usage_mark(uuid, boolean, text), platform_usage_month(timestamptz, timestamptz) TO pqr_app;

RESET ROLE;
RESET search_path;
