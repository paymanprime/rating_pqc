-- Stage 5, assurance, Europe and integration (R3): identity providers and
-- SAML targets for method 1.1's token-signing keys, ratings previewed under
-- a coming method during its notice period. Expand-only: R2 runs on this
-- schema unchanged.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- ---------------------------------------------------------------- identity providers

-- Identity providers whose token-signing keys method 1.1 reads (Stage 5
-- plan, "Token-signing keys"): found from a supplier's sign-in page, or
-- declared by a buyer. An OpenID provider is named by its issuer; a SAML one
-- by its metadata URL and, in a federation file, its entity ID.
CREATE TABLE idp (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  tenant_id   uuid REFERENCES tenant ON DELETE CASCADE,   -- the declaring buyer; NULL for one discovery found
  kind        text NOT NULL CHECK (kind IN ('oidc', 'saml')),
  url         text NOT NULL CHECK (url ~ '^https://[a-z0-9.-]+(/[!-~]*)?$' AND length(url) <= 600),
  entity      text NOT NULL DEFAULT '' CHECK (length(entity) <= 1024 AND entity !~ '[[:cntrl:]]'),
  source      text NOT NULL CHECK (source IN ('buyer', 'discovered')),
  found_on    text NOT NULL DEFAULT '',                   -- discovery: the sign-in page that led here
  created_at  timestamptz NOT NULL DEFAULT now(),
  removed_at  timestamptz,
  CHECK ((tenant_id IS NULL) = (source = 'discovered')),
  CHECK (kind = 'saml' OR entity = '')
);
CREATE UNIQUE INDEX idp_unique ON idp (supplier_id, tenant_id, kind, url, entity) NULLS NOT DISTINCT;
CREATE INDEX idp_tenant_supplier ON idp (tenant_id, supplier_id);
ALTER TABLE idp ENABLE ROW LEVEL SECURITY;
ALTER TABLE idp FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON idp FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
-- As endpoints: a discovered provider is visible to the buyers that monitor
-- the supplier and to the supplier; a declared one only to its buyer.
CREATE POLICY i_read ON idp FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (tenant_id IS NULL AND supplier_id = cur_supplier() AND cur_role() = 'supplier')
  OR (tenant_id IS NULL AND buyer_reads() AND EXISTS (SELECT 1 FROM tenant_supplier ts
       WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = idp.supplier_id))
  OR is_service());
CREATE POLICY i_ins ON idp FOR INSERT TO pqr_app WITH CHECK (
  (tenant_id = cur_tenant() AND buyer_writes() AND source = 'buyer' AND EXISTS (SELECT 1 FROM tenant_supplier ts
     WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = idp.supplier_id))
  OR (tenant_id IS NULL AND source = 'discovered' AND is_service()));
CREATE POLICY i_upd ON idp FOR UPDATE TO pqr_app USING ((tenant_id = cur_tenant() AND buyer_writes()) OR (tenant_id IS NULL AND is_service()))
  WITH CHECK ((tenant_id = cur_tenant() AND buyer_writes()) OR (tenant_id IS NULL AND is_service()));
GRANT SELECT, INSERT, UPDATE (removed_at) ON idp TO pqr_app;

-- Targets carry a path (an issuer's or a metadata URL's) and, for a SAML
-- federation file, the entity to read; a SAML identity provider is a target
-- of its own. Two providers on one host are two targets.
ALTER TABLE target ADD COLUMN path text NOT NULL DEFAULT '' CHECK (path = '' OR (path ~ '^/[!-~]*$' AND length(path) <= 512));
ALTER TABLE target ADD COLUMN entity text NOT NULL DEFAULT '' CHECK (length(entity) <= 1024 AND entity !~ '[[:cntrl:]]');
ALTER TABLE target DROP CONSTRAINT target_protocol_check;
ALTER TABLE target ADD CONSTRAINT target_protocol_check CHECK (protocol IN ('tls', 'ssh', 'smtp', 'dnssec', 'oidc', 'saml'));
ALTER TABLE target DROP CONSTRAINT target_host_port_protocol_key;
CREATE UNIQUE INDEX target_key ON target (host, port, protocol, path, entity);

-- Wanted targets, as in Stage 3, plus every live identity provider of a
-- monitored supplier: an OpenID issuer with a path, or SAML metadata.
CREATE OR REPLACE FUNCTION monitor_sync() RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE n int; m int;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, e.port, e.protocol FROM endpoint e
     WHERE e.removed_at IS NULL AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f
             ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
           WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
             AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS n = ROW_COUNT;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT s.domain, 0, 'dnssec' FROM supplier s
     WHERE EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = s.id)
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, 443, 'oidc' FROM endpoint e
     WHERE e.removed_at IS NULL AND e.protocol = 'tls' AND e.port = 443 AND e.role = 'auth'
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
                      AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol, path, entity)
    SELECT DISTINCT substring(i.url FROM '^https://([^/]+)'), 443, i.kind,
           coalesce(NULLIF(rtrim(substring(i.url FROM '^https://[^/]+(/.*)$'), CASE WHEN i.kind = 'oidc' THEN '/' ELSE '' END), ''), ''),
           i.entity
      FROM idp i
     WHERE i.removed_at IS NULL
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = i.supplier_id AND (i.tenant_id IS NULL OR i.tenant_id = ts.tenant_id))
    ON CONFLICT (host, port, protocol, path, entity) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  RETURN n + m;
END $$;

-- The URL a target names (identity providers).
CREATE FUNCTION target_url(t target) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT 'https://' || t.host || t.path $$;

-- The suppliers a target belongs to: as Stage 3, and an identity provider's
-- suppliers by the providers that name it.
CREATE OR REPLACE FUNCTION target_suppliers(p_target bigint) RETURNS TABLE (supplier_id uuid, domain text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT s.id, s.domain FROM target t JOIN supplier s ON
      (t.protocol = 'dnssec' AND s.domain = t.host)
   OR (t.protocol NOT IN ('dnssec', 'saml') AND t.path = '' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL
         AND e.host = t.host AND (e.port = t.port OR t.protocol = 'oidc')
         AND e.protocol = CASE WHEN t.protocol = 'oidc' THEN 'tls' ELSE t.protocol END))
   OR (t.protocol IN ('oidc', 'saml') AND EXISTS (SELECT 1 FROM idp i WHERE i.supplier_id = s.id AND i.removed_at IS NULL
         AND i.kind = t.protocol AND i.entity = t.entity AND rtrim(i.url, '/') = rtrim(target_url(t), '/')))
   WHERE is_service() AND t.id = p_target $$;

-- A buyer or supplier sees an identity provider's observations if it sees a
-- provider that names the target.
CREATE OR REPLACE FUNCTION target_visible(p_host text, p_port int, p_protocol text) RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT CASE p_protocol
    WHEN 'dnssec' THEN EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    WHEN 'oidc' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = 443 AND e.protocol = 'tls' AND e.removed_at IS NULL)
                  OR EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'oidc' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    WHEN 'saml' THEN EXISTS (SELECT 1 FROM pqr.idp i WHERE i.kind = 'saml' AND i.removed_at IS NULL AND substring(i.url FROM '^https://([^/]+)') = p_host)
    ELSE EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = p_port AND e.protocol = p_protocol AND e.removed_at IS NULL)
  END $$;

-- Discovery records the identity providers a sign-in page leads to, for
-- every supplier the page's target belongs to (the worker, as the service).
CREATE FUNCTION idp_discovered(p_target bigint, p_kind text, p_url text, p_found_on text) RETURNS int
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  WITH ins AS (
    INSERT INTO idp (supplier_id, tenant_id, kind, url, source, found_on)
    SELECT x.supplier_id, NULL, p_kind, p_url, 'discovered', p_found_on FROM target_suppliers(p_target) x
     WHERE is_service()
    ON CONFLICT (supplier_id, tenant_id, kind, url, entity) DO UPDATE SET removed_at = NULL
    RETURNING 1)
  SELECT count(*)::int FROM ins $$;
REVOKE ALL ON FUNCTION idp_discovered(bigint, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_discovered(bigint, text, text, text) TO pqr_app;

-- A key made from Stage 5 names its region in its identifier (Stage 5 plan,
-- "Routing"): "us" or "eu" and 22 hex digits. Older keys are 24 hex digits.
ALTER TABLE api_key DROP CONSTRAINT api_key_id_check;
ALTER TABLE api_key ADD CONSTRAINT api_key_id_check CHECK (id ~ '^([0-9a-f]{24}|(us|eu)[0-9a-f]{22})$');

-- ---------------------------------------------------------------- method changes

-- During a coming method's notice period, each rating is also computed
-- under it and shown beside the rating in force, labelled (Stage 5 plan,
-- "Notice procedure"). One row per buyer, supplier and method: the latest.
CREATE TABLE rating_preview (
  tenant_id     uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  supplier_id   uuid NOT NULL REFERENCES supplier,
  method        text NOT NULL,
  score         numeric NOT NULL,
  lo            numeric NOT NULL,
  hi            numeric NOT NULL,
  band          text NOT NULL,
  observed_part double precision,
  attested_part double precision,
  findings      jsonb NOT NULL DEFAULT '[]',
  bits          text NOT NULL,
  profile       text NOT NULL,
  profile_hash  text NOT NULL,
  snapshot      text NOT NULL REFERENCES rating_snapshot,
  in_force_from timestamptz NOT NULL,
  computed_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, supplier_id, method)
);
ALTER TABLE rating_preview ENABLE ROW LEVEL SECURITY;
ALTER TABLE rating_preview FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON rating_preview FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY rp_read ON rating_preview FOR SELECT TO pqr_app USING (
  (tenant_id = cur_tenant() AND buyer_reads())
  OR (supplier_id = cur_supplier() AND cur_role() = 'supplier' AND EXISTS (SELECT 1 FROM campaign c
      WHERE c.tenant_id = rating_preview.tenant_id AND c.supplier_id = rating_preview.supplier_id AND c.sent_at IS NOT NULL)));
CREATE POLICY rp_write ON rating_preview FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
GRANT SELECT, INSERT, UPDATE, DELETE ON rating_preview TO pqr_app;

RESET ROLE;
RESET search_path;

-- A method's notice and the date it comes into force are global settings
-- (admin flag set), so a slip moves a date, not code: until both are set the
-- method is neither previewed nor used.
INSERT INTO flag (name, value, changed_by) VALUES ('method11_notice', 'null', 'migration 0008'),
  ('method11_from', 'null', 'migration 0008') ON CONFLICT (name) DO NOTHING;

-- ---------------------------------------------------------------- residency

-- Two stacks, one per region (Stage 5 plan, "European deployment"). Each
-- has its own database; only two schemas ever leave a region:
--   obs        public observations: what probes saw on the public internet
--   directory  which region each tenant lives in, by opaque identifier only
-- Everything a tenant gives us stays in schema pqr and never replicates.
-- residency.violations() is the guard: CI fails if it returns a row, on
-- every migration, because a publication that names a schema would include
-- any table later added to it.
CREATE SCHEMA obs AUTHORIZATION pqr_owner;
CREATE SCHEMA directory AUTHORIZATION pqr_owner;
CREATE SCHEMA residency AUTHORIZATION pqr_owner;
GRANT USAGE ON SCHEMA obs, directory, residency TO pqr_app;

SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- Which stack this database is. Not replicated; set once per stack
-- (admin residency setup -stack eu); a database that has not been set up is
-- the US stack, where every tenant lived before Stage 5.
CREATE TABLE residency.local (
  one   boolean PRIMARY KEY DEFAULT true CHECK (one),
  stack text NOT NULL CHECK (stack IN ('us', 'eu'))
);
INSERT INTO residency.local VALUES (true, 'us');
CREATE FUNCTION residency.stack() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = residency, pg_catalog
  AS $$ SELECT stack FROM residency.local $$;
GRANT EXECUTE ON FUNCTION residency.stack() TO pqr_app;

-- Every observation, as a fact about a public host: no tenant, no supplier,
-- no job. Keys are made where the probe ran, so the two writers never
-- collide.
CREATE TABLE obs.observation (
  id        uuid PRIMARY KEY,
  stack     text NOT NULL CHECK (stack IN ('us', 'eu')),   -- the stack whose probes made it
  host      text NOT NULL,
  port      int NOT NULL,
  protocol  text NOT NULL,
  path      text NOT NULL DEFAULT '',
  entity    text NOT NULL DEFAULT '',
  probe     text NOT NULL,
  region    text NOT NULL,                                 -- the probe's region
  at        timestamptz NOT NULL,
  outcome   text NOT NULL,
  class     text,
  detail    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX obs_observation_target ON obs.observation (host, port, protocol, path, entity, at DESC);
CREATE INDEX obs_observation_stack ON obs.observation (stack, at);
GRANT SELECT ON obs.observation TO pqr_app;

-- Which region each tenant lives in, written by the tenant's home stack when
-- it is created or moved, so every stack can send a request to the right one.
CREATE TABLE directory.tenant_region (
  tenant_id  uuid PRIMARY KEY,
  region     text NOT NULL CHECK (region IN ('us', 'eu')),
  created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON directory.tenant_region TO pqr_app;
-- Every tenant so far lives in the US stack.
INSERT INTO directory.tenant_region (tenant_id, region) SELECT id, 'us' FROM tenant;
-- A tenant's region, for the routing of the app and API: NULL for an
-- unknown tenant.
CREATE FUNCTION directory.region_of(p_tenant uuid) RETURNS text LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = directory, pg_catalog AS $$ SELECT region FROM directory.tenant_region WHERE tenant_id = p_tenant $$;
GRANT EXECUTE ON FUNCTION directory.region_of(uuid) TO pqr_app;
-- New tenants live where they are created.
CREATE FUNCTION tenant_home() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  INSERT INTO directory.tenant_region (tenant_id, region) VALUES (NEW.id, residency.stack()) ON CONFLICT (tenant_id) DO NOTHING;
  RETURN NULL;
END $$;
CREATE TRIGGER tenant_home AFTER INSERT ON tenant FOR EACH ROW EXECUTE FUNCTION tenant_home();

-- Local observations are shared as they are recorded. One that arrived from
-- the other stack (shared_id set) is not shared back.
ALTER TABLE observation ADD COLUMN shared_id uuid;
CREATE UNIQUE INDEX observation_shared ON observation (shared_id) WHERE shared_id IS NOT NULL;
CREATE FUNCTION observation_share() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.shared_id IS NULL THEN
    INSERT INTO obs.observation (id, stack, host, port, protocol, path, entity, probe, region, at, outcome, class, detail)
      SELECT gen_random_uuid(), residency.stack(), t.host, t.port, t.protocol, t.path, t.entity,
             NEW.probe, NEW.region, NEW.at, NEW.outcome, NEW.class, NEW.detail
        FROM target t WHERE t.id = NEW.target_id;
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER observation_share AFTER INSERT ON observation FOR EACH ROW EXECUTE FUNCTION observation_share();

-- Observations replicated from the other stack land in obs.observation by
-- the subscription's apply worker; a replica trigger notes each in an inbox,
-- which monitoring applies to this stack's targets (monitor_shared).
CREATE TABLE obs_inbox (
  id          uuid PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE obs_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE obs_inbox FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON obs_inbox FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY oi_service ON obs_inbox FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
GRANT SELECT, UPDATE, DELETE ON obs_inbox TO pqr_app; -- UPDATE for FOR UPDATE SKIP LOCKED
CREATE FUNCTION obs_received() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.stack <> residency.stack() THEN
    INSERT INTO obs_inbox (id) VALUES (NEW.id) ON CONFLICT (id) DO NOTHING;
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER observation_received AFTER INSERT ON obs.observation FOR EACH ROW EXECUTE FUNCTION obs_received();
ALTER TABLE obs.observation ENABLE REPLICA TRIGGER observation_received;

-- Applying a shared observation: as the service, to a target this stack
-- wants. Returns the target, or NULL (no such target here).
CREATE FUNCTION obs_apply(p_id uuid) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE o obs.observation; t bigint;
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  SELECT * INTO o FROM obs.observation WHERE id = p_id;
  DELETE FROM obs_inbox WHERE id = p_id;
  IF o.id IS NULL OR o.stack = residency.stack() THEN RETURN NULL; END IF;
  SELECT id INTO t FROM target WHERE host = o.host AND port = o.port AND protocol = o.protocol AND path = o.path AND entity = o.entity;
  IF t IS NULL THEN RETURN NULL; END IF;
  INSERT INTO observation (target_id, job_id, region, probe, at, outcome, class, detail, shared_id)
    VALUES (t, NULL, o.region, o.probe, o.at, o.outcome, o.class, o.detail, o.id)
    ON CONFLICT (shared_id) WHERE shared_id IS NOT NULL DO NOTHING;
  RETURN t;
END $$;
REVOKE ALL ON FUNCTION obs_apply(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION obs_apply(uuid) TO pqr_app;

-- A target another stack probes is not probed here too (one probe load per
-- host): the stack named in deferral skips a target that stack observed
-- within the window. Observations are public facts about a host; they name
-- no tenant.
CREATE FUNCTION obs_probed_by(p_stack text, p_host text, p_port int, p_protocol text, p_path text, p_entity text, p_since timestamptz)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = obs, pg_catalog AS $$
  SELECT EXISTS (SELECT 1 FROM obs.observation WHERE stack = p_stack AND host = p_host AND port = p_port AND protocol = p_protocol
                    AND path = p_path AND entity = p_entity AND at > p_since) $$;
GRANT EXECUTE ON FUNCTION obs_probed_by(text, text, int, text, text, text, timestamptz) TO pqr_app;

-- Moving a tenant between stacks (Stage 5 plan, "Migration"): copied to the
-- other region and checked row for row, the directory switched, and the
-- rows here deleted seven days later. Each move is recorded where it ran.
CREATE TABLE tenant_move (
  tenant_id    uuid PRIMARY KEY,               -- no reference: the tenant's rows go
  to_region    text NOT NULL CHECK (to_region IN ('us', 'eu')),
  copied_at    timestamptz,
  report       jsonb NOT NULL DEFAULT '{}',    -- tables, counts, checksums
  switched_at  timestamptz,
  purged_at    timestamptz,
  by           text NOT NULL
);
ALTER TABLE tenant_move ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_move FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON tenant_move FOR ALL TO pqr_owner USING (true) WITH CHECK (true);

-- The audit chain is one chain per stack, so a moved tenant's entries are
-- not deleted from it: their content is removed and the row kept, marked
-- redacted, so every other entry still verifies (each link is checked; a
-- redacted entry's own content cannot be).
ALTER TABLE audit_log ADD COLUMN redacted_at timestamptz;
CREATE OR REPLACE FUNCTION audit_verify() RETURNS bigint LANGUAGE plpgsql STABLE SET search_path = pqr, pg_catalog AS $$
DECLARE r record; p bytea := '\x'::bytea;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY seq LOOP
    IF r.prev <> p OR (r.redacted_at IS NULL AND r.hash <> sha256(p || convert_to(audit_canonical(r.seq, r.at, r.tenant_id, r.supplier_id,
                                                             r.actor, r.action, r.object, r.detail), 'UTF8'))) THEN
      RETURN r.seq;
    END IF;
    p := r.hash;
  END LOOP;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION audit_verify() FROM PUBLIC;

-- The guard. Each row is a way the configuration could let tenant data
-- cross a region boundary (Stage 5 plan, Appendix "The residency guard").
CREATE FUNCTION residency.violations() RETURNS TABLE (problem text, detail text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  -- 1. Only schemas obs and directory may be published.
  SELECT 'published outside obs and directory', schemaname || '.' || tablename
    FROM pg_publication_tables WHERE schemaname NOT IN ('obs', 'directory')
  UNION ALL
  -- 2. Published tables may not carry tenant or personal columns; the
  --    directory carries exactly a tenant's opaque identifier and region.
  --    (pg_catalog, not information_schema, so that tables owned by any
  --    role are seen.)
  SELECT 'tenant or personal column in a shared table', n.nspname || '.' || c.relname || '.' || a.attname
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v', 'm') AND a.attnum > 0 AND NOT a.attisdropped
     AND (n.nspname = 'obs' AND a.attname ~* '(tenant|supplier|email|contact|user|person|name$|buyer|customer|answer|evidence)'
       OR n.nspname = 'directory' AND a.attname NOT IN ('tenant_id', 'region', 'created_at'))
  UNION ALL
  -- 3. No shared table may reference anything outside the shared schemas.
  SELECT 'shared table references ' || fn.nspname, k.conrelid::regclass::text
    FROM pg_constraint k JOIN pg_namespace n ON n.oid = k.connamespace
    JOIN pg_class fc ON fc.oid = k.confrelid JOIN pg_namespace fn ON fn.oid = fc.relnamespace
   WHERE k.contype = 'f' AND n.nspname IN ('obs', 'directory') AND fn.nspname NOT IN ('obs', 'directory')
  UNION ALL
  -- 4. Subscriptions must not forward rows they received (origin = none),
  --    or a row would loop between regions.
  SELECT 'subscription forwards replicated rows', subname::text FROM pg_subscription WHERE suborigin <> 'none'
  UNION ALL
  -- 5. A publication must name its tables: one for all tables, or for a
  --    schema, takes in whatever is added later.
  SELECT 'publication not limited to named tables', pubname::text FROM pg_publication p
   WHERE p.puballtables OR EXISTS (SELECT 1 FROM pg_publication_namespace pn WHERE pn.pnpubid = p.oid)
  UNION ALL
  -- 6. The replication role, the only one that crosses between the stacks'
  --    networks, may read nothing but the shared tables.
  SELECT 'replication role can read ' || n.nspname || '.' || c.relname, 'pqr_replication'
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqr_replication')
     AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
     AND n.nspname NOT IN ('obs', 'directory', 'pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast'
     AND has_table_privilege('pqr_replication', c.oid, 'SELECT')
$$;
GRANT EXECUTE ON FUNCTION residency.violations() TO pqr_app;

RESET ROLE;
RESET search_path;
