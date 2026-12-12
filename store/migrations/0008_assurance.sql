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
