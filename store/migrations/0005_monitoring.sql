-- Stage 3, monitoring: DNSSEC and identity-provider targets, the domains a
-- target belongs to, and the indexes ingest reads by.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- Wanted targets: every live endpoint of a supplier some buyer monitors
-- (unless every such buyer excluded it), each monitored supplier's zone for
-- DNSSEC, and each authentication endpoint's host for OpenID Connect.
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
    ON CONFLICT (host, port, protocol) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS n = ROW_COUNT;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT s.domain, 0, 'dnssec' FROM supplier s
     WHERE EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = s.id)
    ON CONFLICT (host, port, protocol) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  n := n + m;
  INSERT INTO target (host, port, protocol)
    SELECT DISTINCT e.host, 443, 'oidc' FROM endpoint e
     WHERE e.removed_at IS NULL AND e.protocol = 'tls' AND e.port = 443 AND e.role = 'auth'
       AND EXISTS (SELECT 1 FROM tenant_supplier ts JOIN tenant_flag f ON f.tenant_id = ts.tenant_id AND f.flag = 'monitoring' AND f.enabled
                    WHERE ts.supplier_id = e.supplier_id AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
                      AND NOT EXISTS (SELECT 1 FROM endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id))
    ON CONFLICT (host, port, protocol) DO UPDATE SET last_wanted = now();
  GET DIAGNOSTICS m = ROW_COUNT;
  RETURN n + m;
END $$;

-- The suppliers a target belongs to, for its re-scoring and (for an
-- identity provider) where its key set may live.
CREATE FUNCTION target_suppliers(p_target bigint) RETURNS TABLE (supplier_id uuid, domain text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT s.id, s.domain FROM target t JOIN supplier s ON
      (t.protocol = 'dnssec' AND s.domain = t.host)
   OR (t.protocol <> 'dnssec' AND EXISTS (SELECT 1 FROM endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL
         AND e.host = t.host AND (e.port = t.port OR t.protocol = 'oidc')
         AND e.protocol = CASE WHEN t.protocol = 'oidc' THEN 'tls' ELSE t.protocol END))
   WHERE is_service() AND t.id = p_target $$;

-- Which tenants and suppliers a changed target touches, for re-scoring:
-- now also DNSSEC and identity-provider targets.
CREATE OR REPLACE FUNCTION target_tenants(p_target bigint) RETURNS TABLE (tenant_id uuid, supplier_id uuid)
  LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT DISTINCT ts.tenant_id, ts.supplier_id FROM pqr.target_suppliers(p_target) x
    JOIN tenant_supplier ts ON ts.supplier_id = x.supplier_id
   WHERE is_service() $$;

-- A buyer or supplier sees a target's observations if it sees the endpoint
-- behind it; a DNSSEC target, if it sees the supplier whose zone it is.
CREATE OR REPLACE FUNCTION target_visible(p_host text, p_port int, p_protocol text) RETURNS boolean LANGUAGE sql STABLE
  AS $$ SELECT CASE p_protocol
    WHEN 'dnssec' THEN EXISTS (SELECT 1 FROM pqr.supplier s WHERE s.domain = p_host)
    WHEN 'oidc' THEN EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = 443 AND e.protocol = 'tls' AND e.removed_at IS NULL)
    ELSE EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.host = p_host AND e.port = p_port AND e.protocol = p_protocol AND e.removed_at IS NULL)
  END $$;

-- Jobs are purged after two weeks; their observations stay.
ALTER TABLE observation DROP CONSTRAINT observation_job_id_fkey,
  ADD CONSTRAINT observation_job_id_fkey FOREIGN KEY (job_id) REFERENCES mon_job ON DELETE SET NULL;

CREATE INDEX observation_latest ON observation (target_id, probe, region, at DESC);
CREATE INDEX mon_job_target_day ON mon_job (target_id, day);

REVOKE ALL ON FUNCTION target_suppliers(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION target_suppliers(bigint) TO pqr_app;

RESET ROLE;
RESET search_path;
