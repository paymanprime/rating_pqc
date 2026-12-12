-- Stage 6, operations at 4,000 suppliers (plan, "Availability, drills and
-- scale"; G-1, X-11). Expand-only.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- Freshness, for the hourly metric (the worker, as the service): of the
-- targets an active endpoint names, how many were observed within
-- p_within; and how many suppliers are on some tenant's list. Counts only:
-- nothing of any tenant's list leaves.
CREATE FUNCTION freshness(p_within interval)
RETURNS TABLE (wanted bigint, fresh bigint, suppliers bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  WITH w AS (
    SELECT t.id, st.observed_at FROM target t LEFT JOIN observation_state st ON st.target_id = t.id
     WHERE t.protocol IN ('tls', 'ssh', 'smtp')
       AND EXISTS (SELECT 1 FROM endpoint e WHERE e.host = t.host AND e.port = t.port AND e.protocol = t.protocol AND e.removed_at IS NULL))
  SELECT (SELECT count(*) FROM w), (SELECT count(*) FROM w WHERE w.observed_at > now() - p_within),
         (SELECT count(DISTINCT ts.supplier_id) FROM tenant_supplier ts)
   WHERE is_service() $$;
REVOKE ALL ON FUNCTION freshness(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freshness(interval) TO pqr_app;

RESET ROLE;
RESET search_path;
