-- Stage 3, ratings: the roadmap's planned date (triage T3 and T4), which
-- tenants monitor a supplier (re-scoring after a grade), and whom a tenant's
-- triage changes are mailed to.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- The date the supplier plans post-quantum key establishment by, given with
-- its roadmap answer (bank items marked "roadmap"). The answer's dated_at
-- stays the date of the document.
ALTER TABLE answer ADD COLUMN planned_for date;

-- The latest confirmed observation behind a rating, kept with it: the triage
-- list shows it, and reading it through every endpoint's row security for
-- 500 suppliers cost half a second.
ALTER TABLE rating ADD COLUMN observed_at timestamptz;

-- V4's rounds (Stage 3 plan, "V4: stability"): the daily set from every
-- region three times a day, numbered 1 to 21, kept apart from the daily
-- plan's jobs and kept for 60 days so the analysis can find each round.
ALTER TABLE mon_job ADD COLUMN v4_round int NOT NULL DEFAULT 0 CHECK (v4_round >= 0);
ALTER TABLE mon_job DROP CONSTRAINT mon_job_target_id_day_probe_region_arg_reprobe_key;
ALTER TABLE mon_job ADD CONSTRAINT mon_job_key UNIQUE (target_id, day, probe, region, arg, reprobe, v4_round);

-- The tenants with a supplier on their list: for re-scoring every rating a
-- graded answer feeds. Service only; it names tenants, not suppliers' data.
CREATE FUNCTION supplier_tenants(p_supplier uuid) RETURNS TABLE (tenant_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT tenant_id FROM tenant_supplier WHERE is_service() AND supplier_id = p_supplier ORDER BY tenant_id $$;

-- The current tenant's owners and analysts, for the worker acting for that
-- tenant (system), which cannot read users otherwise.
CREATE FUNCTION tenant_recipients() RETURNS TABLE (email text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT email FROM app_user WHERE cur_role() = 'system' AND tenant_id = cur_tenant()
     AND role IN ('owner', 'analyst') AND removed_at IS NULL ORDER BY email $$;

-- The supplier of a grading-queue item, for the signer's band-change check
-- (the web service, as the service principal, then rates each buyer).
CREATE FUNCTION grade_queue_supplier(p_id uuid) RETURNS TABLE (supplier_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT supplier_id FROM grade_queue WHERE is_service() AND id = p_id $$;

REVOKE ALL ON FUNCTION grade_queue_supplier(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION grade_queue_supplier(uuid) TO pqr_app;
REVOKE ALL ON FUNCTION supplier_tenants(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION supplier_tenants(uuid) TO pqr_app;
REVOKE ALL ON FUNCTION tenant_recipients() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_recipients() TO pqr_app;

RESET ROLE;
RESET search_path;
