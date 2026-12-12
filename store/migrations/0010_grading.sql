-- Stage 5, the evidence analyst and double grading (plan, "People: the
-- evidence analyst and double grading"; O-2, X-11). Expand-only.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- An analyst's grade that would move a buyer's band is held until a signer
-- approves it (the grade is then the analyst's, approved_by the signer) or
-- returns it to be graded again.
ALTER TABLE grade_queue ADD COLUMN held_rubric numeric CHECK (held_rubric IN (0, 0.5, 1));
ALTER TABLE grade_queue ADD COLUMN held_grade int CHECK (held_grade BETWEEN 0 AND 2);
ALTER TABLE grade_queue ADD COLUMN held_passage text CHECK (length(held_passage) <= 200);
ALTER TABLE grade_queue ADD COLUMN held_reason text CHECK (length(held_reason) <= 300);
ALTER TABLE grade_queue ADD COLUMN held_by text;
ALTER TABLE grade_queue ADD COLUMN held_at timestamptz;
ALTER TABLE grade_queue ADD COLUMN approved_by text;
ALTER TABLE grade_queue ADD CONSTRAINT grade_queue_held CHECK ((held_at IS NULL) = (held_by IS NULL)
  AND (held_at IS NULL OR (held_rubric IS NOT NULL AND held_grade IS NOT NULL AND held_reason IS NOT NULL)));
GRANT UPDATE (held_rubric, held_grade, held_passage, held_reason, held_by, held_at, approved_by) ON grade_queue TO pqr_grader;
-- The analyst's grades are audited as the analyst's.
DROP POLICY l_grader ON audit_log;
CREATE POLICY l_grader ON audit_log FOR INSERT TO pqr_grader WITH CHECK (tenant_id IS NULL AND supplier_id IS NOT NULL
  AND (actor LIKE 'signer:%' OR actor LIKE 'analyst:%'));

-- The sample: a keyed hash of the item, computed by the application (the
-- graders do not hold the key), picks 10% of the analyst's grades; each
-- joins V3's continuing run 'double', whose blind view the signer grades
-- it in (the stratum is who graded first, whom the second grader must not
-- be). Only a grader's own session may add, and only an item it has just
-- graded or approved.
CREATE FUNCTION double_grade_add(p_queue uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE added boolean := false;
BEGIN
  IF cur_actor() NOT LIKE 'signer:%' THEN -- a grader's session (only pqr_grader may call this)
    RETURN false;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('pqr double grading'));
  INSERT INTO v3_pair (run, queue_id, stratum, position)
    SELECT 'double', q.id, q.graded_by, coalesce((SELECT max(position) FROM v3_pair WHERE run = 'double'), 0) + 1
      FROM grade_queue q
     WHERE q.id = p_queue AND q.state = 'graded' AND q.source = 'signer' AND q.graded_by IS NOT NULL
       AND (cur_actor() = 'signer:' || q.graded_by OR cur_actor() = 'signer:' || q.approved_by)
       AND q.graded_at > now() - interval '1 hour'
    ON CONFLICT DO NOTHING
    RETURNING true INTO added;
  RETURN coalesce(added, false);
END $$;
REVOKE ALL ON FUNCTION double_grade_add(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION double_grade_add(uuid) TO pqr_grader;

-- Each pair is counted once, in the weekly review that judged it; pairs a
-- review found too few are left for the next week's (pooled).
ALTER TABLE v3_pair ADD COLUMN reviewed_week date;

-- The pairs a weekly review judges, for the service: each sampled item's
-- first grade and its earliest second grade by someone else, graded before
-- the review's Monday and not yet counted.
CREATE FUNCTION double_grade_pairs(p_before timestamptz)
RETURNS TABLE (pair_id uuid, first_rubric double precision, first_grade int, first_by text,
               second_rubric double precision, second_grade int, second_by text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT p.id, q.rubric::float8, q.grade, q.graded_by, g.rubric::float8, g.grade, g.grader
    FROM v3_pair p JOIN grade_queue q ON q.id = p.queue_id
    JOIN LATERAL (SELECT * FROM v3_grade x WHERE x.pair_id = p.id AND x.grader <> 'signer:' || q.graded_by
                   ORDER BY x.graded_at LIMIT 1) g ON true
   WHERE is_service() AND p.run = 'double' AND p.reviewed_week IS NULL AND g.graded_at < p_before
     AND q.rubric IS NOT NULL AND q.grade IS NOT NULL
   ORDER BY p.position $$;
REVOKE ALL ON FUNCTION double_grade_pairs(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION double_grade_pairs(timestamptz) TO pqr_app;

-- The weekly agreement (the worker, as the service): linear-weighted kappa
-- on the rubric levels and on the grades, each with a 95% bootstrap
-- interval, and on the joint scale for continuity with V3.
CREATE TABLE grading_week (
  week             date PRIMARY KEY,               -- the Monday after the week reviewed
  pairs            int NOT NULL,
  pooled           boolean NOT NULL DEFAULT false, -- too few pairs: left for the next week
  kappa_rubric     numeric,
  rubric_lo        numeric,
  rubric_hi        numeric,
  kappa_grade      numeric,
  grade_lo         numeric,
  grade_hi         numeric,
  kappa_joint      numeric,
  full_level_apart int NOT NULL DEFAULT 0,
  alert            text NOT NULL DEFAULT '',
  reviewed_at      timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE grading_week ENABLE ROW LEVEL SECURITY;
ALTER TABLE grading_week FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON grading_week FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY gw_service ON grading_week FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
CREATE POLICY gw_grader ON grading_week FOR SELECT TO pqr_grader USING (true);
GRANT SELECT, INSERT, UPDATE ON grading_week TO pqr_app;
GRANT SELECT ON grading_week TO pqr_grader;

RESET ROLE;
RESET search_path;
