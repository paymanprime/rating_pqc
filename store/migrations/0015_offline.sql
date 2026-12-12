-- Stage 6: the on-premises verifier (plan, "The on-premises verifier";
-- O-1, X-06). Expand-only.
--
-- A buyer (Enterprise) or a supplier asks for a batch of challenges for
-- endpoints we cannot reach; the worker signs the batch with the export
-- key under its own purpose; the operator runs the signed bundle inside
-- its network and uploads the chained run log before the deadline. The
-- upload is accepted only if it accounts for every challenge in the batch;
-- the structural pass and the handshakes' checks run in one transaction,
-- so a rejected upload spends nothing. A buyer's run is graded E4, a
-- supplier's E3.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- states: signing (made, the worker signs it), issued (signed; the operator
-- downloads it), accepted (an upload was accepted), lapsed (the deadline
-- passed without one).
CREATE TABLE offline_batch (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_id uuid NOT NULL REFERENCES supplier,
  tenant_id   uuid REFERENCES tenant ON DELETE CASCADE,   -- the buyer that runs it; NULL: the supplier runs it
  operator    text NOT NULL CHECK (operator IN ('buyer', 'supplier')),
  issued_by   uuid NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,                        -- the last day to run it
  deadline    timestamptz NOT NULL,                        -- the last day to upload: seven days later
  attempts    int NOT NULL CHECK (attempts BETWEEN 1 AND 5),
  endpoints   int NOT NULL CHECK (endpoints BETWEEN 1 AND 500),
  batch_json  bytea NOT NULL CHECK (length(batch_json) <= 2000000),
  batch_sha256 text NOT NULL,
  signed      bytea,                                       -- the signed manifest, once the worker signs it
  state       text NOT NULL DEFAULT 'signing' CHECK (state IN ('signing', 'issued', 'accepted', 'lapsed')),
  uploaded_at timestamptz,
  results     jsonb,                                       -- per endpoint: attempts, successes, group, grade
  refusals    int NOT NULL DEFAULT 0,                      -- uploads refused (each refused whole)
  last_refusal text NOT NULL DEFAULT '' CHECK (length(last_refusal) <= 500),
  CHECK ((operator = 'buyer') = (tenant_id IS NOT NULL)),
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '14 days'),
  CHECK (deadline = expires_at + interval '7 days'),
  CHECK (state IN ('signing', 'lapsed') OR signed IS NOT NULL)
);
CREATE INDEX offline_batch_supplier ON offline_batch (supplier_id, issued_at DESC);
CREATE INDEX offline_batch_tenant ON offline_batch (tenant_id, issued_at DESC) WHERE tenant_id IS NOT NULL;

-- A batch's challenges: each bound to the supplier and the endpoint's name,
-- kept until the upload deadline, spent once.
CREATE TABLE offline_challenge (
  value      bytea PRIMARY KEY CHECK (length(value) = 32),
  batch_id   uuid NOT NULL REFERENCES offline_batch ON DELETE CASCADE,
  supplier_id uuid NOT NULL REFERENCES supplier,
  endpoint   text NOT NULL CHECK (endpoint = lower(endpoint) AND length(endpoint) BETWEEN 1 AND 300),  -- the name in SNI and the certificate
  port       int NOT NULL CHECK (port BETWEEN 1 AND 65535),
  used_at    timestamptz
);
CREATE INDEX offline_challenge_batch ON offline_challenge (batch_id);

-- Handshake evidence says where it came from and its grade: our container
-- and a buyer's bundle E4, a supplier's bundle E3. Only E4 stands in for an
-- observation in ratings.
ALTER TABLE handshake_evidence ADD COLUMN grade int NOT NULL DEFAULT 4 CHECK (grade IN (3, 4));
ALTER TABLE handshake_evidence ADD COLUMN batch_id uuid REFERENCES offline_batch;
ALTER TABLE handshake_evidence ADD CONSTRAINT handshake_evidence_offline_grade CHECK (batch_id IS NOT NULL OR grade = 4);

-- ---------------------------------------------------------------- row security

ALTER TABLE offline_batch ENABLE ROW LEVEL SECURITY;
ALTER TABLE offline_batch FORCE ROW LEVEL SECURITY;
ALTER TABLE offline_challenge ENABLE ROW LEVEL SECURITY;
ALTER TABLE offline_challenge FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON offline_batch FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON offline_challenge FOR ALL TO pqr_owner USING (true) WITH CHECK (true);

-- The supplier sees and makes its own batches; a buyer's analysts and
-- owners theirs; the service signs and checks.
CREATE POLICY ob_supplier ON offline_batch FOR SELECT TO pqr_app USING (supplier_id = cur_supplier() AND supplier_writes() AND tenant_id IS NULL);
CREATE POLICY ob_buyer ON offline_batch FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads() AND cur_role() <> 'system');
CREATE POLICY ob_service ON offline_batch FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
GRANT SELECT, INSERT, UPDATE ON offline_batch TO pqr_app;
CREATE POLICY oc_service ON offline_challenge FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
GRANT SELECT, INSERT, UPDATE ON offline_challenge TO pqr_app;

-- ---------------------------------------------------------------- functions

-- Make a batch with its challenges (the web, as the principal asking): the
-- supplier for its own endpoints, or a buyer's analyst or owner for a
-- supplier on its list. The endpoints must be the supplier's (or the
-- buyer's declared ones for it). Values and the batch file are drawn by
-- the caller; the worker signs it.
CREATE FUNCTION offline_issue(p_id uuid, p_supplier uuid, p_attempts int, p_days int, p_batch bytea, p_sha256 text,
  p_hosts text[], p_ports int[], p_values bytea[], p_issued timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE ten uuid := NULL; op text; n int := cardinality(p_hosts); h text; pt int;
BEGIN
  IF supplier_writes() AND cur_supplier() = p_supplier THEN
    op := 'supplier';
  ELSIF buyer_writes() AND cur_role() <> 'system' AND EXISTS (SELECT 1 FROM tenant_supplier
      WHERE tenant_id = cur_tenant() AND supplier_id = p_supplier) THEN
    op := 'buyer'; ten := cur_tenant();
    IF NOT EXISTS (SELECT 1 FROM tenant_flag f WHERE f.tenant_id = ten AND f.flag = 'onprem' AND f.enabled) THEN
      RAISE EXCEPTION 'the on-premises verifier is part of the Enterprise tier';
    END IF;
  ELSE
    RAISE EXCEPTION 'not allowed';
  END IF;
  IF n IS NULL OR n = 0 OR n <> cardinality(p_ports) OR n <> cardinality(p_values) OR p_days NOT BETWEEN 1 AND 14 THEN
    RAISE EXCEPTION 'a batch needs its challenges';
  END IF;
  FOR h, pt IN SELECT DISTINCT x, y FROM unnest(p_hosts, p_ports) AS u(x, y) LOOP
    IF NOT EXISTS (SELECT 1 FROM endpoint d WHERE d.supplier_id = p_supplier AND d.removed_at IS NULL AND d.protocol = 'tls'
        AND d.host = lower(h) AND d.port = pt AND (d.tenant_id IS NULL OR d.tenant_id = ten)) THEN
      RAISE EXCEPTION 'endpoint %:% is not one of the supplier''s', h, pt;
    END IF;
  END LOOP;
  INSERT INTO offline_batch (id, supplier_id, tenant_id, operator, issued_by, issued_at, expires_at, deadline, attempts, endpoints, batch_json, batch_sha256)
    VALUES (p_id, p_supplier, ten, op, cur_user(), p_issued, p_issued + make_interval(days => p_days), p_issued + make_interval(days => p_days + 7),
            p_attempts, (SELECT count(*) FROM (SELECT DISTINCT x, y FROM unnest(p_hosts, p_ports) AS u(x, y)) d), p_batch, p_sha256);
  INSERT INTO offline_challenge (value, batch_id, supplier_id, endpoint, port)
    SELECT v, p_id, p_supplier, lower(h2), p2 FROM unnest(p_values, p_hosts, p_ports) AS u(v, h2, p2);
END $$;

-- Spend one of a batch's challenges (the checker, as the service): its
-- supplier and endpoint name, or no row if it is not this batch's or was
-- spent. The checker compares the name with the handshake's.
CREATE FUNCTION offline_spend(p_batch uuid, p_value bytea)
RETURNS TABLE (supplier_id uuid, endpoint text) LANGUAGE sql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  UPDATE offline_challenge c SET used_at = clock_timestamp()
   WHERE is_service() AND c.batch_id = p_batch AND c.value = p_value AND c.used_at IS NULL
  RETURNING c.supplier_id, c.endpoint $$;

REVOKE ALL ON FUNCTION offline_issue(uuid, uuid, int, int, bytea, text, text[], int[], bytea[], timestamptz), offline_spend(uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION offline_issue(uuid, uuid, int, int, bytea, text, text[], int[], bytea[], timestamptz), offline_spend(uuid, bytea) TO pqr_app;

RESET ROLE;
RESET search_path;
