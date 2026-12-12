-- Stage 5, the first risk-platform connector (plan, "Risk-platform
-- connector"; I-1): a buyer's ServiceNow instance gets each supplier's grade,
-- triage class and open actions in its vendor record. The tenant's owners
-- set it up and resolve the vendors it cannot match; the worker runs it for
-- the tenant (the system principal), and the service only lists the
-- connectors due. Expand-only.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- One connector per tenant and platform. The OAuth client secret is sealed
-- by the application (AES-GCM under a key derived from the application
-- secret, bound to the tenant and the connector): this table never holds it
-- in the clear. Tables and fields are configuration (mapping), confirmed on
-- each customer's instance.
CREATE TABLE connector (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  platform      text NOT NULL CHECK (platform IN ('servicenow')),
  base_url      text NOT NULL CHECK (base_url ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$' AND length(base_url) <= 200),
  client_id     text NOT NULL CHECK (client_id ~ '^[!-~]{1,200}$'),
  secret        bytea NOT NULL CHECK (length(secret) BETWEEN 29 AND 1100),
  mapping       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(mapping) = 'object' AND length(mapping::text) <= 4000),
  source        text NOT NULL DEFAULT 'pqr' CHECK (source ~ '^[A-Za-z0-9_.-]{1,40}$'),
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  disabled_at   timestamptz,
  -- The last pass, for the settings page and X-09 (vendors read against the
  -- platform's own count).
  last_run_at   timestamptz,
  last_ok_at    timestamptz,
  last_error    text NOT NULL DEFAULT '' CHECK (length(last_error) <= 1000),
  vendors_read  int NOT NULL DEFAULT 0,
  vendors_total int NOT NULL DEFAULT 0,
  matched       int NOT NULL DEFAULT 0,
  review        int NOT NULL DEFAULT 0,
  parked        int NOT NULL DEFAULT 0,
  written       int NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, platform)
);
ALTER TABLE connector ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON connector FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY cn_owner ON connector FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY cn_make ON connector FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND created_by = cur_user());
CREATE POLICY cn_change ON connector FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner());
CREATE POLICY cn_service ON connector FOR SELECT TO pqr_app USING (is_service());
CREATE POLICY cn_system ON connector FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system');
CREATE POLICY cn_system_upd ON connector FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
GRANT SELECT, INSERT ON connector TO pqr_app;
GRANT UPDATE (base_url, client_id, secret, mapping, source, updated_at, disabled_at, last_run_at, last_ok_at, last_error,
  vendors_read, vendors_total, matched, review, parked, written) ON connector TO pqr_app;

-- Each vendor record the connector has read: matched to a supplier by its
-- website's domain or by a person, waiting for a person (review: no
-- supplier or more than one), ignored by a person, or parked after a
-- permanent error until a person clears it. applied_seq is the rating last
-- written (its computed_at, in microseconds), so a replayed or older rating
-- is never written; action_keys are the open issues last written, so an
-- action that has gone is written closed.
CREATE TABLE connector_vendor (
  connector_id uuid NOT NULL REFERENCES connector ON DELETE CASCADE,
  tenant_id    uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  vendor_id    text NOT NULL CHECK (vendor_id ~ '^[A-Za-z0-9]{1,64}$'),
  name         text NOT NULL DEFAULT '' CHECK (length(name) <= 300),
  website      text NOT NULL DEFAULT '' CHECK (length(website) <= 600),
  state        text NOT NULL CHECK (state IN ('matched', 'review', 'ignored', 'parked')),
  supplier_id  uuid REFERENCES supplier,
  matched_by   text NOT NULL DEFAULT '' CHECK (matched_by IN ('', 'domain', 'person')),
  applied_seq  bigint NOT NULL DEFAULT 0,
  action_keys  text[] NOT NULL DEFAULT '{}',
  error        text NOT NULL DEFAULT '' CHECK (length(error) <= 1000),
  seen_at      timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connector_id, vendor_id),
  CHECK (state <> 'matched' OR supplier_id IS NOT NULL),
  CHECK (state <> 'parked' OR supplier_id IS NOT NULL)
);
CREATE INDEX connector_vendor_tenant ON connector_vendor (tenant_id, state);
ALTER TABLE connector_vendor ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector_vendor FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON connector_vendor FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
CREATE POLICY cv_owner ON connector_vendor FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
-- An owner decides a vendor: a supplier on the tenant's list, or ignore it;
-- or clears a parked one.
CREATE POLICY cv_decide ON connector_vendor FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND (supplier_id IS NULL OR EXISTS (SELECT 1 FROM tenant_supplier ts
    WHERE ts.tenant_id = cur_tenant() AND ts.supplier_id = connector_vendor.supplier_id)));
CREATE POLICY cv_system ON connector_vendor FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system'
    AND EXISTS (SELECT 1 FROM connector c WHERE c.id = connector_vendor.connector_id AND c.tenant_id = connector_vendor.tenant_id));
GRANT SELECT, INSERT, DELETE ON connector_vendor TO pqr_app;
GRANT UPDATE (name, website, state, supplier_id, matched_by, applied_seq, action_keys, error, seen_at, updated_at) ON connector_vendor TO pqr_app;

-- The tenant's flag for the connector (below).
ALTER TABLE tenant_flag DROP CONSTRAINT tenant_flag_flag;
ALTER TABLE tenant_flag ADD CONSTRAINT tenant_flag_flag CHECK (flag IN ('import', 'campaigns', 'monitoring', 'ratings',
  'evidence', 'handshake', 'exports', 'api', 'sso', 'method10', 'connector'));

RESET ROLE;
RESET search_path;

-- A tenant has the connector when its flag is on (the pilot partner from 3
-- September, every tenant from general availability on the 24th); and every
-- connector stops while the global switch is off (admin flag set connectors
-- false), the kill switch.
INSERT INTO flag (name, value, changed_by) VALUES ('connectors', 'true', 'migration 0009') ON CONFLICT (name) DO NOTHING;
