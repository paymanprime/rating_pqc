-- Stage 6, the Enterprise tier: custom profiles (plan, "Enterprise tier:
-- custom profiles"; T-1, X-01), and the tenant flags for the tier's four
-- features. Expand-only.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- The Enterprise tier's features, each switched per tenant: custom profiles,
-- directory sync, the audit-log export, and the on-premises verifier.
ALTER TABLE tenant_flag DROP CONSTRAINT tenant_flag_flag;
ALTER TABLE tenant_flag ADD CONSTRAINT tenant_flag_flag CHECK (flag IN ('import', 'campaigns', 'monitoring', 'ratings',
  'evidence', 'handshake', 'exports', 'api', 'sso', 'method10', 'connector', 'profiles', 'dsync', 'audit_export', 'onprem'));

-- A tenant's copy of one of our published profiles with some levels changed.
-- It is named custom/<tenant>/<name> and versioned; each version is a row.
-- A version is edited while it is a draft or ready; once a second owner
-- approves it, it is active (one per name) and its body never changes, so
-- every rating made under it recomputes. A later version retires it.
--
--   draft    saved; the rules or the upgrade check found an error, or a
--            warning is not yet acknowledged
--   ready    no errors, warnings acknowledged; the preview runs (worker)
--   active   approved by an owner other than its author, after the preview
--   retired  replaced by a later version, or switched off
CREATE TABLE custom_profile (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  name          text NOT NULL CHECK (name ~ '^custom/[0-9a-f-]{36}/[a-z0-9][a-z0-9-]{0,39}$'),
  version       text NOT NULL CHECK (version ~ '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$'),
  base          text NOT NULL CHECK (base ~ '^[a-z0-9-]{1,40}@[0-9.]{1,20}$'),  -- the published profile it is derived from
  body          jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object' AND length(body::text) <= 65536),
  hash          text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
  state         text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'ready', 'active', 'retired')),
  problems      jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(problems) = 'array'),
  acked_by      uuid,                                    -- the owner who acknowledged its warnings
  preview       jsonb,                                   -- profileadmin.Preview, from the worker
  previewed_at  timestamptz,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  approved_by   uuid,
  activated_at  timestamptz,
  retired_at    timestamptz,
  UNIQUE (tenant_id, name, version),
  CHECK (split_part(name, '/', 2) = tenant_id::text),
  -- Activation needs a preview and a second owner: never the author.
  CHECK (state NOT IN ('active', 'retired') OR activated_at IS NULL
         OR (approved_by IS NOT NULL AND approved_by <> created_by AND preview IS NOT NULL)),
  CHECK (state <> 'active' OR activated_at IS NOT NULL)
);
CREATE UNIQUE INDEX custom_profile_active ON custom_profile (tenant_id, name) WHERE state = 'active';
CREATE INDEX custom_profile_hash ON custom_profile (name, version);

-- A version's content is fixed once it has been active; an edit to a draft
-- or ready version clears its preview and acknowledgement, so what the
-- approver sees is what was previewed.
CREATE FUNCTION custom_profile_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.name, NEW.version, NEW.tenant_id, NEW.created_by, NEW.created_at) IS DISTINCT FROM
     (OLD.name, OLD.version, OLD.tenant_id, OLD.created_by, OLD.created_at) THEN
    RAISE EXCEPTION 'a custom profile''s name, version and author do not change';
  END IF;
  IF OLD.state IN ('active', 'retired') AND (NEW.body, NEW.hash, NEW.base) IS DISTINCT FROM (OLD.body, OLD.hash, OLD.base) THEN
    RAISE EXCEPTION 'custom profile % % has been active: save a new version', OLD.name, OLD.version;
  END IF;
  IF OLD.state = 'retired' AND NEW.state <> 'retired' THEN
    RAISE EXCEPTION 'a retired custom profile stays retired: save a new version';
  END IF;
  IF NEW.hash IS DISTINCT FROM OLD.hash THEN
    NEW.preview := NULL;
    NEW.previewed_at := NULL;
    NEW.acked_by := NULL;
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END $$;
CREATE TRIGGER custom_profile_guard BEFORE UPDATE ON custom_profile FOR EACH ROW EXECUTE FUNCTION custom_profile_guard();

ALTER TABLE custom_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_profile FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON custom_profile FOR ALL TO pqr_owner USING (true) WITH CHECK (true);
-- Every role of the tenant reads its profiles; nobody else does: a rating
-- under a custom profile never leaves the tenant.
CREATE POLICY cp_read ON custom_profile FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND buyer_reads());
CREATE POLICY cp_make ON custom_profile FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner()
  AND created_by = cur_user() AND state IN ('draft', 'ready') AND approved_by IS NULL AND preview IS NULL);
-- Owners edit, acknowledge and approve; an approval is the approver's own.
CREATE POLICY cp_owner ON custom_profile FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND (approved_by IS NULL OR approved_by = cur_user() OR state = 'retired'));
-- The worker stores the preview for the tenant.
CREATE POLICY cp_system ON custom_profile FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
GRANT SELECT, INSERT ON custom_profile TO pqr_app;
GRANT UPDATE (base, body, hash, state, problems, acked_by, preview, previewed_at, updated_at, approved_by, activated_at, retired_at)
  ON custom_profile TO pqr_app;

-- A tenant's profile may be a custom one of its own that is active.
CREATE FUNCTION tenant_profile_check() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.profile LIKE 'custom/%' AND NEW.profile IS DISTINCT FROM OLD.profile AND NOT EXISTS (
      SELECT 1 FROM custom_profile c WHERE c.tenant_id = NEW.id AND c.name = NEW.profile AND c.state = 'active') THEN
    RAISE EXCEPTION 'tenant % may use only its own active custom profiles', NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tenant_profile_check BEFORE UPDATE OF profile ON tenant FOR EACH ROW EXECUTE FUNCTION tenant_profile_check();

RESET ROLE;
RESET search_path;
