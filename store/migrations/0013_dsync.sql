-- Stage 6, the Enterprise tier: directory sync (plan, "Enterprise tier:
-- directory sync"; T-2, X-02). Expand-only.
--
-- A tenant links the directory its identity provider provisions through the
-- broker (WorkOS Directory Sync). The worker reads the broker's Events API
-- every minute with a stored cursor and applies each event to a mirror of
-- the directory (users, groups, memberships), each object keeping the time
-- of the last event applied to it, so late and repeated events change
-- nothing. A user's role is the highest one any of their groups maps to;
-- the mirror's effect on the tenant's users is applied through the two
-- functions at the end, which only the worker (the system principal for the
-- tenant) may call. While a directory is linked, single sign-on no longer
-- provisions or changes roles from claims.
SET LOCAL ROLE pqr_owner;
SET LOCAL search_path = pqr, pg_catalog;

-- The tenant's directory. state: active (events apply), off (unlinked; the
-- tenant manages users itself again), deleted (the directory was deleted at
-- the broker; everyone it provisioned was removed).
CREATE TABLE dsync_directory (
  tenant_id        uuid PRIMARY KEY REFERENCES tenant ON DELETE CASCADE,
  directory_id     text NOT NULL UNIQUE CHECK (directory_id ~ '^directory_[0-9A-Za-z_-]{1,60}$'),
  organization_id  text NOT NULL CHECK (organization_id ~ '^org_[0-9A-Za-z_-]{1,60}$'),
  name             text NOT NULL DEFAULT '' CHECK (length(name) <= 200),
  provider         text NOT NULL DEFAULT '' CHECK (length(provider) <= 100),
  state            text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'off', 'deleted')),
  linked_by        uuid NOT NULL,
  linked_at        timestamptz NOT NULL DEFAULT now(),
  last_event_at    timestamptz,
  -- Removals held: more than a fifth of the tenant's users at once. Users
  -- keep their access until an owner applies the held removals or resumes.
  paused_at        timestamptz,
  -- The nightly comparison with the directory's own listing.
  drift_checked_at timestamptz,
  drift_last       int NOT NULL DEFAULT 0 CHECK (drift_last >= 0),
  drift_nights     int NOT NULL DEFAULT 0 CHECK (drift_nights >= 0)
);

CREATE TABLE dsync_group (
  tenant_id uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  group_id  text NOT NULL CHECK (length(group_id) BETWEEN 1 AND 100),
  name      text NOT NULL DEFAULT '' CHECK (length(name) <= 300),
  present   boolean NOT NULL,          -- false: deleted in the directory
  seen_at   timestamptz NOT NULL,      -- the last event applied to it
  PRIMARY KEY (tenant_id, group_id)
);

CREATE TABLE dsync_user (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  dir_user_id text NOT NULL CHECK (length(dir_user_id) BETWEEN 1 AND 100),
  email       text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
  name        text NOT NULL DEFAULT '' CHECK (length(name) <= 200),
  state       text NOT NULL CHECK (state IN ('active', 'inactive', 'deleted')),
  active      boolean NOT NULL,
  role        text NOT NULL DEFAULT '' CHECK (role IN ('', 'owner', 'analyst', 'viewer')),
  why         text NOT NULL DEFAULT '' CHECK (length(why) <= 200),  -- why it lost access
  user_id     uuid REFERENCES app_user,                             -- the tenant's user it provisioned
  seen_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, dir_user_id)
);
CREATE INDEX dsync_user_user ON dsync_user (user_id) WHERE user_id IS NOT NULL;

CREATE TABLE dsync_member (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  group_id    text NOT NULL,
  dir_user_id text NOT NULL,
  member      boolean NOT NULL,          -- false: removed (kept for its time)
  seen_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, group_id, dir_user_id)
);

-- Which role a directory group grants. Only the three tenant roles: staff
-- roles cannot come from a directory. A group mapped to owner lets the
-- directory create owners, so that mapping waits for a second owner.
CREATE TABLE dsync_group_role (
  tenant_id    uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  group_id     text NOT NULL CHECK (length(group_id) BETWEEN 1 AND 100),
  role         text NOT NULL CHECK (role IN ('owner', 'analyst', 'viewer')),
  state        text NOT NULL CHECK (state IN ('pending', 'active')),
  requested_by uuid NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  approved_by  uuid,
  approved_at  timestamptz,
  PRIMARY KEY (tenant_id, group_id),
  CHECK (role <> 'owner' OR state = 'pending' OR (approved_by IS NOT NULL AND approved_by <> requested_by)),
  CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);

-- Events applied, by the broker's event ID: a repeated delivery is skipped.
CREATE TABLE dsync_event (
  event_id   text PRIMARY KEY CHECK (length(event_id) BETWEEN 1 AND 100),
  tenant_id  uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  type       text NOT NULL CHECK (length(type) <= 60),
  applied_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dsync_event_tenant ON dsync_event (tenant_id, applied_at);

-- Removals held while the directory is paused.
CREATE TABLE dsync_hold (
  tenant_id   uuid NOT NULL REFERENCES tenant ON DELETE CASCADE,
  dir_user_id text NOT NULL,
  user_id     uuid NOT NULL REFERENCES app_user,
  why         text NOT NULL DEFAULT '' CHECK (length(why) <= 200),
  held_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, dir_user_id)
);

-- The Events API cursor: one for the stack (the broker's events are the
-- environment's; each is routed to its tenant by directory).
CREATE TABLE dsync_cursor (
  id        boolean PRIMARY KEY DEFAULT true CHECK (id),
  after     text NOT NULL DEFAULT '' CHECK (length(after) <= 100),
  polled_at timestamptz,
  applied   bigint NOT NULL DEFAULT 0
);
INSERT INTO dsync_cursor DEFAULT VALUES;

-- Keys an organisation owns, not a person: they survive their creator
-- leaving. Every other key is revoked when its creator is removed.
ALTER TABLE api_key ADD COLUMN service boolean NOT NULL DEFAULT false;
GRANT UPDATE (service) ON api_key TO pqr_app;

-- ---------------------------------------------------------------- row security

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['dsync_directory', 'dsync_group', 'dsync_user', 'dsync_member', 'dsync_group_role',
                           'dsync_event', 'dsync_hold', 'dsync_cursor'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY owner_all ON %I FOR ALL TO pqr_owner USING (true) WITH CHECK (true)', t);
  END LOOP; END $$;

-- The owner links, unlinks and resumes; the worker (system, for the tenant)
-- records events and drift.
CREATE POLICY dd_read ON dsync_directory FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
CREATE POLICY dd_link ON dsync_directory FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND linked_by = cur_user());
CREATE POLICY dd_change ON dsync_directory FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'))
  WITH CHECK (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
GRANT SELECT, INSERT ON dsync_directory TO pqr_app;
GRANT UPDATE (directory_id, organization_id, name, provider, state, linked_by, linked_at, last_event_at, paused_at,
  drift_checked_at, drift_last, drift_nights) ON dsync_directory TO pqr_app;

-- The mirror: the owner reads it (the settings page); the worker keeps it.
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['dsync_group', 'dsync_user', 'dsync_member'] LOOP
    EXECUTE format('CREATE POLICY m_owner ON %I FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())', t);
    EXECUTE format('CREATE POLICY m_system ON %I FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = ''system'')'
      ' WITH CHECK (tenant_id = cur_tenant() AND cur_role() = ''system'')', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %I TO pqr_app', t);
  END LOOP; END $$;

-- Mappings: owners make them; an owner mapping is approved by another owner.
CREATE POLICY gr_read ON dsync_group_role FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
CREATE POLICY gr_make ON dsync_group_role FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND is_owner() AND requested_by = cur_user()
  AND (approved_by IS NULL OR (role <> 'owner' AND approved_by = cur_user())));
CREATE POLICY gr_change ON dsync_group_role FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner())
  WITH CHECK (tenant_id = cur_tenant() AND (approved_by IS NULL OR approved_by = cur_user()));
CREATE POLICY gr_drop ON dsync_group_role FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND is_owner());
GRANT SELECT, INSERT, DELETE ON dsync_group_role TO pqr_app;
GRANT UPDATE (role, state, requested_by, requested_at, approved_by, approved_at) ON dsync_group_role TO pqr_app;
-- A change to a mapping makes it a new request: whoever changes it is its
-- requester, and an owner mapping waits for someone else again.
CREATE FUNCTION dsync_group_role_check() RETURNS trigger LANGUAGE plpgsql SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.role IS DISTINCT FROM OLD.role THEN
    IF NEW.requested_by IS NOT DISTINCT FROM OLD.requested_by AND cur_user() IS NOT NULL THEN
      NEW.requested_by := cur_user();
    END IF;
    IF NEW.role = 'owner' AND NEW.approved_by IS NOT DISTINCT FROM OLD.approved_by THEN
      NEW.state := 'pending'; NEW.approved_by := NULL; NEW.approved_at := NULL;
    END IF;
  END IF;
  IF cur_role() = 'owner' AND NEW.requested_by <> cur_user() AND (TG_OP = 'INSERT' OR NEW.role IS DISTINCT FROM OLD.role) THEN
    RAISE EXCEPTION 'a mapping is requested by the owner who makes it';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER dsync_group_role_check BEFORE INSERT OR UPDATE ON dsync_group_role FOR EACH ROW EXECUTE FUNCTION dsync_group_role_check();

CREATE POLICY ev_system ON dsync_event FOR ALL TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
GRANT SELECT, INSERT, DELETE ON dsync_event TO pqr_app;

CREATE POLICY h_read ON dsync_hold FOR SELECT TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
CREATE POLICY h_system ON dsync_hold FOR INSERT TO pqr_app WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
CREATE POLICY h_again ON dsync_hold FOR UPDATE TO pqr_app USING (tenant_id = cur_tenant() AND cur_role() = 'system')
  WITH CHECK (tenant_id = cur_tenant() AND cur_role() = 'system');
CREATE POLICY h_drop ON dsync_hold FOR DELETE TO pqr_app USING (tenant_id = cur_tenant() AND (is_owner() OR cur_role() = 'system'));
GRANT SELECT, INSERT, DELETE ON dsync_hold TO pqr_app;
GRANT UPDATE (user_id, why) ON dsync_hold TO pqr_app;

CREATE POLICY c_service ON dsync_cursor FOR ALL TO pqr_app USING (is_service()) WITH CHECK (is_service());
GRANT SELECT, UPDATE ON dsync_cursor TO pqr_app;

-- ---------------------------------------------------------------- functions

-- Where each directory's events go (the poller, as the service): linked,
-- active directories of tenants with the feature on that live here.
CREATE FUNCTION dsync_routes() RETURNS TABLE (directory_id text, tenant_id uuid, organization_id text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT d.directory_id, d.tenant_id, d.organization_id FROM dsync_directory d
   WHERE is_service() AND d.state = 'active'
     AND EXISTS (SELECT 1 FROM tenant_flag f WHERE f.tenant_id = d.tenant_id AND f.flag = 'dsync' AND f.enabled)
     AND NOT EXISTS (SELECT 1 FROM directory.tenant_region r WHERE r.tenant_id = d.tenant_id AND r.region <> residency.stack())
   ORDER BY d.tenant_id $$;

-- Directories holding removals (the poller's metric, as the service).
CREATE FUNCTION dsync_paused() RETURNS TABLE (tenant_id uuid, paused_at timestamptz, held bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT d.tenant_id, d.paused_at, (SELECT count(*) FROM dsync_hold h WHERE h.tenant_id = d.tenant_id)
    FROM dsync_directory d WHERE is_service() AND d.state = 'active' AND d.paused_at IS NOT NULL ORDER BY d.tenant_id $$;

-- Grant or change a role from the directory (the worker, for the tenant): an
-- address in one of the tenant's verified domains, a tenant role only, and
-- only while the tenant's directory is linked. A removed user comes back.
CREATE FUNCTION dsync_provision(p_email text, p_name text, p_role text) RETURNS uuid
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
DECLARE u uuid; e text := lower(p_email); t uuid := cur_tenant();
BEGIN
  IF cur_role() IS DISTINCT FROM 'system' OR t IS NULL OR cur_supplier() IS NOT NULL THEN RAISE EXCEPTION 'not allowed'; END IF;
  IF p_role NOT IN ('owner', 'analyst', 'viewer') THEN RAISE EXCEPTION 'role % cannot come from a directory', p_role; END IF;
  IF NOT EXISTS (SELECT 1 FROM dsync_directory d WHERE d.tenant_id = t AND d.state = 'active') THEN
    RAISE EXCEPTION 'the tenant has no linked directory';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM tenant_domain d WHERE d.tenant_id = t AND d.domain = split_part(e, '@', 2) AND d.verified_at IS NOT NULL) THEN
    RAISE EXCEPTION 'an address outside the tenant''s verified domains';
  END IF;
  INSERT INTO app_user (email, name, tenant_id, role) VALUES (e, left(coalesce(p_name, ''), 200), t, p_role)
    ON CONFLICT (tenant_id, email) WHERE tenant_id IS NOT NULL DO UPDATE SET role = EXCLUDED.role, removed_at = NULL,
      name = CASE WHEN EXCLUDED.name <> '' THEN EXCLUDED.name ELSE app_user.name END
    RETURNING id INTO u;
  RETURN u;
END $$;

-- Remove a user the directory no longer grants a role (the worker): their
-- sessions end and their personal API keys are revoked (user_removed).
CREATE FUNCTION dsync_remove(p_user uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF cur_role() IS DISTINCT FROM 'system' OR cur_tenant() IS NULL OR cur_supplier() IS NOT NULL THEN RAISE EXCEPTION 'not allowed'; END IF;
  UPDATE app_user SET removed_at = now() WHERE id = p_user AND tenant_id = cur_tenant() AND removed_at IS NULL;
  RETURN FOUND;
END $$;

-- What the reconciler compares the mirror with (the worker, for the tenant):
-- the tenant's verified domains and its users. The system principal reads
-- neither table directly.
CREATE FUNCTION dsync_domains() RETURNS SETOF text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT d.domain FROM tenant_domain d
   WHERE cur_role() = 'system' AND cur_supplier() IS NULL AND d.tenant_id = cur_tenant() AND d.verified_at IS NOT NULL
   ORDER BY d.domain $$;
CREATE FUNCTION dsync_users() RETURNS TABLE (id uuid, email text, role text, removed boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT u.id, u.email, u.role, u.removed_at IS NOT NULL FROM app_user u
   WHERE cur_role() = 'system' AND cur_supplier() IS NULL AND u.tenant_id = cur_tenant()
   ORDER BY u.email $$;

REVOKE ALL ON FUNCTION dsync_routes(), dsync_paused(), dsync_provision(text, text, text), dsync_remove(uuid), dsync_domains(), dsync_users() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dsync_routes(), dsync_paused(), dsync_provision(text, text, text), dsync_remove(uuid), dsync_domains(), dsync_users() TO pqr_app;

-- A key acts as the person who made it and stops when they leave, unless
-- it is the organisation's service key.
CREATE OR REPLACE FUNCTION api_key_lookup(p_id text)
RETURNS TABLE (tenant_id uuid, scopes text[], secret_sha256 bytea, expires_at timestamptz, revoked_at timestamptz,
  created_by uuid, creator_ok boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
  SELECT k.tenant_id, k.scopes, k.secret_sha256, k.expires_at, k.revoked_at, k.created_by,
    k.service OR EXISTS (SELECT 1 FROM app_user u WHERE u.id = k.created_by AND u.tenant_id = k.tenant_id AND u.removed_at IS NULL
      AND u.role IN ('owner', 'analyst'))
    FROM api_key k WHERE is_service() AND k.id = p_id $$;

-- Removing a user (by an owner or the directory) ends their sessions and
-- revokes the API keys they created, except the organisation's service keys.
CREATE OR REPLACE FUNCTION user_removed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
BEGIN
  IF NEW.removed_at IS NOT NULL AND OLD.removed_at IS NULL THEN
    UPDATE session SET revoked_at = now() WHERE user_id = NEW.id AND revoked_at IS NULL;
    UPDATE api_key SET revoked_at = now() WHERE created_by = NEW.id AND NOT service AND revoked_at IS NULL;
  END IF;
  RETURN NEW;
END $$;

-- Single sign-on with a linked directory: the directory is the source of
-- truth, so sign-in no longer provisions or changes roles from the claim's
-- groups. It signs in a user the directory provisioned (or one the tenant
-- already had), with the role they hold.
CREATE OR REPLACE FUNCTION sso_provision(p_connection text, p_organization text, p_email text, p_name text, p_groups text[], p_session bytea)
RETURNS TABLE (user_id uuid, tenant_id uuid, role text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pqr, pg_catalog AS $$
#variable_conflict use_column
DECLARE c sso_connection; r text; u uuid; e text := lower(p_email); dom text := lower(split_part(p_email, '@', 2));
BEGIN
  IF NOT is_service() THEN RAISE EXCEPTION 'not allowed'; END IF;
  SELECT * INTO c FROM sso_connection WHERE id = p_connection AND disabled_at IS NULL;
  IF c.id IS NULL OR c.organization_id <> p_organization THEN RETURN; END IF;
  IF NOT EXISTS (SELECT 1 FROM tenant_domain d WHERE d.tenant_id = c.tenant_id AND d.domain = dom AND d.verified_at IS NOT NULL) THEN
    RETURN;  -- an email domain the tenant has not verified
  END IF;
  IF EXISTS (SELECT 1 FROM dsync_directory d WHERE d.tenant_id = c.tenant_id AND d.state = 'active') THEN
    SELECT a.id, a.role INTO u, r FROM app_user a WHERE a.tenant_id = c.tenant_id AND a.email = e AND a.removed_at IS NULL;
    IF u IS NULL THEN RETURN; END IF;  -- the directory has not provisioned them
  ELSE
    -- The highest role any of the user's groups names.
    SELECT x.role INTO r FROM (SELECT c.role_groups->>g AS role FROM unnest(p_groups) g) x
     WHERE x.role IN ('owner', 'analyst', 'viewer')
     ORDER BY array_position(ARRAY['owner', 'analyst', 'viewer'], x.role) LIMIT 1;
    r := coalesce(r, c.default_role);
    INSERT INTO app_user (email, name, tenant_id, role) VALUES (e, p_name, c.tenant_id, r)
      ON CONFLICT (tenant_id, email) WHERE tenant_id IS NOT NULL DO UPDATE SET role = EXCLUDED.role, removed_at = NULL,
        name = CASE WHEN app_user.name = '' THEN EXCLUDED.name ELSE app_user.name END
      RETURNING id INTO u;
  END IF;
  UPDATE app_user SET last_signin = now() WHERE id = u;
  INSERT INTO session (hash, email, user_id) VALUES (p_session, e, u);
  RETURN QUERY SELECT u, c.tenant_id, r;
END $$;

RESET ROLE;
RESET search_path;
