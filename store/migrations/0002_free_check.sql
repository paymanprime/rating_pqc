-- Stage 1: the free check (plan, "Data model"). The six core tables are the
-- plan's; columns after the plan's are additions the pipeline needs, marked
-- "added". Every table holding requester data is deleted with its check on
-- day 30 (F-8); cert and ct_cache hold public data and are not linked to a
-- requester.

CREATE TABLE free_check (
  id            uuid PRIMARY KEY,
  created_at    timestamptz NOT NULL DEFAULT now(),
  email         text NOT NULL,                 -- deleted with the row at day 30
  email_domain  text NOT NULL,
  source_net    cidr NOT NULL,                 -- /24 or /48 of the submitter, for quotas
  state         text NOT NULL CHECK (state IN ('submitted','verified','discovering','probing',
                  'classifying','rendering','delivered','expired','failed')),
  verify_hash   bytea NOT NULL,                -- SHA-256 of the verification token
  verified_at   timestamptz,
  delivered_at  timestamptz,
  fast_path     boolean NOT NULL DEFAULT false,
  rootstore_id  bigint REFERENCES refdata_snapshot(id),
  classifier    text,                          -- version string of the classifier used
  -- added
  status_hash   bytea NOT NULL,                -- SHA-256 of the status-page token
  report_hash   bytea,                         -- SHA-256 of the report token, set when rendered
  report_expires_at timestamptz,
  discovering_at timestamptz,
  probing_at    timestamptz,
  classifying_at timestamptz,
  rendering_at  timestamptz,
  failed_at     timestamptz,
  failed_reason text,
  probe_deadline timestamptz,                  -- 45 minutes after verification
  fetch_round   int NOT NULL DEFAULT 0,        -- issuer-fetch rounds sent (at most one)
  notes         jsonb NOT NULL DEFAULT '{}',   -- fast-path domains, page caps, outages
  manifest      jsonb,                         -- SHA-256 of each report file
  ses_message_id text,
  revision      int NOT NULL DEFAULT 0,        -- raised by the admin command to re-render and re-deliver
  lab           boolean NOT NULL DEFAULT false -- created by the lab command; may use the lab root store
);

CREATE INDEX free_check_state ON free_check (state, created_at);
CREATE INDEX free_check_email ON free_check (email, created_at);
CREATE UNIQUE INDEX free_check_verify ON free_check (verify_hash);
CREATE UNIQUE INDEX free_check_status ON free_check (status_hash);
CREATE UNIQUE INDEX free_check_report ON free_check (report_hash) WHERE report_hash IS NOT NULL;

CREATE TABLE check_line (
  check_id uuid REFERENCES free_check ON DELETE CASCADE,
  line_no  int,
  raw      text NOT NULL,
  name     text,
  kind     text NOT NULL CHECK (kind IN ('domain','host','rejected')),
  reason   text,
  -- added
  domain   text,                               -- registrable domain of an accepted line
  mode     text,                               -- discovery mode: whole, fastpath, no_ct, host
  discovered_at timestamptz,
  discovery jsonb,                             -- counts and notes from discovery
  PRIMARY KEY (check_id, line_no)
);

CREATE TABLE endpoint (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  check_id   uuid REFERENCES free_check ON DELETE CASCADE,
  host       text NOT NULL,
  source     text NOT NULL CHECK (source IN ('typed','ct','apex','fastpath')),
  score      real NOT NULL,
  addrs      inet[] NOT NULL,
  cname      text[],
  ct_issuer  text,                              -- issuing-CA key class predicted from CT
  class      char(1) CHECK (class IN ('A','B','C','D','E')),
  status     text NOT NULL DEFAULT 'pending',   -- 'measured','not_measured','review'
  basis      text,                              -- 'now' or 'cutoff'
  paths      jsonb,                             -- certificate hashes per path, valid now and at the cutoff
  -- added
  line_no    int NOT NULL,                      -- the input line it came from
  domain     text NOT NULL,                     -- the registrable domain (the supplier)
  ct_issuer_spki bytea,                         -- SHA-256 of the predicted issuing-CA key
  edge       text,                              -- CDN label, if any
  addrs_v6   inet[] NOT NULL DEFAULT '{}',      -- recorded, not probed in R0
  not_measured_reason text,
  review_reason text,
  e_reason   text,
  fetched    bytea[] NOT NULL DEFAULT '{}',     -- SHA-256 of issuer certificates fetched for it
  reviewed_by text,
  reviewed_at timestamptz,
  UNIQUE (check_id, host)
);

CREATE INDEX endpoint_check ON endpoint (check_id);

CREATE TABLE observation (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  endpoint_id   bigint REFERENCES endpoint ON DELETE CASCADE,
  probe         text NOT NULL CHECK (probe IN ('P1a','P1b','P1c')),
  region        text NOT NULL,
  src_addr      inet NOT NULL,
  dst_addr      inet NOT NULL,
  started_at    timestamptz NOT NULL,
  outcome       text NOT NULL,
  tls_version   int, cipher int, curve_id int, hrr boolean, alpn text,
  chain         bytea[],                        -- SHA-256 of each certificate, in the order sent
  transcript    text,                           -- object key of the first 16 KB each way
  -- added
  group_id      bigint NOT NULL,
  attempt       int NOT NULL,
  connect_ms    int,
  handshake_ms  int,
  scts          bytea[],                        -- SCTs from the handshake
  mismatch      text,                           -- library and transcript disagreed
  error         text
);

CREATE INDEX observation_endpoint ON observation (endpoint_id);
CREATE UNIQUE INDEX observation_once ON observation (endpoint_id, group_id, attempt, probe, dst_addr);

CREATE TABLE finding (
  endpoint_id bigint REFERENCES endpoint ON DELETE CASCADE,
  code        text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (endpoint_id, code)
);

CREATE TABLE cert (                              -- public data; kept 90 days, not linked to a requester
  sha256 bytea PRIMARY KEY,
  der    bytea NOT NULL,
  seen   timestamptz NOT NULL DEFAULT now()
);

-- added: probe groups (the plan's probe_job rows). One per destination
-- address per attempt, or one issuer-fetch group per check.
CREATE TABLE probe_group (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  check_id    uuid NOT NULL REFERENCES free_check ON DELETE CASCADE,
  kind        text NOT NULL CHECK (kind IN ('probe','fetch')),
  addr        inet,
  cdn         boolean NOT NULL DEFAULT false,
  message     jsonb NOT NULL,                  -- the targets or fetches, as sent
  attempt     int NOT NULL DEFAULT 1,
  region      text NOT NULL,
  state       text NOT NULL CHECK (state IN ('pending','sent','done','abandoned')),
  sent_at     timestamptz,
  done_at     timestamptz,
  result_key  text,
  result_meta jsonb,                           -- probe host, versions, deny-list serial, limiter peaks
  retry_of    bigint REFERENCES probe_group(id) ON DELETE CASCADE
);

CREATE INDEX probe_group_check ON probe_group (check_id, state);
CREATE INDEX probe_group_silent ON probe_group (sent_at) WHERE state = 'sent';

-- added: the job queue (in place of River; see docs/stage1/decisions.md).
CREATE TABLE job (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind         text NOT NULL,
  key          text NOT NULL,                  -- idempotency key
  args         jsonb NOT NULL DEFAULT '{}',
  state        text NOT NULL DEFAULT 'available' CHECK (state IN ('available','running','completed','discarded')),
  attempt      int NOT NULL DEFAULT 0,
  max_attempts int NOT NULL DEFAULT 5,
  run_at       timestamptz NOT NULL DEFAULT now(),
  locked_by    text,
  locked_until timestamptz,
  last_error   text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  UNIQUE (kind, key)
);

CREATE INDEX job_ready ON job (run_at, id) WHERE state = 'available';
CREATE INDEX job_lease ON job (locked_until) WHERE state = 'running';

-- added: launch flags, changed only by the admin command, every change kept.
CREATE TABLE flag (
  name       text PRIMARY KEY,
  value      jsonb NOT NULL,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE flag_change (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name       text NOT NULL,
  old_value  jsonb,
  new_value  jsonb NOT NULL,
  changed_by text NOT NULL,
  reason     text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO flag (name, value, changed_by) VALUES
  ('free_check_public', 'false', 'migration 0002'),
  ('preview_allowlist', '[]', 'migration 0002'),
  ('hold_reports', 'false', 'migration 0002'),
  ('lab_rootstore', 'false', 'migration 0002');

-- added: quota counters, incremented in the same transaction as the insert.
CREATE TABLE quota (
  scope text NOT NULL,                         -- 'email','email_domain','source_net','total'
  key   text NOT NULL,
  day   date NOT NULL,
  count int  NOT NULL DEFAULT 0,
  PRIMARY KEY (scope, key, day)
);

-- added: certificate-search cache (24 hours, by query) and hourly budget.
CREATE TABLE ct_cache (
  query      text PRIMARY KEY,                 -- name and whether subdomains were included
  result     jsonb NOT NULL,
  expires_at timestamptz NOT NULL
);

CREATE TABLE ct_budget (
  hour  timestamptz NOT NULL,
  kind  text NOT NULL CHECK (kind IN ('whole','single')),
  used  int NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, kind)
);

-- added: one row per canary run, for the alarm on class changes.
CREATE TABLE canary_run (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  check_id  uuid,
  started_at timestamptz NOT NULL DEFAULT now(),
  passed    boolean,
  classes   jsonb NOT NULL DEFAULT '{}',
  detail    text
);
