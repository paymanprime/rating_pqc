-- Stage 2 (R0.1): the complete TLS probe set. The codec hellos (P4, P6, and
-- P2 outside the free check), handshake records and their checks, and the
-- probe_set_r01 flag (Stage 2 plan, "Infrastructure and pipeline changes").

-- The probe set a check runs is fixed when its probes are first planned, so
-- turning the flag off never changes a check in flight.
ALTER TABLE free_check ADD COLUMN probe_set text CHECK (probe_set IN ('r0', 'r0.1'));

-- One codec hello and the server's first answer.
CREATE TABLE codec_observation (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  endpoint_id bigint NOT NULL REFERENCES endpoint ON DELETE CASCADE,
  probe       text NOT NULL,          -- P4-H1 to P4-H4, P6-LC, P6-draft, P6-t12, P2-XXXX[-share]
  region      text NOT NULL,
  src_addr    inet NOT NULL,
  dst_addr    inet NOT NULL,
  started_at  timestamptz NOT NULL,
  group_id    bigint NOT NULL,
  attempt     int NOT NULL,
  offer       jsonb NOT NULL,         -- versions, groups and shares in order, and padding: exactly what was sent
  hello_bytes int NOT NULL,
  outcome     text NOT NULL,          -- answer, lost, protocol_error, or a connect failure
  lost        text,                   -- timeout, reset, closed
  kind        text,                   -- server_hello, hello_retry_request, alert
  tls_version int,
  suite       int,
  grp         int,
  share_len   int,
  alert       int,
  downgrade   boolean,
  connect_ms  int,
  answer_ms   int,
  error       text
);
CREATE UNIQUE INDEX codec_observation_once ON codec_observation (endpoint_id, group_id, attempt, probe);

-- P1a's handshake record, by the SHA-256 of the stored object.
ALTER TABLE observation ADD COLUMN record_digest text;

-- What the R0.1 probes showed, written by classification.
ALTER TABLE endpoint
  ADD COLUMN p4_class text,      -- the P4 class, or 'inconclusive'
  ADD COLUMN drop_finding text,  -- after the two-region rule
  ADD COLUMN draft boolean;      -- the obsolete draft hybrid accepted

-- Every record is run through the checker within an hour of being written.
CREATE TABLE record_check (
  digest     text PRIMARY KEY,
  check_id   uuid NOT NULL REFERENCES free_check ON DELETE CASCADE,
  noted_at   timestamptz NOT NULL DEFAULT now(),
  checked_at timestamptz,
  outcome    text CHECK (outcome IN ('verified', 'failed', 'unsupported')),
  detail     text
);
CREATE INDEX record_check_open ON record_check (noted_at) WHERE checked_at IS NULL;

INSERT INTO flag (name, value, changed_by) VALUES ('probe_set_r01', 'false', 'migration 0003');
