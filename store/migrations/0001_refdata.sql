-- Reference-data snapshots and the P-256 CA index (Stage 0 plan, "Storage").
-- Applied by Stage 1's first migration, when the database exists. Until then
-- the jobs write the same records as JSON beside the raw bytes in S3.

CREATE TABLE refdata_snapshot (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source       text        NOT NULL,   -- 'chrome_root_store','ccadb','cdn_ranges'
  fetched_at   timestamptz NOT NULL,
  upstream_id  text,                   -- Chromium commit, ETag or Last-Modified
  raw_sha256   bytea       NOT NULL,   -- of the bytes stored at refdata/<source>/<sha256>
  row_count    integer     NOT NULL,
  status       text        NOT NULL CHECK (status IN ('ok','invariant_failed','fetch_failed')),
  detail       jsonb       NOT NULL DEFAULT '{}'
);

CREATE INDEX refdata_snapshot_source_time ON refdata_snapshot (source, fetched_at DESC);

CREATE TABLE ca_cert (
  cert_sha256      bytea  PRIMARY KEY,
  spki_sha256      bytea  NOT NULL,
  subject          text   NOT NULL,
  ca_owner         text,
  record_type      text   NOT NULL CHECK (record_type IN ('root','intermediate')),
  key_class        text   NOT NULL,     -- 'ecdsa-p256','ecdsa-p384','rsa-2048','mldsa-65',...
  not_after        timestamptz NOT NULL,
  parent_sha256    bytea,
  chrome_anchor    boolean NOT NULL,
  chrome_reachable boolean NOT NULL,
  snapshot_id      bigint NOT NULL REFERENCES refdata_snapshot(id)
);

CREATE INDEX ca_cert_spki ON ca_cert (spki_sha256);
