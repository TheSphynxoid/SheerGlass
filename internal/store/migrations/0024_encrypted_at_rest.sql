-- Secrets encrypted at rest (v0.20.0). Every column that can hold a secret,
-- or text from outside in which one can land, becomes an encrypted one
-- (<name>_enc), and the plain one goes. Between the two, a step in Go makes
-- the keys, encrypts every value, opens each again and compares it
-- (internal/store/encrypt.go). All of it is one transaction. Times are Unix
-- nanoseconds.
--
-- The CHECK on each *_enc column takes NULL or a value in the format of
-- internal/atrest (format versions 1 to 31), so plain text can't be stored
-- there, whatever code writes it.

-- The keys, each encrypted with the master key. They replace
-- secret_data_keys.
CREATE TABLE data_keys (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,              -- '' for the box's keys
    purpose    TEXT NOT NULL CHECK (purpose IN ('vault','records','box','hash')),
    wrapped    BLOB NOT NULL,              -- by the master key
    active     INTEGER NOT NULL DEFAULT 1, -- 0: rotated out; a data key is deleted once no row uses it, a hash key is kept
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX data_keys_active ON data_keys(org_id, purpose) WHERE active=1;

-- One row: whether the old plain text is scrubbed from the file yet, and the
-- time before which an error text may quote raw output (when migration 0023,
-- v0.18.0's, was applied).
CREATE TABLE at_rest (
    id              INTEGER PRIMARY KEY CHECK (id=1),
    scrub           TEXT NOT NULL CHECK (scrub IN ('pending','done')),
    scrub_attempts  INTEGER NOT NULL DEFAULT 0,
    scrubbed_at     INTEGER NOT NULL DEFAULT 0,
    old_text_before INTEGER NOT NULL
);
INSERT INTO at_rest(id, scrub, old_text_before)
    SELECT 1, 'pending', applied_at FROM schema_migrations WHERE version=23;

-- The audit log's signatures: the signing keys' public halves, one per
-- period, and each log's newest signed head in a period it changed in. Empty
-- until the server starts.
CREATE TABLE audit_epochs (
    epoch      INTEGER PRIMARY KEY CHECK (epoch>=1),
    kind       TEXT NOT NULL CHECK (kind IN ('first','next','accepted')),
    public_key BLOB NOT NULL CHECK (length(public_key)=32),
    prev_hash  BLOB NOT NULL CHECK (length(prev_hash)=32),  -- of the row before
    logs_hash  BLOB NOT NULL CHECK (length(logs_hash)=32),  -- of every log's head
    signature  BLOB NOT NULL CHECK (length(signature)=64),  -- 'next': by the key before; else its own
    started_at INTEGER NOT NULL
);
CREATE TABLE audit_heads (
    org_id    TEXT NOT NULL,
    epoch     INTEGER NOT NULL,
    seq       INTEGER NOT NULL,
    hash      TEXT NOT NULL,
    signature BLOB NOT NULL CHECK (length(signature)=64),
    PRIMARY KEY (org_id, epoch)
) WITHOUT ROWID;

-- The hourly clean-up of notifications deletes by these, while it holds the
-- write lock.
CREATE INDEX notify_events_at ON notify_events (org_id, at);
CREATE INDEX notify_inbox_at ON notify_inbox (org_id, at);
CREATE INDEX notify_deliveries_created ON notify_deliveries (org_id, created_at);

ALTER TABLE secrets ADD COLUMN value_enc BLOB
    CHECK (value_enc IS NULL OR (typeof(value_enc)='blob' AND length(value_enc)>=39 AND substr(value_enc,1,2)=x'5347' AND substr(value_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE app_fragments ADD COLUMN fragment_enc BLOB
    CHECK (fragment_enc IS NULL OR (typeof(fragment_enc)='blob' AND length(fragment_enc)>=39 AND substr(fragment_enc,1,2)=x'5347' AND substr(fragment_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE specs ADD COLUMN raw_enc BLOB
    CHECK (raw_enc IS NULL OR (typeof(raw_enc)='blob' AND length(raw_enc)>=39 AND substr(raw_enc,1,2)=x'5347' AND substr(raw_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE overrides ADD COLUMN value_enc BLOB
    CHECK (value_enc IS NULL OR (typeof(value_enc)='blob' AND length(value_enc)>=39 AND substr(value_enc,1,2)=x'5347' AND substr(value_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE settings ADD COLUMN value_enc BLOB
    CHECK (value_enc IS NULL OR (typeof(value_enc)='blob' AND length(value_enc)>=39 AND substr(value_enc,1,2)=x'5347' AND substr(value_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE runs ADD COLUMN pending_env_enc BLOB
    CHECK (pending_env_enc IS NULL OR (typeof(pending_env_enc)='blob' AND length(pending_env_enc)>=39 AND substr(pending_env_enc,1,2)=x'5347' AND substr(pending_env_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE runs ADD COLUMN command_enc BLOB
    CHECK (command_enc IS NULL OR (typeof(command_enc)='blob' AND length(command_enc)>=39 AND substr(command_enc,1,2)=x'5347' AND substr(command_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE runs ADD COLUMN output_enc BLOB
    CHECK (output_enc IS NULL OR (typeof(output_enc)='blob' AND length(output_enc)>=39 AND substr(output_enc,1,2)=x'5347' AND substr(output_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE runs ADD COLUMN error_enc BLOB
    CHECK (error_enc IS NULL OR (typeof(error_enc)='blob' AND length(error_enc)>=39 AND substr(error_enc,1,2)=x'5347' AND substr(error_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE approval_holds ADD COLUMN summary_enc BLOB
    CHECK (summary_enc IS NULL OR (typeof(summary_enc)='blob' AND length(summary_enc)>=39 AND substr(summary_enc,1,2)=x'5347' AND substr(summary_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE approval_holds ADD COLUMN masked_request_enc BLOB
    CHECK (masked_request_enc IS NULL OR (typeof(masked_request_enc)='blob' AND length(masked_request_enc)>=39 AND substr(masked_request_enc,1,2)=x'5347' AND substr(masked_request_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE deployments ADD COLUMN error_enc BLOB
    CHECK (error_enc IS NULL OR (typeof(error_enc)='blob' AND length(error_enc)>=39 AND substr(error_enc,1,2)=x'5347' AND substr(error_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE deployments ADD COLUMN warnings_enc BLOB
    CHECK (warnings_enc IS NULL OR (typeof(warnings_enc)='blob' AND length(warnings_enc)>=39 AND substr(warnings_enc,1,2)=x'5347' AND substr(warnings_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE backup_runs ADD COLUMN error_enc BLOB
    CHECK (error_enc IS NULL OR (typeof(error_enc)='blob' AND length(error_enc)>=39 AND substr(error_enc,1,2)=x'5347' AND substr(error_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE imports ADD COLUMN spec_enc BLOB
    CHECK (spec_enc IS NULL OR (typeof(spec_enc)='blob' AND length(spec_enc)>=39 AND substr(spec_enc,1,2)=x'5347' AND substr(spec_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE imports ADD COLUMN error_enc BLOB
    CHECK (error_enc IS NULL OR (typeof(error_enc)='blob' AND length(error_enc)>=39 AND substr(error_enc,1,2)=x'5347' AND substr(error_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE imports ADD COLUMN result_enc BLOB
    CHECK (result_enc IS NULL OR (typeof(result_enc)='blob' AND length(result_enc)>=39 AND substr(result_enc,1,2)=x'5347' AND substr(result_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE audit ADD COLUMN data_enc BLOB
    CHECK (data_enc IS NULL OR (typeof(data_enc)='blob' AND length(data_enc)>=39 AND substr(data_enc,1,2)=x'5347' AND substr(data_enc,3,1) BETWEEN x'01' AND x'1f'));
-- The hash and prev_hash of an entry whose own two columns are ''.
ALTER TABLE audit ADD COLUMN old_hashes_enc BLOB
    CHECK (old_hashes_enc IS NULL OR (typeof(old_hashes_enc)='blob' AND length(old_hashes_enc)>=39 AND substr(old_hashes_enc,1,2)=x'5347' AND substr(old_hashes_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE notify_events ADD COLUMN title_enc BLOB
    CHECK (title_enc IS NULL OR (typeof(title_enc)='blob' AND length(title_enc)>=39 AND substr(title_enc,1,2)=x'5347' AND substr(title_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE notify_events ADD COLUMN body_enc BLOB
    CHECK (body_enc IS NULL OR (typeof(body_enc)='blob' AND length(body_enc)>=39 AND substr(body_enc,1,2)=x'5347' AND substr(body_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE notify_deliveries ADD COLUMN last_error_enc BLOB
    CHECK (last_error_enc IS NULL OR (typeof(last_error_enc)='blob' AND length(last_error_enc)>=39 AND substr(last_error_enc,1,2)=x'5347' AND substr(last_error_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE notify_channels ADD COLUMN disabled_reason_enc BLOB
    CHECK (disabled_reason_enc IS NULL OR (typeof(disabled_reason_enc)='blob' AND length(disabled_reason_enc)>=39 AND substr(disabled_reason_enc,1,2)=x'5347' AND substr(disabled_reason_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE notify_state ADD COLUMN data_enc BLOB
    CHECK (data_enc IS NULL OR (typeof(data_enc)='blob' AND length(data_enc)>=39 AND substr(data_enc,1,2)=x'5347' AND substr(data_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE assignments ADD COLUMN body_enc BLOB
    CHECK (body_enc IS NULL OR (typeof(body_enc)='blob' AND length(body_enc)>=39 AND substr(body_enc,1,2)=x'5347' AND substr(body_enc,3,1) BETWEEN x'01' AND x'1f'));
-- The config hashes the node last applied.
ALTER TABLE assignments ADD COLUMN applied_enc BLOB
    CHECK (applied_enc IS NULL OR (typeof(applied_enc)='blob' AND length(applied_enc)>=39 AND substr(applied_enc,1,2)=x'5347' AND substr(applied_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE node_reports ADD COLUMN body_enc BLOB
    CHECK (body_enc IS NULL OR (typeof(body_enc)='blob' AND length(body_enc)>=39 AND substr(body_enc,1,2)=x'5347' AND substr(body_enc,3,1) BETWEEN x'01' AND x'1f'));
ALTER TABLE cleanup_runs ADD COLUMN error_enc BLOB
    CHECK (error_enc IS NULL OR (typeof(error_enc)='blob' AND length(error_enc)>=39 AND substr(error_enc,1,2)=x'5347' AND substr(error_enc,3,1) BETWEEN x'01' AND x'1f'));

-- sheerglass:go encrypt_at_rest

ALTER TABLE secrets DROP COLUMN ciphertext;
ALTER TABLE app_fragments DROP COLUMN fragment;
ALTER TABLE specs DROP COLUMN raw;
-- A hash of the spec with no key, which nothing reads: it would let anyone with
-- the file test a guess of a value in it.
ALTER TABLE specs DROP COLUMN digest;
ALTER TABLE overrides DROP COLUMN value;
ALTER TABLE settings DROP COLUMN value;
ALTER TABLE runs DROP COLUMN pending_env;
ALTER TABLE runs DROP COLUMN command;
ALTER TABLE runs DROP COLUMN output;
ALTER TABLE runs DROP COLUMN error;
ALTER TABLE approval_holds DROP COLUMN summary;
ALTER TABLE approval_holds DROP COLUMN masked_request;
ALTER TABLE deployments DROP COLUMN error;
ALTER TABLE deployments DROP COLUMN warnings;
ALTER TABLE backup_runs DROP COLUMN error;
ALTER TABLE imports DROP COLUMN spec;
ALTER TABLE imports DROP COLUMN error;
ALTER TABLE imports DROP COLUMN result;
ALTER TABLE audit DROP COLUMN data;
ALTER TABLE notify_events DROP COLUMN title;
ALTER TABLE notify_events DROP COLUMN body;
ALTER TABLE notify_deliveries DROP COLUMN last_error;
ALTER TABLE notify_channels DROP COLUMN disabled_reason;
ALTER TABLE notify_state DROP COLUMN data;
ALTER TABLE assignments DROP COLUMN body;
ALTER TABLE node_reports DROP COLUMN body;
ALTER TABLE cleanup_runs DROP COLUMN error;
DROP TABLE secret_data_keys;
