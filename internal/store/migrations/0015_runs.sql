-- One-off and scheduled runs of a service's image (`sheerglass run`, jobs).
-- env_names and secret_names are JSON arrays of names, never values.
-- pending_env holds `--env` values only until the agent fetches the run,
-- then is set to NULL. output keeps the last 256 KiB; output_len counts
-- every byte ever accepted.
CREATE TABLE runs (
    org_id TEXT NOT NULL, id TEXT NOT NULL, app TEXT NOT NULL, service TEXT NOT NULL,
    job TEXT NOT NULL DEFAULT '', trigger TEXT NOT NULL, actor TEXT NOT NULL,
    node_id TEXT NOT NULL DEFAULT '', image TEXT NOT NULL, command TEXT NOT NULL,
    env_names TEXT NOT NULL DEFAULT '[]', secret_names TEXT NOT NULL DEFAULT '[]',
    pending_env TEXT, timeout_ns INTEGER NOT NULL, state TEXT NOT NULL,
    exit_code INTEGER, error TEXT NOT NULL DEFAULT '', stop_requested INTEGER NOT NULL DEFAULT 0,
    output BLOB NOT NULL DEFAULT x'', output_len INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL, fetched_at INTEGER, started_at INTEGER, finished_at INTEGER,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX runs_node ON runs(org_id, node_id, state);
CREATE INDEX runs_app ON runs(org_id, app, created_at);
-- schedule is the schedule and timezone last_fire was counted under: a
-- job whose schedule changes starts afresh.
CREATE TABLE job_state (
    org_id TEXT NOT NULL, app TEXT NOT NULL, job TEXT NOT NULL,
    last_fire INTEGER NOT NULL,
    schedule TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, app, job)
);
