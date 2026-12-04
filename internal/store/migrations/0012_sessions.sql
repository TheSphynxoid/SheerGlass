-- UI sessions. The cookie value is never stored: id_hash is its sha256 hex.
-- Times are Unix nanoseconds.
CREATE TABLE sessions (
    org_id     TEXT NOT NULL,
    id_hash    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (id_hash)
);
CREATE INDEX sessions_org ON sessions (org_id);
