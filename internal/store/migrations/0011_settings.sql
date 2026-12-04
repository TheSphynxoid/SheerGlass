-- Platform settings, per org. value is JSON. Secret settings are never stored
-- here: they live in the vault (app _platform).
CREATE TABLE settings (
    org_id     TEXT NOT NULL,
    key        TEXT NOT NULL,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (org_id, key)
);
