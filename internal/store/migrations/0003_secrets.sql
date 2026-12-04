CREATE TABLE secret_data_keys (
    org_id     TEXT NOT NULL,
    wrapped    BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id)
);

CREATE TABLE secrets (
    org_id     TEXT NOT NULL,
    app        TEXT NOT NULL,
    name       TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    source     TEXT NOT NULL,
    set_by     TEXT NOT NULL,
    set_at     INTEGER NOT NULL,
    PRIMARY KEY (org_id, app, name)
);
