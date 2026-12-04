CREATE TABLE specs (
    org_id     TEXT NOT NULL,
    app        TEXT NOT NULL,
    version    INTEGER NOT NULL,
    raw        BLOB NOT NULL,
    digest     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, app, version)
);

CREATE TABLE overrides (
    org_id TEXT NOT NULL,
    app    TEXT NOT NULL,
    path   TEXT NOT NULL,
    value  TEXT NOT NULL,
    actor  TEXT NOT NULL,
    at     INTEGER NOT NULL,
    PRIMARY KEY (org_id, app, path)
);

CREATE TABLE nodes (
    org_id       TEXT NOT NULL,
    id           TEXT NOT NULL,
    name         TEXT NOT NULL,
    arch         TEXT NOT NULL,
    location     TEXT NOT NULL,
    availability TEXT NOT NULL,
    cpus         INTEGER NOT NULL,
    memory_mb    INTEGER NOT NULL,
    disks        TEXT NOT NULL,
    gpus         TEXT NOT NULL,
    last_seen    INTEGER NOT NULL,
    PRIMARY KEY (org_id, id)
);

CREATE TABLE assignments (
    org_id     TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    generation INTEGER NOT NULL,
    body       BLOB NOT NULL,
    PRIMARY KEY (org_id, node_id)
);

CREATE TABLE deployments (
    org_id       TEXT NOT NULL,
    id           TEXT NOT NULL,
    app          TEXT NOT NULL,
    spec_version INTEGER NOT NULL,
    images       TEXT NOT NULL,
    state        TEXT NOT NULL,
    error        TEXT NOT NULL,
    actor        TEXT NOT NULL,
    started_at   INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX deployments_app ON deployments (org_id, app, started_at);
