-- One-off imports into managed resources (`sheerglass resource import`),
-- run by the node holding the resource. spec is the JSON import spec
-- (source container, database and user, or source path: names and paths,
-- never secrets). done_at is set when the node reports; ok, error and
-- result (JSON counts) record the outcome.
CREATE TABLE imports (
    org_id     TEXT NOT NULL,
    id         TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    app        TEXT NOT NULL,
    resource   TEXT NOT NULL,
    spec       TEXT NOT NULL,
    actor      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    done_at    INTEGER NOT NULL DEFAULT 0,
    ok         INTEGER NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, id)
);
CREATE INDEX imports_node ON imports (org_id, node_id, done_at);
CREATE INDEX imports_resource ON imports (org_id, app, resource, done_at);
