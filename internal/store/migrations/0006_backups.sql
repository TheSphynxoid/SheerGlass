-- Every backup and check run: reported by the agent of the node that ran it,
-- or by the control plane for its own state (node_id ''). seq orders runs
-- within the org.
CREATE TABLE backup_runs (
    org_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    node_id    TEXT NOT NULL,
    app        TEXT NOT NULL,
    resource   TEXT NOT NULL,
    target     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    ok         INTEGER NOT NULL,
    error      TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    at         INTEGER NOT NULL,
    PRIMARY KEY (org_id, seq)
);
CREATE INDEX backup_runs_resource ON backup_runs (org_id, app, resource, at);

-- On-demand runs waiting for the node that holds the resource; done_at is
-- set when the node reports a result for the request.
CREATE TABLE backup_requests (
    org_id     TEXT NOT NULL,
    id         TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    app        TEXT NOT NULL,
    resource   TEXT NOT NULL,
    kind       TEXT NOT NULL,
    actor      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    done_at    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX backup_requests_node ON backup_requests (org_id, node_id, done_at);
