-- One app's part of a node's assignment. A node's assignment is the union of
-- its fragments. deployment/generation/settled track rollout completion.
CREATE TABLE app_fragments (
    org_id     TEXT NOT NULL,
    app        TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    fragment   TEXT NOT NULL,
    deployment TEXT NOT NULL,
    generation INTEGER NOT NULL,
    settled    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, app, node_id)
);
CREATE INDEX app_fragments_node ON app_fragments (org_id, node_id, app);

-- Tokens are stored as sha256 hex; the token itself is never stored.
CREATE TABLE owner_tokens (
    org_id     TEXT NOT NULL,
    hash       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, hash)
);

CREATE TABLE node_tokens (
    org_id     TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    hash       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, node_id)
);

CREATE TABLE join_tokens (
    org_id     TEXT NOT NULL,
    hash       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0,
    node_id    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, hash)
);

-- The latest report from each node: actual state as the agent saw it.
CREATE TABLE node_reports (
    org_id  TEXT NOT NULL,
    node_id TEXT NOT NULL,
    body    TEXT NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (org_id, node_id)
);
