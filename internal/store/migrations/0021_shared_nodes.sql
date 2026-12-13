-- Shared nodes (A2b): nodes become the box's, granted to organisations;
-- every Docker object SheerGlass made is known by a recorded name; an
-- operator can assign a host to an organisation. Nothing running changes:
-- this migration only records what exists. Times are Unix nanoseconds.

-- Every Docker object an app has, by its recorded name. kind is
-- container, volume or network; ref is the name after sg-<app>- (or
-- sg-<prefix>-<app>-). next_name is a pending rename's target.
CREATE TABLE objects (
    org_id     TEXT NOT NULL,
    app_id     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    ref        TEXT NOT NULL,
    name       TEXT NOT NULL,
    next_name  TEXT NOT NULL DEFAULT '',
    origin     TEXT NOT NULL DEFAULT 'deploy',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, app_id, kind, ref),
    UNIQUE (kind, name)
);

-- The names stored fragments already use. A name not starting with
-- sg-<app>- is left out. Two legacy names can be one name (app a's b-c and
-- app a-b's c are both sg-a-b-c): the first is kept, the other skipped
-- (the store logs it at start): it keeps its legacy name, not recorded.
INSERT OR IGNORE INTO objects (org_id, app_id, kind, ref, name, origin, created_at)
SELECT DISTINCT a.org_id, a.id, o.kind, substr(o.name, length('sg-' || a.name || '-') + 1), o.name, 'migration',
    CAST(strftime('%s','now') AS INTEGER) * 1000000000
FROM (
    SELECT f.org_id, f.app, 'container' AS kind, json_extract(e.value, '$.name') AS name
        FROM app_fragments f, json_each(f.fragment, '$.containers') e WHERE json_valid(f.fragment)
    UNION
    SELECT f.org_id, f.app, 'volume', json_extract(e.value, '$.name')
        FROM app_fragments f, json_each(f.fragment, '$.volumes') e WHERE json_valid(f.fragment)
    UNION
    SELECT f.org_id, f.app, 'network', json_extract(e.value, '$.name')
        FROM app_fragments f, json_each(f.fragment, '$.networks') e WHERE json_valid(f.fragment)
) o
JOIN apps a ON a.org_id = o.org_id AND a.name = o.app
WHERE typeof(o.name) = 'text'
    AND length(o.name) > length('sg-' || a.name || '-')
    AND substr(o.name, 1, length('sg-' || a.name || '-')) = 'sg-' || a.name || '-'
ORDER BY a.org_id, a.name, o.kind, o.name;

-- How an app's new objects are named: legacy (sg-<app>-<rest>, the names
-- its running containers have) or prefixed (sg-<prefix>-<app>-<rest>). An
-- app whose stored fragments hold a legacy container name is legacy, its
-- name recorded above or skipped as a clash.
ALTER TABLE apps ADD COLUMN names TEXT NOT NULL DEFAULT 'prefixed';
-- The ingress node's generation a pending rename waits for.
ALTER TABLE apps ADD COLUMN rename_gen INTEGER NOT NULL DEFAULT 0;
UPDATE apps SET names = 'legacy' WHERE id IN (
    SELECT app_id FROM objects WHERE kind = 'container' AND origin = 'migration'
    UNION
    SELECT a.id FROM apps a JOIN app_fragments f ON f.org_id = a.org_id AND f.app = a.name,
        json_each(f.fragment, '$.containers') e
    WHERE json_valid(f.fragment) AND typeof(json_extract(e.value, '$.name')) = 'text'
        AND substr(json_extract(e.value, '$.name'), 1, length('sg-' || a.name || '-')) = 'sg-' || a.name || '-'
);

-- Which organisations may use a node: each node keeps its one organisation.
CREATE TABLE node_grants (
    node_id    TEXT NOT NULL,
    org_id     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (node_id, org_id)
);
CREATE INDEX node_grants_org ON node_grants (org_id);
INSERT INTO node_grants (node_id, org_id, created_at, created_by)
SELECT id, org_id, CAST(strftime('%s','now') AS INTEGER) * 1000000000, 'migration' FROM nodes;

-- The node ring loses its organisation: a node is the box's.
CREATE TABLE nodes_new (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    arch         TEXT NOT NULL,
    location     TEXT NOT NULL,
    availability TEXT NOT NULL,
    cpus         INTEGER NOT NULL,
    memory_mb    INTEGER NOT NULL,
    disks        TEXT NOT NULL,
    gpus         TEXT NOT NULL,
    last_seen    INTEGER NOT NULL,
    public_key   TEXT NOT NULL DEFAULT '',
    key_id       TEXT NOT NULL DEFAULT '',
    key_at       INTEGER NOT NULL DEFAULT 0,
    rolling      INTEGER NOT NULL DEFAULT 0,
    -- The node's agent can rename a running container (it polls rename=1).
    renames      INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nodes_new (id, name, arch, location, availability, cpus, memory_mb, disks, gpus, last_seen,
    public_key, key_id, key_at, rolling)
SELECT id, name, arch, location, availability, cpus, memory_mb, disks, gpus, last_seen,
    public_key, key_id, key_at, rolling FROM nodes;
DROP TABLE nodes;
ALTER TABLE nodes_new RENAME TO nodes;

CREATE TABLE assignments_new (
    node_id    TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    body       BLOB NOT NULL
);
INSERT INTO assignments_new (node_id, generation, body) SELECT node_id, generation, body FROM assignments;
DROP TABLE assignments;
ALTER TABLE assignments_new RENAME TO assignments;

CREATE TABLE node_tokens_new (
    node_id    TEXT PRIMARY KEY,
    hash       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
INSERT INTO node_tokens_new (node_id, hash, created_at) SELECT node_id, hash, created_at FROM node_tokens;
DROP TABLE node_tokens;
ALTER TABLE node_tokens_new RENAME TO node_tokens;

-- grant_org is the organisation a node registering with the token is
-- granted to.
CREATE TABLE join_tokens_new (
    hash         TEXT PRIMARY KEY,
    grant_org    TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    used_at      INTEGER NOT NULL DEFAULT 0,
    node_id      TEXT NOT NULL DEFAULT '',
    replace_node TEXT NOT NULL DEFAULT ''
);
INSERT INTO join_tokens_new (hash, grant_org, created_at, used_at, node_id, replace_node)
SELECT hash, org_id, created_at, used_at, node_id, replace_node FROM join_tokens;
DROP TABLE join_tokens;
ALTER TABLE join_tokens_new RENAME TO join_tokens;

CREATE TABLE node_reports_new (
    node_id TEXT PRIMARY KEY,
    body    TEXT NOT NULL,
    at      INTEGER NOT NULL
);
INSERT INTO node_reports_new (node_id, body, at) SELECT node_id, body, at FROM node_reports;
DROP TABLE node_reports;
ALTER TABLE node_reports_new RENAME TO node_reports;

-- A host in the box's zones assigned to an organisation by an operator
-- (subtree: the host and every name under it). Empty until one is.
CREATE TABLE host_assignments (
    host       TEXT PRIMARY KEY,
    subtree    INTEGER NOT NULL DEFAULT 0,
    org_id     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL
);
CREATE INDEX host_assignments_org ON host_assignments (org_id);
