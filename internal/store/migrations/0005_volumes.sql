-- The latest measured use of each volume on each node, as the node last
-- reported it; a report replaces all of the node's rows.
CREATE TABLE volume_usage (
    org_id     TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    name       TEXT NOT NULL,
    used_bytes INTEGER NOT NULL,
    cap_bytes  INTEGER NOT NULL,
    at         INTEGER NOT NULL,
    PRIMARY KEY (org_id, node_id, name)
);
CREATE INDEX volume_usage_name ON volume_usage (org_id, name);
