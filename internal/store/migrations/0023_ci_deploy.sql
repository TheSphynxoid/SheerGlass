-- Deploy from Git, part A: a GitHub Actions workflow deploys with its OIDC
-- token, matched against an organisation's trust rules. Times are Unix
-- nanoseconds; lists are JSON text.

-- An organisation's trust rules. A rule with repository_id '' is unpinned:
-- the first matching token pins it. version rises with every change, so an
-- approval bound to a rule's version is void once the rule changes.
CREATE TABLE ci_rules (org_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
    issuer TEXT NOT NULL, repository TEXT NOT NULL, repository_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL DEFAULT '',
    refs TEXT NOT NULL DEFAULT '[]', workflow TEXT NOT NULL, environment TEXT NOT NULL DEFAULT '',
    job_workflow_ref TEXT NOT NULL DEFAULT '', job_workflow_sha TEXT NOT NULL DEFAULT '',
    events TEXT NOT NULL DEFAULT '["push","workflow_dispatch","release"]', self_hosted INTEGER NOT NULL DEFAULT 0,
    all_apps INTEGER NOT NULL DEFAULT 0, app_ids TEXT NOT NULL DEFAULT '[]', mode TEXT NOT NULL DEFAULT 'images',
    image_sources TEXT NOT NULL DEFAULT '[]', max_per_hour INTEGER NOT NULL DEFAULT 30, expires_at INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1, disabled_reason TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id), UNIQUE (org_id, name));

-- An accepted (or held) CI deploy: the queue a per-app worker starts, and
-- what a follow handle (stored as its sha256, follow_hash) reads.
CREATE TABLE ci_deploys (org_id TEXT NOT NULL, id TEXT NOT NULL, app_id TEXT NOT NULL, app TEXT NOT NULL,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL, state TEXT NOT NULL, hold_id TEXT NOT NULL DEFAULT '',
    deployment_id TEXT NOT NULL DEFAULT '', request TEXT NOT NULL, provenance TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
    follow_hash TEXT NOT NULL, follow_until INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, id));
CREATE INDEX ci_deploys_state ON ci_deploys (state, created_at);
CREATE INDEX ci_deploys_rule ON ci_deploys (org_id, rule_id, created_at);
CREATE UNIQUE INDEX ci_deploys_follow ON ci_deploys (follow_hash);

-- The box's spent token ids (sha256 of the token's jti), kept until the
-- token would have expired: one token, one deploy.
CREATE TABLE ci_jti (hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);

-- What made a deployment: the actor's audit source (cli, ui, oauth, ci).
-- '' is read as cli (every deployment from before this migration).
ALTER TABLE deployments ADD COLUMN source TEXT NOT NULL DEFAULT '';

-- A CI hold: the rule it was held under ('<id>:<version>'), the token's
-- commit, and (on every hold) the account that decided it.
ALTER TABLE approval_holds ADD COLUMN ci_rule TEXT NOT NULL DEFAULT '';
ALTER TABLE approval_holds ADD COLUMN ci_sha TEXT NOT NULL DEFAULT '';
ALTER TABLE approval_holds ADD COLUMN decided_by TEXT NOT NULL DEFAULT '';
