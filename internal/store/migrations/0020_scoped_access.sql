-- Scoped access (A2a): apps get a stable identity, roles are bound to a
-- principal at a scope (the organisation or one app), and tokens, agent
-- grants, codes and invites can be limited to apps. Times are Unix
-- nanoseconds.

-- id is random and never reused. The apps an organisation already has are
-- the names its specs, secrets and overrides use; names starting with _
-- (such as _platform) are not apps.
CREATE TABLE apps (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (org_id, name)
);
INSERT INTO apps (id, org_id, name, created_at)
SELECT lower(hex(randomblob(8))), org_id, app, CAST(strftime('%s','now') AS INTEGER) * 1000000000
FROM (SELECT org_id, app FROM specs UNION SELECT org_id, app FROM secrets UNION SELECT org_id, app FROM overrides)
WHERE substr(app, 1, 1) <> '_';

-- Custom roles. The built-in roles (owner, admin, deployer, viewer) are in
-- code with fixed ids; there are no rows for them.
CREATE TABLE roles (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    UNIQUE (org_id, name)
);
CREATE TABLE role_permissions (
    role_id    TEXT NOT NULL,
    permission TEXT NOT NULL,
    PRIMARY KEY (role_id, permission)
);

-- Who holds which role where. principal_kind is account (team later);
-- scope_kind is org (scope_id '') or app (scope_id the app's id).
CREATE TABLE role_bindings (
    org_id         TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    principal_id   TEXT NOT NULL,
    role_id        TEXT NOT NULL,
    scope_kind     TEXT NOT NULL,
    scope_id       TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    PRIMARY KEY (org_id, principal_kind, principal_id, role_id, scope_kind, scope_id)
);
CREATE INDEX role_bindings_principal ON role_bindings (org_id, principal_kind, principal_id);

-- Every member keeps their access: one organisation binding of their role.
INSERT INTO role_bindings (org_id, principal_kind, principal_id, role_id, scope_kind, scope_id, created_at, created_by)
SELECT org_id, 'account', account_id, role, 'org', '', CAST(strftime('%s','now') AS INTEGER) * 1000000000, 'migration'
FROM members
WHERE role IN ('owner','admin','deployer','viewer');

-- Narrowing by app: a JSON array of app ids; '' means every app.
ALTER TABLE api_tokens     ADD COLUMN apps TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_grants   ADD COLUMN apps TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_codes    ADD COLUMN apps TEXT NOT NULL DEFAULT '';
ALTER TABLE invites        ADD COLUMN apps TEXT NOT NULL DEFAULT '';
-- The app (by id) a hold acts on, or an audit entry is about; '' for none.
ALTER TABLE approval_holds ADD COLUMN app_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit          ADD COLUMN app_id TEXT NOT NULL DEFAULT '';
CREATE INDEX audit_app ON audit (org_id, app_id, seq);

-- Holds and tickets from before carry no app: they expire (fail closed;
-- the agent asks again).
UPDATE approval_holds SET state='expired' WHERE state IN ('pending','approved');
