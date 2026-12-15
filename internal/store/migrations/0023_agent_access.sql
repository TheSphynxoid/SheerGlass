-- Agent access: one record per agent a person let in, whatever door it
-- came through, with a label, a mode (careful or auto) and the auto
-- entries the person ticked. It replaces agent_grants, which is emptied so
-- that a release before this one, reading agent_grants, refuses every
-- agent token after a rollback (fail closed). Ids are kept, so this
-- release's access and refresh tokens keep working. Times are Unix
-- nanoseconds; auto_actions is a JSON array.
CREATE TABLE agent_access (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL,
    account_id     TEXT NOT NULL,
    client_id      TEXT NOT NULL,
    scopes         TEXT NOT NULL,
    apps           TEXT NOT NULL DEFAULT '',
    label          TEXT NOT NULL DEFAULT '',
    mode           TEXT NOT NULL DEFAULT 'careful',
    auto_actions   TEXT NOT NULL DEFAULT '[]',
    set_by_upgrade INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    last_used      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX agent_access_org ON agent_access (org_id, account_id);
CREATE INDEX agent_access_account ON agent_access (account_id);
CREATE INDEX agent_access_client ON agent_access (client_id);

INSERT INTO agent_access (id, org_id, account_id, client_id, scopes, apps, label, mode, auto_actions, set_by_upgrade,
    created_at, expires_at, last_used)
    SELECT g.id, g.org_id, g.account_id, g.client_id, g.scopes, g.apps, COALESCE(c.name, g.client_id), 'careful', '[]', 1,
           g.created_at, g.expires_at, g.last_used
    FROM agent_grants g LEFT JOIN oauth_clients c ON c.id = g.client_id;
DELETE FROM agent_grants;

-- What a person chose on the consent page travels with the code to the
-- access it issues.
ALTER TABLE oauth_codes ADD COLUMN label TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_codes ADD COLUMN mode TEXT NOT NULL DEFAULT 'careful';
ALTER TABLE oauth_codes ADD COLUMN auto_actions TEXT NOT NULL DEFAULT '[]';

-- Pasted agent tokens: the first-party client of tokens a person makes on
-- the Tokens page or with tokens create --agent.
INSERT INTO oauth_clients (id, name, redirect_uris, first_party, created_at, created_addr)
    VALUES ('sheerglass-token', 'Pasted agent token', '[]', 1, 0, '');
