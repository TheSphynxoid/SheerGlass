-- Agent access: an OAuth 2.1 server for AI agents, and approvals of their
-- risky requests. Times are Unix nanoseconds. Codes, refresh tokens and
-- user codes are stored as sha256 hex; the secrets themselves never are.

-- oauth_clients are box-wide (not organisation-scoped). redirect_uris is a
-- JSON array. The first-party CLI client has none.
CREATE TABLE oauth_clients (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    first_party   INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    created_addr  TEXT NOT NULL DEFAULT ''
);
INSERT INTO oauth_clients(id, name, redirect_uris, first_party, created_at, created_addr)
VALUES('sheerglass-cli', 'SheerGlass CLI', '[]', 1, 0, '');

-- A grant is one person's consent for one client in one organisation.
-- scopes is comma separated.
CREATE TABLE agent_grants (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,
    account_id TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    scopes     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX agent_grants_org ON agent_grants (org_id, account_id);
CREATE INDEX agent_grants_account ON agent_grants (account_id);
CREATE INDEX agent_grants_client ON agent_grants (client_id);

-- kind is code (authorisation code) or device (device code); hash is the
-- sha256 of the code. state is pending, approved or denied. used is set once
-- by UseCode.
CREATE TABLE oauth_codes (
    hash           TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    user_code_hash TEXT NOT NULL DEFAULT '',
    client_id      TEXT NOT NULL,
    org_id         TEXT NOT NULL DEFAULT '',
    account_id     TEXT NOT NULL DEFAULT '',
    scopes         TEXT NOT NULL DEFAULT '',
    redirect_uri   TEXT NOT NULL DEFAULT '',
    challenge      TEXT NOT NULL DEFAULT '',
    resource       TEXT NOT NULL DEFAULT '',
    lifetime_s     INTEGER NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'pending',
    grant_id       TEXT NOT NULL DEFAULT '',
    used           INTEGER NOT NULL DEFAULT 0,
    expires_at     INTEGER NOT NULL,
    last_poll      INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX oauth_codes_user ON oauth_codes (user_code_hash) WHERE user_code_hash <> '';
CREATE INDEX oauth_codes_org ON oauth_codes (org_id);

-- Refresh tokens rotate; a used one stays (used_at set) so its reuse is seen.
CREATE TABLE refresh_tokens (
    hash       TEXT PRIMARY KEY,
    grant_id   TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

-- A held risky request. state is pending, approved, denied, used or expired.
-- request_hash covers the canonical request with secret values replaced by
-- their hashes; masked_request is the JSON the person is shown.
CREATE TABLE approval_holds (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL,
    grant_id       TEXT NOT NULL,
    account_id     TEXT NOT NULL,
    method         TEXT NOT NULL,
    pattern        TEXT NOT NULL DEFAULT '',
    summary        TEXT NOT NULL DEFAULT '',
    request_hash   TEXT NOT NULL,
    masked_request TEXT NOT NULL DEFAULT '{}',
    target_gen     INTEGER NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'pending',
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    decided_at     INTEGER NOT NULL DEFAULT 0,
    ticket_until   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX approval_holds_org ON approval_holds (org_id, account_id);
CREATE INDEX approval_holds_grant ON approval_holds (grant_id);

-- Commands a person has run before (so a new one can be called out).
CREATE TABLE approved_commands (
    org_id     TEXT NOT NULL,
    account_id TEXT NOT NULL,
    app        TEXT NOT NULL,
    argv_hash  TEXT NOT NULL,
    PRIMARY KEY (org_id, account_id, app, argv_hash)
);

ALTER TABLE api_tokens ADD COLUMN grant_id TEXT NOT NULL DEFAULT '';
CREATE INDEX api_tokens_grant ON api_tokens (grant_id) WHERE grant_id <> '';
ALTER TABLE sessions ADD COLUMN reauth_at INTEGER NOT NULL DEFAULT 0;
