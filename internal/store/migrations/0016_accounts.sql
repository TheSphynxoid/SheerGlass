-- Accounts, organisations, roles and API tokens.
-- Times are Unix nanoseconds. Passwords are stored as hashes, tokens and
-- invite codes as sha256 hex; the secrets themselves are never stored.
CREATE TABLE orgs (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    -- prefix is NULL until Store.FillOrgPrefixes gives the org a random one
    -- (SQL cannot make it); NULLs do not collide under UNIQUE.
    prefix     TEXT UNIQUE,
    created_at INTEGER NOT NULL
);

-- totp: 0 none, 1 pending, 2 confirmed. The seed lives in the vault.
CREATE TABLE accounts (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    password       TEXT NOT NULL,
    totp           INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    operator       INTEGER NOT NULL DEFAULT 0,
    failures       INTEGER NOT NULL DEFAULT 0,
    locked_until   INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL
);

CREATE TABLE members (
    org_id     TEXT NOT NULL,
    account_id TEXT NOT NULL,
    role       TEXT NOT NULL,
    PRIMARY KEY (org_id, account_id)
);
CREATE INDEX members_account ON members (account_id);

-- org_id is '' for an operator (platform) invite.
CREATE TABLE invites (
    hash       TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,
    role       TEXT NOT NULL,
    operator   INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
);

-- kind is personal, integration or legacy-owner. scopes is comma separated.
-- id is what listings and revocation show; hash never leaves the store.
CREATE TABLE api_tokens (
    hash       TEXT PRIMARY KEY,
    id         TEXT NOT NULL UNIQUE,
    org_id     TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    scopes     TEXT NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_used  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX api_tokens_org ON api_tokens (org_id, account_id);

CREATE TABLE login_attempts (
    key          TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL,
    window_start INTEGER NOT NULL
);

ALTER TABLE sessions ADD COLUMN account_id TEXT NOT NULL DEFAULT '';

INSERT INTO orgs (id, slug, name, prefix, created_at)
SELECT org_id, org_id, org_id, NULL, CAST(strftime('%s','now') AS INTEGER) * 1000000000
FROM (SELECT org_id FROM specs UNION SELECT org_id FROM owner_tokens UNION SELECT org_id FROM settings)
WHERE org_id <> '';

INSERT INTO api_tokens (hash, id, org_id, account_id, kind, name, scopes, created_at)
SELECT hash, lower(hex(randomblob(8))), org_id, '', 'legacy-owner', 'owner',
       'read,deploy,write,secrets,builds,admin', created_at
FROM owner_tokens;

DROP TABLE owner_tokens;
