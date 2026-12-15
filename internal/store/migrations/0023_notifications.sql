-- Notifications and automatic cleanup (v0.18.0): an organisation's people
-- hear about its failures, routed by rules to roles and channels, in an
-- in-app inbox and by verified email; each node's agent removes the
-- images SheerGlass left behind. Nothing running changes: this migration
-- adds tables and seeds each organisation's two default rules. Times are
-- Unix nanoseconds.

-- An account's email address, for notifications only: '' is none. It is
-- usable once verified (email_verified_at, 0 = not verified). A person may
-- dismiss the prompt to add one.
ALTER TABLE accounts ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE accounts ADD COLUMN email_verified_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN email_prompt_dismissed INTEGER NOT NULL DEFAULT 0;

-- An account's pending address check: one per account. The link's token
-- and the 6-digit code are stored as hashes; attempts counts wrong codes.
CREATE TABLE email_verifications (
    account_id TEXT PRIMARY KEY,
    email      TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    code_hash  TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);

-- An organisation's channels (Shoutrrr services and signed webhooks). The
-- URL and the webhook secret are in the vault, never here: display is the
-- service and its redacted host. box=1 is a box channel of the default
-- organisation, for operators. A channel is disabled after repeated
-- configuration failures, with the reason.
CREATE TABLE notify_channels (
    org_id          TEXT NOT NULL,
    id              TEXT NOT NULL,
    name            TEXT NOT NULL,
    box             INTEGER NOT NULL DEFAULT 0,
    kind            TEXT NOT NULL,
    service         TEXT NOT NULL,
    display         TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    config_failures INTEGER NOT NULL DEFAULT 0,
    disabled_reason TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, box, name)
);

-- An organisation's routing rules. kinds, severities, apps (app ids),
-- roles and channels (channel ids) are JSON arrays; an empty array
-- matches every value. email sends to the matched people's verified
-- addresses.
CREATE TABLE notify_rules (
    org_id     TEXT NOT NULL,
    id         TEXT NOT NULL,
    name       TEXT NOT NULL,
    kinds      TEXT NOT NULL DEFAULT '[]',
    severities TEXT NOT NULL DEFAULT '[]',
    apps       TEXT NOT NULL DEFAULT '[]',
    roles      TEXT NOT NULL DEFAULT '[]',
    email      INTEGER NOT NULL DEFAULT 0,
    channels   TEXT NOT NULL DEFAULT '[]',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

-- The outbox: every event raised, pending until the worker routes (or
-- suppresses) it. app_id is '' for an organisation's own event (a node, a
-- token); box=1 is an event about the box, for operators. clears is the
-- severity of the incident a recovery closes.
CREATE TABLE notify_events (
    org_id    TEXT NOT NULL,
    id        TEXT NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    clears    TEXT NOT NULL DEFAULT '',
    box       INTEGER NOT NULL DEFAULT 0,
    app_id    TEXT NOT NULL DEFAULT '',
    app       TEXT NOT NULL DEFAULT '',
    node_id   TEXT NOT NULL DEFAULT '',
    subject   TEXT NOT NULL DEFAULT '',
    title     TEXT NOT NULL,
    body      TEXT NOT NULL,
    link      TEXT NOT NULL DEFAULT '',
    dedup_key TEXT NOT NULL,
    state     TEXT NOT NULL DEFAULT 'pending', -- pending | routed | suppressed | failed
    at        INTEGER NOT NULL,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX notify_events_state ON notify_events (state, at);

-- The in-app inbox: one row per recipient of an event. app_id and box
-- repeat the event's, so a read filters by the reader's current reach.
CREATE TABLE notify_inbox (
    org_id     TEXT NOT NULL,
    account_id TEXT NOT NULL,
    event_id   TEXT NOT NULL,
    app_id     TEXT NOT NULL DEFAULT '',
    box        INTEGER NOT NULL DEFAULT 0,
    read_at    INTEGER NOT NULL DEFAULT 0,
    at         INTEGER NOT NULL,
    PRIMARY KEY (org_id, account_id, event_id)
);
CREATE INDEX notify_inbox_account ON notify_inbox (account_id, at);

-- An event's deliveries: to a channel (medium 'channel', channel_id) or by
-- email to an account (medium 'email', account_id). Retried with backoff
-- until sent or dead. last_error is redacted.
CREATE TABLE notify_deliveries (
    org_id     TEXT NOT NULL,
    id         TEXT NOT NULL,
    event_id   TEXT NOT NULL,
    medium     TEXT NOT NULL,                     -- channel | email
    channel_id TEXT NOT NULL DEFAULT '',
    account_id TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL DEFAULT 'pending',   -- pending | sent | dead
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_at    INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    sent_at    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX notify_deliveries_due ON notify_deliveries (state, next_at);

-- A person's mutes: of a kind, an app (by id), or both ('' is any), until
-- a time (0 is until removed). A mute suppresses email only.
CREATE TABLE notify_mutes (
    org_id     TEXT NOT NULL,
    id         TEXT NOT NULL,
    account_id TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT '',
    app_id     TEXT NOT NULL DEFAULT '',
    until      INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, id)
);

-- The throttle's and the watchers' state, by dedup key (keys name apps by
-- id, never by name): whether an incident is open, since when a condition
-- has held, when its last message was sent.
CREATE TABLE notify_state (
    org_id        TEXT NOT NULL,
    key           TEXT NOT NULL,
    open          INTEGER NOT NULL DEFAULT 0,
    severity      TEXT NOT NULL DEFAULT '',
    pending_since INTEGER NOT NULL DEFAULT 0,
    last_sent_at  INTEGER NOT NULL DEFAULT 0,
    data          TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, key)
);

-- "Clean up now" requests for a node, queued until its agent runs them.
CREATE TABLE cleanup_requests (
    id           TEXT PRIMARY KEY,
    node_id      TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    at           INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL DEFAULT 0
);

-- A node's cleanup runs: what was removed (a JSON array) and the space
-- freed.
CREATE TABLE cleanup_runs (
    id          TEXT PRIMARY KEY,
    node_id     TEXT NOT NULL,
    request_id  TEXT NOT NULL DEFAULT '',
    ok          INTEGER NOT NULL,
    error       TEXT NOT NULL DEFAULT '',
    removed     TEXT NOT NULL DEFAULT '[]',
    freed_bytes INTEGER NOT NULL DEFAULT 0,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);

-- Every organisation's default rules (CreateOrg and EnsureOrg seed a new
-- one's): critical alerts to owners and admins, in the inbox and by
-- email; warnings to them in the inbox.
INSERT INTO notify_rules (org_id,id,name,severities,roles,email,created_by,updated_at)
    SELECT id,'default-critical','Critical alerts','["critical"]','["owner","admin"]',1,'system',0 FROM orgs;
INSERT INTO notify_rules (org_id,id,name,severities,roles,email,created_by,updated_at)
    SELECT id,'default-warning','Warnings','["warning"]','["owner","admin"]',0,'system',0 FROM orgs;
