-- proved_at is when a UI session last proved its person: the sign-in that
-- made it (its password and authenticator code), or an authenticator code
-- entered since. A switch of organisation makes a session that has proved
-- nothing. Reading a secret's value in the web UI needs a proof within the
-- last 15 minutes (api.SecretsProofFor).
ALTER TABLE sessions ADD COLUMN proved_at INTEGER NOT NULL DEFAULT 0;
