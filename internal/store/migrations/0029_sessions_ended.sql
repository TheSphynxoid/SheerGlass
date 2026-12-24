-- accounts.sessions_ended counts the times every session of the account was
-- ended at once (a password change, an authenticator replaced or reset,
-- "sign out everywhere"). A session the UI starts on its own, after the one
-- it replaces is gone (leaving or deleting an organisation), is made only
-- while the count is what it was when that session was still there.
ALTER TABLE accounts ADD COLUMN sessions_ended INTEGER NOT NULL DEFAULT 0;
