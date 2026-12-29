-- What decides the ingress node's tailnet join beside 0039's (v0.21.0):
-- the hash of the control server the device last joined ('' none); the
-- first assignment generation that carried the current auth key, and the
-- time that key was set (a join counts only from a report at or after it);
-- the state volumes the node was composed with, one for each control
-- server (a JSON array of names), the others dropped once it joined the
-- current one; and 1 while the join's composition without the key is to be
-- audited once the node applied it.
ALTER TABLE nodes ADD COLUMN tailnet_server TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN tailnet_key_gen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN tailnet_key_gen_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN tailnet_states TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN tailnet_removal_due INTEGER NOT NULL DEFAULT 0;
