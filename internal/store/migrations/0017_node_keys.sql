-- A node's public key: secrets bound for it are sealed to this key, so the
-- control plane's database and wire never hold them in a form another node
-- (or a network observer) can read. Empty: the node sent none (an older agent).
ALTER TABLE nodes ADD COLUMN public_key TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN key_id TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN key_at INTEGER NOT NULL DEFAULT 0;
