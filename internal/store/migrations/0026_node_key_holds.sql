-- A node re-registered with a new key under one organisation's join token is
-- sealed to by the others only once an owner of each approves the key:
-- key_hold is the key id awaiting this organisation's approval ('' when none
-- does, 'none' for a node that came back with no key).
ALTER TABLE node_grants ADD COLUMN key_hold TEXT NOT NULL DEFAULT '';
