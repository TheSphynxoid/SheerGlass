-- An agent that runs the verifier (v0.21.0), which checks the tokens of an
-- expose.allow list, says so on its poll (verify=1): its ingress node may
-- then be sent the verifier's table, and a list with a token may route
-- there.
ALTER TABLE nodes ADD COLUMN verify INTEGER NOT NULL DEFAULT 0;
