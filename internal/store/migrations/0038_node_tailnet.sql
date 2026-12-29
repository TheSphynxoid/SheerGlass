-- An agent that decides a tailnet entry by WhoIs on sg-tailnet and applies
-- what the tailnet pair needs (a shared network namespace, sysctls, a
-- gateway network) says so on its poll (tailnet=1, v0.21.0): only its
-- ingress node may be given sg-tailnet and sg-caddytailnet.
ALTER TABLE nodes ADD COLUMN tailnet INTEGER NOT NULL DEFAULT 0;
