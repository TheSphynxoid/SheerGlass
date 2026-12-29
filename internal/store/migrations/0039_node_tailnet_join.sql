-- What the ingress node's tailnet device told of its join (v0.21.0): the
-- time (unix ns) the auth key it joined with was set (0: it never joined),
-- and since when it has said it needs a login again (0: it has not). The
-- key reaches sg-tailnet's config only until the first join, and again only
-- when a person saves a new key after the device lost its state.
ALTER TABLE nodes ADD COLUMN tailnet_joined_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN tailnet_lost_at INTEGER NOT NULL DEFAULT 0;
