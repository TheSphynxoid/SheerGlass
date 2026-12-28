-- A change to a node (a gate token set or deleted, its verifier key
-- replaced) that committed but could not be composed into its assignment
-- is due: the node's next poll composes it, and status says it is pending
-- until then. It counts up with each such change, so a recompose clears
-- only what it saw, and it outlives a restart of the server.
ALTER TABLE nodes ADD COLUMN recompose_due INTEGER NOT NULL DEFAULT 0;
