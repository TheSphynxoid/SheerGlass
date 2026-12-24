-- A grant of a node to an organisation is held for that organisation's
-- approval of the node's key, unless that organisation's own join token
-- registered the key: nodes.key_org is the organisation whose join token
-- registered the node last ('' when not known, as for every node registered
-- before this migration), and node_grants.grant_hold says that the key_hold
-- of the row came from its grant: such a hold keeps only that organisation's
-- apps off the node, where the hold of a re-registration keeps the node from
-- being sealed to at all.
ALTER TABLE nodes ADD COLUMN key_org TEXT NOT NULL DEFAULT '';
ALTER TABLE node_grants ADD COLUMN grant_hold INTEGER NOT NULL DEFAULT 0;
