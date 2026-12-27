-- A gate token set or deleted while its app's fragment can't be read closes
-- that app's verifier entries carried from the node's stored table, until
-- its next deploy writes the fragment again.
ALTER TABLE app_fragments ADD COLUMN verify_closed INTEGER NOT NULL DEFAULT 0;
