-- The scrub of the old plain text is never given up: after its first tries
-- it waits between tries, longer each time up to a day, from the last one.
ALTER TABLE at_rest ADD COLUMN scrub_tried_at INTEGER NOT NULL DEFAULT 0;
