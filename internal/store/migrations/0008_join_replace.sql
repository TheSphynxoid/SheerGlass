-- A join token minted with `sheerglassd join-token --replace <name>` may
-- re-bind that existing node name; any other join token registers only new
-- names.
ALTER TABLE join_tokens ADD COLUMN replace_node TEXT NOT NULL DEFAULT '';
