-- A node whose agent can roll a container (U1): it says so on its assignment
-- poll (rolling=1), and its assignment then carries the deploy hash, the
-- build version and the prior hash. 0: an older agent, sent none of them.
ALTER TABLE nodes ADD COLUMN rolling INTEGER NOT NULL DEFAULT 0;
