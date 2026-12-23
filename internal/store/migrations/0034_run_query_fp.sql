-- query_fp is, for a run of `sheerglass db query`, the keyed fingerprint of
-- its SQL (the audit's sql_fp); empty for any other run. The SQL itself waits
-- sealed with the run's env until its node fetches it, and is then dropped. A
-- run with one is a database's content: its output needs secrets.read.
ALTER TABLE runs ADD COLUMN query_fp TEXT NOT NULL DEFAULT '';
