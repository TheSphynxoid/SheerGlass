-- App moves (A2c): an app can be renamed, or moved into another
-- organisation, by changing records only. Nothing running changes: this
-- migration records what exists. Times are Unix nanoseconds.

-- A rename or a move in progress: '' (none), 'renaming' or 'moving', and
-- since when.
ALTER TABLE apps ADD COLUMN state TEXT NOT NULL DEFAULT '';      -- '' | 'renaming' | 'moving'
ALTER TABLE apps ADD COLUMN state_at INTEGER NOT NULL DEFAULT 0; -- Unix ns

-- The organisation and name the app's data was made under: its volume
-- paths, its postgres role and database, its backup tags. Filled once,
-- with the values derived until now (the app's organisation and name),
-- and never changed by a rename or a move.
ALTER TABLE apps ADD COLUMN data_org TEXT NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN data_name TEXT NOT NULL DEFAULT '';
UPDATE apps SET data_org = org_id, data_name = name;
CREATE UNIQUE INDEX apps_data_path ON apps (data_org, data_name);
CREATE UNIQUE INDEX apps_data_name ON apps (org_id, data_name);

-- The organisation whose backup repository holds a run's snapshot, when
-- it is not the run's own: a run taken before its app was moved, which
-- moves with the app but whose snapshot stays in the source's repository.
-- '' is the run's own organisation.
ALTER TABLE backup_runs ADD COLUMN repo_org TEXT NOT NULL DEFAULT '';

-- An app's audit entries from before app ids (digest below 3) are matched
-- to it by name only when it was created at or before them. The apps
-- 0020_scoped_access.sql filled in were given the time of that migration,
-- after every such entry; they existed before it, since when is not
-- known. Their created_at becomes 0 (before every entry), so their own
-- older history stays theirs. An app created since then keeps its time:
-- older entries naming it were another app's.
UPDATE apps SET created_at = 0
WHERE created_at <= (SELECT applied_at FROM schema_migrations WHERE version = 20);
