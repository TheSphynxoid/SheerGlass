-- The git commit a deployment came from: 40 or 64 lowercase hex, optionally
-- followed by "-dirty"; empty when unknown (older deployments, or a deploy
-- from a directory that is not a git repository).
ALTER TABLE deployments ADD COLUMN commit_sha TEXT NOT NULL DEFAULT '';
