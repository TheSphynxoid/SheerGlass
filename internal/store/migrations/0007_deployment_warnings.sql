-- What a deploy could not do outside the machines (tunnel routes, DNS
-- records), as a JSON array of strings.
ALTER TABLE deployments ADD COLUMN warnings TEXT NOT NULL DEFAULT '[]';
