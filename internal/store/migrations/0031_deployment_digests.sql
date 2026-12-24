-- deployments.digests is what each service's or resource's image was when a
-- node of the deployment had it: a JSON object of name -> "<reference>@<digest>",
-- the reference as the spec names it and the registry's digest the node
-- reported. A name is recorded once, by the first node to report it; '{}'
-- until then, and for a deployment from before.
ALTER TABLE deployments ADD COLUMN digests TEXT NOT NULL DEFAULT '{}';
