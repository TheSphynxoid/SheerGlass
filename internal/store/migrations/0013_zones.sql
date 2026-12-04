-- cloudflare.zone_id becomes cloudflare.zones, a list of {id, name}: each
-- org's zone id is carried over as its one managed zone, named by its
-- domain, so a box that published DNS keeps publishing into the same zone.
INSERT OR IGNORE INTO settings (org_id, key, value, updated_at, updated_by)
SELECT z.org_id, 'cloudflare.zones',
       json_array(json_object('id', json_extract(z.value, '$'), 'name', json_extract(d.value, '$'))),
       z.updated_at, z.updated_by
FROM settings z
JOIN settings d ON d.org_id = z.org_id AND d.key = 'domain'
WHERE z.key = 'cloudflare.zone_id'
  AND coalesce(json_extract(z.value, '$'), '') != ''
  AND coalesce(json_extract(d.value, '$'), '') != '';

-- A zone id with no domain to name it cannot be carried over. Cloudflare
-- on with no zone would no longer validate (and stop the server), so it is
-- turned off; deploys were refused while the domain was unset anyway.
UPDATE settings SET value = 'false'
WHERE key = 'cloudflare.enabled'
  AND org_id IN (SELECT org_id FROM settings WHERE key = 'cloudflare.zone_id')
  AND org_id NOT IN (SELECT org_id FROM settings WHERE key = 'cloudflare.zones');

DELETE FROM settings WHERE key = 'cloudflare.zone_id';
