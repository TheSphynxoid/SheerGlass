# Runbook: Galerie takeover

This moves Galerie from its hand-run Docker Compose project on the box to
SheerGlass. SheerGlass runs a second copy on a staging
host, `galerie-sg.example.net`, fed with a copy of the database and the
media, while the hand-run copy keeps serving `galerie.example.net`. Only
when the staging copy is verified does the **owner** switch the domain, and
only when satisfied does the owner stop the hand-run project. Staging and
the imports cost the live site nothing, but the domain switch is **not
zero-downtime**: between deleting the old DNS record and SheerGlass creating
its own (step 6), `galerie.example.net` does not resolve for a short
while, typically under a minute.

**The hand-run Galerie keeps serving throughout, and nothing in its Compose
project is changed by SheerGlass.** SheerGlass touches only Docker objects
labelled `sheerglass.managed=true`. The imports only read the hand-run copy:
`resource import postgres` runs `pg_dump` and `psql` (argv only, every
transaction read-only) in `galerie-postgres-1` and never starts, stops or
changes that container; `resource import volume` runs `rsync` with the
media directory as its source and never writes to it (no `--delete` on the
source side, no `--remove-source-files`).

Commands run on the laptop (`sheerglass ...`, with `sheerglass/cli.yaml`
pointing at the box) unless marked **box**. Steps marked **OWNER** are run
by the owner, not by an agent session.

Names used below (from Galerie's spec): app `galerie`; resources `db`
(PostgreSQL 17, container `sg-galerie-db`, user and database `galerie`) and
`media` (volume, owner `10001:10001`, under
`/srv/sheerglass/volumes/default/galerie/media`); service `caddy` is
exposed; `api` needs the secret `SESSION_SECRET`.

## 0. Pre-flight (box, read only)

Each check only reads. Stop and resolve any failure before step 1.

1. SheerGlass is installed and healthy (`docs/install.md`): `sheerglass
   status` lists the node, ingress and Cloudflare are configured, and
   `rsync --version` and `restic version` work on the box.
2. **Network subnets.** Galerie's spec pins `172.28.0.0/24` and
   `fd00:6761:6c65::/64`. Docker refuses a second network with an
   overlapping subnet, so if the hand-run project already uses either, the
   SheerGlass deploy would fail. List every network's subnets:

   ```sh
   docker network inspect $(docker network ls -q) \
     --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
   ```

   If the hand-run project's network holds either subnet, Galerie's
   `sheerglass.yaml` must pin other subnets (and `TRUSTED_PROXIES` must name
   the same ones) before step 3.
3. **Source database.** Read the database name and user from the hand-run
   project's `.env` without printing anything else:

   ```sh
   grep -E '^POSTGRES_(USER|DB)=' <galerie-dir>/.env
   docker exec galerie-postgres-1 postgres --version
   ```

   The source major version must be 17 or older (the managed database is
   PostgreSQL 17; `pg_restore` cannot read a dump from a newer server).
4. **Source media path.** Confirm where the hand-run API keeps media on the
   host (the brief assumes `/data/galerie`):

   ```sh
   docker inspect galerie-api-1 --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}'
   du -sh /data/galerie && df -h /srv/sheerglass
   ```

   The data volume needs room for the media plus its on-box backups.
   The source must lie outside `/srv/sheerglass`; the import refuses a path
   inside the data root (or holding it), a relative path and `/`. It also
   refuses, whatever `import_roots` says, anything in or holding `/etc`,
   `/root`, `/home`, `/proc`, `/sys`, `/dev`, `/boot`, `/run`,
   `/var/lib/sheerglassd` and `/var/lib/sheerglass`. If the media lives
   under one of those (for example in a home directory), stop here and
   agree with the owner where to move it first.

## 1. Add `sheerglass.yaml` to Galerie (OWNER or the Galerie session)

Galerie's repository gets its `sheerglass.yaml` (the spec SheerGlass was
built against is `internal/spec/testdata/galerie.yaml` in this repository).
For staging, set the exposed domain to the staging host, and the public
base URL with it:

```yaml
  caddy:
    expose:
      port: 80
      domain: galerie-sg.example.net
```

and `PUBLIC_BASE_URL: https://galerie-sg.example.net` under `api.env`.
This repository's session does not edit the Galerie repository.

## 2. Secrets (OWNER)

Set every secret the spec's `secrets:` lists (today `SESSION_SECRET`) from
the hand-run project's `.env`. The value goes from the box's file straight
into `sheerglass secret set` on stdin; it is never typed on a command line
or printed. `.env` values may be quoted (`SESSION_SECRET="..."` or
`SESSION_SECRET='...'`). Docker Compose strips those quotes, so strip them
too, or the stored secret will include them. The middle `sed` below removes
one pair of matching surrounding quotes and leaves an unquoted value as it
is:

```sh
ssh <box> "sed -n 's/^SESSION_SECRET=//p' <galerie-dir>/.env" \
  | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/" \
  | sheerglass secret set galerie SESSION_SECRET
```

Check that the `.env` has exactly one `SESSION_SECRET=` line, and no
`export ` prefix or trailing comment on it. You can also type the value,
without the quotes, at the prompt of
`sheerglass secret set galerie SESSION_SECRET` (no echo). The database password is not copied: SheerGlass generates the
managed database's own password and hands `DATABASE_URL` to the API.

## 3. Deploy

```sh
sheerglass deploy --dir <galerie-repo>
sheerglass status
```

The deploy builds and pushes Galerie's images, starts `sg-galerie-db`, the
`media` volume, `api`, `web` and `caddy`, and routes the staging host
through the tunnel. Deploy warnings (tunnel route, DNS record) must be
resolved before step 5. The staging copy starts empty.

## 4. Import the database and the media

**Before the imports (OWNER, box): allow the media path.** The agent refuses
every volume import until `import_roots` in `/etc/sheerglass/agent.yaml`
names a directory holding the source. Add the media path from step 0.4
(the narrowest directory, not a parent such as `/data`) and restart the
agent:

```sh
# box: in /etc/sheerglass/agent.yaml
#   import_roots: ["/data/galerie"]
systemctl restart sheerglass-agent
journalctl -u sheerglass-agent -n 5
```

The source must resolve inside that root after following symlinks. Leave it
set until the re-import in step 6, then set it back to `[]` and restart the
agent.

The hand-run copy keeps serving while these run. Each command follows the
import until the node reports it verified (exit 0) or failed (non-zero, with
the reason).

```sh
sheerglass resource import postgres galerie/db \
  --from-container galerie-postgres-1 --database <POSTGRES_DB> --user <POSTGRES_USER>
sheerglass resource import volume galerie/media --from-path /data/galerie
sheerglass audit | grep import.
```

- The database import streams `pg_dump -Fc` from the source into
  `pg_restore --no-owner --no-acl --role=galerie` in `sg-galerie-db`, then compares
  every `public` table's exact row count on both sides; any difference
  fails the import and names the tables.
- It refuses a target that already has tables. If the staging API created
  its schema when it started, re-run with `--replace`
  (`pg_restore --clean --if-exists`).
- **Locks.** `pg_restore --clean` drops and recreates tables, so it waits
  for any lock the running staging API holds on them. Expect a `--replace`
  import to block while the staging API is busy. To avoid that, stop the
  staging API on the box first and start it again after the import:
  `docker stop sg-galerie-api`, then `docker start sg-galerie-api`.
- The media import runs `rsync -aHAX --numeric-ids /data/galerie/ <volume>/`
  on the box, gives the copy to `10001:10001` and compares file count and
  total bytes.
- It refuses a volume that already has files or directories unless
  `--replace` is given. Without `--replace` it would merge into them.
  `--replace` adds `--delete`, so the volume ends up mirroring the source:
  volume files the source does not have are removed, in the volume only. If
  the staging API wrote anything into the volume when it started, use
  `--replace` for the first import too.
- A count mismatch can be a real write to the source during the import:
  re-run during a quiet moment (with `--replace` for the database).

Audit entries `import.postgres` and `import.volume` record each outcome
with its counts.

## 5. Verify on the staging host

On `https://galerie-sg.example.net`:

1. **Login** with a real account works.
2. **A gallery opens** with its photos (media served from the volume).
3. **PIN lockout uses the real client IP.** Enter a wrong PIN five times on
   a PIN-protected gallery: it locks. From another network (a phone on
   mobile data) the same gallery is not locked. `sheerglass logs galerie
   api --since 10m` shows your public address, not a proxy's.
4. **A multi-GB ZIP downloads fully.** Download a gallery ZIP over a few GB
   and check its size (and that it opens) against the same download from
   the hand-run copy.
5. **A backup runs and its check passes:**

   ```sh
   sheerglass backup run galerie/db
   sheerglass backup run galerie/media
   sheerglass backup check galerie/db
   sheerglass backup check galerie/media
   sheerglass backup list
   ```

   Both resources show a recent backup and a passed check.

## 6. Switch the domain (OWNER)

Only when step 5 passes, and only by the owner:

1. Pause uploads on the hand-run copy (announce a short pause).
2. Re-import the delta, replacing staging's copies:

   ```sh
   sheerglass resource import postgres galerie/db --from-container galerie-postgres-1 \
     --database <POSTGRES_DB> --user <POSTGRES_USER> --replace
   sheerglass resource import volume galerie/media --from-path /data/galerie --replace
   ```

   This discards whatever was written on staging during the checks. Stop
   the staging API around the database re-import if it would block on
   locks (see step 4).
   Then remove `/data/galerie` from `import_roots` in the box's
   `agent.yaml` (back to `[]`) and restart the agent.
3. In Galerie's `sheerglass.yaml`, set `expose.domain` back to
   `galerie.example.net` and `PUBLIC_BASE_URL` with it.
4. In Cloudflare, remove the hand-run tunnel's DNS record for
   `galerie.example.net`. SheerGlass never overwrites a DNS record it did
   not create, and the deploy warns while one exists. **The outage starts
   here:** the name does not resolve until step 5 creates SheerGlass's
   record. Do steps 4 and 5 back to back.
5. `sheerglass deploy --dir <galerie-repo>`; the outage ends when the deploy
   has created its tagged record (no DNS warning in the deploy output).
   Check `sheerglass status` and the live site (login, a gallery, a
   download).
6. When satisfied, stop the hand-run project, keeping its data for a
   rollback:

   ```sh
   # box, in the hand-run project's directory
   docker compose stop
   ```

   Not `down -v`: its volumes and `/data/galerie` stay as they are.

**Rollback.** Undo in this order:

1. Free the name, in two parts:
   - Redeploy Galerie with `expose.domain` back on the staging host
     (`galerie-sg.example.net`). This drops SheerGlass's tunnel route for
     `galerie.example.net`.
   - Delete SheerGlass's tagged DNS record for `galerie.example.net` in
     Cloudflare. SheerGlass updates tunnel routes but never deletes DNS
     records, so the redeploy alone leaves that record holding the name.
2. `docker compose start` in the hand-run project's directory, if it was
   stopped.
3. Restore the hand-run tunnel's DNS record for `galerie.example.net`.

The old record cannot be restored while SheerGlass's record holds the name.
Rollback also has a short gap between steps 1 and 3. Writes made on the
SheerGlass copy after the switch are not carried back.

## Doing this again after v0.4.0

The steps above are the takeover as it was done, with
v0.3.x. From v0.4.0 a takeover needs no commits in the app's repo to change
domains. Steps 0, 2, 4 and 5 are unchanged. The others change as follows.

- **Step 1.** Keep the live domain in the app's `sheerglass.yaml` from the
  start, and give the staging copy its host with the domain picker
  (`/apps/galerie/domains`) or `sheerglass domain set galerie caddy
  galerie-sg.example.net` after the first deploy. The first deploy needs a
  domain in a managed Cloudflare zone, so list the zone first (Settings,
  Cloudflare, or `cloudflare.zones`). Set `PUBLIC_BASE_URL` to
  `${expose.url}` so it follows the domain.
- **Step 3.** The first deploy exposes the host in the file. If that is the
  live name, the hand-run copy holds its DNS record, so the deploy warns and
  the staging copy is not routed; set the staging host with `domain set` and
  redeploy, as above, before step 5.
- **Step 6, points 3 to 5.** Instead of a commit and `deploy`, switch with
  `sheerglass domain reset galerie caddy` (back to the file's live host) or
  `domain set galerie caddy galerie.example.net`, or the same in the
  picker. Each shows its plan and redeploys the current images. Remove the
  hand-run tunnel's record in Cloudflare first, as in point 4, and do the
  two back to back: the outage is the same. The switch is refused while that
  record is there (it is not SheerGlass's), so nothing moves early.
- **Rollback, point 1.** Redeploy is replaced by `sheerglass domain set
  galerie caddy galerie-sg.example.net` (or `domain reset`, if the file
  names the staging host). That drops the tunnel route for the live name.
  Add `--delete-old` (or tick "Also delete the old DNS record") to delete
  the tagged record for `galerie.example.net` with it; otherwise remove it
  with `sheerglass dns delete galerie.example.net` or on `/dns` (it is
  listed as unused once nothing routes the host). Then restore the hand-run
  record.
- **The leftover staging record.** After the switch, `galerie-sg.example.net`
  is no longer used. Switch with `--delete-old` (or the box ticked) to delete
  it at once, or delete it later from `/dns` or with `sheerglass dns delete
  galerie-sg.example.net`.

This has not been rehearsed against the real box yet; see
[releasing.md](../releasing.md).
