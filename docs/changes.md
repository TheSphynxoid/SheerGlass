# What changed for whoever operates SheerGlass

For each release since v0.15.0, newest first: what you must do or expect
differently from before. It is written for agents that know an older release.
Features that change nothing you already do are named only with their
command. `sheerglass docs changes --since vX.Y.Z` shows the part after the
release you know. The whole story of a release is in
[releasing.md](releasing.md) and in "Upgrading to ..." in
[install.md](install.md).

## v0.21.0

- The spec format is version 2. A service's `expose.allow` (who may reach
  it: `ips`, `token` with `header`, `tailnet` with `tailnet_tags`), its
  `expose.tailnet_dns` and an app's `routes` need `version: 2` at the top
  of `sheerglass.yaml`; a file that uses one without it is refused, naming
  the key. A file without them is read as before. A server older than
  v0.21.0 refuses a version 2 file, naming the version rather than a key it
  does not know. See "Who may reach a service" in install.md.
- Six migrations, 0035 to 0040, so a minor release: every upgrade copies the
  database first, and a rollback puts that copy back.
- Tokens and tailnet entries need the ingress node's agent at v0.21.0
  (agents follow the server by themselves), and a tailnet entry Docker 28 or
  later on that node. `ips` lists work with any agent.
- Newly refused, before anything is stored: a list, `tailnet_dns` or
  `routes` without `version: 2`; a token whose secret is missing, shorter
  than 32 bytes, or a value no header can carry whole; a token or tailnet
  entry while the ingress node can't check it (its agent older than
  v0.21.0, no node key, the verifier's port clashing or its key unreadable);
  `routes` deployed by anyone but an operator, or outside the default
  organisation; a tailnet entry while the box has no `tailnet.auth_key`, or
  with `tailnet_dns: public` on a host in no managed Cloudflare zone; `secret
  set` of a secret a deployed list names as a token, to such a value (exit 2,
  the deploy's words; the token keeps its value).
- A range with host bits (`203.0.113.10/24`) is refused offering both its
  one address (`/32`, IPv6 `/128`) and the whole range: ask which was meant,
  never take the wider.
- A deploy's warnings say what a changed list closes and opens as
  `` app <app>: `<service>` closes: ... `` and `` ... opens: ... ``, the
  words of `access set`'s plan. The deploy doesn't ask.
- `access show` and `sheerglass app` list an app's routes after its
  services (`route <name> ...`, in JSON the app's `routes`); `access set`
  on a route's name is refused: its list changes by the file alone.
- `sheerglassd rollback` also names, for information, the domains that the
  database it puts back serves nothing on (`It stops serving ...`), and
  below v0.21.0 that direct mode no longer serves app domains; on a box no
  upgrade ran on it says `nothing to roll back`.
- `sheerglass docs example-spec` is a version 2 example with lists; the
  larger Galerie spec is `sheerglass docs example-takeover`.
- A rollback below v0.21.0 (to v0.20.6, or v0.20.5) opens what the lists
  closed: it puts back the
  database from before the upgrade, which has none, so once the ingress node
  takes an assignment from the rolled-back server, every service that got a
  list since the upgrade is open to everybody, and routes and tailnet-only
  services are gone. Only an app's own sign-in holds through it ("Upgrading
  to v0.21.0" in install.md).
- Newly refused: a rollback (`sheerglass rollback`, `sheerglassd rollback`)
  that would serve to everybody, or more widely, a service or route a list
  closes now, and one where that can't be told. It names each service first;
  `--accept-open` rolls back all the same ("Rolling back an upgrade" in
  install.md). A SIGINT or SIGTERM while it compares ends the rollback,
  whatever `--accept-open` says; a closed session does not, and the
  rollback `sheerglass rollback --ssh` starts is stopped on the box
  (`sudo systemctl stop sheerglass-upgrade`).
- A refused request gets `403 Forbidden` from Caddy and never reaches the
  service. `sheerglass access show` and `sheerglass app` print why a
  service's tokens are refused, when they are (`! closed (<word>)` or `!
  tokens refused (<word>)`). `verifier-not-listening` says the ingress
  node's verifier can't listen at its port (requests with a token, and
  tailnet entries, get 403; `ips` entries still admit): its agent's log
  says why.
- New: `sheerglass access show`, `sheerglass access set` and `sheerglass
  access clear` change who may reach an exposed service without a commit,
  as a dashboard override that outlives file deploys (as `domain set`
  does): the plan, with what the change closes and opens, comes first, a
  change is refused (`plan_changed`, exit 5) if the list changed since its
  plan (the API's `from`, the plan's `digest`), and an agent's change is
  held for its person. `sheerglass app <app>` lists
  each exposed service's entries under ACCESS, and the web UI's Domains
  section shows and changes them, from the list it showed.
- Setting a gate token's secret (a token in a service's `expose.allow`)
  takes effect at once, and deleting it refuses the token at once: neither
  needs a deploy, and neither recreates a container. A deploy during which
  one was set is refused; deploy again. When the ingress node can't be
  composed right then, the set, deletion or fill-in still succeeds, with a
  notice that the old value is admitted until the node is told, and
  `status` warns `gate-pending` until it is (each poll tries again).
- An agent's set, copy (`from`), fill-in request or deletion of a secret
  that a list names as a token, the spec file's or an access override's,
  is held for its person, whether the secret is set or not; the approval
  names the service or route, the entry and the domain. While an override
  of an app's access or domain can't be read, an agent's set, copy or
  fill-in of any secret of that app is held.
- `status` and the app's page warn `gate-closed` when the ingress node
  can't check tokens, naming why in parentheses; the node's status has the
  same word in `gate`.
- A settings save of `ingress.verify_port` or `ingress.local_port` that
  makes the verifier's port another listener's is refused.
- New, for operators: `sheerglass platform verifier-key replace <node>`,
  when `status` says `verifier-key-unreadable` or `verifier-key-missing`.
  Nothing replaces an unreadable key by itself: look for what damaged it
  first.
- In direct mode the box also serves each app domain whose records all point
  at it, DNS-only (at most 25 of each organisation at once, 10 newly served
  in any 7 days), with Cloudflare on or off; one
  that points elsewhere goes through the tunnel as before. Turning the
  default organisation's Cloudflare on in direct mode now publishes every app
  domain's tunnel route and record in the save itself (never over a record
  SheerGlass did not write), and moves no name until its record does; turning
  it off keeps the tunnel's routes. `status` and the app's page warn
  `direct-route` for an app domain not served as it should be, naming why in
  parentheses (`waiting-for-record`, `served-directly`, `record-not-ours`,
  `over-cap`, `weekly-limit`, `certificate-missing`, `public-entry-held`). In
  direct mode a client on the box itself (sg-edge, Docker's default pools, an
  app network, the box's public address) passes no `ips` entry.
- Turning direct mode off while the box serves app domains itself is
  refused until the stop is accepted, naming each domain:
  `settings set --accept-stop=<domain>,...` or `settings reset
  --accept-stop=...` (API `accept_stop`, a list). The dry run names the
  domains; a domain the box began serving since is refused, with the new
  list. Moving `public.hostname` in direct mode needs the same acceptance
  for each app domain that doesn't resolve to the new hostname's addresses
  alone.
- `routes` (a domain sent to a port of the ingress node's host) are an
  operator's, in the box's organisation alone: any deploy or redeploy of an
  app that has them by anyone else is refused, an agent's is held for its
  person's approval (refused at once when that person is no operator), and
  such an app is not moved to another organisation. A route to a port of SheerGlass's own or Docker's API is
  refused, naming whose it is, and so is a settings save that would give a
  route's port to SheerGlass. `status` warns `route-closed` for a route
  that answers 403 to every request, naming why in parentheses.
- A deploy that changes who may reach a service or a route says what it
  closes, then what it opens, in its warnings, and an agent's such deploy
  is held, its approval saying the same lines first. A first list on a
  service that is served cuts everybody else off, live users included.
  `deploy.start` in the audit log keeps the changes (`access`, `routes`).
- An allow entry may hold `tailnet` (and `tailnet_tags`), and an exposed
  service `tailnet_dns: public`, in the default organisation alone: a spec,
  an access override or an agent's request with one in any other
  organisation is refused, and an app with one is not moved out of the
  default organisation (clear it first). The public edge leaves a tailnet
  entry out; the tailnet edge (`sg-caddytailnet`) serves it. A tailnet
  entry's token is checked as any gate token (32 bytes or more). An entry
  with `tailnet_tags` lets in only devices tagged with one of them, never a
  person's untagged device: give `tailnet` alone in another entry for those.
- New settings, an operator's: `tailnet.auth_key`, `tailnet.control_url`,
  `tailnet.image`, `tailnet.hostname`. Changing `tailnet.control_url`
  without a new `tailnet.auth_key` in the same save is refused. The tailnet
  pair has no network of its own: it is on sg-edge and the routes' app
  networks, so no app's pin is refused for it. The key is in sg-tailnet's
  config until the device first joins; then sg-tailnet is made again
  without it (a short stop for the tailnet's routes only, once, during
  which they refuse (403), as the deploy that brings the pair says; public
  routes and apps aren't affected). A key saved while the device is joined
  is not sent: save one after `tailnet-needs-login`. The pair's state is a
  volume of its control server's (`sg-tailnetstate-<hash>`): changing
  `tailnet.control_url` once the device joined needs a new key in the same
  save, and closes the routes on the tailnet (`tailnet-server-changed`) until
  the device joined the new server; the old state is then removed.
- A list with a tailnet entry and no token needs the verifier as a token
  does: its deploy is refused while `ingress.verify_port` clashes or the
  verifier key can't be read. An agent older than v0.21.0 is never sent the
  tailnet pair: it gets the rest of its assignment, and status says
  `tailnet-agent-too-old`.
- A save of an operator's value (`tailnet.control_url`, `tailnet.hostname`,
  `notify.allowed_private_hosts`) names the key in the organisation's audit
  log without its value; the value is in the platform log
  (`sheerglass platform audit`).

## v0.20.6

- A permission, `db.read`, reads an app's database: `sheerglass db query
  <app> -- "SQL"` without `--write` needs it on the app, and no longer
  `secrets.read` and `deploy`. Owners, admins and deployers hold it; viewers
  do not, so the built-in roles' sets changed (`sheerglass roles`).
  Deployers now read every table of their apps' databases. A query with
  `--write` needs `secrets.read` and `deploy` as before (and `db.read`,
  which every role that has `secrets.read` holds).
- Whoever holds `secrets.read` and `deploy` queries as before: as the
  database's owner, read-only by default, on every postgres. Nothing changes
  for owners and admins.
- A read-only query of whoever holds `db.read` without both runs
  as the database's read-only role, `sg_read_<data>_<hash>`, on postgres 14
  and newer: its SQL can no longer write, create, alter a role, read the
  server's files or `pg_authid`, lift its `temp_file_limit` or turn the
  quiet log settings off, even after `SET default_transaction_read_only =
  off`. SheerGlass makes the role in the database on the first such query,
  sets it up again before each one (removing its large objects and
  temporary objects and any right of its own), and grants it `SELECT` on the tables, views and sequences of
  every schema that is not postgres's own. Those `GRANT`s show in `\dp`
  and are in the app's own dumps: restoring a dump on a server without the
  role, with `ON_ERROR_STOP` or `--exit-on-error`, fails on them (create
  the role, or restore with `--no-privileges`).
- Expect such a query to be refused, with one sentence that says what the
  owner must change, on a database where every role (`PUBLIC`) may do more
  than read: create in a schema (postgres 14's default for `public`), run a
  `SECURITY DEFINER` function or one in an untrusted language (`plpython3u`,
  `plperlu`, `pltclu`, or C outside the extensions postgres ships), or
  write to a table or a sequence; and on one with an event trigger, an
  extension outside contrib (PostGIS and pgvector too), or a `SECURITY
  DEFINER` function a superuser owns outside contrib. On postgres 13 and older it is refused
  ("this database runs postgres 13; a query with only db.read needs
  postgres 14 or newer").
- The read-only role's sessions end with its query's run: when psql ends
  or the run is stopped, the run ends its own; when a run was stopped or
  timed out, SheerGlass starts a short run (audited as
  `db.query.end`) that ends every session of the role, and the next
  read-only query ends what is left when no other is under way. Two
  read-only queries of one app at once may still end each other's session
  when one of them is stopped.
- A query's run carries nothing of the service it runs beside but its
  networks: none of its env, none of its mounts.
- A read-only query's run as the read-only role (its command, fingerprint
  and `runs logs`) is shown to whoever holds `db.read`, `logs.read` or not;
  a query run as the owner, and every query from before v0.20.6, to
  whoever holds `secrets.read`. A run's `query_needs` says which.
- A scope, `db.read`, carries `db.read` and `app.read` alone (no
  `logs.read`): ask for it in place of `secrets` to query (`sheerglass
  login --agent --scope db.read`, `tokens create --scope db.read`), and
  follow the query with `runs logs`. The `secrets` scope carries `db.read`
  only beside `deploy`, as a query needed both before: no token or grant
  of before reaches more. An agent's query is held as before; one it could
  never run (`--write` without `secrets.read`) is refused at once, and
  approving one that may write needs `secrets.read` and `deploy`.
- The web UI offers a database's **Query…** to whoever holds `db.read`, and
  its **Let it write** tick to whoever holds `secrets.read` and `deploy`.
- An agent's held `run` or `db query` waits for the person as long as the
  hold lasts (15 minutes), not 40 seconds: approved later than that, it
  failed with `context deadline exceeded`, said the run "may have been
  queued" and sent nothing. A wait that ends (refused, run out, Ctrl-C)
  says `nothing ran`. Expect the command to wait for the person.
- `sheerglass org use <slug>`, switching the sign-in without asking again
  (since v0.19.0), no longer makes every later command warn that "the
  server answers for another organisation" and `audit verify` fail (a false
  alarm since v0.20.0): it now remembers the new organisation, as `login`
  does. A token file that already gives the warning loses it after
  `sheerglass login --org <slug>`.
- The web UI offers Rotate, Delete and Set secret only to whoever holds
  `secrets.write` on the app, and the secrets to tick in Run a command
  only to whoever holds `secrets.read`.
- `grants` and the Tokens page show when an agent's access was last used.
- Messages: a command before any sign-in says to sign in (`sheerglass
  login`, or `accept-invite`); a flag before the command (`sheerglass
  --server URL status`) is said to go after it (exit 2), not an unknown
  command; an agent refused the logs hears that its scopes lack
  `logs.read`; the approval of a query names its database
  (`` `shop/db` ``) even when the query names none.

## v0.20.5

- v0.20.3 and v0.20.4 were tagged and not released: v0.20.5 carries
  everything under them below. Upgrade from v0.20.2 to v0.20.5 directly.

## v0.20.4
- A value of one app's that a node refuses (a volume's owner or directory, a
  NUL byte in an env value or a secret, a mount, log setting or file of one
  of its containers) holds back that app alone, with the reason, as an image
  it can't have does: every other app on the node, of any organisation, is
  applied, and an app removed is removed. Before, the node applied nothing
  until the app was fixed.
- A deploy that changes the subnet of an app's network while a run of the
  app is on it holds back that app alone, as it runs, until the run ends;
  the node's other apps are applied. Before, the node applied nothing until
  the run ended.
- A node's measure of a volume, and its count of a volume after an import
  or a restore, pass over a FIFO or a device that stands where a directory
  was, where they waited on it for good; directories whose names are not
  UTF-8 are counted again. Each directory is reached from the one that
  listed it, never by its path again, and no deeper than 4096 levels: the
  measure counts what it reached and the node's journal says how many
  directories it left out, and an import or a restore into a volume deeper
  than that fails, as its copy can't be checked.
- A check of a volume's backup reads a live file no further than the size
  it saw: a file the app grows or shrinks meanwhile is passed over as
  changed, where it was read to its new end, and the read ends with the
  check's time limit.
- A node writes restic's unlock mark (`state_dir/restic-unlock.json`) before
  each restic command starts, and takes it away once restic exits by itself:
  a restic killed while it holds its lock (the out-of-memory killer, the
  agent or the box gone) is followed by `restic unlock` on that repository,
  where its lock stayed until someone removed it.
- The server refuses, before anything is stored, a value a node can't apply
  (one of v0.20.3 or before refused its whole assignment for it, every
  organisation's apps on it included): a
  `volume.owner` that isn't `uid` or `uid:gid` (decimal, below 4294967295),
  a NUL byte anywhere in a spec, an env name that is empty or holds `=`, a
  mount at a relative path, an env variable longer than 128 KiB with its
  name, a NUL byte in a secret, an env override or a setting, and a secret
  over 64 KiB. Such a value never worked: the node refused it, and with it
  the whole apply. An app stored with one is not changed and runs as it
  was; its next deploy (a redeploy, a domain change, a secret's) is refused
  naming what to change: the spec's key, or the variable and where its
  value comes from (a secret, an override). Change it and deploy again.
- A domain change whose redeploy is refused puts the previous domain back
  only if it passes the checks a new domain does: when another app took it
  while the change was under way, the new domain stays, and the error says
  so (it ends `... answers on <new host> now, until its domain is changed`).
  Two apps no longer end up on one host, which stopped every deploy to the
  ingress node with `is routed twice`.
- A token asked for with a session or a token that ends meanwhile (an
  account's recovery, `platform accounts reset-totp`, ends them all) is
  refused with `this session has ended` (or `this token has ended`), and
  not stored, as an invite already was.
- What an organisation's apps take of a shared node is counted as the node's
  sealed assignment holds it, not as their fragments' bytes: secret values
  sealed (about 200 bytes for a short one), a route for each service, and a
  backup job for each volume and database with the organisation's targets at
  their longest. A deploy that would take the organisation past its share is
  refused as before; an organisation already over its share by this count
  deploys on as long as a deploy doesn't grow its part. A save of
  `backup.targets` with a repo over 1024 bytes, or a `password_secret` that
  names a secret a setting keeps, is refused, and so is a secret of
  `_platform` over 4 KiB (a target's password) and a resource's backup
  schedule over 256 bytes.
- A save of `backup.targets` whose repo is the masked one keeps the stored
  repo however its JSON writes the mask, its bullets as `\u2022` escapes
  included, where such a save stored the mask in place of the credential.

## v0.20.3

- A node's backup of a volume, and the copy of an import or a restore into
  one, runs where no link inside the volume is followed: a private mount of
  the volume, and of whatever is mounted inside it, with `nosymfollow`
  (read-only for a backup). Snapshots, paths, links in the volume and the
  files of a disk mounted inside it are as before. It needs Linux 5.10 or
  later on the node: on an older kernel, or when a mount inside the volume
  can't be mounted so, each is refused, with the reason (a backup's
  failure raises `backup.failed`), until the kernel is upgraded or the
  node's `agent.yaml` sets `backup_allow_symlink_follow: true`, which runs
  them as before at the risk "Links in a volume" in install.md describes.
- The organisations on a node take turns at its backups, one job each (a
  backup or check of one resource, an import, a restore): one organisation's
  many volumes no longer hold another's backups back behind all of them, nor
  does work asked for again and again hold back the scheduled work or the
  weekly prune: it runs in the order it came, and a run asked for again while
  the same one waits runs once and answers both. A
  full check asked for, an import and a restore are now stopped after 24
  hours, failed with that reason; a node whose imports need longer sets
  `backup_long_timeout` in its `agent.yaml`.
- A node asks `ssh -G` with an sftp repository's user and port, as restic
  runs ssh, so a `Match user` block of root's ssh config sends the check
  where it sends the backup. A repository whose user or port isn't plain
  (letters, digits, `.`, `_`, `-`; a number) is refused where a network pins
  a range, with the reason.
- A restic command cut short is followed by `restic unlock` on its
  repository after a restart of the agent too (the mark is kept in
  `state_dir/restic-unlock.json`).
- A dump whose agent stops, or whose job ends early, ends in the database's
  container at once, where it ran on until its `timeout` before: the node
  asks the command it runs in a container to stop (SIGTERM) when it stops
  waiting for it, and so a health check that runs out of its time too.
- Caddy deletes every header whose name begins with `Cf-` from requests that
  don't come from `sg-cloudflared` (in direct mode, from all), where it
  deleted a fixed list, and from every request the names written with `_`
  for `-` (`Cf_*`, `X_Forwarded_*`, `X_Real_IP`, `True_Client_IP`,
  `X_Client_IP`). An app that read such a name from another app on the
  ingress node no longer gets it.
- Caddy's access logs, the paths log of `expose.log_paths` too, keep no
  request header (`Authorization`, `Cookie`, `Cf-Access-Jwt-Assertion`, an
  app's key headers, the `User-Agent`): a query or a script that read
  `request.headers` of those logs finds nothing there. Caddy reloads once for
  these two changes; no container is recreated.
- A backup repository is shown, audited and held for approval with every
  credential it carries masked: an `rclone:` connection string's options but
  `host`, `user`, `port`, `provider`, `region`, `endpoint` and `type`, a URL's
  query and fragment, a password before an sftp host. A save that sends such
  a repo back as shown keeps the stored one.
- A deploy, or a move into an organisation, that would take its apps past
  their share of a node's assignment (32 MiB over the organisations the node
  is granted to) is refused (409) before anything is stored, naming both
  sizes and the node. A deploy that doesn't grow the part goes.
- A domain change whose redeploy stored its deployment and failed after that
  keeps the new domain, where it put the old one back.
- The control plane tells its box nodes the host of `backup.self_target` as
  its own ssh (`ssh -G`) and rclone config give it. An alias neither can tell
  is told as unknown, with the reason in the node's journal, and that node
  makes no pin, where the alias's own name was checked before.

## v0.20.2

- An agent binds the Docker socket into no container unless its own
  `agent.yaml` names the container's image under `docker_socket_images`
  (empty by default), whatever the control plane sends. Only an operator who
  set `telemetry.collector_docker_socket=true` is concerned: before upgrading
  the telemetry node's agent, name sg-otel's image there, exactly as
  `telemetry.images.otel` gives it, and restart that agent. Otherwise the
  node refuses its assignment, with the reason, until it is named or the
  setting is off.
- A node stops a backup of a resource, a scheduled check or a prune after 6
  hours, and a database's dump that waits more than 10 minutes for a locked
  table: each fails with that reason (`backup.failed`), and the node's next
  backup goes on. A node whose large first backup needs longer sets
  `backup_timeout` in its `agent.yaml`. A dump runs under `timeout` in the
  database's container (the postgres images have it) and ends with its job;
  restic is asked to stop, and the next command on its repository removes
  stale locks first.
- A stop-first update that an agent's restart cut short, whose old container
  can't be started again, fails its deploy with that reason, where it waited
  before for good; a new deploy of the app goes on. An update whose new
  container was ready is never undone later: a leftover old container is
  removed, never started again.
- On a node where a network pins a range (the ingress node's `sg-edge`
  always does), a backup to an `sftp:` host alias or an `rclone:` remote is
  sent once the node tells its host by ssh's or rclone's own config, where
  it was refused before. One they can't tell (a `ProxyCommand`, a cloud
  remote, an `ssh -G` that fails or runs out of time) is still refused, with
  the reason: an operator names its host under `backup_hosts` in that node's
  `agent.yaml`.
- `sheerglassd rotate-keys --master` refuses, changing nothing, while a
  `bind-key` (or `bind-key --undo`) stopped half way left both `master.key`
  and `master.key.bound`: run that command again first. Before, the rotation
  went on, said it was done, and the server no longer started.
- `sheerglassd rotate-keys --master` goes on with an unfinished rotation only
  when root recorded starting it (`/root/sheerglass-backups/master-rotation`):
  a `master.key.next` it has no record of is refused, changing nothing, and
  so is a rotation with only the upgrade backups left whose key in place root
  did not start it with. If you began that rotation yourself, `--adopt-next`
  goes on after you type its recovery key back.
- Root notes which master key your recovery key opens, each time you show it
  (`check-recovery-key`, `rotate-keys --master`, and from root's record at each
  upgrade). When the master key in place is another, the server's start logs a
  warning, `sheerglass status` tells operators (`master-key-changed`), and an
  upgrade says so: run `sudo sheerglassd check-recovery-key` with the recovery
  key you hold.
- A node refuses a volume (in an assignment or a run) whose path is not
  `<organisation>/<data name>/<resource>` or a single name, lies inside or
  around a directory any container on the node binds, or goes through a link:
  each step is made and opened without following one. The volumes a server
  lays out pass. An operator who replaced a volume's directory with a link to
  another disk gets that node's applies refused: replace the link with a bind
  mount of the disk's folder at that path (see "A volume's directory is its
  own" in docs/install.md).
- On every node, an `rclone:` backup repository must name a remote of
  rclone's config: one given on the spot (`rclone::backend,...`) or with
  options in its name (`name,opt=...`) is refused. Move those options into
  the remote's section of root's `rclone.conf`. A backup job whose names are
  not plain names (one beginning with `-`, or holding `/ , =` or a space) is
  not run.
- A node passes a container's log driver to Docker only as SheerGlass sets
  it: `json-file` and `local` with their size caps, and `fluentd` to a port on
  the node's loopback (sg-otel). An assignment with any other driver or option
  is refused, with the reason, and changes nothing. A server's own
  assignments never have one.
- A domain change onto the public entry's hostname is refused in its plan,
  before anything is stored, and a domain change whose redeploy is refused
  puts the previous domain back also when the caller has gone.
- A web page writes only to the organisation it was shown for: after the
  session moved to another organisation (in another tab), its forms answer
  403; reload the page. A script that posts to the web UI sends the
  `csrf-token` of a page shown since.
- The session that follows one whose organisation was deleted or left ends 7
  days after the sign-in, and keeps that session's count of wrong codes.
- From a web session past its 15-minute proof, making a token with the
  `write` scope, and running a command in a service whose env holds secrets
  (no secret ticked), ask for a code as reading a secret does.
- `backup.recovered` after a failed restore check comes only from a check
  that passes; a check's `backup.failed` and its recovery have the subject
  `<resource>@<target> (restore check)`.
- `backup.missed` of a schedule that skips days (weekdays only) waits for its
  next fire: no alert at the weekend.
- A node's audit witness alerts again when it names other entries of a log a
  day or more after its last alert.
- A save of `backup.targets` refuses a repo URL with a password and an `@`
  after its host, and one that can't be parsed (an `@` in the user name not
  written `%40`); one stored before is read as before and named to save
  again. Stored targets are read so also when another target's password is in
  the vault (the server no longer fails to start on them).
- A backup run a node dates ahead of the server's clock (more than 5 minutes)
  is stored at the server's time. A notification or a scheduled job whose last
  time is ahead of the clock, after the clock was put back, is no longer held
  until then.
- Caddy's access log (but the paths log of `expose.log_paths`) drops the
  `Location` of answers, and Caddy deletes Cloudflare's headers
  (`Cf-Access-*`, `Cf-Ipcountry`, ...) from requests that don't come from
  `sg-cloudflared` (or, in direct mode, from all): it reloads once, no
  container is recreated.
- An invite is stored only while the session or token that asked for it
  still exists.

## v0.20.1

- v0.20.0 was tagged and not released: v0.20.1 is the first release of
  v0.20, and everything under v0.20.0 below is in it. Upgrade from v0.19 to
  v0.20.1 directly.
- A network that a deploy adds is made at once, also while a container on
  it waits for its image to download. Before, an app's container on a new
  network could fail to start until that download was done.

## v0.20.0

- On the public address, before a sign-in, every release's name in the
  documents reads `vX.Y.Z`, and `docs/releasing.md` answers 401 as the list of
  changes does; signed in (a token, or the web UI's session), they read as they
  are.
- A refused sign-in is written to the `_platform` log once per address, name
  and reason in 15 minutes (a limited address once, whatever names it sends);
  the next entry of the same carries `counted`, how many more there were, and
  `signin.refuse.counted` the window's whole count. A refused write
  (`auth.refuse`) likewise, once per actor, route, permission and app (past 64
  apps, once per route), with `auth.refuse.counted`. Counts of sign-in attempts
  are deleted two days after their window began.
- A token made with a token that expires can't outlive it: `tokens create`
  without `--expires`, or with a later one, is refused (403) when you call it
  with such a token. Sign in (`sheerglass login`) to make a longer one.
- `GET /v1/audit` and `GET /v1/platform/audit` answer at most 500 entries at
  once, fewer when they are large (4 MiB as stored), with `"more": true` when
  there are more: ask again with `after` (or,
  newest first, `before`) the last `seq`. `sheerglass audit` and
  `platform audit` read every page. A listing cuts each text of an entry to
  4 KiB (the entry itself stays whole), and a refused request's entry keeps at
  most 128 bytes of the app it named.
- A request's body must arrive within 60 seconds of its headers, and the
  request is judged again once it has: a token revoked or an access changed
  meanwhile is refused (401 or 403), in the API and the web UI. On the public
  hostname a request without a valid token or session has 10 seconds and 64 KiB
  for its body, and such bodies coming at once are bounded per address (8),
  per network (16) and in all (503 past them, with `Retry-After`); a signed-in
  caller's requests are not counted.
- New: `sheerglass secret export <app>` writes every secret of an app as a
  `.env` file on stdout (`POST /v1/apps/{app}/secrets/export`), gated like
  `secret reveal`: a person's token, and an agent's export is held for
  approval. Audited as `secrets.export`, with the names. In the web UI, the
  app's secrets page shows a value on request and downloads the `.env` file,
  for a browser session signed in, or given an authenticator code, within the
  last 15 minutes. The same proof is asked in the web UI of all else that
  leads to a value: a run given secrets and the output of such a run or of a
  query, a copy out of a volume, a token, an agent's access, an invite or a
  role that reads secrets, an operator's join tokens, operator invites, node
  grants and key approvals, an account's unlock and authenticator reset, a
  move of an app, a webhook's secret and a new backup destination (see "The proof of who you are" in docs/install.md). A switch of organisation ends it. A token is never asked.
- New: `sheerglass db query <app> [resource] [--write] -- "SQL"` runs psql
  beside one of the app's postgres resources and prints its output, as a run.
  It runs as the database's owner (a superuser). Read-only by default unless
  `--write`, a guard against a slip that the SQL itself can turn off. A line
  that begins with a backslash (a psql command) is refused. It needs
  `secrets.read` and `deploy`; an agent's query is always held for approval,
  and the audit log keeps the SQL's fingerprint, never its text, also for a
  held query. The database logs none of the query's SQL, and its statements
  end before `--timeout`, or when the run is stopped (postgres 14 and newer);
  a commit that went through before stays. In the web UI: Query… on the app's
  resources page.
- New: `sheerglass invites` lists the open invites (never their codes) and
  `sheerglass invites revoke <id>` revokes one; `--platform` does the same for
  operator invites (operators). An invite is void once its maker is no longer
  a member, no longer holds the role or permission it needed to make it, or
  (an operator invite) is no longer an operator: accepting it answers as an
  unknown code does. Removing a member or changing their access says how many
  invites it ended (`invites_revoked`). A reset or a replacement of a person's
  authenticator, a change of their password and signing out everywhere end
  every open invite they made, in every organisation: make again those that
  should stand.
- The audit log can't be rewritten unseen: each organisation's log is signed by
  a key of the box that moves on, the server checks it, and an operator is
  alerted when it doesn't check out. New: `sheerglass audit verify` (checks the
  log and remembers where it ended, so that a log that went back is told),
  `sheerglass audit head`, `sheerglass audit forget`,
  `sheerglass platform audit verify`, and
  `sheerglass platform audit accept --reason "..."` (operators) after a break
  whose cause is known; on the box, `sheerglassd audit-accept`. See "The audit
  log's signatures" in install.md.
- The state database, its backups and the upgrade's backups are encrypted.
  That protects secrets against a copy of the database without its key, and
  against a copy of the whole state folder only where the master key is bound
  to a TPM; not against the control plane itself, nor, without the TPM, against
  a copy of the state folder. Promise your person no more than that.
  New: `sheerglass platform encryption [--json]` (operators) says what is
  encrypted, what is left to do, and the command on the box that finishes
  each. `sheerglass status` warns operators when old plain text is still in
  the database (`scrub-pending`) or a key rotation has been unfinished for a
  day (`rotation-unfinished`). Each names a command to run on the box; tell
  your person, who runs it.
- An image reference with a user name or password in it (`me:pw@registry/...`)
  is refused always now, also when the app's stored spec or its last
  deployment already has it: a deploy, a redeploy (an agent's is refused
  before it is held) and a run say what to change. Docker can't pull such a
  reference anyway. The first start removes the password from the image
  references stored with earlier deployments.
- For about 15 minutes after the upgrade, and after a start that follows a
  rollback or a restore, the audit log is not signed yet: `audit verify` says
  so, with about when (`signs_at` in `GET /v1/audit/proof`). It is no break;
  wait and run it again.
- A backup target on `s3:`, `b2:`, `azure:`, `gs:` or `swift:` needs the
  cloud's access keys in the environment of the server and the agents, as
  before. Where a unit lacks them, `status`, `backup status` (`no_keys` in
  `GET /v1/backups`, a `backup-keys` warning) and a failed run say so, naming
  the variables and the drop-in to add on the box. Tell your person: only they
  can add it.
- `sheerglassd rotate-keys --master` replaces the data keys and the hash key
  too, and the next state backup takes the old recovery key off the state
  repository (`--keep-old-recovery` keeps it). A snapshot from before the
  rotation is then restored with the target's own password and the old
  recovery key. Taking the key off stops only someone who has the old recovery
  key alone: the repository's own master key doesn't change. When a key may
  have been seen, tell your person to also point `backup.self_target` at a new
  repository, and keep the old one only to restore from.
- `sheerglass status` waits 30 seconds at most for a server that took the
  connection and doesn't answer, and says where to look on the box.
- A node re-registered with `join-token --replace` on a node that other
  organisations use too is sent nothing until an owner of each approves its new
  key: new, `sheerglass nodes approve-key <node> <key-id>` (owners only, never
  an agent's). Meanwhile its poll and any deploy to it answer 409 with the
  command, and `status` warns (`node-key-held`). A re-registration without a
  key, of a node that had one, is refused. Every change of a node's key is in
  the log of each organisation granted it, and raises `node.key_changed`.
  While such a key waits, the whole node waits for every organisation with
  apps there; only their approvals end it.
- An accepted break of the audit log is shown wherever the log is shown
  intact: `status` prints one line for each, as `audit verify` does, the
  JSON of `audit verify` and `audit --verify` carries them as `breaks` beside
  `state`, and the Audit page shows `Intact since a break` with the list.
- `platform nodes grant` waits for an owner of the organisation to approve
  the node's key (`nodes approve-key`), unless that organisation's own join
  token registered the node; meanwhile none of its apps is placed there and
  nothing of its is sent to the node. A node waiting for an organisation's
  approval is sent only the stops of its runs; no log read, copy, backup or
  import request of it. Grants made before v0.20.0 are kept as they are, not
  asked again: an owner who doubts one can have an operator revoke it (once
  the organisation has nothing on the node) and grant it again, which then
  waits for the approval as above. `apps move` onto a node whose key awaits
  the target organisation's approval is refused (409) with the
  `nodes approve-key` command; your person approves, then you move again.
  `platform nodes grant` says when the grant waits, with the key id
  (`key_approval` in its answer). A deploy to a node that awaits any
  organisation's approval is refused 409 (exit 5) for every organisation.
  The approvals, the waiting grants, the moves refused for them and a
  re-registration under another organisation's token are in the log of each
  organisation on the node (`node.key_approve`, `node.grant`,
  `app.move_refused`, `node.reregister`), naming no other organisation.
- Failed sign-ins no longer lock an account. Twenty from one address still
  refuse that address for 15 minutes; failures of one account make its next
  answers wait (from one address up to 30 seconds, from anywhere up to 5),
  and the right password and code get in. A sign-in that waits is not
  refused: don't retry it while it runs. `platform accounts unlock` now
  clears the failures counted for an account, its wrong codes too.
  Rotating the authenticator, setting the email address and
  re-entering a code to approve refuse that one sign-in for 15 minutes
  after five wrong tries; sign in again. Wrong authenticator codes after an
  account's right password count as failures do: ten from one address refuse
  that address's codes for 15 minutes, and never anyone else's, so the
  person's right password and code still get in from elsewhere. The tenth of
  the account within 15 minutes, from any addresses, raises
  `account.codes_guessed` (a box event, also mailed to the account): its
  password is known to someone. Tell your person at once; they can change it
  right away. `platform accounts` shows each account's wrong codes (`WRONG
  CODES`, `wrong_codes`) in place of the lock column. A code from a place the
  account signed in from before (its password and code right there, within
  180 days, on the same listener) is checked at once, and that sign-in waits
  for none of the account's count. Codes from new places are checked one at
  a time, at most one waiting from each network and four networks at once
  (more are refused, `codes limited`), and once twenty wrong codes came from
  new places within a day, a network's next code waits a minute after its
  last and the account's are checked one a minute at most. A sign-in from
  a known place is not slowed by the strangers' codes. On the
  public hostname, what refuses counts an IPv6 address per /64, as before,
  and what only slows counts it per /48.
- `account email set` (`PUT /v1/account/email`) takes only a sign-in: a
  token from `sheerglass login` or the web UI. A token made with `tokens
  create` is refused (403), whatever its scopes, as it is for `account
  password`; its code counts toward the account's wrong codes.
- A person can change their own password: new, `sheerglass account password`
  (the current password, a code and the new one, asked without echo;
  `--stdin` reads exactly three lines), the Account page's "Change
  password", and `POST /v1/account/password`. It ends the account's other
  sessions and sign-in tokens and the access it granted agents (named in
  the answer; `--keep-grants` keeps it), and keeps the tokens it created,
  which the answer says how to review. An agent can't do it (403). After
  `account.codes_guessed`, have your person change it; your own grant ends
  then, and you ask for access again.
- `account rotate-totp` (`POST /v1/account/totp/rotate` and its confirm)
  takes only a sign-in: a token from `sheerglass login` or the web UI. A
  token made with `tokens create` is refused (403), whatever its scopes, as
  it is for `account password`.
- A password change, an authenticator replacement, an operator's
  `reset-totp` and the web UI's "Sign out everywhere" also deny the consents
  your person gave that you have not redeemed yet, and a sign-in under way
  as one of them commits gets no token (401): the token request then answers `invalid_grant` or
  `access_denied`, and you ask for access again. A consent saved after the
  person's web session ended is refused (409); they sign in and consent
  again.
- The CLI refuses a plain `http://` server that is not on this machine
  (loopback or `localhost`), for every command, `login` included: use
  `https://` with `--pin` (ask your person for the pin, from `sheerglassd tls
  fingerprint`). `--insecure-http` speaks plain http all the same, with a
  warning each time; it is your person's choice, never yours.
- A node that polls over plain HTTP from another machine (joined with a token
  from before the server's pin) is marked: `status` lists it with
  `plain_http` and warns `node-plain-http`, naming the fix (re-join it with
  a join token from v0.20.0 or later); the operators' overview has an
  `insecure` item and the operators get `node.insecure` once.
- `join-token --replace <node>` is refused (409) while the organisation's
  grant of that node awaits its owner's approval of the node's key; approve
  it first (`sheerglass nodes approve-key`).
- `ingress.node` and `telemetry.node` are refused (409) for a node whose grant
  to the default organisation awaits an owner's approval of its key. A save
  of either that restarts other organisations' containers says how many in
  its plan, and each of those organisations finds `node.platform_recompose`
  in its audit log: a restart of its containers, nothing it changed.
- A node whose key awaits an approval gets 409 with the reason on every
  poll, never 500.
- A failed upgrade's outcome (`upgrade.failed`, with `rolled_back` or
  `rollback_failed`) reaches the audit log also when no server answered at the
  time: the next upgrade or rollback of the server records it first, marked
  `recorded_late` with `happened_at` (to a server before v0.20.0, as a note at
  the start of its error). "The rollback failed
  too" means a release's files could not be put back; when they were and only
  the previous server didn't start (a full disk, say), the upgrade says it
  rolled back and that the server has not started yet. A run that was killed
  before it recorded how it ended is recorded by the next one as
  `upgrade.failed`, its error beginning `interrupted:`. A late record's error
  is shown also where the server's older entries hide theirs.
- A deploy is no longer `done` while a node has not applied it: it stays
  `deploying` with an error that begins `Not applied yet.` and says why.
  `deploy` waits as before; when it gives up waiting it prints that reason.
  Fix what the reason names, and the deploy goes on.
  `status` and `platform status` show such a node (`AttentionNode`: its
  assignment is not all applied). A deploy whose container disappeared from
  the node ends `failed` ("The container is no longer on the node").
- A node removes the containers of an app moved off it, or removed, also when
  its apply did not get through; the containers of an app still on the node
  stay until an apply does. A node whose assignment would leave it no
  container at all still keeps them, as before. `ps` lists no container
  without a service.
- A container's `sheerglass.*` labels come from SheerGlass alone: an image's
  own are not taken, a container made by hand from an image labelled
  `sheerglass.managed=true` is not SheerGlass's, and a deploy whose image carries any says so in its
  warnings.
- A node removes the volumes without a name that Docker made for an image's
  `VOLUME`s together with their container, whenever it replaces or removes
  one, a run's included. Named volumes and the app's volumes (directories of
  the data root) are untouched. What an app wrote at such a path never
  reached its next container and is now gone with the old one: when a spec
  leaves a path of an image's `VOLUME` unmounted and its data matters, tell
  your person to copy it out before the next deploy and mount a volume of the
  spec there ("Volumes without a name" in install.md). Volumes left from
  before stay: when your person asks about a node's disk, point them to the
  same section; they check each before removing it.
- A deploy's or a node event's reason may read "The node's report was too
  large to read whole, so this reason was not read": the node sent more text
  in one report than SheerGlass reads (256 KiB). Tell your person: the node
  sent far more than an agent writes, so they look at what runs on it. A
  report keeps at most 100 events, as many as an agent keeps.
- A service's or resource's name may not begin with `sg-`: those names are
  SheerGlass's own. A deploy of a spec with one is refused (400); rename the
  service or resource in `sheerglass.yaml` (a resource's data does not
  follow a new name: ask your person first).
- A pinned network range (`ipv4_subnet`, `ipv6_subnet`) is a private range
  (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16; IPv6 fc00::/7 but not
  Tailscale's fd7a:115c:a1e0::/48) no wider than a /16 (IPv6: a /48), on
  every node not over `ingress.edge_subnet`; anything else is refused (400).
  The node refuses one that overlaps its addresses, routes or gateways, other
  networks, the control plane's address, or what it reaches through a
  gateway: its DNS resolvers, its backup targets' hosts and its registries'
  (one of your organisation's it can't resolve, or an `rclone:` target,
  refuses your pins there), and on a node of the box the control plane's
  backup target. The node sends no pull, registry login or backup to an
  address inside the range of any app network on it, pinned or not: such an
  app is held back with that reason ("The node did not contact the registry ...").
  The deploy then fails with that reason and `deploy` exits non-zero; pin
  another range, or none. Taking a pin away (or changing it) makes the network again, which
  restarts the app's containers on it once, and the deploy's warnings (and
  the approval a held deploy waits for) say so: say so to your person first. A network from before v0.20.0 is never
  made again by itself.
- A node holds back an app it can't apply, and applies the others: a pin it
  refuses, an image it can't have, a container it can't create or start, a
  dependency not ready within 2 minutes or a rolled container that never
  gets healthy fails that app's deploy alone, and the app is left as it is
  (one that failed mid-way keeps the services updated before it; see "One
  app a node can't apply" in install.md), its containers `Not applied yet.`
  with the reason (a stop-first update's
  old container is started again; that update is tried again only by a new
  deploy). Each app is applied in its own turn: another app's wait never
  holds yours.
  The node pulls images beside its apply: a deploy whose image is being
  pulled stays `deploying` with `Not applied yet. The node is pulling ...`
  (`deploy` prints it and keeps waiting), and is applied, or fails, once the
  pull ends. A pull that makes no progress for 5 minutes, or takes an hour,
  is given up ("The node gave up pulling the image ..."), as is a
  registry's check that doesn't answer in 5 minutes; the node then pulls
  none of that app's images for 15 minutes, doubling up to 4 hours, even
  after a restart and for a deploy with another image, and tries again by
  itself ("... does not pull ... yet"). A held app is applied again by the
  node on its own: when an image's wait ends, and after 1 minute, doubling
  at each retry that holds it for the same reasons, up to every 6 hours;
  its reason is audited once per change. An app waiting for its image raises no alert
  for 2 hours from the deploy's start. Caddy keeps the held app's routes. New alerts:
  `node.pull_given_up` to the operators, and
  `node.apply_stuck`, a node that spent 90 minutes applying with no break of
  15 minutes. See "One app the node can't apply" in agents.md.
- `sheerglass cp` shows control characters in the names it prints escaped.
- Only an operator imports from a container or a host path
  (`resource import ... --from-container`, `--from-path`), in the default
  organisation too; an agent never can. Ask your person to run it, or
  restore from the app's backups.
- Each deployment records the image digest its node pulled for each service
  (`digests` in a deployment, the IMAGES table of `app`, the DIGEST column
  and `digest` in `ps`). When a tag comes back as another image than at the
  app's last deployment, the deploy goes on, says so in its warnings and in
  the audit log (`deploy.image_changed`). Name an image by digest
  (`image@sha256:...`) to deploy only the one you checked.
- A JSON body that gives a key twice in one object, in any case, names a field
  in another case (`Repo` for `repo`), or has data after its value is refused
  with 400 for people too, as for agents before; so is such a setting's value
  (`backup.targets`). Send each key once, as the API reference writes it. A
  JSON body or value that nests arrays and objects more than 64 deep is
  refused too. A setting stored before in such a form is still read, as it was
  then, and named on the operator's overview and in the audit log
  (`settings.save_again`): save it again. So is a stored `backup.schedule`
  that never fires or fires less than once a year, which a save now refuses:
  the server starts, and that backup runs as the schedule says; and a backup
  target's repo URL with a port and an `@` in its path, which a save reads as
  a password holding a `/`: write the `@` as `%40` when you save it again.
- A node checks each network it keeps that pins an address range again at
  every apply. One whose range overlaps what the node uses now is kept as it
  is (nothing stops), and operators get `node.network_conflict` naming the
  app and the range. Its app's next deploy that pins the same range is refused
  (409) until the pin changes: pin another range, or none.
- A spec that gives a key twice in one mapping is refused at its first
  repeat ("given twice"), and so is one whose key is a list, a mapping or an
  alias rather than a plain name, or that holds more keys than a spec of its
  size may (a mapping of n keys counts its n(n-1)/2 pairs, and each alias
  counts what it repeats again; 8000 env variables in one service are fine). A spec's error
  names at most 25 problems, then how many more. An error text in an answer or an audit entry is cut at 4 KiB.
- A schedule that never fires or fires less than once a year (`0 0 30 2 *`,
  `0 0 29 2 *`), or a `TZ=`/`CRON_TZ=` with no schedule after it, is refused
  with that reason, for jobs, a resource's backups and `backup.schedule`.
- An agent's run that sets `env` is held every time, also for a command it ran
  before; the approval names each variable with its value, and the audit log
  each variable with a keyed fingerprint of its value, never the value. A deploy is held
  also for a changed `expose.port`, `expose.log_paths` turned on, or a job's
  changed schedule, timezone, timeout, concurrency or starting deadline.
- In the web UI, a live log, an app's or the overview's updates and a run's
  output end once the member's access to what they show ends, also when the
  session was switched to another organisation since.
- `runs show` prints a run's command, error and other text from the server
  escaped, as the tables do.

## v0.19.1

- The first published release of v0.19: v0.19.0 was tagged but never released. A server reports
  v0.19.1; everything listed under v0.19.0 below came with it.
- A `sheerglass.yaml` that SheerGlass replaces keeps its group as well as its mode.

## v0.19.0

- `sheerglass docs <topic>` prints the document of the server in use, no
  longer the one built into your program. If the server can't be used, you get
  the built-in one, and its first line says so. `--offline` asks for that one.
- New: `sheerglass docs changes [--since vX.Y.Z]`. Run it at the start of a
  session: it names the server's release, your program's and a fingerprint of
  the documents, and what is different since the release you know.
- `llms.txt`, the guide and the API contract begin with the release they are
  for. On the public address you see it only when you are signed in, with your
  token or in the browser; others get the fingerprint.
- New: `sheerglass self-update` updates the program on this computer. It is
  your person's: ask first. When it is older than the server, an agent is told
  so on stderr, once a day at most.
- A signed-in caller gets the server's version with each success, in the
  header `Sheerglass-Server-Version`, on both addresses.
- New: `sheerglass upgrade --check` makes the box look for releases now. It is
  an operator's; an agent is refused it.
- `sheerglass status` and `sheerglass upgrade` warn when the server has a
  known security problem, and name the version that fixes it. Tell your person
  at once when `status` has a `security-problem` warning. "Not known" is a
  warning, never "safe".
- A server behind a strict firewall must reach `github.com` and
  `release-assets.githubusercontent.com` too.
- A server set up with v0.19.0 or later installs patch releases by itself
  (`updates.auto_patch`). An older one keeps its setting.
- New: `sheerglass secret delete`, `sheerglass backup secret delete` and
  `sheerglass platform secret delete` delete a secret. Each shows first what still uses
  it; one in use needs `--force`, or its name typed on a terminal.
- New: `sheerglass apps remove <app>` removes an app that was never deployed,
  with what goes with it. An agent's is held for approval.
- In an organisation other than the default, `sheerglass upgrade`, Settings
  and the Updates page say that updates are managed in the default
  organisation, and name it to a member of it (`elsewhere` and `managed_in` in
  `GET /v1/update`). On the public address, Settings says that updates are on
  the private one.
- `sheerglass org use <slug>` no longer asks for account, password and code:
  it moves your sign-in to the other organisation (`POST /v1/account/org`),
  which ends when the old one would have. Only your own sign-in's token can;
  with another, or an older server, it signs in again and says why. A token
  made with `tokens create` may no longer be named `signin ...`.
- `sheerglass apps rename` changes `name:` in the project's `sheerglass.yaml`
  when told yes on a terminal, or with `--update-spec`; `--yes` alone only
  says what to change. `apps move` never changes the file. A rename or move
  onto a name that another app had warns that its project may still deploy
  there.
- A move's plan warns when the target organisation has no `domain`,
  `registry` or registry pull token; a deploy refused for an unset setting
  names the organisation it is missing in.
- An agent's request that could never go through (a spec or image that is
  refused, an unknown app) is refused at once instead of held, with the
  reason. A refused deploy of an agent's is in the audit log as
  `deploy.failed`. A domain served by an app you can't reach is refused
  without that app's name.
- Viewers no longer read app logs, because logs can carry secrets: `logs`,
  log follows and a run's output answer 403 (`logs.read`) to a viewer, on
  the organisation or on an app, and `sheerglass logs` says "your role can't
  read logs". A viewer's token from before is kept, and refused for logs at
  use. Give a person who needs them the deployer role.
- New for operators: `sheerglass platform status` and
  `sheerglass platform nodes show <node>`, what the box's Platform page shows.
- An agent's env change is checked again when it is written: `env set` and
  `env reset` may answer 409 with the code `retry`; send it again. Approvals
  name the variables a deploy carries into a service with secrets.
- New: `sheerglass env confirm <app> <service>.<NAME>... [--yes]`, a
  person's: `env` and the Env page mark a variable an agent set without
  approval until a person sets or confirms it. An override an agent set
  before this release starts marked too, so an agent's deploy of an app with
  secrets may be held until a person confirms it.

## v0.18.1

- An app's former name does nothing any more: a command, deploy, secret or
  override under it is refused, and the answer names the app's present
  name: still a 404 with the code `not_found`, and `renamed_to` holds the
  present name (empty when it can't be told, as after a move to another
  organisation). Use that name, and correct `name:` in the project's
  `sheerglass.yaml`.
- A new app on a name that another app once had needs
  `sheerglass deploy --new-app` (`"new_app": true` in the API), and an agent's
  waits for approval. A script that renames an app and deploys a new one under
  the old name has to add it.
- `sheerglass audit --app` with a former name is an error, no longer an empty
  list.
- SheerGlass needs Docker 25 or newer on every node. Nothing is refused on an
  older one, so look (`docker version`) and tell your person.
- Upgrade every node's agent too. With an older agent on Docker 25 to 28, a
  deploy of a service with a health check waits until it times out.
- A `HEALTHCHECK` in an image counts as a health check.

## v0.18.0

- Upgrade every node's agent too: an older one reports no disk use and no
  restarts, and removes no images.
- More of what an agent does waits for approval: saving any setting but
  `ui.checklist.dismissed` and `cleanup.time`, and a deploy that changes where
  a service runs, changes a pinned address range, removes a service, a volume
  or a database, turns backups off or changes their schedule or off-box
  target, or changes a database's version or a volume's `owner`.
- Changing the host of `registry`, or `registry.username`, needs
  `registry.pull_token` again in the same save, from everybody.
- Errors of containers, runs and cleanups are SheerGlass's own sentences.
  Docker's text is no longer in any answer, log or audit entry: an operator
  reads it on the node with `journalctl -u sheerglass-agent`.
- Nodes remove old images by themselves once their Docker disk is more than
  80% full. An older image may have to be pulled again.
- CPU figures are higher than before, because they were too low.
- New, notifications: `sheerglass notifications` and
  `sheerglass notifications read`; `sheerglass notify channels` with
  `sheerglass notify channels add`, `sheerglass notify channels set`,
  `sheerglass notify channels remove`, `sheerglass notify channels test` and
  `sheerglass notify channels rotate-secret`; `sheerglass notify rules` with
  `sheerglass notify rules set` and `sheerglass notify rules remove`;
  `sheerglass notify mutes`, `sheerglass notify mute` and
  `sheerglass notify unmute`. An agent's changes to channels and rules wait
  for approval, and an agent never adds a webhook.
- New, for a person's own sign-in only: `sheerglass account email`,
  `sheerglass account email set` and `sheerglass account email verify`.
- New, for operators: `sheerglass platform cleanup`,
  `sheerglass platform cleanup run`, and `sheerglass platform notify channels`
  with `sheerglass platform notify channels add`,
  `sheerglass platform notify channels set`,
  `sheerglass platform notify channels remove`,
  `sheerglass platform notify channels test` and
  `sheerglass platform notify channels rotate-secret`.

## v0.17.4

- An agent's request that names a key twice in one JSON object, also in
  another case, is refused (400).

## v0.17.3

- `sheerglass settings` works on the public address too, for the
  organisation's own settings. A server setting is an unknown key there.
- `sheerglass apps move` from the wrong organisation says so: switch with
  `sheerglass org use` first.

## v0.17.2

- Nothing to do differently.

## v0.17.1

- Nothing to do differently. The web UI can now do what the CLI does.

## v0.17.0

- New: `sheerglass apps rename` (an agent's waits for approval) and
  `sheerglass apps move` (a person's, never an agent's). Nothing restarts, and
  containers and data keep their names: don't work out a container's or a
  volume's name from the app's present name.
- After a rename or a move, change `name:` in the project's `sheerglass.yaml`
  before the next deploy. Until v0.18.0 a deploy under the old name makes a
  second, empty app; from v0.18.1 on it is refused.
- An app moves at most once, and not back. Backups from before the move stay in
  the first organisation.
- A domain must be a plain host name: a wildcard (`*.example.com`) or a
  `{placeholder}` is refused.
- With telemetry on, lines that an app sends over OTLP are no longer in
  `sheerglass logs`.
- A command fails with an exit code that says why: 2 for a wrong command line
  (it was 1), 3 not found, 4 not allowed, 5 a conflict, 6 waiting for
  approval. With `--json`, the error is one JSON object on stderr.
- API errors carry a stable `code`. Use it, never the text.
- `sheerglass.yaml` may say `version: 1`. A server before v0.17.0 refuses the
  key.
- `--json` also works with `secret list`, `metrics`, `audit`, `runs` and
  `runs show`.
- An agent's new value for a secret that an app uses waits for approval. A run
  of a service that has secrets needs `secrets.read`. The repository of a
  backup target needs an operator. Only the box's owner imports from a node's
  containers or paths.
- Nothing sent to the public address acts as an operator, whatever the token.

## v0.16.0

- Nodes belong to the box and can be shared. New: `sheerglass ps` lists your
  organisation's containers; for operators, `sheerglass platform nodes`,
  `sheerglass platform nodes grant` and `sheerglass platform nodes revoke`.
- New containers are called `sg-<prefix>-<app>-<service>`, and older ones that
  hold no data are renamed. Read names from `sheerglass ps`.
- A database's `host` and `url` name the resource (`db`), not its container.
- Cloudflare is the default organisation's alone. Another organisation serves
  only the hosts an operator gives it: `sheerglass platform hosts`,
  `sheerglass platform hosts assign`, `sheerglass platform hosts unassign`.
- Events of nodes are in `sheerglass platform audit`, no longer in the
  organisation's audit log.

## v0.15.3

- New: `sheerglass backup restore` puts a backup back into a volume or a
  database. With `--replace` it overwrites what is there: ask first. For a
  lost box, `sheerglassd restore` rebuilds the server's state.
- An app stays on the node it runs on while its placement admits that node.

## v0.15.2

- Nothing to do differently.

## v0.15.1

- Nothing to do differently.

## v0.15.0

- A role can be held on one app instead of the whole organisation:
  `sheerglass members set --app`, and new, `sheerglass members unset` and
  `sheerglass roles`. Tokens, invites and `sheerglass login --agent` take
  `--app` too.
- "Not found" for an app may mean that your token doesn't reach it.
- `sheerglass members` prints one line for each role, so a member can have
  several.
- An agent's `sheerglass orgs create` waits for approval.
- A token without the `write` or `admin` scope no longer sees or revokes other
  people's tokens and grants.
