# Follow-ups

Known gaps left open on purpose, so they are not lost. Each line says what is
wrong and, where it is known, the fix. Items are grouped by area and listed
roughly in order of importance within each group. Delete a line when it is
fixed.

Source: the UI milestone (December 2026), from its per-task reviews and its
final whole-branch review. Items that were fixed before the merge are not
listed.

## Upgrades and compatibility

- **Release images are not signed.** Only the binaries are. Fix: sign
  container images (cosign or similar) when SheerGlass ships any.
- **There is one root key, held in one place.** Fix: a second root key kept
  in another place (see docs/releasing.md, "Keys"), so losing one does not
  strand every box on a pinned key.
- **The seal and the release signatures are not post-quantum.** TLS is
  (X25519MLKEM768, pinned by `TestTLSNegotiatesPostQuantumKeyExchange`), and
  the vault (AES-256) and tokens (random, SHA-256) need no change. The seal
  (X25519) could be opened by a future quantum computer from a recorded
  copy; release signatures (Ed25519) could then be forged. Fix: a hybrid
  X25519 + ML-KEM-768 seal (a new sealed-file version, old ones still
  read), and hybrid Ed25519 + ML-DSA release signatures once Go's standard
  library carries ML-DSA (a new root key, rolled out like a key rotation).
- **The CLI does not update itself.** Download a new one from the release
  (`gh release download` while the repository is private) and replace it.
  Fix: `sheerglass self-update`, verified like the box side.
- **Agents following the server are untested on a real node.** The tests
  fake systemd, the clock and the release source. Unverified on a box:
  `systemd-run` from inside `sheerglass-agent.service`'s sandbox
  (`ProtectSystem=strict`, `NoNewPrivileges`), and the whole swap on a node
  whose `/usr/local/bin/sheerglass-agent` is a plain file. Fix: one
  supervised run on a second node before relying on it.
- **Each node's agent version is only in the server's memory.** It is
  refilled by the next polls after a restart; until then the operator's pages,
  `platform nodes show` and the security answer say that it is unknown, and
  `status` and the organisation's Nodes page don't show it. Fix: store it
  with the node, and show it on the Nodes page.
- **A node's failure record can be lost in a race.** The agent rewrites
  `upgrade-result.json` (marking an outcome reported) while a root
  `self-upgrade --to` may be writing a new failure; the later write wins, so
  one failure count (and its back-off) can be lost. Rare (needs a report in
  the same instant) and harmless beyond one extra fetch. Fix if needed: keep
  the back-off in a file only the root side writes. In rare cases the same
  race can drop a `rolled_back` record, losing the marker that stops the
  node from ever retrying that version.
- **The server's timed-out list is in memory.** A restart forgets it, so a
  stuck node can be asked again at once; the agent's own back-off still
  stops it fetching.

- **A new agent against an M1 server is refused.** `registry_hosts` is sent as
  `null`, and the old server's strict decoding answers 400. The documented
  rule is to upgrade the server first. Fix if needed: `*[]string` with
  `omitempty`.
- **A failure to enable the update units is not audited.** The upgrade
  succeeds and the warning reaches `upgrade.log` and `manifest.json`
  (`warnings`), but `upgrade.completed` in the audit log does not carry it.
  Fix: a `warnings` field in the upgrade record (API and audit).
- **A refusal while an upgrade runs is only in the journal.** It keeps the
  running upgrade's `status.json`, so the UI does not see the refusal. Fix:
  a separate field (or file) for the last refused request.
- **A non-empty directory at the request path turns self-upgrade off.**
  `upgrade --request` cannot remove it, exits non-zero, and after 10 starts
  in 10 minutes the path unit fails; nothing upgrades until the directory is
  removed and `sudo systemctl reset-failed sheerglass-update.path
  sheerglass-update.service && sudo systemctl start sheerglass-update.path`.
  sheerglassd reports such a request as stuck after 2 minutes but does not
  replace it (only a plain file is replaced). Only something writing as the
  sheerglass user can cause it. Fix: rename the directory aside instead of
  failing.
- **A backup made while the clock was ahead counts as the newest.** Backup
  directories are named by time, and `sheerglassd rollback` without `--backup`
  and the pruning go by the name. So the rollback plans that older upgrade; it
  shows its plan first, and refuses one the box no longer runs. `--backup`
  with the right directory is the way around. Fix: order them by a number in
  the manifest, or pass over names in the future.
- **The Updates page does not name a full disk** when the root side took a
  request and could not write `status.json`: it goes on showing the attempt
  before. `sheerglass upgrade` names it as a likely cause after 3 minutes, but
  does not know it. Fix: the server remembers the request it wrote and says
  when no status follows it, with the free space of that disk.
- **A full disk of the database is named only for an upgrade request.** Every
  other write answers "internal error", with the cause in the server's log.
  Fix: one answer for `store.IsFull` wherever an internal error is answered,
  without telling one organisation about the box.
- **A stuck update request is told only by its age.** sheerglassd cannot
  see systemd's state, so a request file older than 2 minutes counts as
  stuck (the path unit failed, most likely at its start limit), and the
  owner revives the units by hand. Fix: the root side could record the path
  unit's state in `status.json`, or reset the start limit itself on a
  later successful run.
- **Replacing a stuck request answers 409 although the file was written,**
  and the new file's age restarts, so for 2 minutes a retry hears "already
  waiting" without the reset hint. Fix: answer 202 with a `stuck` warning,
  keep the old file's time, and have `sheerglass upgrade` show the stuck
  hint before it asks. A stuck file that is not a plain file shows no hint
  in the UI or CLI (the API alone says stuck).
- **An automatic update retries a pre-change failure daily even when it is
  permanent** (schema mismatch, no build for this architecture, a failing
  preflight): one download and one `failed` status a day. Fix: record the
  refusal's kind and skip permanent ones until the release changes.
- **The "agent was rolled back" status message names the server's previous
  version** as the agent's; after an earlier `--agent-only` upgrade they can
  differ. Fix: take it from the backup manifest's agent part.
- **`sheerglassd rollback` refusing an older server backup** (a newer
  agent-only upgrade changed the same agent) says "roll back the newest
  upgrade first" without naming `--agent-only`.
- **The register refusal names only the box-side command.** Also name
  `sheerglass join-token --replace <node>` and the Nodes page.
- **A start-first roll drains the old container with its aliases.** Once
  the new container holds the service's name, the old one is renamed and
  stopped but keeps its network aliases until it exits (up to
  `stop_grace`). App-to-app calls through an alias (`web`, `api`) can still
  reach it, and a server that closes its listener on the stop signal
  refuses them; clients that do not try the next address fail. Calls by
  container name are not affected. Fix: drain, then disconnect the old
  container once it has no request in flight; or have apps call each
  other by container name. Apps that resolve a name once and cache the
  address (nginx with a static `upstream`, some connection pools) keep
  calling the old container's address until they resolve again, and fail
  once it exits; reload them after a deploy, or set them to re-resolve
  (nginx: a `resolver` and a variable in `proxy_pass`).
- **On Docker API older than 1.44 a long health interval makes a roll
  slow.** Without `StartInterval` the first check runs only after
  `Interval`, so the new container's wait to get healthy is stretched to
  at least `Interval` + `Timeout` + 5 s (Docker's 30 s for each unset):
  a 5-minute interval holds the deploy that long. Above 10 minutes the
  service is replaced stop-first instead. Fix if it matters: clamp the
  interval of the new container.
- **Docker before 25 does not create a container on more than one
  network.** The agent names all of a container's networks when it creates
  it, which API 1.44 was the first to take. docs/install.md asks for Docker
  25 and the agent's log says that Docker is too old, but an app whose own
  containers run is still `done` while `sg-caddy` is missing, and neither
  `sheerglass status` nor `ps` says why. Fix:
  fail or warn at the deploy when the ingress node's Docker is too old (the
  node would have to report its API version).
- **Before Docker 29 one failed inspect can look like a recovery.** The list
  has no health there, so when the inspect of an unhealthy container fails
  while the list works, the report has none for it and the server may send
  `service.recovered` and alert again later. Fix: report such a health as
  unknown.
- **Docker before 29 hides the gateway of an `sg-edge` made before
  0.11.1.** It names a gateway it picked itself only once Docker has
  restarted, so until then the agent reports none, the public entry is not
  routed and `status` warns `edge-gateway-unknown`. Restarting Docker
  helps. Fix if it matters: read the gateway from a container on the
  network.
- **Docker 24 to 26 lists a stopped container as running for a moment.**
  The list follows the inspect by some milliseconds. A report made at the
  stop's event can still say running, and the 60 s check corrects it; an
  apply in that moment keeps the stopped container instead of starting it.
  Four tests of the Docker driver that stop a container and apply at once
  fail there. Fix: take the state from the inspect too. The same moment
  before Docker 29 can report a container that has just stopped as running
  and unhealthy; no alert and no finished deployment comes of it.
- **A roll can wait about twice the health wait.** The new container has
  the health wait (2 min) to get healthy, then up to the health wait again
  to pass its check after it rejoins its networks; a deploy with several
  rolled services waits for each in turn. Fix if it matters: one deadline
  for both waits.
- **A /29 edge keeps one connector slot.** Below a /28 the lower half of
  `sg-edge` holds no fifth host address, so `sg-cloudflared` has no second
  slot and is replaced stop-first: a cloudflared image or token change
  drops the tunnel for its startup time. Fix: a /28 or larger edge (the
  default is a /24), or a slot taken from the dynamic range.
- **Caddy is replaced stop-first.** `sg-caddy` publishes the host port
  `127.0.0.1:18080` (`ingress.local_port`), which two containers cannot
  hold at once, and in tunnel mode it is also pinned at the one address the
  public listener trusts, with no alternate. So a Caddy image change stops
  it before its replacement starts, and routes drop for its restart (a
  route change does not: the config is reloaded). Fix: a second Caddy slot,
  which the public listener and cloudflared's origin would both have to
  accept, and the local port moved off the container (or served by
  another).
- **The connector briefly loses trust when a node stops rolling.** When
  the ingress node's agent goes back to one without rolling, Caddy's
  config (rewritten before containers change) trusts only the first slot,
  while a connector rolled onto the second still serves until it is
  recreated at the first: for that moment the visitor's address is the
  connector's. Fix: drop the second slot from Caddy only after the
  connector has moved.
- **An urgent build change cannot be applied before the next deploy.** A
  release that changes how containers are built (a new build version)
  applies only at each app's next deploy, which suits a cosmetic change
  but not a security fix. No release has needed it. Until one does, the
  entry in the security notice says to redeploy, and the warning about older
  builds in `sheerglass status` names the apps. Fix: say in the signed list
  that the change is urgent (not in `release.json`, where an older server
  refuses a key it doesn't know), and once the upgrade is confirmed healthy
  redeploy one app at a time, audited. An app that can't be replaced without a
  gap waits for a person's OK. What makes it more than a small change:
  - a redeploy today also applies later changes to secrets, env and images,
    so an unattended one could change an app. It needs a build that starts
    from what is deployed;
  - it needs a queue that survives a restart, waits for each node's agent
    and stops after the first failure;
  - it needs a place to give that OK.
- **Somebody who controls the GitHub account can hold back a new list of
  security fixes.** They can't forge one, and a server refuses an older one
  than it has. But a list has no end date, because each signing needs the
  owner's approval, so a server that is shown no newer one goes on saying "no
  known problem". Fix: a short-lived statement of the newest serial, signed
  again every week by a key that signs nothing else.
- **A build change reaches only the app being deployed, and never the
  platform's containers.** The server stamps a new build version only on
  the containers of the app being deployed (and on a container new to a
  node, or one whose config changed, which is recreated anyway); a
  recompose, or another app's deploy, keeps each unchanged container's
  stored one, so an upgrade that bumps it raises no node and rebuilds
  nothing. Caddy, the connector and the collector are never rebuilt for a
  build change; they change only when their config does. Fix if a build
  change must reach them: a platform build version of their own, applied
  the way the connector is replaced.
- **A node that stops rolling recreates its containers once.** When a
  node's agent is replaced by one without rolling (a rollback to a release
  before v0.14.0), the server sends it the full config hash again, which
  no container built with the deploy hash carries: every container built
  or recreated since the node started rolling (the connector included) is
  recreated once, stop-first, and returns to the full hash. Containers
  that still carry the full hash they had before are kept. Fix if needed:
  have such an agent also match a container on the deploy hash it
  carries.
- **The unpinned rejoin is untested.** When Docker refuses the new
  container's own address on a network without a configured subnet, it
  rejoins with whatever address Docker gives. The Docker tested (API 1.54)
  takes the address, so that path never ran. Fix: a test against a daemon
  that refuses it, or a fake client.
- **A finished roll removes the old files directory unchecked.** Once a
  roll is done and its old container removed, the old container's files
  directory is removed without the end-of-apply sweep's check that no
  other container mounts it. Only a stale `<name>-old-*` container can
  still mount it, and only after a crash, a stop-first recreate and a
  failed removal of that stale container; it is draining and the same
  apply removes it, so this is harmless. Fix if it matters: the sweep's
  check before that removal too.
- **The build stamp trusts the stored assignment, not the node.** The
  server keeps a container's build version when its hash equals the stored
  one, not the one the node runs. If a stored hash never reached the node
  and the config is then reverted, a container still running the reverted
  hash is stamped with the new build while the agent keeps it; a platform
  container, whose deployment label moves at every deploy, can then be
  rebuilt once by a later agent. This needs an assignment never applied
  plus a revert, and the prior-hash match rests on the same assumption.
  Fix if it matters: compare against what the node reports it runs.

## Settings

- **Bad stored settings stop sheerglassd from starting.** If stored settings
  ever stop validating (for example after a stricter validator in a future
  release), `serve` refuses to start and nothing offline can fix them. Fix:
  an offline `sheerglassd settings reset <key>`, or start with the bad key
  reset to its default plus a warning.
- **The legacy import isn't strictly once.** It writes no marker when the
  YAML has no legacy keys, so keys added to the YAML later are imported on
  the next start (into unset keys only). Fix: write the marker on the first
  start regardless.
- **The Settings form diffs against the current value, not the value it
  loaded.** With two admins this can write a stale value. Fix: send the
  loaded value per field.
- **Small settings gaps:**
  - A refused htmx save clears a typed secret.
  - A save without JavaScript drops the effects panel.
  - The Settings tabs' "Not applied" badge stays stale after an htmx save
    (fix: out-of-band swap of the tab bar).
- **Server-scope saves recompose only the default org's nodes.** The
  per-org lock map is never pruned. Both are fine while there is one org.
- **Validation and formatting nits:**
  - An uppercase domain is rejected instead of normalised.
  - The node-name rule is stricter than the agent's.
  - Fields format poorly: comma-joined lists, an inline Dockerfile in the
    CLI table, dotted map keys.

## Backups

- **The control plane's restic keeps its unlock mark in memory.** Its
  `Restic` has no state folder, so a server stopped while restic holds the
  off-box target's lock leaves that lock until someone runs `restic unlock`.
  Fix: give it the server's state folder.

- **Database dumps rely on restic's compression.** Dumps are taken with
  `pg_dump -Fc -Z0` so restic deduplicates between nights; a repository
  created by restic older than 0.14 (format 1) stores them uncompressed.
  Fix: check `restic cat config` for `version: 2` and warn, pointing at
  `restic migrate upgrade_repo_v2`.
- **A target password changed during a deploy can compose the old
  password.** The deploy's retry compares target settings, not resolved
  passwords. It heals at the next deploy.
- **Shutdown doesn't wait for the self-backup loop before closing the
  store.** This causes log noise only, with no corruption, and predates the
  milestone. Fix: wait on a `done` channel, bounded.
- **Restore is command-line only.** `sheerglass backup restore` and
  `sheerglassd restore` have no UI button; the UI design asks for a design
  of its own first (choosing a snapshot, the `--replace` warning).
- **A restore needs the snapshot's size free twice.** The snapshot is
  downloaded whole into a scratch directory under the node's data root
  before it is copied in, so a broken download never half-replaces the
  resource. Fix: a free-space check before the download, naming the
  shortfall.
- **A volume restore races a running app.** Like a volume import, it copies
  into the live volume while the app runs, and the comparison fails if the
  app writes meanwhile. Fix: stop the app's services that mount the volume
  for the copy, or restore into a new volume and swap it in.
- **There is no on-demand state backup.** The recovery key's restic key is
  added at the next scheduled state backup after an upgrade; until then
  only the target's own password opens the repository. Fix: a
  `sheerglass backup run` for the control plane's own state (operator only).
- **The state repository's URL and storage credentials live in the state.**
  On a lost box the owner must have written them down beside the recovery
  key (`sheerglassd restore --repo`). Fix: print them with the recovery key
  when `backup.self_target` is first set, and show them on the Backups page.
- **A spec cannot opt out of `backup.offbox_default`.** A resource whose
  spec names no `backup.offbox` is copied off the box whenever the default
  is set; only `backup.off` stops it, which also stops the local backup.
  Fix: a spec value such as `backup.offbox: none`.
- **Every node prunes a shared repository.** Each node (and the control
  plane) prunes each repository it backs up to once a week, so two nodes
  on one target prune it twice; the second prune has little to remove but
  still reads every snapshot's tree. Fix: the control plane names one node
  (or itself) as the pruner of each target in the assignment.
- **A failed prune is only logged.** The snapshots are stored, and the next
  week's prune tries again, but nothing shows on the Backups page while a
  repository's unused data grows. Fix: report prunes as results of the
  repository and show the last one per target.
- **The restic version is only logged.** An agent with a restic older than
  0.16 warns at start; the control plane does not know. Fix: report it with
  the node's facts and warn in `sheerglass status`.
- **A node does its backup work one job at a time.** A tick runs database
  dumps before volumes and queued imports and full checks after the
  scheduled work, but an import, full check or first off-box upload that
  is already running holds back every dump due while it runs, until it
  ends. Fix: two lanes (database jobs, volume jobs and imports), with the
  scheduler's state behind a lock and one lock per repository for prune.
- **A snapshot from before `rotate-keys --master` needs two secrets to
  restore.** Once the old recovery key's restic key is taken off the state
  repository, `sheerglassd restore` opens the repository with the target's own
  password (`--repo-password-file`) and the database with the old recovery key.
  Fix, if wanted: let restore take the new recovery key for the repository and
  the old one for the database.
- **Upgrade backups of before v0.20.0 that wait for `check-recovery-key` keep
  their copy of the old master key after `rotate-keys --master`.** Their copy
  is no longer the box's key, so `check-recovery-key` leaves them alone as
  "another master key". A rollback to one still works (its database is made to
  open with the box's key). Fix: let them be encrypted under the present key
  with their old key kept as `master.key.db.enc`.
- **After `rotate-keys --master`, `bind-key` stays refused while older
  upgrade backups hold a plain copy of the old key.** Their copy is no longer
  the box's key, so `check-recovery-key` leaves them alone (see above), and
  `bind-key` refuses while any `master.key` copy is on the disk. Today the
  operator moves those backups off the disk first. Fix: with the item above,
  encrypt them under the present key so their copies go.
- **A rotation of a bound key keeps the new key in plain `master.key.next`**
  until it reaches the credential (install.md says so). Fix: write `.next` as
  a credential too when the key is bound.
- **A cloud backup target's access keys are set on the box by hand.**
  SheerGlass gives restic the repository and its password only; the keys of an
  `s3:`, `b2:`, `azure:`, `gs:` or `swift:` repository come from a drop-in in
  each unit's environment (install.md, "Keys for a cloud repository"), and
  SheerGlass only says when they are missing. Fix, the owner wants it: the
  keys in the vault, the endpoint and region with the target, passed to restic
  in its environment on the server and the nodes, sealed for the nodes, and the
  "a stored secret doesn't follow a changed destination" rule for the keys.
- **A local folder as a backup target needs a drop-in by hand.** The units
  write only their own folders, so install.md gives the `ReadWritePaths=`
  drop-in. Fix, if it matters: `sheerglassd install-units --backup-folder DIR`
  writes it for both units.
- **Only `status` waits a bounded time for a server that took the
  connection.** Behind the socket, a server that can't start (a TPM that no
  longer opens the key) takes every connection and never answers: `status`
  says so after 30 seconds, other commands wait until Ctrl-C, and so do the
  agents' polls. Fix: a response-header timeout on the CLI's client for
  requests that don't stream, and the same message.
- **Encryption at rest protects the state against reading, not writing.**
  Whoever can write the state folder, or a state snapshot that is later
  restored, can take control of SheerGlass. That has been so since v0.8.0, and
  install.md says it.
- **Root opens the server's database with SQLite.** An upgrade and a
  rollback, which run as root, open `state.db` (its schema version, its key
  check, a snapshot, a watch, the WAL folded in), a file of the server's user,
  with SQLite's defensive settings. Hardening: make these opens in a child
  process that runs as the state folder's user and hands back only a small
  answer, so that root parses none of it. Until then, the WAL fold checks the
  WAL and shared memory SQLite opened through their descriptors, after SQLite
  opened them; files with a second name are kept out by
  `fs.protected_hardlinks`, the distributions' default.
- **The private listener's TLS key lies in the state folder unencrypted.**
  Whoever reads the folder (a copy of it, or a disk taken from a box whose key
  is bound to the TPM) holds the key that clients and nodes pin.
- **A password's hash can be tried against guesses with the database alone.**
  The column is argon2id, which makes each guess slow, but nothing in it needs
  the master key.
- **An encrypted value is bound to its app's name, not the app.** A rename
  frees a name, and a new app may take it. Needs somebody who can write the
  database, who has the larger problem above anyway. Fix: bind the app's id
  (or its data identity) in the value's place.
- **Audit entries that no node pins while a log isn't signed.** While a log isn't
  signed (up to an hour after a start that found no key), nodes don't move
  their heads, so the entries of that stretch and up to one round after are
  pinned by no node. A node warns when the log comes back under another log
  id. Fix, if it matters: let the server make its first key sooner when no
  upgrade can still be rolled back.
- **The vault process and file delivery are the next steps of encryption at
  rest.** Today the server opens every secret itself and holds the audit
  signing key; a separate vault process would take both over (with
  `audit.key`), and delivering secrets to containers as files instead of env
  would take them out of Docker's records on the nodes.

## Agent data path (performance pass, v0.16.0)

- **A volume's use is still a walk of its files.** The agent walks each
  volume in its own goroutine (a deploy no longer waits for it), but a
  walk of a large media volume on a spinning disk can take minutes and
  competes with the apps for the disk. Fix: an XFS or ext4 project quota
  per volume directory, read with one `quotactl` call (it would also
  enforce the cap), with the walk as the fallback.
- **A deploy waiting on a health check is settled by a poll's report.**
  The agent reports by itself only after it applies an assignment, so a
  container whose check passes later (a new postgres resource) is seen
  healthy only because the server asks for a report on every poll answer
  while a running deployment has an unsettled fragment on the node: the
  deploy ends up to one poll (30 s) after the check passes. An agent
  before v0.16.0 ignores the ask, and its deploy waits for its next report
  of any kind (a restart of the agent sends one). A container that never
  gets healthy keeps its deployment running, and the node reporting every
  poll, until the next deploy supersedes it. Fix: the agent re-observes a
  container that is "starting" and reports when its health changes, and a
  deployment fails after a deadline without a healthy report.

## API, service and telemetry

- **Most errors carry only their status's general code.** Specific codes
  exist where a caller acts on the difference today (docs/api.md). Add one
  when a caller would otherwise read the text. The agent still reads an
  older server's strict-decoding refusals (`unknown field "…"`) by their
  text; those servers send no code.
- **The server's own logs are plain lines.** A 500 now names its journal
  line (`error_id`), but logging is `log.Printf` throughout, with no
  levels or fields, and `sheerglassd` and the agents expose no metrics of
  their own (poll age, apply time, backup outcomes). Fix: `log/slog` with
  the error id as a field, and a metrics endpoint on the private listener.
- **The API reference marks nothing required or nullable.** The schemas in
  `docs/openapi.json` list each field's type and comment, but a request
  field the server needs, and an answer field that may be `null` (a nil
  slice, a nil pointer), are not marked. Field descriptions are the Go
  comments, written for developers.
- **Not every read command prints JSON.** `logs` and `runs logs` stay a
  text stream (a line of output is not a record), and `backup list`,
  `dns list`, `zones`, `members`, `roles`, `tokens`, `grants` and the
  remaining read commands keep their tables. Fix: `--json` on each, as
  `secret list` and `runs` have it, and `--json` on `logs` as one object
  a line.
- **A `run` that cannot start shares its exit codes with its command.**
  `run` exits with the command's own code, so a command that exits 3 reads
  like "not found". A script that needs to tell them apart reads stderr
  with `--json`: the error object is there only when the run never
  started.
- **Metrics can drop points.** When the range isn't a multiple of the step,
  `MetricsSeries` can drop points. Fix: round the range down to a multiple
  of the step.
- **Metrics series keys can collide.** A service and a resource with the
  same name share a key. ±Inf values are untested.
- **App logs without telemetry have gaps:**
  - Logs of containers a deploy removed are gone. An offline node's logs
    cannot be read.
  - A quiet node's unused share of the 10 MiB cap is not handed to the other
    nodes.
  - The store's stream is not held to the 10 MiB cap (it streams).
  - Ingress containers' (caddy, cloudflared) logs are not capped.
  - A service on the telemetry node started before telemetry was turned on,
    and not redeployed since, has its logs in neither the store nor a node
    read. Redeploy it.
  - A node holding a container of the app without the organisation label
    (`sheerglass.org`: deployed before v0.6.0 and never redeployed) refuses
    the app's past reads and follows, naming the container. Redeploy it.
  - A refusal that will not change (e.g. a container without the
    organisation label) is re-asked on backoff, so its notice repeats about
    once a minute.
  - When the `telemetry.node` setting no longer names a node (the node was
    renamed), a past read reads every node directly as well as the store,
    so the telemetry node's lines can show twice.
  - A node answers for the managed containers it lists, which includes
    stopped and exited ones, so a crashed container's logs are readable while
    the container exists. Once it is removed they are gone.
  - A log stream's resume after a blip can miss a lagging node's lines from
    those few seconds (lines arrive in arrival order; the resume skips lines
    not after the last id).
  - A node asked again resumes after the largest line time it sent, so a
    slower container's lines from that sub-second window can be missed
    (never shown twice).
  - A node joining a follow is read from the follow's start, which can be a
    burst when its containers have run a long time.
  - The server's follow caps are checked when a follow opens; nodes joining
    later or asked again are bounded only by the agent's own limit of 8.
  - A dropped connection with no reply ends the agent's follow only at its
    next keep-alive (up to 30 s), holding one of its 8 slots until then.
  - A running container whose log stream fails at once shows "# following"
    and "# stopped" every 10 s. (One listed but not running, such as an
    exited or crash-looping container between restarts, is followed once,
    then again only once it runs.)
  - A node that leaves and rejoins within a check interval while its old
    part is still draining can show a line twice, and "left" after
    "joined".
  - The past part's store window is bounded by the control plane's clock
    (T0); a skewed node or store clock shifts the meeting point.
- **Telemetry by the app's id (v0.17.0) leaves out:**
  - Lines and metrics an app sends itself over OTLP. They carry the
    `sheerglass.org` and `sheerglass.app` it was created with (its
    `OTEL_RESOURCE_ATTRIBUTES`) and no container name, so after a rename or
    a move they cannot be told from a new app's on the freed name. They are
    no longer shown. Fix: put the container's own name in its resource
    attributes (a hashed env change, so a roll), or admit them by labels
    only for an app whose name has never been another app's.
  - Runs' lines. A run container logs to Docker's json-file driver, not to
    the store, and the log driver does not send `sheerglass.run`, so the
    store read's run-id filter matches nothing today. Once run lines reach
    the store, note that a read selects runs only among the app's newest
    200: older runs live in the window are left out without a notice. Fix:
    a `# ` notice when the cap is hit, or select runs by time in the store.
  - A container name in an app's fragment that was never recorded for it
    (a legacy name another app, perhaps of another organisation, recorded
    first at migration 0021) is not selected, so that container's lines
    and samples are not shown in the store's read. Selecting it by name
    would show the other app's. Fix: admit it only together with the app's
    current `sheerglass.org` and `sheerglass.app` labels (such an app cannot
    be renamed or moved, so its labels are right).
  - Lines under a container's legacy name from before its v0.16.0 prefix
    rename are no longer shown once the rename finishes: the old name is
    then recorded nowhere. History only; nothing of another app shows.
  - An app deleted and made again under the same name in the same
    organisation gets the same container names, so it reads the old app's
    lines and samples (as it did by label before). The same holds for a
    moved app, whose names keep the source organisation's prefix and its
    data name: deleting it would free them for a new app in the source.
    The design of app deletion must keep the names recorded, or bound each
    name's history by when it was recorded.
  - The metrics read relies on docker_stats' default `container.name`
    resource attribute, with Docker's leading `/` trimmed (a leading `/` is
    matched too). It is not checked against a live collector.
- **The registry-hosts report is unbounded.** It has no size cap (agent or
  server), and the report body is read in full per node.
- **Join tokens can't be listed or revoked.** They now expire after 24h.
- **The outer-mux redirects lack the security headers.**
- **The data-root disk heuristic is weak.** It takes the last disk; revisit
  it with agent disk tagging.
- **Audit filter nits:**
  - `?app` also matches node-named targets.
  - `?source` and `WithSource` values aren't validated.
  - LIKE and prefix matching differ in case handling.

## Organisations

- **An organisation other than the default serves only assigned hosts
  (v0.16.0).** Until custom domains exist (an organisation's own domain,
  verified by a CNAME or TXT record pointing at the box), a deploy or
  `domain set` outside the default organisation is refused any host an
  operator did not assign to it, even in a zone of its own Cloudflare
  account and even with Cloudflare off. Fix: custom domains.
- **Subnet and host checks read stored fragments, not Docker.** The
  boundary checks compare a pinned subnet with the networks of other
  organisations' stored fragments on the node (and `sg-edge` on the
  ingress node only), and a host with the routes of other organisations'
  apps on the ingress node. A network Docker holds outside SheerGlass, an
  app's subnet on a node that later becomes the ingress node, or a route
  of an app off the ingress node after `ingress.node` moves, is not
  checked. Fix, if it matters: check `ingress.node` and
  `ingress.edge_subnet` saves against the stored fragments.
- **A zone listed before v0.16.0 outside the default organisation stays
  listed.** From v0.16.0 an organisation other than the default may save
  only an empty `cloudflare.zones`, and the default organisation is
  refused a zone another organisation still lists; a zone two
  organisations listed before stays in both until the other one clears
  its list. Fix: the pre-release box check lists them; the other
  organisation saves an empty list.
- **Only the default organisation turns Cloudflare on (v0.16.0).** Until
  organisations have tunnels of their own, `cloudflare.enabled: true` is
  refused outside the default organisation, and a stored "on" there (from
  before v0.16.0) is ignored and logged at start-up; what that
  organisation published before stays in its Cloudflare account, and
  nothing removes it. Its deploys outside assigned hosts are refused
  anyway (assigned hosts only); an assigned host is published with the
  box's Cloudflare, never the organisation's. Fix: per-organisation tunnels, with custom
  domains or the first organisation that brings its own Cloudflare
  account. The pre-release box check confirms only the default
  organisation has Cloudflare on.
- **The subnet refusal tells a deployer a node is shared.** `network <n>
  pins <subnet>, which overlaps a network of another organisation on node
  <node>` says that some other organisation has a network in that range
  there (never which, nor its name). Accepted: Docker's own "pool
  overlaps" failure would say as much. Fix, if it matters: one text for
  every overlap, the deployer's own networks included.
- **Another organisation's broken stored state fails a deploy.** A
  fragment or spec of another organisation on a shared node that does not
  parse makes a deploy that pins a subnet, or exposes a host, fail as an
  internal error (nothing named). Fix, if it matters: skip and log such a
  row, failing closed only for the node or host it concerns.
- **An assigned host's old record stays until it is unassigned.** When an
  organisation moves an app off an assigned host (or to another name under
  an assigned subtree), the old host's DNS record stays: the organisation
  does not change the box's records (`domain set --delete-old` warns that
  it is the box's), and the default organisation's `dns delete` of it is
  refused while the assignment (or a subtree above it) stands. It points
  at the box's tunnel, whose routes drop the host at the next deploy, so it
  answers 404. Fix: let an operator delete an unused record of an assigned
  host, or delete it when the organisation's last app leaves it.
- **The default organisation's Cloudflare switch is not guarded for
  assigned hosts.** A zones save dropping an assigned host's zone is
  refused, but `cloudflare.enabled: false`, a new API token or a moved
  ingress node in the default organisation are not: assigned hosts then
  stop being published (their records and routes stay), as the default
  organisation's own do. Fix, if it matters: warn in that save when hosts
  are assigned.
- **Nobody outside the box keeps a head unless a CLI or a node does.** A box
  with one node and nobody running the CLI keeps its heads on itself only.
  Fix, if it matters: the newest head of each log in a digest email to the
  operators, so a copy lies in a mailbox.
- **Most of the CLI's output still shows a server's text as it is.** Every table
  escapes what a terminal acts on, and `status`, `apps`, `ps`, `audit` and
  `platform nodes` also keep a server's line breaks and tabs in their cells
  (`TestServerTextIsEscaped`). The lines that commands print outside tables still
  print a server's text raw, control codes included, and the other tables keep
  its line breaks: the tables of `app`, `dns`, `docs`, `env`, `grants`, `notifications`,
  `notify`, `orgs`, `platform` (accounts, orgs, audit), `platform cleanup`,
  `platform hosts`, `secret`, `metrics`, `tokens` and `zones`, and the lines that
  commands print outside tables (`app`, `deploy`, `backup`, `logs` and others).
  Fix: move their rows to `table.row`, and their free lines to `termLine`.
- **What "the same log" is for the CLI.** The memory is kept by the server's
  address, the sign-in (the token file) and the organisation it was signed in
  to. A server that moves to another address starts afresh, and a token file
  written by hand trusts the organisation of the first answer. That trust goes
  on to its first real sign-in: its sign-in line has no name, so a later `login
  --org acme` that the server maps to another id is taken as a first look. Fix, if it
  matters: the log id of the first head is shown at sign-in, for the person to
  compare with one they keep.
- **A deleted organisation's audit log stays.** `orgs delete` removes the
  organisation's settings, secrets, members, invites, tokens and sessions,
  but its audit chain is append-only and is kept, under an org id no
  organisation has any more. Fix: decide on retention (export, then purge
  after a period) once there is an audit export.
- **An app-scoped reader sees the gaps in the audit chain.** `/v1/audit`
  answers a principal holding `audit.read` on some apps only, listing the
  entries about those apps. Each entry carries its `Seq` and `PrevHash`, so
  the gaps between them show how much of the organisation's activity
  happens outside the reader's apps, and when. No app is named. Fix, if it
  matters: renumber the entries in the answer for a reader below
  organisation scope, and leave out `PrevHash` (it cannot verify a partial
  chain anyway).
- **Password checks queue behind four slots.** At most four argon2id
  hashes (64 MiB each) run at once; a flood of attempts from many
  addresses makes honest sign-ins wait (until their request is cancelled)
  rather than exhausting memory. Fix: a cheap per-address pre-filter
  ahead of the queue.
- **The address limit sees the peer address only.** Behind a reverse
  proxy every request has the proxy's address, so all sign-ins share one
  limit of twenty; and an IPv6 client can rotate through its /64 (each
  /128 is its own key). Fix: trust a configured proxy's forwarded header,
  and key IPv6 addresses by /64.
- **Only the member-only methods check membership.** The service refuses
  an operator who is not a member of the org env, logs, run output, copy
  out, secrets, settings and the org's audit log (`requireMember`). Most
  reads take an actor since scoped access (v0.15.0), but a few
  organisation reads still take an org id and check nothing themselves
  (`Nodes`, `Zones`, `UpdateInfo`, `SelfBackupTarget`): their routes do.
  Today no principal reaches an org it is not a member of (a token's org
  is a membership, a platform token has none), but those reads should
  audit an operator's visit to another org in `_platform`. Fix: pass the
  actor to every read.
- **A run's command is shown to anyone who reads the org.** `RunInfo` and
  run listings carry env and secret names only, never their values, but
  the command line as typed (and a redacted error) is shown with read; a
  value typed into a command (`-- sh -c "TOKEN=..."`) is visible to
  viewers. Fix: say so at `sheerglass run`, or treat the command as
  member-only content.
- **Operator refusals are audited without a bound.** Each `operator.refuse`
  and each refused platform route is written to the log, reads included.
  Fix: coalesce per actor and window, as for sign-in refusals.
- **`platform orgs` reads every org's apps in full.** It builds each app's
  summary to show its state. Fix: a cheaper state query when there are
  many organisations.
- **A rollback to a database without the box token gets 401.** Once
  `/etc/sheerglass/box.token` exists, `sheerglassd upgrade` and `rollback`
  use it by default. A `rollback --backup` to a backup taken before
  `box-token` ran, or a rollback to a release older than accounts, restores
  a database that does not hold that token: the rollback's health check and
  audit record get 401, whether or not the legacy tokens were revoked.
  Recovery within releases with accounts: `sudo sheerglassd box-token`,
  run by the restored release. Recovery to a release before accounts:
  `--owner-token-file` with the owner token copy kept when it was deleted
  (`/root/owner.token.pre-accounts`, 0600); without that copy, and with
  the laptop's token replaced by `sheerglass login`, the restored box has
  no working token. Never run a newer `sheerglassd` against the restored
  database (`box-token` and `revoke-legacy-tokens` refuse a schema not
  their own; `serve` would migrate it). Fix: have rollback re-mint the
  box token into the restored database, or fall back to a working token.
- **The UI shows write buttons to a viewer on the older pages.** Members,
  Tokens and Account show a control only to a session whose role allows it;
  the app, backups, DNS, secrets, nodes, settings and updates pages still
  render their forms to everyone, and the server refuses (403, audited) what
  the role may not do. Fix: pass the session's perms into those pages and
  hide what they refuse.
- **An invite link carries the code in its path.** `/invite/<code>` can sit
  in a browser's history and a proxy's access log until the invite is used
  or expires (72 hours). The box's own server logs the route pattern
  (`/invite/{code}`), never the path, and nothing else logs it. Fix: take the
  code from the URL fragment with a small script, or post it from a page.
- **A lost authenticator URI cannot be shown again.** The URI and QR are in
  the one response that made the seed; a refused confirmation (or a closed
  tab) gives the account a pending seed nobody can read, and no way out
  until an operator resets it (`platform accounts reset-totp`), after which
  the password alone enrols a new one. Fix: let the account re-enrol from a
  pending state with its password.
- **The Account page needs an organisation.** An operator of no
  organisation can replace their authenticator with `account rotate-totp`
  (the API takes any sign-in token) but not on the Account page, which
  reads the organisation. A refused confirmation in the browser cannot show
  the pending seed again; the form to confirm it stays, the old
  authenticator still works and "Replace authenticator" makes a new one.
  The terminal QR code (half blocks, light modules as blocks, for dark
  terminals) is only checked by decoding its own drawing: on a light
  terminal background it shows inverted and some phones need the setup key. Fix: a scanner pass per release.
- **The QR code is checked against the standard's vectors, not a scanner.**
  `internal/qr` is tested against the Reed-Solomon, format and version
  vectors and decodes its own symbols; no phone camera or third-party decoder
  was run over it. Fix: scan one by hand per release, or add a decoder
  dependency to the tests.
- **Sign-in is a password and an authenticator code only.** No passkeys
  (WebAuthn), no GitHub sign-in, and no email: there is no password reset
  by mail, no invite sent by mail and no notification of a lock or a new
  sign-in. A lost password or authenticator is fixed by an operator
  (`platform accounts reset-totp`; there is no password reset yet).
  Fix: passkeys first, then GitHub as a second way in, then email.
- **Docker labels name the organisation, but nothing checks it yet.** App
  containers and networks carry `sheerglass.org` (set by `resolve`), so
  `docker ps --filter label=sheerglass.org=<org>` tells organisations apart.
  The agent's log reads and follows check the organisation, from the
  assignment it holds (never the running container's label, since A2b);
  nothing else on the agent does yet (exec, copy-outs and backups reach
  what the server names). Fix: check the held assignment on the agent
  everywhere a request names a container.
- **Name enumeration and timing.** Accepting an invite answers 409 for a
  taken account name, so a holder of a code can learn which names exist;
  `/v1/account/totp` differs by a few milliseconds between its refusals.
  Neither is exploitable without an invite or a password, and sign-in
  itself answers one way for every reason.
- **The UI log stream re-checks only the session**, not membership or
  role. It holds because removing a member or changing a role ends their
  sessions; a future path that changes access without ending sessions
  would need the API stream's re-check here too.
- **An invite code can be left in shell history.** `sheerglass
  accept-invite <code>` takes the code as an argument. The code is single
  use and expires in 72 hours. Fix: read it from stdin when it is absent.
- **A deleted organisation leaves history, and an organisation that ever
  had a node cannot be deleted.** Deployment, run and fragment rows stay
  under the dead org id, and nothing removes nodes. Fix: delete or archive
  them in `orgs delete`, and a way to detach a node.
- **Dismissing the checklist needs `settings.write` at organisation
  scope** because it is saved as a setting, so a deployer, or a member
  whose roles are on apps, cannot dismiss it. Fix: a narrower method.
- **`members unset` needs `--app`.** The CLI cannot drop only a member's
  organisation role and keep their app roles, though the API can
  (`DELETE /v1/org/members/{account}/access` without `app`). Fix: an
  `--org` flag on `members unset`.

## Scoped access (v0.15.0)

- **Audit entries from before v0.15.0 are matched to an app by name.**
  They carry no app id, so an app-scoped reader sees the older entries
  whose target is one of their apps' names (current or former). Entries
  written since carry the app's id. Until A2c an app deleted and made
  again under the same name is the same app: its `apps` row is never
  deleted and `EnsureApp` reuses the name's id, so its bindings, limits
  and audit entries carry over. Since v0.17.0 a rename or a move keeps
  the `apps` row (its id) and drops the source's bindings and limits of a
  moved app, and the name match applies only to an app never renamed or
  moved, made before the entry. Fix: app delete deletes the `apps` row and
  its bindings and limits (keeping its data identity held); then stop the
  name match at the deletion.
- **Actions written before v0.6.0 cannot be classified.** The name match
  leaves out the organisation's own actions (`audit.OrgActionFamilies`),
  checked against every release from v0.6.0 on. Builds before v0.6.0 are
  not in this repository's history, so an action only they wrote, of an
  organisation entry whose target equals an app's name, would be shown to
  that app's readers. Fix: none planned; no box is known to hold such
  entries.
- **An app whose legacy names lost a clash keeps them unrecorded.** At
  migration 0021 two apps whose legacy names are one name (app `a`'s
  `b-c` and app `a-b`'s `c`, or two organisations' `shop`) keep the first
  app's record; the other keeps running under its name, read from its
  stored fragments, and an app left with no record names every new object
  in the legacy form without recording it. On a node two organisations
  share such names would replace each other's containers and data, so
  `GrantNode` refuses a grant while one clashes (naming the granted
  organisation's app) and compose refuses a name two organisations' apps
  hold, or one the node's stored assignment does not already hold as often
  (a deploy answers 409, a recompose of that node fails closed; every other
  node is still composed). A clash of one organisation's apps the node
  already ran (one network two unpinned specs share) is composed as before,
  logged, and warned of in Status (`shared-name`). Fix: record such names
  when the prefix rename gives the app its own.
- **An agent older than A2b on a node two organisations share matches an
  on-demand request by app and resource alone.** The server names each
  backup, check, import and restore request's organisation (`org`), and an
  A2b agent runs only that organisation's job; an older agent ignores the
  field, so on a node where two organisations each run an app and resource
  of one name, its request may run against the other organisation's job.
  Its backup results name no organisation and are refused on such a node
  (dropped, logged). An operator cannot grant a node to a second
  organisation until its agent has polled with `rename=1` (an A2b agent),
  so the window left is an agent downgraded, or replaced by an older one,
  on a node already shared. Fix if it matters: hold such requests back
  for a shared node whose agent no longer says `rename=1`.
- **A node's pull login covers only the images its organisations use on
  it.** It is the login of the organisation whose fragments, or whose run
  queued for the node, name exactly the image; an image named nowhere
  there (a run started before this release with an image of its own, an
  agent pulling something else) gets none, and the agent falls back to its
  own `docker login`.
- **A shared node's registry login, disk and follow cap are the node's.**
  Nodes and Status say whether a node's Docker is logged in to the
  organisation's registry host from the node's own Docker config, which
  another organisation sharing the node may have logged in. A node's data
  volume size and each disk's `free_bytes` (in `/v1/nodes` and Status) are
  the node's disk, while its use counts only the reader's volumes, so size
  minus free minus one's own use is the box's own files plus every other
  organisation's data, as `df` on a shared machine. A node follows at most
  8 log streams over every organisation, so an organisation with none open
  can be refused because others follow there. None of these names another
  organisation or counts its containers. Fix if it matters: report a login
  per organisation.
- **A container a shared node reports that no organisation records is
  shown to nobody, the operator included.** The Overview's counts and an
  app's containers list only the reader's recorded containers (and, for
  the default organisation, the box's platform ones in the node's
  assignment); a leftover the agent did not remove, or a platform
  container the assignment no longer holds, is counted nowhere, though it
  may hold a port or memory. Fix: an operator-only view, on a
  `/v1/platform/` route, of each node's reported containers that no
  organisation records.
- **The prefix rename leaves a container with files, and an app whose
  names lost a clash, under their legacy names.** The pass (A2b Task 9)
  never renames a container that carries files (its files directory is
  named after the container, see below), nor any container of an app with
  no `objects` rows. No app container has files today. Fix: key the files
  directory by service (root code, `internal/agent`), then drop the
  exclusion; record a clashed app's names when it is next deployed.
- **A rename that never confirms keeps its Caddy fallback.** Its route
  dials the new name, then the old one, and its nodes are sent their
  assignment again every 30 minutes, for as long as the node does not
  report it (for example a target name held by a container SheerGlass
  does not manage). After 6 hours it is audited once (`app.names`,
  `stuck`) and later batches of the app wait for it. Fix if it happens:
  a Status warning, and an operator command to drop a pending rename.
- **The rename pass holds one lock for the whole box.** Node reports wait
  on it in `noteRenameReport` while a pass composes; the report is already
  stored, so a long pass only makes an agent's report time out and be
  sent again. Fix if passes grow long: a lock per app.
- **The rename's env check reads only what SheerGlass stores.** A name in
  an image's own config or in a volume is not seen; renaming such a
  container breaks its consumer. Before the upgrade, check that an app's
  containers reach each other by service alias.
- **A rename's retry is remembered in memory.** The pass sends a step
  again after 30 minutes without a confirmation, measured from when this
  server sent it; a restart sends it again at once (a raised generation,
  the same body: harmless).
- **The live prefix rename (A2b) has three gaps the agent alone cannot
  close.** The agent renames a container whose assignment entry carries
  `PriorName`; the server side (A2b Tasks 4 and 9) must close these:
  - An agent without the rename capability does not know `PriorName`: it
    would create the new name and remove the old container as stale. Since
    Task 4 a node whose agent has not polled with `rename=1` is composed
    with every pending rename undone (`keepOldNames`: the old name, its
    dependants and backup jobs naming it, its legacy hash), and a change of
    the capability recomposes the node. The rename pass (Task 9) sets a
    `NextName` only once every node holding the app says `rename=1`, so
    the routes do not wait on a rename that is never sent.
    An agent downgraded after renaming is sent the old name back, and
    recreates the container under it.
  - Exec, log reads and backup jobs reach a container by name (the agent
    admits a log read of an entry's `PriorName` as the entry's). Until the
    agent reports the new name, they must use the current recorded name
    (`objects.name`), not `next_name`: a rename may fail and be held, and
    a pending one lasts until the agent's next apply. Task 9's backup jobs
    and log reads do so (`runningName`, `keepUnconfirmedNames`).
  - A renamed container's files directory keeps its old name. The agent
    finds it during the rename's apply only; after that a Reload file
    would be written where the container does not look. No app container
    has files today (only Caddy and telemetry, never renamed). Fix before
    one can: `mountedDir` takes the directory the container mounts at
    `mountAt` (from inspect, kept inside `platform/`).
- **A mixed-role member is offered only `read` on the Tokens page.** A
  viewer on the organisation and admin on x gets the organisation's
  scopes first (`TokenChoices`). Fix: offer the scopes of the apps
  ticked; today `tokens create --app x --scope deploy` gives more.
- **An app-limited token can leave the organisation.** `LeaveOrg` (a
  member route) is not narrowed by the limit, and it removes the person
  and revokes all their tokens. Fix: require a token without an app
  limit, or hold it.
- **A misspelt `?app=` removes the organisation role.**
  `DELETE /v1/org/members/{account}/access` with no `app` (its name
  misspelt, say `?apps=x`) removes the role on the organisation, and the
  hold summary for
  `RemoveMemberAccess` always says "to an app". Fix: name the account
  and the scope in the summary; consider an explicit `?scope=org`.
- **`login --agent --app <bad name>` prints only `invalid_target`.**
  Fix: `deviceErr` shows the server's description.
- **`JoinOrg` counts attempts per account only.** `accept-invite` counts
  per address too. Codes are 256-bit, so this is low. Fix: count both.
- **An older CLI's `members` lists one unlabelled row per binding.**
- **Org-owned rows are guarded by the permission, not the handle.** An
  app-scoped handle still reads (and, if asked, writes) members, tokens,
  grants, holds, invites, settings and role bindings; `StoreScope` and
  the member-kind methods keep such a member off them. Fix: say so in the
  `Scoped` and `OwnedTables` docs and in AGENTS.md's store bullet.
- **Tests to add (scoped access).**
  - The leak test seeds `refresh_tokens` and `oauth_codes` for both
    organisations and checks `RevokeGrants` leaves the other one's.
  - Named two-org, two-app tests for `backfillFragment`,
    `firstDeployments`, the `queueBackup` insert and `nodeImportRow`.
  - Settings `Load`, `Commit`, `SaveReadOnly` and `Empty` on an
    app-scoped handle (expect a refusal).
  - `TestMigration0020`: an app with overrides only, a box token, and
    `Verify` over a migrated v2 chain.
  - `checkReached` per fixture; `TestOrgActionFamilies` with a wider
    regex; `Rescope` through a local interface.
  - Joining: `TestExistingAccountJoins` captures the log; `CreateOrg`
    approved then replayed; an app invite whose apps are gone.
  - Sign-in: a viewer on the organisation and admin on x acts only on x;
    a crafted UI post `apps=<another app>` answers 404; a `TokenChoices`
    unit test.
  - `pipes_test`: redact the values in failure messages, compare bodies
    for pseudo-apps, agent holds on y against an unknown app, and the
    `_platform` refusal of a non-operator before the app is resolved.
- **Small leftovers (scoped access).** `Generate` checks n before the
  scope; `sessions.go`'s `max` shadows the builtin; `EndSession` shows an
  empty name as the owner; docs/agents.md has over-long lines in the held
  request list and the approvals paragraph.
- **Custom roles, teams and environments are not built.** The schema has
  `roles` and `role_permissions` and a binding names a kind of principal,
  but only the four built-in roles exist, a principal is always an
  account, and an app has no environments. A custom role would need two
  things checked: the UI's gates ask for a viewer's whole set (see UI), and
  an organisation role without `app.read` would make a refusal on an app
  outside scope differ from one on an unknown app.

## Shared nodes and assigned hosts (v0.16.0)

- **A few checks of a node's apply still refuse the whole assignment.** A
  name of a container or network held by something SheerGlass does not
  manage, a network name Docker would read as a mode, a dependency cycle,
  and the platform's ports and pinned addresses. No organisation sets
  these: the server builds the names and refuses a cycle, and only the
  platform has ports. A container SheerGlass does not manage on a network
  to be made again refuses it too, and only the host's root can put one
  there. Fix: hold back the app whose name or network it is, as for a value
  of its own (v0.20.5), and as for a run on a network to be made again.

- **A pin over what the node uses is refused when the node applies it, not
  when it is deployed.** The server does not know a node's addresses and
  routes, so the deploy is stored and the node's whole apply fails with the
  reason until the pin is changed (the freeze of one app's fault, A10).
  Fix: the node reports the ranges it uses, and the deploy is refused
  against them, the agent's check staying as the last one.
- **A kept pin over what the node uses is reported, not undone.** The node
  checks a pinned network it keeps at each apply, so a conflict is found at
  the node's next apply (a deploy to the node, or the agent's restart, which
  applies the assignment it has without touching a container that is as it
  should be), not before; it keeps the network, and the range,
  until the app's owner changes the pin (`node.network_conflict`, its next
  deploy with the pin refused). Nothing stops meanwhile, but what the node
  sends into that range still reaches the app's network. Fix: an operator's
  action that makes the network again without its pin, restarting its
  containers once.
- **A network made before v0.20.0 says nothing of its pin.** Taking its pin
  away makes it again only when its range holds an address of the node's
  own links or the control plane's; otherwise it keeps its range until it
  is made again for another reason. Fix: none planned; a later network
  carries the label.
- **A service or resource named `sg-...` before v0.20.0 keeps that name on
  the node until its app is deployed again**, when the deploy is refused
  until it is renamed; and sg-otel names the stores by their short names
  where it keeps the Docker socket (an agent before v0.20.0, or
  `telemetry.collector_docker_socket`), so that it is not recreated. Fix:
  compose a stored fragment without such an alias, or list such apps in
  `sheerglass platform status`.

- **Still to come from the old A2 plan's Task 12.** Per-organisation
  quotas (apps, nodes, members, disk), an operator's emergency actions on
  an organisation (stop its apps, suspend it), the Platform pages for
  node grants and assigned hosts, and the DNS hardening (an operator's
  view and clean-up of records no app uses). Fix: a later milestone.
- **No per-organisation tunnels or connector slots.** The box has one
  tunnel and one `sg-cloudflared`, the default organisation's; another
  organisation's hosts are published through them. Fix: a tunnel (and a
  connector slot on the ingress node) per organisation, with custom
  domains or the first organisation that brings its own Cloudflare
  account.
- **No custom domains.** An organisation other than the default serves
  only hosts an operator assigned in the box's zones. Fix: custom domains
  (an organisation's own domain, verified by a record pointing at the
  box).
- **Apps of one organisation do not reach each other by name.** A service
  reaches only its own app's services, by alias. Fix:
  `<service>.<app>.internal` between an organisation's apps.
- **Closed in v0.17.0: the `sheerglass.org` label goes stale after a
  move.** Readers no longer trust it: a node reads an app's containers
  from its assignment, and logs and metrics select an app by its recorded
  container names (see "Renaming and moving apps (v0.17.0)").
- **A container its app's hand-written env names keeps its legacy name.**
  The prefix rename waits while any env value (or command argument) of
  the app names the container, so a value written by hand that names
  `sg-<app>-<service>` keeps it waiting (audited as `app.names`,
  `waiting`) until that value changes. Fix: point the value at the
  service's alias.
- **Containers with volumes keep their legacy names (ruling F-1).**
  v0.16.0 renames only containers that mount nothing and have no files;
  every postgres database and any service with `volumes` keeps
  `sg-<app>-<service>`, and its app's names never become `prefixed`. The
  server never sends such a rename and an A2b agent refuses one. The
  reason: Docker's apply creates a wanted container before it removes a
  stale one, so any assignment naming a renamed container by its old name
  without PriorName (a rollback to v0.15.x, an older agent, a raced
  deploy) would start a twin on the same volume while the renamed one
  still runs: for postgres, two servers on one data directory. Fix: in a
  later release, rename them behind an agent guard that, before creating
  a container, stops and removes a stale managed container holding the
  same organisation, app, service and resource labels (its twin), and
  test it under `-tags docker` with a postgres-like container named back
  without PriorName.
- **AssignHost checks a subtree only against the default organisation's
  served hosts.** An organisation other than the default that still
  serves a host under the subtree from before v0.16.0 is not seen, so the
  assignment is accepted and the new holder's deploy there is then
  refused as `served by another organisation`, which tells it some other
  organisation exists there. Pre-release box check (b) confirms no such
  host on the box today. Fix: check every organisation's served hosts in
  the assignment's transaction.
- **No UI for node grants and assigned hosts.** `platform nodes grant`,
  `revoke` and `platform hosts assign`, `unassign` are CLI and API only;
  the Platform pages do not show them. Fix: the Platform pages above.
- **An organisation's stored `cloudflare.enabled` is ignored outside the
  default organisation.** A value saved before v0.16.0 stays stored and is
  logged at each start, though nothing
  acts on it. Fix: clear it when per-organisation tunnels arrive, or show
  it as ignored.

- **A2b final review leftovers (each small; fail closed or cosmetic).**
  - A sent rename whose container gains a mount (a deploy adds a volume) before the agent confirms it is held for good: the agent refuses a mounted container's rename, no pass takes the sent target back, and the deploy never applies on that container (the server resends until `stuck`). Fix: clear a sent target whose container is now kept (`keptName`) and write its fragment back to its PriorName, as the dropped path does for unsent ones.
  - A same-organisation name clash a node already holds is allowed by count, not by which apps hold it: with two clashed legacy apps of one organisation, one could stop using the name while another starts in the same compose and pass. Fix: compare the holding apps (the containers' `sheerglass.app` labels), not the count.
  - The log line for a held same-organisation clash is written on every compose of that node (deploys, settings saves, capability changes). Fix: log it once per change of the clash set.
  - `platformEnv` (and `applyRecompose`) match `telemetry.node` by name among all nodes, not the default organisation's granted ones: another organisation's node that later takes that name gets OTLP env pointing at no collector. Fix: pass the default organisation's granted nodes.
  - `noteRenames` sets a node's rename flag back to true after a failed recompose (fail-safe: the poll answers 500 and retries). Fix: set it only once the recompose succeeds.
  - A deploy's in-transaction backup re-check includes the default organisation even when no node is shared, so its backups save makes another organisation's deploy retry. Fix: check only organisations on the composed nodes.
  - `recordedNames` fails on one unparsable fragment of a legacy app, which fails compose of its nodes and the Overview (fails closed). Fix: skip and log the bad fragment in `pin`.
  - `Running` inspects every running container on each report (`startedAt`). Fine at today's scale; batch it if nodes grow.
  - `zoneFor`, `assignedZoneDropped` and `AssignHost`'s apex loop compare a stored zone name without canonicalising it; a zone imported from a legacy config might not be canonical. Fix: canonicalise `z.Name` there.
  - The name-taken refusal (`the Docker name of app X's ... is already another app's`) hints, inside one organisation, that some app holds a name. Fix: a neutral "is taken".
  - One organisation's unreadable route state (a fragment or override that no longer parses) makes `tunnelHosts` fail and holds every tunnel update of the box. No API path stores such state. Fix: skip and log that organisation's routes.
  - `registrar` falls back to `cfOverride`, a test seam (`Options.Cloudflare`), for every organisation. Fix: tests use `NewCloudflare`, or refuse both set.
  - A non-default organisation's save of its (ignored) Cloudflare keys reports `effectReconnect`; `domain set` there says "Cloudflare is off" while its stored setting says on. Cosmetic.
  - `TestVolumeUsageByRecordedName` does not test one organisation's names (volume use is already filtered by org and node); `TestDeployStatementsStayInScope` has assertions that can no longer fire. Fix: rename or tighten them.
  - The `from` and `role` of `member.access` and `member.remove` now carry the access line, untested for an app-scoped member; the access line renders empty for a member whose only binding is on an app row that is gone (A2c deletes app rows). Fix: one assertion; handle it in A2c.
  - `TestLogsHandlerCutsAClientThatReadsNothing` flaked three times under the branch's full `internal/api` load (the upload not cut within 15 s); it waits with `testwait` now but its cut still rests on a real socket write deadline, and the cause was not reproduced (0.3 s alone, 30 runs on one CPU). Fix: find the path that holds the upload, or drive the idle cut with the service's wait clock.

- **An organisation's share of a node is counted on its fragments.** A
  deploy is refused past 32 MiB of its apps' fragments over the
  organisations granted the node (v0.20.5), which leaves the other half of
  what a sealed value holds for the box's platform, the backup jobs and what
  sealing adds. The sealed assignment itself is not measured, and a grant
  that makes the shares smaller leaves larger parts as they are (only their
  growth is refused). Fix, if a node comes near: measure the composed
  assignment, and say at the grant what each part takes.
- **The control plane's target has no `backup_hosts`.** A node's
  `agent.yaml` names the host of its own targets' aliases and remotes; the
  host of `backup.self_target` is told by the server's own ssh and rclone
  config (v0.20.5), and when they can't, the box's nodes make no pin. Fix, if
  wanted: a server setting naming that host.

## Runs and jobs

- **An old run's output follows the service's spec as it is now.** A run
  that held only its service's own secrets (no `--secret`) needs
  `secrets.read`, and from the web UI the proof, while the current spec gives
  the service secrets; once a deploy or an env override no longer does, the
  old output opens to whoever holds `logs.read`. Fix: record the names of the
  secrets a run's env held when it starts, and decide on them.
- **`db query --write`'s session options are the session's.** Its SQL runs
  as a superuser and can `SET` the log and timeout options back, or `ALTER
  SYSTEM` (as can a read-only query of postgres 13 and older, which runs as
  the owner); another session's deadlock report and a crashed backend's line
  can still name the statement; and on postgres 13 and older a stopped run's
  statement runs to its own end (bounded by the statement timeout).
- **The read-only role's session is bounded by its run, not by its
  settings.** It may set its own time back (`SET statement_timeout = 0`,
  `idle_session_timeout`, `client_connection_check_interval`), which no
  role setting stops; what ends its session is its run (v0.20.6): the run's
  shell ends the role's sessions from its container when psql ends or the
  run is stopped (SIGTERM), and a run stopped or timed out gets
  SheerGlass's short run that ends every session of the role. Gaps: a
  container killed outright whose end the node reports as failed (the agent
  restarted between the stop and the report), and a lost run, get no such
  run, and its
  session lasts until the next read-only query of the app that starts when
  no other is under way; the end run ends every session of the role, so a
  second read-only query of the app under way then fails. Fix, if wanted:
  the node ends the sessions itself, from the stopped container's address.
- **The read-only role can still take disk for the length of its run.**
  With read-only transactions turned off (`SET default_transaction_read_only
  = off`) it changes none of the app's data, but may make temporary tables,
  which `temp_file_limit` (on the role, which it can't lift) does not cover
  and which end with its session, and large objects (`lo_create`, which
  needs no grant), which outlive it: the run's end, the end run and the next
  setup unlink them, so a large object stays only while the role's query
  runs, or after a run whose end did not run (a lost run) until the next
  read-only query of the app. It may also change its own password, which
  the next query's setup sets back.
- **The read-only role's grants are in the database.** Its `SELECT` on the
  app's tables shows in `\dp` and is carried by a `pg_dump` (SheerGlass's
  restores use `--no-acl`; a restore elsewhere names a role that is not
  there). A read-only query's run still carries the owner's password, for
  the setup it runs first and the end it runs last, in the run container's
  environment on the node. Fix, if wanted: make and grant the role from the
  node's agent, outside the query's run.
- **A database every role may do more in refuses the read-only role.** The
  setup refuses, naming what to change but not which object, a database
  where `PUBLIC` may create, run a `SECURITY DEFINER` function or one in an
  untrusted language (C is allowed for the extensions postgres ships), or
  write to a table or a sequence, and one with an event trigger, an
  extension outside contrib, or a `SECURITY DEFINER` function a superuser
  owns outside contrib. PostGIS and pgvector are refused until a resource
  can run an image that carries them.
  An app that relies on such a grant gets no read-only query until the
  owner narrows it to the app's own role. Fix, if wanted: name the objects.

- **`runs logs` and `logs` print an app's output as it is,** as `docker logs`
  does: a container can put what a terminal acts on into it. Fix: an option
  that escapes control characters, and the escaped form by default when the
  output is a terminal.
- **A run is delivered once.** If the agent takes a run and dies before it
  starts it, the run is not offered again: it is marked failed ("lost")
  an hour later (the hour leaves room for a slow image pull). Its `--env` values are already gone (they are cleared
  when it is taken), so it is started again by hand.
- **A stopped scheduled run is not audited.** `run.finished` is written for
  every manual run and for scheduled runs that failed or timed out, not
  for ones the owner stopped (the `run.stop` entry records the stop).
- **A run the owner stopped reads as failed if the agent restarts first.**
  The agent remembers why it stopped a run in memory only. If it restarts
  between the stop and reporting the end, the exited container is
  reported from its exit code: failed (143 or 137), or timed out when
  that is after the run's deadline. Fix: a small note in the state
  directory per stopped run.
- **A held network change waits for the next poll.** When a run's end
  frees a network whose subnet change was refused, the agent applies the
  assignment again after its current long-poll returns (up to about 30
  seconds), not at once.
- **The API's route permission check reads names, not types.** It follows
  a handler's calls by name, so a selector named like a service method
  counts as a call (listed with a reason in `apiNotServiceCalls`), and node
  routes are only checked to sit under `/v1/nodes/{id}/`: their handlers
  share names with store methods. The UI's check is typed (it sees calls
  on `UI.svc` alone, `TestServiceOnlyInUISvc`).
- **The route check sees only service calls.** A handler that reads or
  writes through `s.st`, `s.vault` or `s.log` directly is not seen by the
  static permission check; only calls to exported `*Service` methods are.
  Fix: keep handlers thin, or extend the check to those fields.
- **No redactor for app logs.** Since v0.19.0 a viewer reads no app logs
  or run output, because an app that logs secrets would show them; deployers
  and above still read them as they are. Fix: redact known secret values in
  logs, then give logs back to the viewer.
- **A failed job only raises a status warning.** `WarnJobFailed` shows in
  `sheerglass status` and on the overview; nothing is sent anywhere,
  because SheerGlass has no notifications yet. Fix: route it through
  notifications once they exist.
- **The UI's Runs section reads more than it needs.** Its GET pages (list,
  run, output) mark lost runs failed before they read (idempotent, no audit
  entry), and the run page also loads the app's run list for the sidebar
  section. Fix: a narrower read for the run page, and the sweep off the GET
  path.
- **A dropped output stream may repeat text in the UI.** The browser
  resumes with `Last-Event-ID`, so a reconnect repeats nothing; but when
  htmx-ext-sse has to open a new connection (the old one closed for good),
  it restarts from the page's offset. Fix: update the extension or resume
  from the last id in `app.js`.
- **A job that cannot start is not retried.** A scheduled time whose run
  is refused (no live image, a secret unset, placement changed) is
  recorded as a failed run, and the job waits for its next time.
- **Job ticks are not taken across servers.** The scheduler assumes one
  control plane per database; two servers on one database would both fire.
- **`replace` can overlap the old run briefly.** The new run is queued as
  soon as the old one is asked to stop, so it may start while the old one
  is still in its SIGTERM grace (up to 10 s). `replace` also stops a run of
  the job the owner started with `run --job` (the stop is audited). Fix if
  it matters: queue the new run only once the old one has ended.
- **Copy-out is one way.** `sheerglass cp` copies out of a volume only;
  there is no copy in. Postgres resources cannot be copied (use a backup).
- **A copy-out waits only 60 s for its node.** The request lives in the
  server's memory: a node busy applying a large assignment, or a server
  restart, fails the copy and the owner runs it again. Sparse files are
  sent whole, and a tar holds no owners (uid/gid) or hard links.
- **One bad name stops a directory copy.** A tar entry the CLI refuses
  (absolute, `..`, a backslash, a name this system cannot hold), or a name
  the node cannot write into a tar, aborts the whole copy, leaving what
  was extracted so far. Fix if it bites: skip such entries with a warning
  and exit non-zero at the end.
- **App containers keep CAP_MKNOD.** Copy-out never opens a device node
  for reading: a file is checked through an O_PATH descriptor before it is
  reopened, and a directory is opened with O_DIRECTORY, which the kernel
  refuses for anything else before a driver runs. A container can still
  make device nodes in its volume. Fix (defence in depth, root code in
  `internal/runtime/docker`, needs its own review): drop `MKNOD` from app
  and run containers' capabilities.
- **No interactive runs.** `sheerglass run` has no `-it`: no TTY and no
  stdin reach the command, so a shell or a REPL cannot be used. Fix: a
  streamed, authenticated terminal session, with its own review.
- **Files go out of a volume only.** There is no copy into a volume
  (`sheerglass cp` in the other direction); put files in with a run that
  fetches them, or a backup restore.
- **Run output is not in the logs store.** A run's output is kept by the
  control plane (the last 256 KiB), not sent to the logs store, so it is
  not searchable there when telemetry is on and ages out with the run.
  Fix: ship the full output to the logs store, labelled by run.
- **Output printed while the agent restarts is lost.** The agent picks a
  run's container up again after a restart and follows it, but what it
  printed in between is not replayed (it is marked
  `[output may be missing while the agent restarted]`).
- **Jobs have no per-org limits or fair queue.** The scheduler fires the
  jobs of every org with stored specs, in one pass, with no per-org limit
  on how many run and no fair queue between orgs (needed for
  multi-tenant use).
- **Some waits in tests still run on real time.** None can fail a test
  by luck; each is either generous or checks that something does not
  happen. Each would need a seam to be exact:
  - copy and log idle is a connection deadline and an `AfterFunc`, not
    the clock: the two "follow is not cut" tests rely on a 5 s idle
    against gaps under 50 ms;
  - the CLI's per-call run-follow timeouts are contexts:
    `TestRunHungOutputCallTimesOutThenDetaches` widens them to seconds;
  - the UI streams' tickers, the sparkline cache's TTL and the API's
    followed-log recheck ticker: "stays open" and "queries shared" checks
    wait short real times;
  - the settings save lock and the Docker driver's apply lock have no
    hook: "waits while the other applies" is a 300 ms absence check;
  - `TestCloseCancelsTheBackoffWait` cannot fail, because the accept
    backoff is capped at 1 s; it needs a backoff seam.
- **A streak of skips is one record, dated at its first skip.** Skips
  from separate outages with no run between them merge, and `runs` does
  not say how long a streak lasted. Fix: keep a count and the last time on
  the skip record.
- **`run` prints "the run may have been queued" for any transport error,**
  including a refused connection or a DNS failure, where nothing can have
  been queued. Fix: tell connection errors from timeouts.

## UI

- **A page without htmx that can't be read again after a change shows only
  "internal error".** The change is done, but nothing says so. What is shown
  only once (a token, an invite, a webhook's secret, a new
  authenticator) is shown all the same. Fix: show every change's note when the rest can't be read.
- **The plain error pages (404, 403, 500) follow no theme.** They are bare
  text.
- **A phone's on-screen keyboard may cover a message.** It stands at the
  window's bottom edge, which iOS and Chrome on Android leave behind the
  keyboard. Not tried on a phone. Fix: place it by `visualViewport`.
- **"Waiting" stays for ever on an app without services.** The spec allows
  one (resources alone, or nothing), and an app whose nodes report no
  container of it is Waiting (`DeriveAppStatus`). Fix: a word of its own for
  an app that has nothing to run.
- **A container can be Starting while its app is Running.** The API counts
  one whose health check hasn't passed yet as running.
- **An app is Unhealthy also when its container is Exited, Paused or
  Created.** Fix: a word such as "Not running".
- **"Protected off-box" means less for the control plane.** An app's backup
  was checked too; the control plane's only went off-box within a day.
- **An app that was deployed can't be removed.** Only one that never was can:
  nothing stops the containers of an app and deletes its volumes and backups.
- **A setting's secret can't be cleared.** `cloudflare.api_token`,
  `public.dns01_token`, `registry.pull_token` and `smtp.password` can be
  replaced, not taken out, and `secret delete` refuses them. Fix: let a save
  of null clear one, once the setting that needs it is off.
- **An agent's request outlives a removed app** if it isn't held on the app: a
  copy of its secret into another app, and a deploy, or a request to set a
  value, from before the app was there. The removal says so. Approving one of
  the second kind makes the app again. Fix: expire both with the app.
- **A managed database's password stays for good,** also after the spec
  dropped the database and its volume was deleted by hand: SheerGlass doesn't
  know that the volume is gone. Fix: delete both when a volume can be deleted.
- **An app that was never deployed can't be moved** to another organisation:
  a move is refused, and its secrets have to be set there again.
- **`sheerglass status` leaves out apps that were never deployed;** `apps`
  lists them.
- **Only the deployment history has relative times.** Other tables show
  exact ones, in the server's zone or in UTC.
- **Streams retry forever after sign-out or a 409.** They back off to 64s.
  Fix: on `sseError`, check for a redirect to `/sign-in` and stop after N
  failures.
- **A log stream resumes after a blip only on the browser's own retry.**
  Each line's id is its time and the server resumes after `Last-Event-ID`,
  but a stream the sse extension reopens after an error (a new
  `EventSource`, which sends no id) replays the window, duplicated up to 500
  lines. A resume also skips lines with exactly the last line's time and
  notices (`# `) before the first new line.
- **Streams have no write deadline and no per-session cap.**
- **The Host check rejects a listen address on port 80.** Browsers omit
  `:80`. Normalise the port or document that port 80 is unsupported.
- **The import guard test checks only the root `internal/ui` package.**
  Extend it to `pages` and `components`.
- **The `TestParity` call check accepts any call in the handler body.** This
  is a limit of the guard.
- **The dismiss and restore race on the checklist** is cosmetic and heals
  itself.
- **Multi-line env values can't be entered in the UI.** The CLI can.
- **The bar chart has no aria-label.**
- **The stream code depends on vendored htmx and sse-extension internals.**
  The hidden-tab pause and focus restore rely on htmx 2.0.11 and sse 2.2.4.
  Re-check them on any upgrade.
- **App-scoped members (A2a Task 19 leftovers).**
  - Filling in a secret an agent asked for (`POST /approvals/{id}/fill`)
    needs `secrets.write` at organisation scope: the route names no app, so
    it cannot ask for the hold's app. Fix: a record-kind route that reads
    the hold's app before the check.
  - An operator who is app-scoped in the session's organisation sees no
    update notice on `/platform` (the notice is read through the
    orgReader gate). A platform-only session sees it.
  - The gates (`internal/ui/gates.go`) ask for the viewer's whole set at
    organisation scope or on the app: right for the built-in roles; a
    custom role lacking one of them would lose the gated parts.
  - The reach checks follow calls and method values where they are
    written, not function values: a closure kept in a field (`UI.series`,
    set by tests) or a package function passed by name and called later is
    not followed into. `TestServiceOnlyInUISvc` keeps the service in
    `UI.svc`, so such a closure's own `u.svc` call is still in the source,
    but no route is charged with it.
  - The stored-gate check (`TestGatesOnlyFromTheirConstructors`) sees a
    gate kept in a field, a package variable, or an `any`, interface or
    function slot where it is written, but not a helper that takes an
    `any` and stores it globally: a gate passed to such a helper escapes
    the check, the same class as the function-value gap above. Fix, if a
    helper like that appears: follow `any` arguments into the callee.
- **Themes.** The brand (`internal/brand`: the pixel SG icon and the
  SheerGlass wordmark) borrows from a control-room look: labelled plates,
  annunciator tiles, uppercase monospaced labels, a hazard stripe. The UI
  itself does not. The theme switch could offer that look for the whole UI
  (the status tiles fit the Overview), next to System, Dark and Light.

## The operator's overview

- **The memory and the processor in use of a node are Unknown.** Agents report
  neither; what is shown is what the containers' limits set aside. Fix: the
  agent reads both from `/proc` and reports them.
- **Nobody measures what fills the Docker disk.** Images, build cache,
  container logs and the backups kept on a node are in "Everything else", or
  Unknown. Fix: the agent measures them now and then.
- **There is no trend.** Each report replaces the one before, so the pages can't
  say when a disk will be full. Fix: keep a figure for each disk and day (a
  migration).
- **One disk for Docker and the data is recognised by its size.** Two whose
  total and used bytes each differ by less than 1% are taken as one, so two
  real disks of one size, equally full, count once, and two ZFS datasets of one
  pool count its free space twice. Fix: the agent reports the filesystem's
  identity (the pool's for ZFS).
- **An organisation's Nodes page shows the disk as it was when the node
  joined.** The size of the "data volume" there is from the join, and the use
  is the volumes' alone, not the disk's. Fix: the measured figures, without
  telling what other organisations on the node store.
- **A machine whose memory or cores changed shows the old numbers** until its
  node joins again. Fix: the agent reports them.

## `sheerglass upgrade` (m3/upgrade review leftovers)

- No way to skip the check of the running release, so a server that is
  already down cannot be fixed forward with `sheerglass upgrade` (restore by
  hand, or install by hand, then upgrade).
- A manual agent rollback (`sheerglass rollback --agent-only`) restarts the
  previous agent but does not wait for the node to report, as the upgrade
  does.
- `sheerglass rollback` runs the rollback with `/usr/local/bin/sheerglassd`,
  the release being left; if that binary cannot start, run the newest
  `releases/*/sheerglassd rollback` on the box instead.
- `sheerglass rollback` confirms the plan, then the box re-plans for `--yes`:
  an upgrade run in between would be the one rolled back. The CLI should pin
  the backup it showed.
- `--server-only` upgrades and rollbacks can pair an older server with a
  newer agent, which may send reports the server refuses.
- If `stop` fails during the first move onto the socket, the new units stay
  on disk; the old binary then fails on its next restart.
- Not yet rehearsed: a reboot on a box with tailscaled (the socket no longer
  orders after it; FreeBind covers the address), and the agent tier live.

## Sealed secrets (a node's key)

- **A changed backup password is not noticed by a recompose.** Sealed
  passwords are random, so a recompose compares assignments without them; a
  new password reaches a keyed node at its next deploy or key change. Fix:
  store a keyed digest of each password beside it.
- **A node's first key is trusted on first use.** A report with a key for a
  node that has none is taken (an agent upgraded to sealing sends it at its
  first report), so a stolen node token used before that moment can set the
  key. A later key is taken only with proof of the current one (a challenge
  sealed to it); a node that lost its key re-registers with `--replace`.
  Challenges are kept in memory: a restart of the control plane drops them
  and the agent asks again at its next poll.
- **An agent that has never reported leaves its first assignment in the
  clear.** A node upgraded to sealing with no assignment yet sends its key
  with its first report, after the first assignment may have been served
  plaintext (it is re-sealed at once). A joined agent sends its key at
  registration and has no such window.
- **The edge network's gateway depends on when it was made.** An `sg-edge`
  created before 0.11.1 has its gateway at the first address of its dynamic
  range (`.128`), a new one at the subnet's first host (`.1`). The public
  entry is routed only to the gateway the ingress node's agent reports. That
  gateway is kept in `<state_dir>/edge-gateways.json` (0.11.2); with no file
  (a first start), until the node reports, the stored route is kept as it
  is, and an agent older than 0.11.1 never reports it (its route is then
  never added or removed by the control plane). A gateway that moved while
  sheerglassd was down is heard at the node's first poll after the start
  (0.11.2 agents report when asked; older ones at their next event). `upgrade` checks the host's own address against the default edge
  subnet only. The docker-tagged tests in `internal/runtime/docker`
  (`edge_docker_test.go`) cover the gateway against a real Docker; they run
  only with `-tags docker`, not in `go test ./...`.
- **Apps deployed before 0.11 are sealed by names told after the fact.**
  At its start the control plane fills in their secret env names from the
  spec of the deployment, today's overrides, the data driver and the app's
  vault values (an env value holding a vault value is secret). An override
  that referenced a secret at deploy time, was removed since, and whose
  secret was then changed, is not found. A redeploy seals by the spec.
- **An app the backfill could not check is stored unsealed.** Its
  containers are sealed whole when served to a keyed node (in memory, for
  the process that failed), but the stored assignment is encrypted with the
  master key only, not to the node's key, until a redeploy or a start whose
  backfill succeeds.
- **A fragment stored by 0.11 with no secret env looks like one stored
  before it.** Nothing in the fragment tells "never named" from "nothing
  secret", so such a fragment is checked again at every start (its app's
  vault values are decrypted), and if one of its env values happens to hold
  a vault value it is sealed and recorded as `app.legacy_sealed` though it
  was deployed under 0.11. Over-sealing is harmless; the audit entry
  misleads. Fix: a marker in fragments written by 0.11.1 and later.
- **The agent refuses `https://` without a pin.** That is right for the
  private listener, but a node that reaches a public hostname (a tenant's own
  node) needs system roots; add it with bring-your-own-node.
- **Join tokens minted through the API, the CLI or the UI do not warn while a
  certificate pair is staged** (only `sheerglassd join-token` does: the service
  has no state directory). Such a token carries the old pin only; the node
  needs `sheerglass-agent pins add <new pin>` before `tls rotate --activate`.
- **A node over plain HTTP is marked by its polls only** (since v0.20.0:
  `node-plain-http`, the Platform page, `node.insecure`). Its other requests
  (reports, runs, copies) are not looked at, and the Nodes page has no column
  for it.
- **TLS-only is not the default.** `listen.plain_http` defaults to true so an
  upgrade changes nothing. Make TLS-only the default for new boxes, then
  remove plain HTTP from the private listener.
- **Existing CLI configs are not migrated to pins.** A laptop that signed in
  over `http://` stays on it until it runs `sheerglass login --server https://...
  --pin ...`. `login` could offer the pin of a listener it reaches.
- **The self-backup does not hold `tls/server.key`.** A box rebuilt from
  backup gets a new key and a new pin, and every client needs the new pin.
- **What a damaged record still stops.** `columnCases` in
  `internal/api/damaged_columns_test.go` has every encrypted column, what a
  damaged value of it stops, and how it is repaired. More than its own app or
  organisation:
  - A node's stored assignment, where it can't be made again
    (`repairAssignment` in `internal/api/confighash.go`): with the record of
    what the node runs (`assignments.applied_enc`) missing or damaged too, or
    another record of its apps. Every deploy to the node and its polls then
    fail, and its containers keep running.
  - A setting of the default organisation. The server doesn't start, and there
    is no command that sets one setting while it is stopped.
  - The box's own secrets (the tunnel token, the DNS challenge token) stop
    every composition until they are set again.
- **After a rollback to a release before v0.20.0, that release's own `rollback`
  can't go back further.** It doesn't know the encrypted backups. Use the newer
  `sheerglassd` (`/usr/local/lib/sheerglass/releases/<version>/sheerglassd rollback
  --backup <folder>`), or upgrade again.
- **An upgrade to a v0.18.x patch after such a rollback prunes encrypted
  backups.** v0.18's pruning counts a folder without a readable `manifest.json`
  among the server's backups, so it deletes the oldest of them beyond its 5,
  encrypted ones too, and with them the v0.20.0 release folder, which it
  doesn't know is still named by one. Neither harms the v0.18 that runs. Copy
  the encrypted backups elsewhere first if you want to keep them.
- **Containers from before v0.20.0 keep an unkeyed config hash** as a label
  until their config changes, and the server compares with it in one place
  (`sameConfig`). On a node that was upgraded, the first change is still sent
  with an unkeyed hash, because nothing tells what the node last failed to
  apply before. Once no such label can be left, `MatchesOldOrKeyed`,
  `mayBeUnkeyed` and the prior hashes can go.
- **Registry and DNS token scopes are not checked.** The Encryption page tells
  a Cloudflare token that reaches zones SheerGlass doesn't manage, because it
  lists them; a registry pull token or a DNS challenge token is taken as it
  is, and install.md only asks for a narrow one. No check works at every
  registry.
- **On a node where some app always fails,** that first generation is never
  applied as a whole, so every change goes on getting an unkeyed hash. Deciding
  it for each container would end that.
- **A container from before v0.14.0 that is changed and changed back before its
  node has reported once since the upgrade** is made again, as v0.18 does it
  too: nothing is recorded yet of what it runs.
- **A rollback to v0.18 makes containers again that changed since the
  upgrade,** once, at the next deploy on their node: their label is a keyed
  hash, which v0.18 can't compute. The others are kept.
- **Two damaged apps on one node whose key changed** (or whose stored
  assignment doesn't have them): neither can be deployed, since each deploy
  needs the other's part.
- **A damaged app's own page, env, rename and move** fail with an internal
  error until it is deployed again, and DNS records can't be deleted.
  A deploy doesn't replace an older spec, or a record of the app's history (a
  run, an import, a backup's error). With one of those damaged the app can't be
  moved, and with an older spec damaged not renamed either: nothing is changed,
  and nothing repairs it but a backup.
- **An organisation whose key is lost and in no backup can't be removed,** so
  its host names and subnets stay taken. An operator's command that gives up
  the organisation's records would free them.
- **The first recompose after upgrading raises every node's generation once**
  (the assignment gains `secret_env`); no container is recreated.

## Registry pull login (registry.pull_token)

- Superseded by the image repository on the box (to be designed).
- The "registry login" checklist item counts a set pull token as every node
  logged in, even for a node on an agent older than v0.3.1 (which never
  fetches it) and without checking that the token works.

## Domains milestone leftovers

- **The DNS page reads a secret.** It takes the tunnel id from the tunnel's
  connector token in the vault (its `t` field). The `tunnel.change` audit
  entries or the CNAME targets would do without reading a secret for a
  read-only page. With no token yet there are no routes to list.
- **Some refusals are not audited.** A `dns delete` for an unknown record, an
  unmanaged zone or a missing token leaves no `dns.delete` entry.
- **A domain change is not atomic.** It stores the override, then redeploys.
  A recompose in between can see the new route briefly if the redeploy is
  refused (the override is then put back).
- **The UI's domain form has rough edges.**
  - A full host typed into the name field is doubled with the zone.
  - A refused plain-form preview drops the input.
  - The Gap text points to the CLI command.
- **`GET /v1/zones` has no deadline.** Only the UI picker is bounded (6s).
- **The migration does not check the stored zone id.** It copies
  `cloudflare.zone_id` without checking the new 32-hex format, so a
  non-conforming stored id would stop sheerglassd.
- **Env overrides do not flag a changed file value.** Only domain overrides
  warn a deploy whose file value changed under them; for env, the override
  shows "overrides file" and the deploy says nothing.
- **DNS:Edit is never detected.** Cloudflare's token verify endpoint returns
  no scopes, so the Cloudflare settings page can report a missing Zone:Read
  but not a missing DNS:Edit; that shows only when a deploy's record write
  fails.
- **Managed zone ids and names are not checked against `ListZones`.** A
  `cloudflare.zones` value saved from the form or as JSON pairs each id with
  a name as given; a mismatched pair is stored as is.
- **The DNS page's 6s bound covers every zone's paginated listing.** A large
  zone (many pages of records) may not list in time and shows as "could not
  be listed".
- **`VerifyToken` drops the account endpoint's error.** When both verify
  endpoints refuse a token, the user endpoint's error is returned, so an
  invalid token surfaces as a 502 rather than a 400.
- **Each overridden domain's row looks up Cloudflare.** The Domains section
  plans each reset to show its gap and whether the old record can be
  deleted; with Cloudflare on that is up to two DNS look-ups (8s each) per
  overridden service on every page view.
- **The DNS page cannot delete a tunnel route.** Every deploy rewrites the
  tunnel's ingress from the deployed apps, so a stale route goes at the next
  deploy. A route delete would be needed only to clean up with no deploy to
  follow.
- **"Last written by" is only as old as this release.** It comes from `app`
  and `deployment` in `dns.change` entries, which deploys write from v0.4.0
  on. A record written earlier shows the app that uses it now, if any, and
  no deployment.
- **The DNS page has room to grow.** Certificates and the ingress Caddy's
  sites are not listed.
- **Only apps have the contextual sidebar** (`components.NavContext`,
  `/apps/<app>/<section>`). A node (`/nodes/<node>`) and a settings group
  could use the same pattern.
- **Every app section reads the whole app** (env, secrets, backups) to fill
  the page, though each shows only part of it. Split the reads per section if
  a page gets slow.

## Instances ("SaaSify"): to design

Host an app once and give each person their own instance of it (for
example a Claude Code instance per friend), without a full app entry per
instance. Prior art: JupyterHub's spawners, Coder and Gitpod workspaces.

- Every instance gets its own container, volume, secrets and subdomain
  (under a managed zone), its own backups, logs and metrics. Upgrades roll
  to all instances of the app: one first, then the rest.
- Three levels, about resources (data is always per instance):
  - **Shared:** compute (CPU, memory) comes from one pool and each
    instance's use is counted against it, so usage can later map onto
    pricing. Other resources, mainly storage (and later API features), are
    shared too unless the owner opts in to "unsharing" them for an
    instance.
  - **Isolated:** each instance has its own reserved resources, on the same
    node or another.
  - **Dedicated:** a node reserved for one instance.
- Moving up a level is a restart with reserved limits (Shared to Isolated)
  or a move to a reserved node (to Dedicated).
- Apps that run commands (Claude Code) need the container to be the
  security boundary: no Docker socket or host mounts, tight limits, no
  route to other apps or SheerGlass's network, and a login per instance
  (e.g. Cloudflare Access per subdomain).
- Open: who starts an instance (the owner only, or the app itself through a
  scoped API token), and how many instances one box should carry.
- Not this: more replicas of one multi-tenant app's API behind one domain.
  That is scaling, and belongs with zero-downtime deploys.

## Public entry: gaps

- Tenant pages still link to private pages the public listener does not
  serve (app telemetry to `/settings/telemetry`, domain notes to `/dns`);
  they lead to a 404 there.
- On the public listener the read-only `backup.recovery_key_confirmed`
  names `sheerglass recovery-key confirm`, whose route stays private-only.
- The password hashing pool (argon2) is global: a distributed source of
  sign-in attempts, each under its own address, can keep it busy and slow
  everyone's sign-in. Per-address and per-account limits do not stop that.
- An operator of no organisation cannot sign in on the public entry (they
  have only platform views, which are private); they use the private
  listener.
- Nothing checks that the ingress node is the box sheerglassd runs on (the
  control plane does not know its own node name): `public.mode` is refused
  only for an unregistered ingress node, `public_listen` outside the edge
  network, a missing two-factor sign-in or a hostname an app exposes. A
  public hostname on a different node's Caddy would route to a gateway
  that is not there.
- Direct mode writes no DNS record (the box's public address is unknown to
  the control plane); a warning on every save says so. A box with a second
  public address, or an AAAA-only name, is the owner's DNS to write.
- Direct mode does not check that ports 80 and 443 are free (the container
  fails to start if they are not) or that the name resolves to the box; the
  status page does not show certificate state. `public.dns01` cannot tell
  whether a custom `ingress.caddy_image` really has the Cloudflare DNS
  module (only the stock image is refused); Caddy rejects the config when
  it does not. The DNS-01 token has its own setting (`public.dns01_token`) and is the only secret in the container.
- `sg-caddypublic` stays in the assignment while direct mode is on; its
  certificates survive a switch to off (the volume stays on disk).
- Direct mode's limits (25 app domains an organisation at once, 10 newly
  served in 7 days) are fixed, not settings. The grace after a name leaves the
  box is an hour, whatever its record's time to live: Go's resolver does not
  return TTLs.
- The weekly count (`<state_dir>/direct-names.json`) is per-organisation
  state kept outside the store: the store's guards (scoped handles, owned
  tables, an app's removal) don't see it, a restore from backup resets it,
  and after an app move its names count as newly served in the organisation
  it moved to (they stay served, but take that organisation's weekly room
  for 7 days). It is a courtesy limit that only sheerglassd reads; a table
  would bring it under those guards.
- A gateway mismatch that holds `sg-caddypublic` back (`gatePublic`, older
  than direct app routes) stops the app domains the box served itself, not
  only the panel: status says `public-entry-held`, but nothing keeps them
  served meanwhile.
- No passthrough relay: a node that cannot reach the control plane's public
  hostname or private address has no way to register through another node.
- The operator routes are not on the public listener at all; an opt-in for
  an operator to use them there (with stronger sign-in) is not built.
- The private listener is plain HTTP; a TLS-only private listener (and
  `Secure` cookies there) is not built.
- A 403 from the public listener to a peer that is not an ingress proxy is
  logged every time; a rate-limited log would keep a scan from filling the
  journal.
- Cookies do not use the `__Host-` prefix yet (the private listener, on an
  IP and plain HTTP, cannot carry it).
- A rollback restarts the public socket (the service's `Wants=`) even if the
  owner disabled it; only removing `public_listen` keeps it off.
- `install-units` keeping the public socket's unit file when
  `disable --now` fails has no test (systemctl is not replaceable there).
- **The public listener should be a unix socket (planned for v0.12).**
  Today it is a TCP address on sg-edge's gateway, which brings three
  steps that can each go wrong on a box: `public_listen` must be the
  gateway Docker really gave sg-edge (hence the agent's gateway report and
  `edge-gateways.json`), and a host firewall must allow the edge subnet to
  reach it (an INPUT policy of DROP gave a 502 on a real box until a ufw
  rule was added). Fix: serve the public listener on a unix socket (a
  systemd socket unit, mode 0660) mounted only into `sg-caddy` and
  `sg-caddypublic`, which dial it instead of an address; then retire
  `public_listen`'s IP, the gateway report and its file, and the firewall
  step. The peer check becomes the mount: only those two containers can
  reach the socket.
- No request through the public entry is only a hint: `status` warns
  `public-entry-no-request` after 10 quiet minutes, which a firewall and an
  unvisited site both cause; sheerglassd cannot see a dropped packet. It
  also does not know whether its own public listener started (a socket
  not enabled, a failed `ServeNamed`); the warning names both checks.
  Fix: have serveListeners record the failure and let Status say so.
- **Turning the public entry on right after a restart trusts the kept
  gateway.** Before 0.11.2 a save turning it on while the gateway was
  unknown routed nothing; now the gateway loaded from
  `edge-gateways.json` routes it at once, before the node confirms it
  (seconds with a 0.11.2 agent, which is asked on its first poll; until
  its next event with a 0.11.1 one). The worst case is a 502 to an sg-edge
  address that is no longer the gateway. Fix if needed: while the ingress
  node has not reported since start, add a warning to the plan of a save
  that turns the entry on.
- **`edge-gateways.json` keeps the entries of deleted nodes.** Growth is
  bounded by the nodes ever seen; a node id registered again on another
  machine inherits the old gateway until its first report (it is asked at
  its first poll). Fix: drop the entry when the node is deleted.
- `public.nodes=true` is refused at save: nodes cannot yet reach the control
  plane through the public hostname. It waits for bring-your-own-node (its
  node routes, guard and tests exist but stay unreachable).
- **The operator routes outside `/v1/platform/` move in R2.** `POST
  /v1/upgrades`, `POST /v1/update`, `POST /v1/update/check` and `POST /v1/join-tokens` need an
  operator but live outside the prefix; `TestPlatformRoutesNeedOperator`
  lists them and fails on any other. Fix: move them under `/v1/platform/`.
- **`_platform` on the apps secrets route stops being accepted in R2.** It
  still works, with a notice naming the new route. Fix: refuse it and use
  `sheerglass platform secret set` or `sheerglass backup secret set`.
- **The component registry arrives with the builder (B1).** Until then the
  rings are fixed in code (the route table and the system settings list),
  not declared by components.
- **The box's edge depends on the default organisation's Cloudflare
  settings until R2.** They are system settings meanwhile (an operator
  saves them). Fix: an edge provider of the ingress component, Cloudflare
  first; those settings then stop being system settings.

## Agent access

- **A deploy's risk rule compares a list of keys.** A key left off the list
  changes without approval: `health.path`, `health.port`, `limits`, `size` and
  `stop_grace` still do. Fix: hold any change of a service or job that the
  rule doesn't name as free, so that a new key is held until it is judged.
- **"What will run" shows a request's characters as they are.** One that turns
  the text around (U+202E), takes room without being seen (U+2800) or looks
  like another (a Cyrillic letter in a host name) can mislead whoever reads
  the request on an approval's page; the summary above it is clean. Fix: show
  each such character as its code (`\u202e`) there, without changing what
  runs, and say so once on the page.
- **A deploy's spec is one long line on an approval's page,** with `\n` for
  its line breaks. Fix: show it as the file it is.
- **Some of what a held deploy loses has no line, or no name.** A removed job,
  a job's new schedule and another `expose` port don't hold a deploy, and one
  held for something else doesn't say them either. A service that was there
  and loses a mount can be among the "N more". Fix: say these in a deploy that
  is held, and name every such service.
- **An agent can make the list of losses long.** New volumes and databases
  aren't held, so it can add many, then remove them with one that matters
  among them; the title counts them, and each has its line. Fix: one line for
  a kind once there are many, or those that a service uses first.
- **A dry run of a domain change by an agent is held like the change.** Its
  approval says the change, though nothing would change. Fix: judge it as a
  dry run of a redeploy is judged, not held.
- **Milestones 3 and 4 are not built.** Agent access ships the OAuth server,
  consent, holds and approvals, pipes and `login --agent` (milestones 1 and
  2); milestones 3 and 4 of the design come later.
- **Pipes take references to app secrets only.** SheerGlass has no
  organisation-level secrets yet. Fix: references to them once they exist.
- **Approvals re-authenticate with the account's authenticator code only.**
  A provider re-authentication (`max_age=0` at the sign-in provider) comes
  with milestone 3.
- **An approval does not show the app profile** (B1): it says what the call
  does, not which profile or component it belongs to.
- **`login --agent --org` is advisory.** The person picks the organisation
  on the consent page.
- **No token renewal in the middle of a command.** A command that outlives
  the one-hour access token (`logs -f`, `run`) ends when the token does.
  Fix: renew mid-command and resume the stream.
- **A ticket's target-generation check runs before the handler.** A deploy
  that lands between the check and the handler is not caught; the window is
  narrow. Fix: check again inside the handler's own transaction.
- **Env writes to a secretless app are not held.** An app with no secret
  has none to send elsewhere, but an env value could still point it at an
  outside host that the person did not mean (a webhook, a storage
  endpoint holding user data). An organisation holds every env change with
  `agents.extra_risky: ["SetEnv", "ResetEnv"]`. Fix if it bites: hold a
  host-like value in any app.
- **The risk table's remaining gaps.** `Logs` is not held (an app that logs its secrets leaks them; accepted as
  day-to-day work). A job removed, or its schedule alone changed, does not
  hold a deploy, nor do a service's `size` and `limits` or a volume's size.
- **Clocks.** `DecideHold`, `FinishHold`, `FillSecret` and `holdGate` use
  `time.Now` where the rest of the service uses `s.now`. Fix: one clock.
- **Agent audit and principal details.** `refuseAgent` has an empty
  fallback (every name has an entry today); agent Data keys can overwrite the
  caller's (no caller passes those keys under an agent context);
  `tokens_revoked` has another meaning on a rotate; the token row's scopes
  are ignored in perms (they equal the grant's); the `tokenPrincipal`
  comment is out of date. Ended grants are swept without an audit entry, and
  refused ticket uses are not audited (add `approval.refused`).
- **OAuth registration and token endpoint.**
  - The `client_name` "sheerglass" check is bypassed by spacing or
    homoglyphs. Fix: compare a skeleton (NFKC, drop non-letters, fold
    confusables). The "unverified" label is the mitigation meanwhile.
  - Registered `grant_types` are not enforced; registration error codes do
    not all follow RFC 7591 names.
  - A concurrent reuse of a code has a small window; a wrong `grant_type`
    burns the code.
  - The caps on clients and pending device codes count, then insert, so a
    burst can exceed them; there is no lever to close registration.
  - A device poll after success ends the grant (safe, and RFC-consistent).
  - `/oauth/*` has no CORS: milestone 4 needs it for browser MCP clients.
  - The AGENTS.md sentence on credential-returning methods should read "not
    called by a UI handler" (the UI holds `*api.Service`; `CreateToken` and
    `RotateTOTP` set the precedent).
- **Consent pages.**
  - Authorize errors are shown, not redirected. This is deliberate: under
    open registration an error redirect would send a person to an address
    the client chose.
  - Registration accepts redirect hosts that authorize refuses.
  - Lifetime labels depend on organisation order; an admin's request has
    thin scope options; the consent tests have gaps; a private `/device`
    answers a bare 404; `publicOnly`'s route count is brittle.
  - Show the device request's start time and address (RFC 8628 section
    5.4), an anti-phishing aid. Do this soon.
- **CLI sign-in.**
  - The CLI device test approves through the store, not the page.
  - A transient refresh failure inside the 60-second window fails the
    command; the lock has a residual stale-lock race; a test margin of 90 ms
    should be wider; Windows can fail to remove the lock during a read; a
    `Chtimes` error is ignored; the test helper hardcodes scopes.
  - The wait for an approval can outlive the access token: renewal runs at
    command start only, and a hold waits up to 15 minutes plus 5 for the
    ticket, so a 401 mid-poll ends the command. Fix: renew when under about
    20 minutes remain before waiting, or on a 401. The client wait also
    gives up on one failed poll; retry a few times.
  - An extra `--scope` flag is accepted and the `--org` hint is advisory.
- **Risk rules and holds.**
  - `TargetGen` is the newest deployment row (consistent between the judge
    and the ticket); `target_gen INTEGER` holds a truncated hash. Fix: make
    it TEXT and drop `genNumber` (0018 is unreleased until the release).
  - `checkExtraRisky` accepts names that no route reaches; restrict it to
    the methods the route table names. The `effectiveApp` error is dropped in `planDeploy`
    (safe: `Deploy` refuses the same error). Comment the reflection on func
    pointers.
  - A relative `approval_url` is shown without `public.hostname`.
    `ApprovalState` admits the account's integration tokens (read-only).
  - `approval_holds` rows are never deleted, so used, denied and expired
    holds and those of ended grants stay with their masked requests. Fix: a
    `SweepOAuth` delete after about 30 days, and an index on
    `(state, expires_at)` for the sweeps.
  - `approved_commands` survive a member's removal. Fix: delete them with
    the member, as grants are.
  - `Grants` lists ended grants until the hourly sweep. Fix: filter on
    `expires_at`.
  - A canonical form with case-variant duplicate keys runs one and shows
    both; the hash binds them, so it is safe. Consider refusing them.
  - Weak assertions remain in some hold tests.
- **Approvals page.**
  - The Shell calls the full Approvals on every render, including
    `holdImages` and a re-plan per pending deploy hold. Fix soon: a count
    query for the badge.
  - Errors are swallowed in Approvals; there is no sign that the
    re-authentication is fresh on the form; tests are missing for the
    5-minute boundary, a hand-made masked document, a refused
    re-authentication audit, and the deploy-images rendering.
- **Pipes and fill-in requests.** `SecretValueRequest` lives in `pipes.go`;
  the summary repeats "as X"; the never-shown test lacks a log assertion;
  `secret.pipe` is audited before the write's checks; `resolveRef` names
  `SetSecret`; the parity exemption names a `sheerglass approvals wait`
  command that does not exist; a goroutine outlives its test; there is no
  deployer-role test.
- **Audit view.** The audit page does not show "agent X for person Y": it
  shows the person as actor, `oauth` as source and the client name inside the
  raw data. Fix: render the client name next to the actor when the source is
  `oauth`.
- **Log test and test helpers.** The code flow and consent in the log test
  bypass the HTTP handlers; `_ = hdr`, a duplicate test and
  `setPlatformSecretRule`'s unused `from` remain.

## Renaming and moving apps (v0.17.0)

- **An app moves at most once, and never back.** A move is refused when
  the app's data organisation is not its current one, so a moved app
  cannot move again, back into its first organisation included: its
  backup tags would otherwise reach an app made in the middle organisation
  under the same data name. Fix: record every organisation an app's tags
  live in, then lift the rule.
- **Restoring a snapshot from before a move is a manual operator step.**
  Its snapshots stay in the source organisation's repositories, and a run
  does not record its snapshot id, so SheerGlass cannot tell which
  snapshot a run made: a restore is refused when every backup on that
  target predates the move, and an older snapshot named by id fails as
  not found (answered with the same pointer). docs/install.md, "Restoring
  a backup from before a move", gives the steps. Fix: record each run's
  snapshot id, and restore a pre-move run from the repository that holds
  it.
- **The local repository's password has no operator read path.**
  SheerGlass makes it and never shows it, so a pre-move snapshot that is
  only in a node's local repository cannot be restored by hand. Fix: an
  operator-only, audited read of it, or the restore above.
- **Pre-move snapshots in a shared repository are never pruned.** When the
  target's off-box target has the source's `repo`, the snapshots from
  before the move stay there tagged with the source organisation; neither
  organisation's retention removes them. Fix: apply the app's retention
  to its pre-move tags too while it backs up to the same repository.
- **`backup list` shows pre-move backups in `--json` only**
  (`pre_move_snapshots`, `pre_move_last_ok`); the table and the UI's
  Backups page do not. Fix: a column, and a note on the page.
- **The first deploy after a rename or a move can recreate the app's
  containers.** The move relabels the stored fragments; a rolling node's
  hash leaves the `sheerglass.*` labels out, but a node whose agent does
  not roll, and a container built before v0.14.0 (no
  `sheerglass.build-version` label), still use the legacy hash, which
  covers them, so that deploy recreates them. Fix: compute
  the legacy hash without those labels when the stored labels changed by
  a rename or a move alone, or roll every node first.
- **A renamed or moved app keeps its container names and labels until a
  container is recreated.** `apps.names = 'final'`: its containers keep
  the names and the `sheerglass.org` and `sheerglass.app` labels they run
  with, and its new objects are named from its data name. The later
  re-prefix of containers with volumes (ruling F-1, above) must skip such
  an app, and anything reading those labels must read records instead.
- **A roll's crash leftover is not adopted across a rename or a move.**
  The agent adopts a roll's half-finished new container only when its
  `sheerglass.app` and `sheerglass.service` labels are the wanted ones
  (`sameService`); a leftover made before the relabel is not, so the roll
  starts over and the leftover goes as stale. Fix: compare the
  organisation's records, or the app's id, instead of labels.
- **Telemetry by the app's id leaves some lines out.** Lines an app sends
  over OTLP, runs' lines, and an unrecorded legacy container's history;
  the metrics read is unchecked against a live collector. See "Telemetry
  by the app's id (v0.17.0) leaves out" above.
- **An app held while it is renamed or moved.** A rename or move waits for
  on-demand backup requests and imports (`AppBusy`) only while they are
  younger than 24 hours, when a node stops being offered them. A node that
  takes one up just before that, or runs one past it, is not waited for.
  Its data identity and backup tags do not change, so the run's result is
  still the app's. An app whose settle fails at every pass (its node's
  compose fails) stays held, and its node work is refused. Its only trace
  is a log line every minute: no Status warning, and no command clears
  the state. Fix: a Status warning for an app whose state is older than a
  few minutes, and an operator command to settle or clear it.
- **The first deploy after a rename or a move rolls the app's services.** With
  telemetry on, a service's env names its app (`OTEL_SERVICE_NAME`,
  `OTEL_RESOURCE_ATTRIBUTES`), so that deploy replaces every service:
  those with a health check roll, postgres is kept, and a service without
  a health check is replaced stop-first until the no-predictable-downtime
  release.
- **An open log follow in the source keeps the moved app's lines for up to
  10 s.** A follow opened in the source before the move ends only at the
  follow tracker's next check (`defaultFollowEvery`), even for a member
  the move removed. Fix: end the source's follows of the app when the move
  commits, with a test.
- **A scheduled backup that finishes around a move is not listed.** Its
  result names the source organisation and the app's data name, which the
  source no longer has after the commit, so it is dropped (logged), and
  its snapshot stays in the source's repository with no run row. The
  backup taken in the target right after the move covers it. Fix: file a
  late result under the organisation the app is in now, as a pre-move run.
- **A moved app's expired approval holds stay in the source.** They name
  an app id the source no longer has; inert, listed only as history. Fix:
  delete them with the move, or with the general holds sweep above.
- **The source's backup run numbers may be reused.** A move takes the
  app's runs out of the source, and its next run takes `MAX(seq)+1`, so a
  number the moved runs had can come back. Nothing refers to a run by its
  number today. Fix: a per-organisation counter that never goes back.
- **A refused first deploy leaves the new app's row.** A new app's row
  (its id and data name) is made before its spec is resolved, since its
  names and data paths depend on it; a deploy refused after that (a bad
  resolve, a clash, a full or exposed check) leaves an apps row with no
  spec. It holds no objects and no data; its next deploy reuses it. Under
  another app's former name it counts as no app, unless the deploy that left
  it asked for a new one (`new_app`).
- **A rename inside another request's window can still make a second app.**
  While a first deploy, secret or override for `fresh` runs, somebody makes an
  app `fresh` and renames it: the first request then makes `fresh` again,
  since it asked for former names before that. Likewise a rename onto a name
  whose app is being made with `new_app` at that moment takes the name, and
  that deploy is refused. Fix: ask again in the transaction that makes the
  row.
- **An agent's sign-in limited to an app by its former name is not told.**
  `login --agent --app <former name>` ends on the consent page with "The agent
  asked for an app you cannot give it access to", as for an unknown app: that
  text never tells which apps exist. Fix: say the name now to a person who may
  read the app.
- **The web UI does not show an import's progress.** An import from the
  Resources section answers with its request id and points at the audit
  log, where `import.request` and its result land; `sheerglass resource
  import` follows its own (`GET /v1/imports/{id}`), and nothing else shows
  a pending one. Fix: a pending-imports list in the Resources section.
- **The web UI's Deploy takes the images of built services by hand.** A
  service that builds its image needs `service=image` lines; the UI does
  not build or push. Fix: once builds run on the box (B1), offer its
  builds' images.
- **An app-scoped member of the box's organisation is not offered a
  node's container or path as an import source.** The service admits it
  (the box owner's organisation), the UI offers it only to an organisation
  reader or an operator, so such a member uses `sheerglass resource
  import`. Fix: ask the service whether the actor may import from a node.
- **The web UI's deploy preview lists services, not resources.** It shows
  each service's image now and after (and a dropped service with its
  domains), read as the service's own preview reads them; a resource's
  change (a `postgres:` version, a volume dropped) is not listed, and a
  service whose image line is in a spec older than the latest shows "not
  known". Fix: a read-only service method returning the deploy's own plan
  (`deployImages` and resource changes), shared by the UI, the hold and
  the CLI.
- **A spec whose name the CLI changes under `sudo` becomes root's.** The
  new file is written beside the old one and renamed over it, with the old
  file's mode and group, but its owner is whoever runs the command. Fix:
  give it the old owner when running as root, or refuse and say to run it
  as the file's owner.

## `sheerglass self-update` (v0.19.0)

- **An older CLI refuses `self_update` in `cli.yaml`**, as it refuses every
  key it does not know. After going back to a release before v0.19.0, the
  line has to be removed by hand.
- **On Windows, a disk that can't replace a running program in one step**
  (FAT, some network drives, Windows before 2016) has one moment in the swap
  with no program under its name. A kill
  exactly then leaves `sheerglass-self-update-old.exe`, which puts itself
  back when it is started.
- **A newer release can be hidden, not forged.** The list of releases is not
  signed. Whoever can change it can make `self-update` say that nothing newer
  exists, but can't make it install an older or unsigned one as the newest.
- **What an update cut off by a kill left** (`.sheerglass-update`, at most one
  download) stays until the next update.
- **A new file belongs to whoever updates.** On Linux and macOS the mode is
  kept, but after `sudo sheerglass self-update` the program belongs to root,
  whoever owned it before.
- **A copy that a Linux package put in place** (apt, dnf, Nix, Snap) is not
  recognised, since no such package is published.
- **winget and Chocolatey in folders of the person's own choice** are taken
  for copies put there by hand, and replaced. They are known by the names of
  their folders only (and `ChocolateyInstall`), as they leave nothing next to
  the program that tells them for sure. Scoop is known by its
  `manifest.json` and `install.json`.
- **On a network drive**, the server may show another owner than the one who
  made a folder, or not let rights be changed. An update is then refused, or
  asks for the folder `.sheerglass-update` to be removed after one that was
  cut off. Nothing is replaced.
- **Each update makes about 9 requests to GitHub's API**, which allows 60 an
  hour per address without a token. Many people behind one address could
  reach that. `internal/release` can download from the files' plain
  addresses, as it does for the security notice.

## Fresh documents for agents (v0.19.0)

- **A CLI from before v0.19.0 still prints its own documents** and says
  nothing about their age, and no server can change that. Update it once by
  hand.
- **The documents' text tells a careful reader the release.** On the public
  address nobody who isn't signed in is told the version, but the documents are
  the same for everybody: the newest row of docs/releasing.md, the README's
  status line and any sentence about a new command show about which release
  runs, and the fingerprint can be compared with that of a published release.
  The web UI's files do the same: the sign-in page loads them, and their
  addresses hold a hash of their content.
  Fix: serve strangers only what they need to sign in, if it ever matters.
- **Every command but `docs` sends the saved token to the server that
  `--server` names,** whichever it is. People use two addresses for one
  server, the private and the public one, so a command can't tell another
  server from another address. Somebody who names a wrong server gives it the
  token. Fix: keep in `cli.yaml` for which addresses a token is, or let the
  server name its addresses.
- **Ctrl-C while an agent's token is renewed can take up to 30 seconds** if
  the server has the old token and doesn't answer: the answer is the only copy
  of the new one. A program that is killed loses it, and the agent has to sign
  in again.
- **An agent that uses a person's own token is taken for that person,** so
  it gets no line about an old CLI when stderr is no terminal. Agents are
  told to use `sheerglass login --agent`.
- **The test that a new command is in the list of changes looks at commands,
  not at flags**, and not at `sheerglassd`'s commands.

## Notifications (v0.18.0)

- **No notification when a node's Docker doesn't answer.** The node polls
  and reports, so `node.down` is not raised, and a report that can't list
  the containers says nothing of them, so neither is `service.down`. The
  operator's overview shows it (`platform status`, an item of the kind
  `node`). The agent can't measure the disks then and sends the last figures
  again, and `disk.low` is still raised from them, while the overview calls
  them old. Fix: a box event of its own, raised when reports say
  `containers_unknown` for some minutes and closed by the first that lists
  them, with the last disk figure when it was high; `disk.low` then skips
  such reports.
- **An operator of no organisation reads the box's inbox only in the web
  UI.** The inbox routes (`/v1/notifications`) are member routes, so a
  platform token (an operator with no membership) cannot list or mark the
  box's notifications through the API or `sheerglass notifications`; the
  UI's Inbox page can. Fix: an access kind admitting a signed-in account
  or a member, or a `/v1/platform/notifications` pair.
- **An account holder can send verification mail to any address, about
  twice a minute.** `account email set` mails a code to the address typed,
  once per fresh authenticator code (one per 30-second step), so a person
  with a working sign-in and authenticator can send a few mails a minute
  to an address that is not theirs, from the box's mail server. Fix: a
  per-account daily cap on verification mails, or a cool-down per address.
- **Old images of an app that left a node stay there.** A node's cleanup
  history (`/v1/nodes/{id}/cleanup/images`) lists only the apps with a
  container, volume or network on the node, so the images of an app moved
  to another node, or deleted, are never named by it. The agent removes
  those it recorded as pulled, but for each service's newest
  `cleanup.keep` deployments in its record (an app's old name after a
  rename keeps its newest the same way); images from before v0.18.0 stay
  until an operator removes them by hand. Fix: keep the history of apps that left
  the node for a while, or let the agent treat an image no current app's
  history names as removable after the 7-day rule.
- **A deployment's images are worked out again from its spec.** The
  history names a service's image by the image the deployment was given
  (a build's) or else the spec's `image:` at that deployment's version,
  and a postgres resource's by its version's image. An override or a
  future way of choosing an image outside the spec would be missed. An
  app with a spec version that is gone or no longer parses is sent as
  incomplete, so cleanup keeps all its images until that deployment is
  past its newest 20.
  Fix: record each deployment's resolved image per service when it is
  made.
- **An image left with no tag and no digest is not cleaned up.** Cleanup
  removes an image only by a tag or repo digest the engine lists for it.
  An engine that lists neither for an image whose tag moved (one with the
  containerd image store may) keeps that image until an operator prunes it.
  Fix: remove such an image by its ID, once that is shown to be safe on
  both image stores.
- **A cleanup's freed space is an upper bound.** It adds up the sizes of
  the images deleted, shared layers included. Fix: measure the Docker disk
  before and after the pass.
- **After an agent restart a full disk may wait a day for its cleanup.**
  The agent does not remember that the day's timed run was due or under
  way, so it waits for the next `cleanup.time`; "clean up now" works at
  once. Fix: store the last timed run in the state dir.
- **A wrong clock can hold image cleanup back, and one case is not seen.**
  The image record never moves its beginning back, so a node whose clock
  once stood far ahead removes nothing until 7 days after that time;
  deleting `images.json` in the state dir while the agent is stopped starts
  the record again. The other
  way, a clock that was behind for a whole boot and is right after the next
  one looks like a node that was switched off: the record then counts the
  time between as covered. Fix: compare with the server's time in its
  answers.
- **A cleanup cut off by a crash is missing from the audit log.** A run the
  agent's stop cuts short is still reported; one a crash cuts short is
  only in the agent's log, and not even there until the run ended. Fix:
  store each removal in the state dir until it is reported.
- **The cleanup time is the node's local time,** like backup schedules,
  not the box's as the design says: the server does not know a node's
  time zone.
- **An image another tool pulled can be removed.** When a deployment in the
  node's history names exactly its ref and the agent has no record of it,
  the engine cannot say who pulled it, so it counts as SheerGlass's once
  nothing keeps it. It is documented in docs/agents.md. Fix: label or record
  what SheerGlass pulled from the first deploy on, and drop the history as
  proof once every node's record covers it.
- **Images other software left are never cleaned up,** nor are build cache
  and volumes: cleanup touches only SheerGlass's own. Fix: an opt-in per
  node, off by default, with a preview of what would go.
- **A state dir that cannot be written can make lost uses count as
  covered.** When a save of the image record fails, the agent removes
  `images.whole`, so that its next start begins the 7 days again. On a disk
  that fails or turned read-only that removal fails too, with no log line,
  and so does the write of `last-report`: the next start then looks like a
  node that was switched off. Deploys stop there as well, so only runs' uses
  can be lost, and the harm is an image pulled again. Fix: log the failed
  removal, and begin the 7 days again when the last save before a stop is
  not known to have worked.
- **A failed agent upgrade starts the 7 days of cleanup again,** since the
  version that rolled back has written the image record. Fix: keep the
  version that last reported in the record, and accept that one too.
- **A node without a hardware clock that reboots at least weekly may never
  clean up.** Its clock is set forward after each boot, and every such jump
  starts the 7 days again. Fix: the server's time, as above.
- **The image record is pruned only by a cleanup,** so on a node whose disk
  never fills it grows slowly. Fix: drop the records of images the engine no
  longer lists on a slow timer.
- **Only the public entry's certificate is watched, and only in direct
  mode.** Caddy renews the certificates of app hosts, and nothing says when a
  renewal keeps failing. Fix: the agent reads each served host's expiry on
  the ingress node and reports it, and `cert.expiring` becomes an app's
  event too.
- **No subscriptions, digests or quiet hours.** Who hears what is decided by
  rules on roles, and a person can only mute email. Fix: per-person choices
  of kinds and channels on top of the rules, a daily digest, and quiet hours
  that hold warnings back but never critical alerts.
- **Nothing outside watches the box or an app's URL.** A box that is down
  sends no alert, and a service that runs but answers errors raises none
  without a health check. Fix: uptime checks from another place (a second
  node, or a push to an outside monitor that alerts when it stops).
- **No SMS of SheerGlass's own.** Only the `twilio` channel sends texts, with
  the organisation's own account. Fix: wait for someone to need it.
- **A verified email address cannot recover an account.** A lost password or
  authenticator still needs an operator. Fix: design recovery by email with
  a second factor, since an address alone must not open an account.
- **The link in a notification is a path,** such as `/apps/shop`, in mail and
  webhooks too, so it cannot be clicked there. Fix: put
  `https://<public.hostname>` before it when `public.mode` is on and the page
  is served there.
- **An app's older notifications stay behind when it moves.** Its events and
  inbox rows stay in the source organisation, as its backups from before the
  move do, so people with the whole organisation still read them there. A
  rule or a mute limited to the app also stays, and matches nothing. Fix:
  move or delete them in the move's transaction, and name them in its plan.
- **The audit log keeps reasons from before v0.18.0,** which may quote a
  secret. They are encrypted and not shown (the other records lost them in the
  upgrade), but whoever has the database and the master key can read them: set
  a new value for a secret that one may quote.
- **A secret in another form is not removed from an error.** Values are
  matched as they are, so one printed as base64, URL-encoded or JSON-escaped
  stays in the stored text and in the message. Fix: also match those forms of
  each value.
- **A secret's old value is not removed from an error.** Only the values in the
  vault when the report arrives are known, so a container still running with
  one that was replaced or deleted since can quote it. Fix: keep the replaced
  value, sealed, until no container runs with it.
- **A very short secret makes errors hard to read.** A value such as `1` is
  removed wherever it stands in the text. Fix: refuse, or warn about, very
  short secret values.
- **Text of other tools is redacted, not replaced.** Docker's messages never
  leave the intake (`internal/api/nodetext.go`); these still carry a tool's
  own text, without the secret values the vault holds. A full redaction layer
  must cover each:
  - restic: backups, checks and prunes of a node, and the box's own backup
    (`backup_runs`, `backup.*`, the notification);
  - the Postgres tools (`pg_dump`, `pg_restore`, `psql`, `createdb`) in
    backups, full checks, imports and restores. Docker's error for a tool
    that could not run is replaced;
  - rsync and the file system in volume imports and restores (`imports`,
    `import.*`), and the names of the tables that differ (`mismatched`);
  - a node's refusal of a volume copy or a log read: the agent's words with
    the system's error, shown to who asked and not stored;
  - an agent's self-upgrade error (`upgrade.*`), and the box's own, which
    `sheerglassd` records as its updater wrote it;
  - the server's own error for a run it could not prepare or start;
  - what Cloudflare and the notification services answer the server: their
    tokens and URLs are removed, nothing else is.
- **restic's error is cut on the agent before the server redacts it.** The
  agent keeps the last 2048 bytes (`internal/backup/restic.go`), so a secret
  across that cut keeps its end, which no longer matches a value. Fix, in
  root-run code: remove the job's own values (the repository password, the
  target's keys) before the cut, and cut at a line's start.
- **A refusal is cut on the agent too,** at 300 bytes, with the same effect on
  a secret across the cut. Fix: the same.
- **Only long lines of a multi-line secret are matched on their own.** A line
  of 16 bytes or more is removed from a tool's error; a shorter one stays,
  since it is too often ordinary text.
- **The agent's journal lacks some of Docker's messages.** SheerGlass drops
  the text, and the agent does not log its account of an apply (the
  `runtime` events): why a network no longer needed, an old files directory
  or a container's old name could not be removed or changed, and why a
  container could not leave a network. Nor does it log which sealed value of
  a run it could not open. Fix, in root-run code: log each event, and the
  error of a run that ends before it starts.
- **An unusual message of Docker's is not explained.** The reasons are
  matched by the words Docker and the agent use today; a new wording, or a
  message that fits two reasons, gets the general sentence. Fix: add it to `dockerReasons`, with a sample in its
  test. A later agent could send a reason's code instead of text.
- **`notify_deliveries.last_error` can hold another organisation's view of
  the box's mail server.** An organisation's mail goes through the box's, and
  a refusal's text is stored with the delivery. No route shows it. Fix: make
  it generic before any route does.
- **A failed read of the release list is tried again about hourly,** not once
  a day: only a good answer moves the next read. Fix: space the failed ones
  out too.
- **A node that is never free is never cleaned up, and only its agent's log
  says so.** A cleanup waits for running runs and deploys, then gives up.
  Fix: raise `cleanup.failed` with "the node was too busy" after some days.
- **Deliveries are sent one after another.** A slow provider can take the 15
  seconds each send has, so several delay everyone's messages, though no
  organisation takes another's turn. Fix: send for a few organisations at
  once.
- **In mail, a tool's text is plain text,** and a mail program may turn an
  address in it into a link. In chat channels it does not. Fix: the same for
  mail.
- **An apply of more than 2 hours looks like a stuck agent,** and the node
  raises `node.down`. Until then nothing is told of the node's other apps,
  since it reports nothing while it applies: a service of another app that
  goes down is told of later, and where applies follow each other without a
  break, only after 2 hours. Fix: report the progress of a pull and the
  containers' state meanwhile.
- **An agent that says for ever that it applies, and reports nothing, is told
  of by nobody.** It polls, so it is not down, and after 25 minutes its last
  report is too old to use. SheerGlass's own agent stops saying so after 2
  hours. Fix: an operator's alert for a node that has not reported for hours.
- **Restarts are not counted while a node applies,** so on a node that is
  nearly always at work a crash loop can go without `service.restarting`.
  Fix: count the rise between two reports, whenever they come.
- **A deployment that never settles stays `running`.** Its app is watched as
  usual after 15 minutes, but nothing ends the deployment until the next one.
  Fix: end it as failed after a time, with what is missing.
- **A save tells which private hosts are allowed.** The list is masked for
  everyone but operators, but whoever may add a channel learns whether a host
  is on it, since the save is accepted or refused. Fix: none cheap; allow
  only hosts it is fine for the organisations to know of.
- **A token with the `write` scope alone can add a webhook,** which sends the
  organisation's alerts to any public host. Settings that point data
  elsewhere need `write` and `secrets`. Fix: ask for both here too.
- **Small gaps in the rules.** Saving a rule under the name of one you cannot
  see answers 409, which tells that it exists. Deleting a rule you see but
  may not change (one of its apps is outside your `notify.manage`) answers
  404, not 403. Editing a rule in the web UI drops an app that was deleted.
  Fix: the same answer for every taken name, a 403 for a visible rule, and
  the deleted app shown ticked.
- **Adding a channel leaves two names in the audit log.** Beside
  `notify.channel_add`, the vault writes `secret.set` for
  `_notify/CHANNEL_<id>`: an id, never a value. Fix: skip the vault's entry
  when the caller writes its own in the same transaction.
- **Setting an email address and verifying one at the same moment can void
  the new code.** While the mail is being sent, the new check is stored and
  the address is still the old one, so a code typed then drops it; and a mail
  that fails to send leaves an earlier unverified address without a working
  code. Nothing wrong is verified, and setting the address again recovers.
  Fix: keep a check whose address is not the account's, and store it only
  once the mail is sent.
- **The hash of an emailed code is made without a key.** A code has six
  digits, so whoever can read the database, or a backup of it, could work out
  one that is still valid (24 hours). It verifies an email address and nothing
  else. Fix: hash it with a key the database does not hold.
- **The app list can show an old CPU figure as the current one.** It shows
  the last point that has a figure, and a container has none for 2 minutes
  after a restart: one that restarts over and over keeps an old figure for up
  to an hour, and of several services one without a figure is left out of the
  sum. Fix: a dash when the latest points have none.
- **An app renamed in the middle of a service check can alert twice.** The
  watcher reads an app's containers and then its id; a rename between the two
  closes an open `service.down`, which is raised again about 2 minutes later.
  Fix: read both in one statement.
- **The server guesses whether an agent reports restart counts.** It takes a
  report with disks as one that does, so on a node whose disks cannot be
  measured a crash loop alerts one restart later. Fix: a field in the report
  that says so.
- **A watch that failed waits its whole period.** After a database error the
  next look at tokens and releases is an hour later, at backups 10 minutes
  and at the certificate 6 hours. And as the watches run before the
  deliveries, very slow ones can hold a pass up for up to 2 minutes. Fix:
  count a watch as run only when it worked, and one time limit for all.
- **An operator who is a member of no organisation sees a known security
  problem only in the UI.** `GET /v1/update` and `GET /v1/status` need an
  organisation, and no `/v1/platform/` route gives the same. The notice of a
  newer release has the same gap. Fix: a `/v1/platform/update` route, and the
  CLI falling back to it.
- **A restored database and a lost `security.json` together forget the newest
  security list.** The server remembers its serial in the database, and the
  root side keeps the list itself. With a database from before that list and
  no file, only the built-in list and open alerts are left to tell an older
  list from the newest. The same goes for a server that installs a new version
  and goes back to the old one before any check has fetched the newer list:
  for up to 3 days after its last good check, the old version can say that it
  has no known problem. The next check, within 6 hours, puts that right. Fix:
  none known; to last, it needs somebody who can also hide the newer releases.
- **The watcher's `seen/` rows are never deleted.** A small row stays for each
  backup job and target that never ran, after the job is gone. Fix: drop
  those no assignment names, as the service rows are.
- **An agent that stays behind an open alert raises no second one at once.** The
  alert of the problem stays open and comes again after 7 days; the banner and
  `status` name the node meanwhile. Fix: send it again once the agent has been
  behind for an hour.
- **Two readers of GitHub's release list.** `fetchVersions` in
  `internal/api/service_update_check.go` and `Source.Versions` in
  `internal/release/fetch.go` have the same filter and limits, written twice, so
  a later change can miss one. Fix: let the server use `Source.Versions`.
- **Small clean-ups in the code.** The SMTP TLS names and the default port are
  declared in both `internal/notify` and `internal/settings`; the Shoutrrr
  recorder reads up to 4 KiB of an answer with its lock held, and words a
  delivery that ran out of time as "could not connect"; the delete dialog
  tells a box channel by its URL prefix; and the held request of a new
  channel has a trailing space in its summary. None changes what a person
  can do. Fix: when the code is next touched.

## Telemetry without the Docker socket (v0.20.0)

- **A recreated sg-otel can lose a few log lines.** What sg-otel had taken
  and not yet stored is gone when it is recreated (2 of 3,730 lines when it
  was stopped first, in Task 1's measurement). The fluentd log driver can
  wait for a receipt (`fluentd-request-ack`), but a container's log options
  can't change without recreating it, so turning it on would restart every
  app. Fix: set it for new containers, so it spreads as apps are redeployed.


## Sign-in limits and upgrade records (v0.20.0)

- **Recovering an account keeps what its integration tokens made.** A reset
  or a rotation of the authenticator, a password change and "sign out
  everywhere" end the account's sessions, sign-in tokens and invites, but the
  integration tokens it made stay (as documented), and so do the invites
  made with them. Fix: name them in the recovery's answer, and offer to
  revoke them with it.

- **No operator can reset another person's password.** A person who lost
  their password but has their authenticator has no way back in but a new
  account (an invite) and removing the old one; `account password` needs
  the current password. Fix: an operator's reset, as `reset-totp` does for
  the authenticator: the account's sign-ins end and its next sign-in sets a
  new password with a code, audited and mailed to the account.
- **An operator of no organisation changes their password with the CLI
  only.** The web UI's Account page needs an organisation, as "Replace
  authenticator" does. Fix: the form on a platform page too.
- **The account list doesn't show an account whose answers wait.** `platform
  accounts` and the Accounts page show only a lock an older release set
  (`locked_until`). Fix: show the end of the account's wait, from its count.
- **Many networks can still make strangers' sign-ins wait.** The public
  listener keeps 8 bodies of strangers from one address, 16 from one network,
  512 in all and then one more for each network that has none, up to 1024.
  Some 64 IPv4 /24s or IPv6 /48s at once fill it and refuse other strangers'
  sign-ins (503) until their bodies time out (10 s); signed-in callers are not
  counted. Fix, if it matters: a smaller per-network share once the pool is
  half full, or Cloudflare's own buffering (tunnel mode) as the default.
- **Refusal counts live in memory.** A refused sign-in, or a refused write, is
  written once per key and 15 minutes, and the rest counted in memory. A
  restart forgets the counts of the window it cuts and writes each key once
  more (at most 22,000 entries a window); the window's total is written only
  by the next refusal into the same log. Fix: keep the counts in a pruned
  table, and write a window's total when it ends.
- **One audit entry larger than a page's budget is still loaded whole.** A
  read of the audit log stops once it loaded 4 MiB of stored entries, but
  loads at least one, of any size; entries of up to about 1 MB were possible
  before v0.20.0. Fix: read the size first, and load a large entry's data
  only to cut it.
- **The documents tell their release to whoever compares them.** On the
  public address a stranger reads every document but the list of changes and
  the list of releases, with release names left out, and their fingerprint;
  compared with the published releases' documents, either names the release.
  Fix, if it matters: serve strangers only `llms.txt` and the sign-in
  guidance, the same in every release.
- **A write's recheck comes before its transaction.** A request is judged
  again once its body is in, before the handler runs; a token revoked while
  the handler works (seconds at most, for a deploy's DNS checks) does not stop
  it. Fix: check the credential again in the transaction that commits.
- **An upgrade's outcome that no server took waits for the next upgrade or
  rollback.** The release check every 6 hours runs as root too, and could
  record it sooner. Fix: let `upgrade --check` record what is pending.

## Ingress logs and headers (v0.20.5)

- **Response headers stay in the access logs.** The logs keep no request
  header (v0.20.5), not even the `User-Agent`: writing it needs Caddy's
  `log_append` (2.8 and later), and an operator may name an older image.
  Of the answer's headers, `Location` is
  deleted and Caddy masks `Set-Cookie`, but an app's other headers (a token
  it hands back in one) are written. Fix: keep a short list of response
  headers as well.
- **The headers with `_` are deleted by name.** Caddy deletes `Cf_*`,
  `X_forwarded_*` and the client-address names written with `_`; a header of
  an app's own written with `_` passes, and an app server that reads it as
  the one with `-` can still be given it by a client. In the Docker test
  with Caddy 2.11 such names did not reach the upstream even before the
  deletion; why was not looked into, so it is not relied on.

## Node and Docker hardening (v0.21.0)

- **Pin images by digest.** Each deployment records the digest its node
  pulled (`app`, `ps`), and `deploy.image_changed` says when a tag names
  another image than at the app's last deployment. Next: a spec setting, or a
  deploy option, that resolves each tag once at the server and sends the
  node `ref@digest`, so that every node of a deploy, and a rollback, runs the
  same image.
- **Image `VOLUME`s as app volumes.** Since v0.20.0 the unnamed volume
  Docker makes for an image's `VOLUME` goes with its container, but it grows
  without a limit while the container runs, outside `data_root`. Plan: a path
  an image declares as a `VOLUME` becomes a volume of the app under
  `data_root`, sized and counted like the ones the spec declares, and the
  deploy names what the image declares.
- **Fewer privileges by default.** Containers drop the capabilities a spec
  does not ask for (`cap_add`), run with `no-new-privileges`, and run as a
  non-root user by default where the image allows.
- **Removing the last app of a node.** The server confirms the removal of a
  node's last containers (`confirm_remove_all`) when each is of an app it
  moved, removed or placed elsewhere on purpose, as it does for platform
  containers, so that the agent's guard against emptying a node lets it
  through.
- **Apply per app.** A node applies each app's containers as a unit of its
  own, with its own report. Since v0.20.0 a node holds back an app it can't
  apply and applies the others, within one apply; what is left:
  - **The control plane's own backups are not checked as they go.** A node
    sends no pull, login or restic command into a range a network on it
    pins, checked right before it connects; the server's own restic (the
    `backup.self_target` backups) is checked only when a pin is made on a
    node of the box, and a pin over its target made before is reported
    (`node.network_conflict`), not stopped. Fix: the server checks the
    target's addresses against the pins of the box's nodes before each run.
  - **A node behind a proxy.** The node resolves a registry's and a backup
    server's host itself before it connects while a network on it pins a
    range; where Docker or restic reach them through a proxy and the node
    can't resolve them, those pulls and backups are refused. Fix: read
    Docker's and restic's proxy settings and check the proxy's address.
  - **A held platform waits for its own changes.** A running Caddy that is
    held (its new image can't be had) still takes its config and the app
    networks that exist, but a change of its own (a new image, `sg-edge`'s
    range) waits, and so does a new app's domain on a network Caddy can't
    join yet. Likewise `ingress.edge_subnet` is not applied while an app
    held back runs on `sg-edge`: Caddy and cloudflared stay as they run.
    An app's own refused network never holds Caddy (it stays off it).
  - **A pull can wait for a slot.** A node pulls three images at once.
    An organisation takes at most its share of them while another's wait,
    one app at most two, and one while another app's wait; a pull asked
    for by several organisations counts for whichever may start it, so it
    never waits behind the first asker's queue. A slot is never taken back
    from a pull under way: a new app's pull can still wait for one, up to
    an hour (a pull's limit) when the pulls holding them come from
    registries that trickle (three apps of any organisations, or one app
    with two and another with one, suffice). Its deploy waits; nothing
    else does. Fix: a slot per organisation beside the shared ones, or
    pulls that yield.
  - **An apply reports once its slowest app is done.** Each app is applied
    in its own turn, beside the others, but the apply is reported once
    every turn has ended: a dependency that never gets ready delays the
    report of the others' deploys by up to 2 minutes (the wait's bound),
    once per deploy of that app (later applies hold it at once). Fix:
    report each app as its turn ends.
  - **A pull no assignment names any more.** A pull beside the apply goes
    on until it ends (an hour at most) though a later assignment no longer
    names its image, and keeps its slot meanwhile; it is not tied to the
    agent's stop either (the process ends). Fix: cancel a job whose image
    no use waits for.
  - **A registry's token server is not checked.** The pull's guard checks
    the registry's host and Docker's mirrors; the host a registry sends
    Docker to for a token (its `WWW-Authenticate` realm), which gets the
    login, is not checked against the pinned ranges. Fix: read the realm
    before the pull and check it too.
  - **`node.apply_stuck` counts busy as stuck.** It sums a node's work
    across breaks of less than 15 minutes; a node kept busy for 90 minutes by many short applies
    raises it too. Fix: count the time a pending deployment waited, per
    deployment, once every deploy reports its own progress.

## Service access (v0.21.0)

- **A gate taken away refuses its tokens for about a second.** When a
  deploy takes a list's tokens away (opens the service, or leaves it
  addresses alone), the verifier stops admitting them at the start of the
  ingress node's apply, and Caddy reloads its file about a second later:
  meanwhile a request with a token gets the list's 403. A Caddy that
  rolls keeps the old config longer. Fix: keep a route only the old table
  holds under the old table during the apply (the new config never asks
  for it).
- **A token added to a gated service works once the deploy has finished.**
  During the ingress node's apply the verifier admits only what both its
  old and new tables admit, so a new token is refused until the apply
  ends; an unchanged one is admitted throughout, a removed one refused at
  once.
- **While sg-edge can't be inspected after a restart, gated routes answer
  403.** The verifier reads sg-edge's subnets before it opens its port,
  and while it can't (engine trouble), it closes every connection: Caddy
  dials again for 5 seconds, then answers the list's 403, which looks like
  a wrong token on every token-gated route of the node. The agent's
  journal says "the verifier cannot read sg-edge's subnets", at most once
  a minute; nothing else does. Fix: report it with the node, as a word
  the server knows.
- **The tunnel token stays in cloudflared's container config.** `TUNNEL_TOKEN`
  is in sg-cloudflared's env for the container's life, so `docker inspect`
  and Docker's own files on the node show it (as `POSTGRES_PASSWORD` is in a
  database's). The tailnet's auth key is in sg-tailnet's only until the
  device's first join. Fix: give cloudflared its token from a file it reads
  once (`--token-file`), or the same pattern: drop it once the tunnel is up
  and needs it no more.
- **While the uid drop for a WhoIs lasts, a crash dumps by the system's
  rule.** For the microseconds the asking thread's euid is 65534, the
  process's dumpable flag is `suid_dumpable`'s; with 2 (Ubuntu with apport)
  a crash then goes to the core handler, which `RLIMIT_CORE=0` does not
  stop for a piped handler. The flag is put back right after. Fix: none
  planned; the window holds no secret beyond the agent's own memory, which
  any root crash dump has.
- **In direct mode, an unpinned app network outside Docker's default pools
  is not marked as the box's.** sg-caddy marks a client on the box by
  sg-edge, the pinned ranges and Docker's *default* address pools; with
  `default-address-pools` changed in `daemon.json`, an unpinned app
  network's containers are not marked, and an `ips` entry wide enough to
  hold that pool could admit one. Left for now: it needs the node to report
  its networks' subnets (a new report field, through the intake's checks).
  Meanwhile keep `ips` ranges clear of the box's address pools (install.md
  warns of wide ranges).
- **On a Docker in a pid namespace of its own, the tailnet pair stays off.**
  Its namespace's routes are read from the host's proc filesystem, which a
  daemon such as Docker Desktop's has no process of: the pair is stopped as
  `tailnet-route-unread` (fail closed). A nested, rootless or sysbox dockerd
  names pids of its own namespace, which the host may have as other
  processes: the agent compares the pid's network namespace with Docker's
  `SandboxKey` and stops the pair as `tailnet-route-foreign`. Fix: read them
  through a helper of SheerGlass's own in the daemon's pid namespace, or the
  routes of the `SandboxKey` namespace itself (`setns`), for nested dockerd.
- **A route on the tailnet whose spec or fragment can't be read leaves the
  tailnet edge** only where its list can't be told. A damaged fragment keeps
  the route there (its list is the spec's), and a damaged spec or access
  override keeps it as the stored sg-caddytailnet serves it, with the
  verifier table's entries for it. A route there that was closed, one of an
  app's `routes:` (to the box's host), or one whose stored config can't be
  read back answers nobody on the tailnet until its next deploy.
- **The tailnet's state volumes are recorded with the ingress node, not in
  `objects`.** `objects` is keyed by an app, and the platform has none; the
  names (`sg-tailnetstate-<hash>`, built by `internal/names`) are kept in
  `nodes.tailnet_states`, at most eight, for the drop after a server change.
  Fix: a record of the platform's own objects, if more of them need one.
  When that record can't be read, saving `tailnet.auth_key` starts it anew
  and the volumes it named stay on the node until removed by hand. Fix: the
  agent lists the node's `sg-tailnetstate-*` volumes, so the drop needs no
  record.
- **A key saved since the last join does not let `tailnet.control_url`
  change without a key.** The older rule that keeps a stored key from going
  to a server it was not made for refuses it first: a server change always
  needs a new key in the same save.
- **The verifier's key is never rotated.** Each ingress node's key is made
  once, in the default organisation's `_platform` vault, and kept. Fix: an
  operator's rotation that makes a new key and redeploys every gated app,
  the node's apply admitting by both keys meanwhile (the agent already
  does during an apply).

- **sg-tailnet's node key is in the clear in its state volume.** tailscaled
  keeps its machine and node keys in `sg-tailnetstate-<hash>` as files, as
  every Tailscale node does; root on the box, or whoever reads that
  directory, can act as the box's device on the tailnet. Fix: keep the state
  in a sealed store (tailscaled's `--state` to a secret store), or tell the
  operator to make the device's tag reach nothing but its own port 443.
- **A route's list changes by its file alone.** `routes.*.allow` has no
  dashboard override (`access set` is for services), as routes are an
  operator's and few. Fix, if operators ask: `routes.<name>.allow`
  overrides, through the same plan and digest as a service's.
- **No sign-in and no client certificates in front of a service.** A list
  admits by address, token or tailnet device; a person's sign-in
  (SheerGlass accounts, Cloudflare Access, OIDC) and mTLS are not offered.
  Fix: the IAM work, with the verifier as its hook (it already decides each
  request in one call).
- **Only a service on the ingress node can be exposed.** A deploy that
  exposes a service on another node is refused, as before. Fix: an
  encrypted path between nodes (the multi-server design).
- **The tailnet is the box's, not an organisation's.** Only the default
  organisation's apps may have a tailnet entry, through the box's one
  device. Fix: a tailnet node of an organisation's own, with its own key and
  control server, once it can't reach another's routes.
- **A box in direct mode with Cloudflare on keeps its app domains on the
  tunnel.** An app domain whose record SheerGlass wrote points at the tunnel
  and stays there; moving such a box's apps off the tunnel, to be served by
  the box with records pointing at it, is not done for the owner (Decision
  4). Fix, if wanted: a per-app or per-box choice that repoints the records
  and waits for the certificate before it moves a name.
- **The tailnet's policy can't say which people reach which route.** A
  tailnet entry admits every member the grant lets reach port 443, and
  `tailnet_tags` only tags. Fix: read Tailscale's application capabilities
  (a grant's `app`, in WhoIs's `CapMap`), so that the tailnet's policy names
  a route's people.
- **A new Caddy image stops the tailnet's routes.** sg-caddytailnet is made
  anew with sg-tailnet's namespace; the spike showed that a second Caddy and
  a switch of the Serve file's `TCPForward` would roll it with no failed
  request (S7). Fix: roll sg-caddytailnet so, as sg-cloudflared rolls.
- **DNS-01 covers only `public.hostname`'s zone.** A tailnet route or a
  direct app domain in another managed zone gets Caddy's internal CA (the
  tailnet) or HTTP-01 (direct), as `public.dns01_token` is meant for the
  hostname's zone alone. Fix: a token setting per zone, or say which zones
  the token covers.
- **The tailnet pair has IPv6 off.** sg-tailnet's egress is IPv4 only, so
  an IPv6-only DERP region, control server or host can't be used. Fix: an
  IPv6 egress for the pair that keeps its default route off the apps'
  networks (sg-edge with IPv6, with the same gateway priority).
- **A `DOCKER_API_VERSION` below 1.48 reads as an old Docker.** The agent's
  Docker client takes it from its environment, so the pair is refused as
  `tailnet-engine-too-old` and the node says to upgrade Docker, though the
  engine is new enough. Fix: ask the engine its version, and name the
  variable.
- **A gate's rate is shared by a whole egress.** The verifier counts a
  route's checks by the caller's /24 or /48, so callers behind one exit
  (carrier-grade NAT, WARP, Private Relay, Cloudflare Workers) share 500 a
  second, and one of them can have the others refused. Fix: count by token
  as well, once a token's MAC is known to be right.
- **A port written with a leading zero is octal.** YAML reads `port: 0702`
  as 450 (and `0x2BE` as 702); the checks and the dial use the same number,
  so nothing is bypassed, but the deploy says nothing. Fix: refuse a port
  not written in plain decimal, or say the number read.
- **A move of `public.hostname` in direct mode waits for its lookups.** The
  dry run and the save look every served name up first, up to 5 seconds for
  each 8: about 25 seconds for one organisation at its cap, more with
  several. Fix: look the names up once for the preview and keep the answer
  for the save, within a short time.
- **A route to the host in direct mode is pinned only on a simulated
  node.** `TestListOnOffChangedRecreatesNothing` runs the route steps in
  both modes by config hash; no Docker test serves a route to the host
  through sg-caddypublic. Fix: that step in `internal/ingress`'s docker rig.
- **A rollback doesn't name a token whose value changed since the
  upgrade (for v0.21.1).** `sheerglassd rollback` compares the lists, never
  the tokens behind them; the vault it puts back holds each secret's value
  from before the upgrade, so a token replaced since (after a leak, say), or
  deleted since, admits again, and the list looks the same. It can't happen
  on a rollback below v0.21.0, where every list is an opening already; it
  can from the first rollback within v0.21.x. install.md's "Rolling back an
  upgrade" says so meanwhile. Fix: name each service whose list names a
  token whose secret is newer in the running copy than in the one put back,
  or absent from the running copy (by its time of change, never its value);
  names only.
- **A file deploy that closes a list goes on without asking (for
  v0.22.0).** `sheerglass deploy` says what a changed list closes and opens
  (`closes:` and `opens:`) as it starts, and goes on; only `access set`
  shows a plan to confirm first, and `deploy` has no `--dry-run`. Ruling:
  this belongs to the no-downtime design's "every plan names its stops", so
  a person's deploy shows its plan (what it stops, closes and opens) and
  asks before it changes anything.
- **Refused callers are seen only in the edge's output.** A person who
  is told "we get 403" can't learn from the CLI or the UI what address
  SheerGlass saw: `sheerglass logs` reads apps only, and the edge's access
  log is on the ingress node (`sudo docker logs sg-caddy`, or
  `sg-caddytailnet` for requests over the tailnet, install.md's
  "What a refused request gets"). Fix: a view of an app's refused requests
  (time, host, the address matched, which kind of entry was missing),
  reachable by whoever may read the app's access, in the CLI and on the
  Domains page; never a header or a token.
- **A routes-only app's status is unknown for good.** An app with
  `routes` and no service runs no container, so `sheerglass ps` and
  `status` say `unknown` and the UI `WAITING` however its routes are
  served; a route's own state (served, or `route-closed` with its word) is
  in `status`'s warnings alone. `access show`, `sheerglass app` and the
  Domains page show each route with its list and gate word since v0.21.0.
  Fix: an app's state from its routes when it has no service (served, or
  closed with the word), on the app's page and in `ps`.
- **An ingress container that can't start is not named.** When `sg-caddy`
  (or another of the edge's containers) can't be created or started,
  `status` says nothing of it, `platform status` says only that the node's
  assignment "is not all applied yet; the deploys to it say why", and the
  deploys name only the app's containers; `ps` shows it with the state `-`.
  Only `journalctl -u sheerglass-agent` on the node says why. Fix: the
  node's report names the box's own containers that failed to apply, in
  SheerGlass's words, and `status` and `platform status` warn with the
  container's name and the reason's word.
- **`registry` is required for apps that build nothing.** A deploy is
  refused until `registry` is set, even when every service names an
  `image:` and nothing is pushed (install.md's settings reference says so).
  Fix: ask for it only when the spec has a service with `build:`.
- **A verifier that listens but that Caddy can't reach has no word.** A host
  firewall without the rule for `ingress.verify_port` (install.md's own
  case): every request with a token waits out Caddy's tries and gets 403,
  on every organisation's gated routes, and `status` is quiet, as the
  verifier listens. The agent can't tell cheaply: a probe from the host
  comes in on another interface than sg-edge's bridge, which the socket is
  bound to, so it would be refused whatever the firewall says, and a
  probe from inside `sg-caddy` needs an exec into it as root; and the
  verifier can't tell a firewall from a quiet hour, as Caddy asks only for
  requests that carry a token. Fix: count, per route, the requests with a
  token Caddy answered 403 for a failed check (its log), or have the
  verifier note a listed peer never let in while a gated route served a
  token request; report that as a word of its own.
- **After a server change, a joined device on the wrong server is not
  named.** When `tailnet.control_url` changed on a joined device, `status`
  says `tailnet-server-changed` alone: `tailnet-other-server` is never said,
  though the device runs on another server than the one named, or names
  none. And going from server A to B, then back to A before B joined, says
  the device "had joined no server yet", though it had joined A and comes
  back on A's state. No route opens either way (Task 15, n1). Fix: add
  `tailnet-other-server` beside `tailnet-server-changed` once its five
  minutes have passed, and word the return to a known server apart.

## First install by an outsider (v0.20.6)

- **install.md assumes LVM:** step 1's `host-setup-plan.sh` refuses a box without a volume group, and nothing says what to do there (a plain folder at `/srv/sheerglass` worked). Fix: a path for a box without LVM.
- **No private or local quick path:** `domain` and `registry` are required before any deploy, and nothing says what to set for prebuilt public images on a box with no domain. Fix: say it in step 11, or let a deploy of images that need neither go without them.
- **No checklist for a new organisation:** agents.md's "Organisations, members and tokens" does not say that a new organisation needs a node grant (`platform nodes grant`), the node key's approval and its own `domain` and `registry`, and before the grant `status` shows no node and no hint. Fix: the list in the docs, and a hint in `status`.
- **The invite's hand-over is silent:** `invite` prints only the code; the invited person also needs the server's address and the certificate pin. Fix: print them beside the code (or a line saying to send them).
- **A failed platform container is named by no command:** `platform nodes show` counts `3 failed` but no command names the container (`sg-caddy` here); the reason was in the agent's journal only. Fix: name the failed platform containers in `platform nodes show`.
