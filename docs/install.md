# Installing SheerGlass on a box

This installs the control plane (`sheerglassd`) and the agent
(`sheerglass-agent`) on one Linux server with a private address you choose (such as your
Tailscale IP, a LAN or a VPN address), and points the `sheerglass` CLI on
your laptop at it. It assumes:

- the box runs systemd and Docker 25 or newer, has a private address you
  choose for `listen` (Tailscale is the usual choice, not a requirement), and
  you have root on it;
- the box has an LVM volume group with free space for SheerGlass's data
  (or see "Without LVM" in step 1);
- you build the binaries on your laptop with `sh build.sh` (they land in
  `bin/linux-amd64/` or `bin/linux-arm64/`). `sh build.sh` first runs
  `gen`, which regenerates the web UI. On a cold cache, `gen` downloads the
  pinned Tailwind CSS binary into `~/.cache/sheerglass/` and checks it
  against its pinned checksum, so the first build needs network access.
  Plain `go build` needs neither the download nor the network.

Every `<angle-bracket>` value below is yours to fill in. Commands on the box
run as root unless they say `sudo -u sheerglass`.

SheerGlass never edits Docker daemon settings, never restarts Docker, and
never creates or resizes LVM volumes. The only host change it needs, the
data volume, is a plan you read and then run yourself (step 1).

## 1. The data volume: dry run, then `--apply`

`deploy/host-setup-plan.sh` makes the volume that holds SheerGlass's data
root, `/srv/sheerglass`: `lvcreate`, `mkfs.ext4`, an fstab entry and the
mount. Copy it to the box and do a dry run first. It only reads (`vgs`,
`lvs`) and prints the plan:

```sh
sh host-setup-plan.sh                       # defaults: --vg vg --size 300G
sh host-setup-plan.sh --vg <vg> --size 200G # sizes and names are flags
```

It refuses (exit 2) if the volume group has less free space than `--size`,
if the logical volume already exists, if `/srv/sheerglass` exists or if the
fstab already has an entry for it. Check `lvs` is unchanged after the dry
run. When the plan is right, the owner runs it with the same flags plus
`--apply`:

```sh
sh host-setup-plan.sh --vg <vg> --size <size> --apply
findmnt /srv/sheerglass
```

The fstab entry uses `nofail`, so the box still boots without the volume;
the agent unit has `RequiresMountsFor=/srv/sheerglass`, so the agent never
runs on an unmounted data root.

**Without LVM.** The script needs a volume group. On a box without one, give
`/srv/sheerglass` a filesystem of its own another way (a disk or partition,
`mkfs.ext4`, an fstab entry with `nofail`, then `mount /srv/sheerglass`), so
that a full data root can't fill the root filesystem. For a trial box, a
directory on the root filesystem works too: `mkdir -p /srv/sheerglass`
(`RequiresMountsFor=` is then met by `/` itself). Every later step is the
same.

## 2. restic, rsync and registry login

Install restic 0.16 or later from the distribution (for example
`apt install restic`) or from its release binaries, and check it runs:
`restic version`. SheerGlass runs it from `PATH` (`restic_path` in both
configs) and never installs it. Ubuntu 22.04 ships 0.12 and Debian 12
ships 0.14: there, take the release binary. An older restic still backs
up, but without `--retry-lock`, so where nodes (or a node and the control
plane) share one off-box repository, a backup fails at once while another
prunes or checks it; the agent logs a warning at start.

Install rsync the same way (`apt install rsync`) and check `rsync --version`.
The agent runs it for `sheerglass resource import volume`, which copies a
directory on the box into a managed volume (`rsync_path` in `agent.yaml`,
default `rsync`). SheerGlass never installs it.

A node's kernel must be Linux 5.10 or later (Ubuntu 22.04 has 5.15, Debian
11 has 5.10): from v0.20.5 the agent runs restic's backup of a volume and
rsync's copy into one where no link inside the volume is followed, which
needs `nosymfollow`. On an older kernel those are refused ("Links in a
volume" under Notes).

The agent pulls private images (GHCR) with the credentials in
`/root/.docker/config.json`. Log in **as root**, with a token that can read
packages:

```sh
docker login ghcr.io -u <github-user>
cat /root/.docker/config.json
```

The file must have a plain `auths` entry with an `auth` value for `ghcr.io`
and **no** `credsStore` or `credHelpers` key: the agent reads `auths` and
cannot use a credential helper. If a helper is set, remove that key from
`/root/.docker/config.json` (this is the Docker CLI's file, not the daemon's
settings) and log in again.

## 3. The sheerglass user, directories and configs

`sheerglassd` runs as the unprivileged user `sheerglass` and does not need
Docker. The agent runs as root (it uses the Docker socket, chowns volume
directories and runs restic over the data root).

```sh
useradd --system --home-dir /var/lib/sheerglassd --shell /usr/sbin/nologin sheerglass
install -d -m 0700 -o sheerglass -g sheerglass /var/lib/sheerglassd   # control plane state
install -d -m 0700 /var/lib/sheerglass                                # agent state
install -d -m 0750 -o root -g sheerglass /etc/sheerglass
install -m 0640 -o root -g sheerglass sheerglassd.example.yaml /etc/sheerglass/sheerglassd.yaml
install -m 0600 agent.example.yaml /etc/sheerglass/agent.yaml
```

The example files are `deploy/sheerglassd.example.yaml` and
`deploy/agent.example.yaml`. Before `init`, check `state_dir` in
`sheerglassd.yaml`; the file holds only four bootstrap keys (`org_default`,
`listen`, `state_dir`, `restic_path`), and the rest is step 6.

## 4. Binaries and units

From the laptop, copy `bin/linux-<arch>/sheerglassd` and
`bin/linux-<arch>/sheerglass-agent` to the box, then on the box (set
`listen` in `sheerglassd.yaml` first: the socket unit is written from it):

```sh
install -m 0755 sheerglassd sheerglass-agent /usr/local/bin/
sheerglassd install-units
sheerglassd release-config
systemd-analyze verify /etc/systemd/system/sheerglassd.socket   /etc/systemd/system/sheerglassd.service /etc/systemd/system/sheerglass-agent.service   /etc/systemd/system/sheerglass-update.path /etc/systemd/system/sheerglass-update.service   /etc/systemd/system/sheerglass-update-check.timer /etc/systemd/system/sheerglass-update-check.service   /etc/systemd/system/sheerglass-update-check.path
```

On systemd before 250, `verify` says that it ignores `TriggerLimitIntervalSec`
and `TriggerLimitBurst`; that is harmless.

`install-units` writes eight units and reloads systemd:

- `sheerglassd.socket`, which holds the `listen` address,
  `sheerglassd.service` and `sheerglass-agent.service`. The socket keeps the
  address open while sheerglassd restarts or is upgraded, so requests made
  meanwhile wait instead of being refused. After changing `listen`, run
  `sheerglassd install-units` again and restart both:
  `systemctl restart sheerglassd.socket sheerglassd`.
- The update units, which let the box upgrade itself to a signed release
  (see Upgrading). `sheerglass-update.path` starts
  `sheerglass-update.service` whenever
  `/var/lib/sheerglassd/upgrade-request.json` exists (also one written
  while the path unit was down), where the unprivileged sheerglassd writes
  the version it was asked for. The service runs
  `sheerglassd upgrade --request` as root, for at most 60 minutes. It
  removes the request first; should it ever fail to, systemd stops
  starting it after 10 starts in 10 minutes and the path unit fails (a run
  of refused requests in quick succession can do the same). A request
  file that waits more than 2 minutes is then reported as stuck: the
  Updates page and `sheerglass upgrade` say so, and a new request replaces
  it but is refused with the command to run. Recover with
  `sudo systemctl reset-failed sheerglass-update.path sheerglass-update.service
  && sudo systemctl start sheerglass-update.path` (the waiting request then
  runs); an upgrade does not revive a failed path unit. `sheerglass-update-check.timer` starts
  `sheerglass-update-check.service` (`sheerglassd upgrade --check`, as root)
  10 minutes after boot and then every 6 hours, with a random delay of up to
  an hour, to record the latest release and the list of security fixes.
  `sheerglass-update-check.path` starts the same service when sheerglassd
  asks for a check (see "Checking now"). Both services keep their state in
  `/var/lib/sheerglass-update/`. Only the path units and the timer are
  enabled; the services are started by them.

`release-config` writes `/etc/sheerglass/release.yaml` (root, 0644) unless
it already exists: the GitHub repository releases come from (`repo`), the
API (`api_url`, https) and the root public keys a release must be signed
by (`root_keys`), taken from the binary. The update units trust only
releases signed under those keys; changing them is a deliberate step, and
nothing overwrites the file. While the repository is private, the box also
needs a fine-grained GitHub token with read access to the repository's
contents: put it in `/etc/sheerglass/release.token` (root, 0600) and
uncomment `token_file: /etc/sheerglass/release.token` in `release.yaml`.
The token is sent only to the API host and never logged. Keep the file
under `/etc/sheerglass`: the release check runs with `ProtectHome=yes` and
cannot read one under `/home` or `/root`. A token file not owned by root, or
readable by anyone but its owner, is still used, with a warning in the
journal.

```sh
install -m 0600 /dev/null /etc/sheerglass/release.token   # only while the repository is private
$EDITOR /etc/sheerglass/release.token /etc/sheerglass/release.yaml
```

Do not start them yet.

## 5. `sheerglassd init`

```sh
sheerglassd init
chown -R sheerglass:sheerglass /var/lib/sheerglassd
chmod -R go= /var/lib/sheerglassd
```

`init` creates the state database and master key in `state_dir`, the
default organisation, your invite (written to `/etc/sheerglass/invite`,
mode 0600) and the box token (written to `/etc/sheerglass/box.token`, mode
0600, never shown: `sheerglassd upgrade` and `rollback` use it for their
health checks and audit records, and it reaches no other API route). It
prints:

- the **recovery key, shown once**. Store it **off the box** (a password
  manager). If the box is lost, it opens the control plane's off-box state
  backup and decrypts the secret vault in it, which holds every backup
  target's password (see "Recovering a lost box"). Once it is stored, run
  `sheerglass recovery-key confirm` so the status stops warning about it;
- your invite (also in the file): single use, valid for 72 hours. Step 9
  accepts it; the account it makes is an operator and the owner of the
  default organisation. If it expires before you use it, run
  `sudo -u sheerglass sheerglassd claim-owner --name <account>` instead
  (see "Upgrading a box that has an owner token");
- a join token (you can use it in step 7 instead of minting one, within
  24 hours).

An `init` that fails removes what it made, so you can run it again. `init`
makes nothing when the state directory already has a database, a master
key or a signing key (`audit.key`).

`init` also turns on automatic patches (`updates.auto_patch`): the server
installs signed releases that only fix things by itself, and never a new
minor version. To decide on each one yourself, run
`sheerglass settings set updates.auto_patch=false` once you are signed in. A
server set up before v0.19.0, or restored from a backup, keeps the setting it
had, which is off unless somebody turned it on.

The `chown` matters: `init` ran as root, and `sheerglassd` runs as
`sheerglass`. The `chmod` matters too: `init` ran with root's umask, so
`state.db` may be readable by others until you remove that.

**The state database is encrypted with the master key.** Secrets, env values,
specs, settings, audit details, run commands and outputs, and text that came
from outside are encrypted in `/var/lib/sheerglassd/state.db`. The database and
the master key together give everything.

**What encryption at rest protects, and what it doesn't.** It protects the
secrets against:

- a copy of the database without its master key (a stolen backup of
  `state.db`, a copy of the file on its own);
- a copy of the whole state folder, or of the disk, of a box whose master key
  is bound to a TPM (`bind-key`, below): the key is then not in the folder.

It doesn't protect them against:

- the control plane itself: code that runs as the server's user (`sheerglass`)
  holds the master key and can open every organisation's secrets;
- on a box whose key is not bound to a TPM (the default), a copy of the whole
  state folder or of the disk: `master.key` is in it, beside the database.

A copy of the database alone still shows:

- names, times, states and sizes: of organisations, accounts, apps, nodes and
  secrets, with their email addresses, client addresses, host names, image
  references and the names of env variables;
- how long each encrypted value is: its column holds exactly 39 bytes more.

So:

- keep `master.key` apart from every copy of `state.db`, and keep both 0600,
  owned by `sheerglass`, in the 0700 state directory; `sheerglassd` runs with
  `UMask=0077`, so files it creates stay that way;
- still treat a copy of `state.db` as private, and one from before v0.20.0 as
  plain text. The upgrade to v0.20.0 encrypts those in its own older backups
  ("Upgrading"); one that you copied elsewhere stays as it is. SheerGlass's own
  backup of the database goes only to restic repositories, which encrypt; keep off-box restic repositories' passwords in
  the vault, not beside them;
- anyone who is root on the box can read both files, and so every secret;
- encryption keeps the state from being read, not from being written. Whoever
  can write the state folder (`state.db` and the files beside it), or can put
  a snapshot of their own into the state's backup repository that is later
  restored, can take control of SheerGlass and, through it, read every secret.
  That has been so since v0.8.0. Guard the right to write both as closely as
  the master key: the state folder is the server's user's and root's alone,
  and the state repository's password and the recovery key give that right
  too.

**What is left to do, in one place.** The platform's Encryption page (and
`sheerglass platform encryption`, for operators) says whether old plain text is
still in the database, whether a key rotation is unfinished, where the master
key is and whether this machine could bind it to a TPM, whether older upgrade
backups wait for `check-recovery-key`, which nodes get secrets unsealed, where
`sg-otel` still has the Docker socket, and whether the Cloudflare token reaches
zones that SheerGlass doesn't manage. Each line that needs something names the
command to run on the box; the page itself changes nothing. A choice, such as
binding the key or giving `sg-otel` the socket back, is shown with its default.
`sheerglass status` and the Overview warn operators while the scrub hasn't run
(`scrub-pending`) or a rotation has been unfinished for a day
(`rotation-unfinished`).

**The first start of v0.20.0 takes longer.** It encrypts the old values, checks
each, and then writes the database file anew, so that no old plain text is left
in it. For most boxes that takes a few seconds, for a database of some hundred
megabytes a minute or more. Apps keep running. A request that comes in meanwhile
waits for 10 seconds at most and is then refused with `503` and the code
`starting`, which says how far the start is; nodes and browsers ask again by
themselves. The same is in `/var/lib/sheerglassd/start-progress.json`.

Both need free space beside the database for a while: up to 5.5 times its size, and
2.5 times what is in it for writing it anew alone. As much again must stay free
for the apps on that disk, 1 GB at most. Old copies of the database (below) are
removed first if they take that space. Without it:

- the encryption doesn't begin, and the server doesn't start. Its log says how
  much is needed and where. Free the space and start it again;
- writing the file anew is put off until a start finds the space. The server runs
  meanwhile, and its log says that old plain text is still in the file.

If another program fills the disk meanwhile, the work stops before it is full,
and the database is as it was.

If writing the file anew fails in another way, or a start is killed during it, the
server starts all the same. The next two starts try it again; after that a start
tries again once an hour has passed since the last try, then two, four and so on
up to a day (a last try dated in the future, as after the clock was set back,
leaves no wait): it is never given up. The scrub needs the database to itself, so it
runs only as the server starts, and never at the restart of an upgrade, a
rollback or a patch update, nor at the first start of another version: their
pause and their health check don't allow for it. The next start that is none of
these tries. The `scrub-pending` warning stays until it has run, with when
the next start tries. The operators are also told once a day
(`encryption.scrub_pending`), with how long the control plane would pause for it,
measured on this disk; apps don't pause. Rather than wait, do it by hand:

```sh
sudo systemctl stop sheerglassd.socket sheerglassd
sudo -u sheerglass sheerglassd scrub
sudo systemctl start sheerglassd.socket sheerglassd
```

With the master key bound to the TPM, only root opens it: run `sudo sheerglassd
scrub` instead. It gives what it made in the state folder back to the server's
user. `clear-setting` is the same.

A state backup, a restore or a rollback that was killed can leave a whole copy of
the database in that folder (`self-backup-...`, `state.db.restore`,
`.state.db.restore-...`). Each start removes them, and so does the command, but
only what SheerGlass certainly made. Anything else of such a name stays, and the
log names it: a folder with a date or a small number in its name or with another
file in it, a link, a `state.db.restore` that is a whole database, and a
`.state.db.restore-<number>` that an older release's rollback left, when the
number reads as a date. A rollback names its copy `.state.db.restore-sg-...`
now, which is always removed. If it holds a
copy that you don't need, remove it yourself. A copy under a name of your own
stays too, and nothing tells you of it.

This cleans the file, not the disk. Blocks that an older release gave back to
the disk, and those of SQLite's temporary files, which are in the state folder
while the start runs, keep their contents until something else is written there.
On an SSD nothing can overwrite them for certain. Only full-disk encryption
protects a disk that is stolen or thrown away.

**Containers from before v0.20.0 keep an old hash.** SheerGlass labels each
container with a hash of its configuration, its secret values included. The hash
is made with a key now. A container that was there before the upgrade keeps the
old one, made without a key, because changing a label means making the container
again. Its first change after the upgrade can still get such a hash, the next
one doesn't, so it can stay for years on an app that hardly changes. New apps
get the new kind at once.

Someone with the old hash can test a guess of a weak secret against it: whoever
can use Docker on the node, or has the node's token or the agent's files. They
can read the app's env, or the node's key, there anyway. Neither the API nor a
copy of the state database alone shows it.

## 6. Configs

Edit `/etc/sheerglass/sheerglassd.yaml`. It keeps only what `sheerglassd`
needs before it can open its database (every key is explained in the
example):

- `listen`: a private address you choose and port 7700: such as your
  Tailscale IP (`tailscale ip -4`, for example `100.x.y.z:7700`), a LAN or a
  VPN address. Nothing requires Tailscale. Never `0.0.0.0`: sheerglassd refuses
  to listen on all interfaces.
- `public_listen` (optional): where the public entry's listener binds: the
  edge network's (`sg-edge`) gateway address and port 7701. Use the gateway
  the network really has:
  `docker network inspect sg-edge -f '{{(index .IPAM.Config 0).Gateway}}'`.
  On a new box it is the first host address of the `ingress.edge_subnet`
  setting, `10.254.254.1:7701` with the default subnet. An `sg-edge` created
  before 0.11.1 got the first address of the edge's dynamic range instead
  (`10.254.254.128` with the default subnet); it is not recreated for that,
  so use that address there. On a new box `.128` is wrong: it is the first
  address Docker gives a container on `sg-edge`, so routing to it would hand
  the public entry's traffic to that container. `sheerglassd` accepts only
  those two addresses, and routes the public entry only to the gateway the
  ingress node's agent reports from Docker (0.11.1 agents report it with
  every report). When the reported gateway is another address the public
  entry is not routed, turning it on is refused, and `sheerglass status`
  warns `public-listen-not-gateway`, naming the reported gateway. Until the
  ingress node has reported one since sheerglassd started (an older agent
  never does) the route is kept as it is, neither added nor removed: turning
  the entry on is accepted but routes nothing yet, and `status` warns
  `edge-gateway-unknown`, saying the entry is on and waiting for the
  gateway. A 0.11.1 agent talking to an older server stops sending the
  gateway after the server's first refusal, until it restarts. A report of a changed gateway (sg-edge
  recreated, a reboot) re-routes at once, with no deploy. Since 0.11.2
  `sheerglassd` keeps the last reported gateway in
  `<state_dir>/edge-gateways.json` (0600), so a restart of `sheerglassd`
  routes as before at once, and it asks a node that has not reported since
  it started to report on its next poll (a 0.11.2 agent does; an older one
  reports at its next event, such as a deploy). `install-units`
  and `upgrade` warn too when this host's address in the edge subnet is not
  `public_listen`'s. Changing `ingress.edge_subnet` recreates `sg-edge`
  with its gateway at the new subnet's first host (`.1`): set
  `public_listen` to that and check it again with the command above. Leave
  it out and there is no public listener (every box that has not opted
  in). `sheerglassd` refuses a wildcard, a host name or an
  address outside the edge subnet, so the listener is never on all interfaces
  and `ingress.edge_subnet` cannot move away from it. The network does not
  limit who can reach the gateway; `sheerglassd` accepts only the ingress
  proxies' pinned addresses on it and answers 403 to anyone else. After
  setting or removing it, run `sheerglassd install-units` and
  `systemctl daemon-reload` *before* restarting: install-units writes (or
  removes) `sheerglassd-public.socket`. Enable it, then restart
  `sheerglassd` so it takes the socket:

  ```sh
  systemctl enable sheerglassd-public.socket
  systemctl restart sheerglassd.socket sheerglassd
  ```

  Not `systemctl enable --now sheerglassd-public.socket` while `sheerglassd`
  runs: systemd refuses to start a socket whose service is already active
  ("Socket service sheerglassd.service already active, refusing") and
  reports a failed job. It is harmless (the restart above starts it), but
  it looks like an error. On a host firewall, also allow the edge network
  to reach `public_listen` (see "Host firewall" in step 11). While its unit file
  exists, starting `sheerglassd.service` also starts the public socket (the
  service `Wants=` it), and a rollback starts the service again, which
  starts the public socket again even if you had disabled it, because the
  service's `Wants=` is not undone by `disable`. To keep it off, remove
  `public_listen` and run `sheerglassd install-units` (it disables the socket
  and deletes its unit file; if the disable fails it keeps the file and says
  so, and you run it again).
  The listener answers 404 to everything until the public entry is turned on.
- `state_dir`: `/var/lib/sheerglassd`.
- `org_default`: the organisation records belong to (default `default`).
- `restic_path`: the restic binary (default `restic`).

The domain, the registry, Cloudflare, ingress, backups, telemetry and service
sizes are platform settings. They live in the database and are set in step 11.

Edit `/etc/sheerglass/agent.yaml`: `node_name`, `server`
(`https://<tailscale-ip>:7700`: the join token carries the server's key pin,
so the agent trusts exactly that key; `http://` still works and is what an
agent from before pinning uses (a pinned token joins over https on the same host and port even then); for a token without a pin, list the server's
pin under `server_pins`, see `sheerglassd tls fingerprint`), `data_root: /srv/sheerglass` (required, an
absolute path), `location: datacenter`, `availability: always-on`.
A node that stops polling for 3 minutes raises a critical `node.down` alert
(a deploy that takes longer does not, nor does SheerGlass having been
stopped); a node set to `availability: best-effort` (one that may sleep, such as a
laptop) raises it as a warning instead.

Leave `docker_socket_images: []` (the default): the agent then binds the
Docker socket into no container ("sg-otel and the Docker socket" under Notes
says when to name an image there).

Leave `import_roots: []` for now. With it empty the agent refuses every
`sheerglass resource import volume`. Before an import (for the Galerie
takeover, before its step 4), set it to the narrowest directory holding the
source, such as `import_roots: ["/data/galerie"]`, restart the agent, and
empty it again when the imports are done. Whatever it says, imports never
read `/etc`, `/root`, `/home`, `/proc`, `/sys`, `/dev`, `/boot`, `/run`,
the agent's `state_dir`, the data root, `/var/lib/sheerglassd` or
`/var/lib/sheerglass`. The copy is given to the volume's owner without
following a symlink, even one the app swaps in while the import runs, so
no host file changes owner.

## 7. Join the agent

The agent's `join` registers with a running control plane, so start
sheerglassd first, then mint a join token **as the sheerglass user** (so the
database files keep their owner) and join:

```sh
systemctl enable --now sheerglassd.socket sheerglassd
journalctl -u sheerglassd -n 20          # "serving on <tailscale-ip>:7700"
sudo -u sheerglass sheerglassd join-token
sheerglass-agent join --token <join-token>
```

A join token is single use, and an unused one expires 24 hours after it is
minted; `join` with an expired token says so, and you mint a new one
(`sheerglassd join-token` here, `sheerglass join-token` from the laptop, or
the Nodes page). It registers a new node name only: node names are
unique on the box, whichever organisation's token registered them, and a
name that is already registered is refused. To re-register an existing
node (a reinstalled agent, a wiped state dir), mint a token for that name
in an organisation the node is granted to:

```sh
sudo -u sheerglass sheerglassd join-token --replace <node-name>
sheerglass-agent join --token <join-token>               # add --reset-state if join asks
```

The node keeps its id; its previous node token stops working. Its new key
is trusted by the organisation whose token it used, and by no other: on a node
granted to other organisations too, an owner of each must approve the key
before anything is sealed to it or sent to it (`sheerglass nodes approve-key
<node> <key-id>`, or the Nodes page, which show the key id). The change is in
the audit log of every organisation granted the node, and their owners are
told (`node.key_changed`). A node that had a key never re-registers without
one.

**While a re-registered key awaits an approval, the whole node waits**, for
every organisation with apps there, the token's own included: nothing is
sealed to it, its assignment poll answers 409 with the command, it runs on as
it last applied, deploys to it are refused with the reason, and runs queued
for it fail. The way out is the approval of each organisation's owners: an
organisation that holds out with apps on the node keeps it waiting, as nothing
changes the node meanwhile (taking its apps off it would too), its grant can't
be revoked while it uses the node, and no operator can approve for it. Ask its
owners. An organisation that holds out with nothing on the node an operator
can take off it (`sheerglass platform nodes revoke <node> <org>`), and the node
goes on.

**A grant waits for the organisation's approval too.** An operator's
`sheerglass platform nodes grant <node> <org>` lets the organisation use the
node only once an owner of it approves the node's key as it is (`none` for a
node with no key), unless that organisation's own join token registered the
node: `nodes approve-key`, as above, and its owners are told
(`node.key_changed`, critical). Until then none of its apps is placed there (a
deploy that only that node fits is refused with the command), nothing of its is
sealed or sent to the node, and the node goes on for every other
organisation. A grant revoked and made again waits again. A grant made before
v0.20.0 is kept as it was, unheld: revoke and grant it again to have it wait.
A move of an app
grants its target organisation the app's node without waiting: an owner of
that organisation makes the move. A move takes no approval of a key, though:
while the target's approval of the node's key is awaited (its grant waits, or
the node re-registered with a key that not every organisation granted it has
approved), the move is refused with `nodes approve-key` and the key id, and
changes nothing; approve, then move again. Another organisation's waiting
grant stays its own: a move never makes the whole node wait.

**Each organisation's share of a node.** A node's assignment is sealed as one
value, of at most 64 MiB, so the organisations granted a node share what it
holds: their apps' parts there may together take half of it (32 MiB), the
rest left for the box's platform. Each organisation's share is that over how
many organisations the node is granted to. An app's part is what it takes of
the assignment as it is sealed, at most: its containers with their secret
values sealed (a short secret takes about 200 bytes), a route for each
service (8 KiB) and a network's entry (2 KiB), and a backup job for each
volume and database, with the organisation's targets at their longest (about
13 KiB with a repo of 1024 bytes and a password of 4 KiB, the most a save or
a secret takes). A deploy (or a move into the organisation) that would take
its apps past their share of a node is refused before anything is stored,
with the sizes and the node named; the other organisations deploy as before.
A deploy that doesn't grow the organisation's part goes, also when a grant
since made its share smaller. What takes room is mostly env values, secrets
and files, services and resources: make them smaller or fewer, or keep fewer
of the organisation's apps on that node.

**What a node that awaits an organisation's approval still gets of it:** the
stop of a run of that organisation (its id alone), nothing else: no
assignment part, run, registry login, log read, volume copy, backup or import
request, or audit log head of it. What the node sends is still taken: its
reports, and the results of what it already runs.
`--reset-state` sets the old assignment aside as
`assignment.json.bak-<time>`; it holds secret values, so the agent overwrites
and removes it once it has applied its new assignment without an error (from
v0.20.0). To keep one, copy it elsewhere before the agent runs again. On an
SSD or a copy-on-write file system (btrfs, ZFS) the old blocks may stay all
the same, as with every file that is overwritten.

The agent keeps what it made in `/var/lib/sheerglass/containers.json`: the
ids of the containers it created and the names its assignments gave, with
the id of each one's app. That, not a container's labels, which an image can
carry, is how it knows its own. When the file is lost, the agent judges a
container it does not know by its labels: one whose labels are all its
image's, as one somebody made from that image would be, is not
SheerGlass's, and stays as it is. A file that can't be parsed is set aside
as `containers.json.bad-<time>` and reported in the agent's log; one that
can't be read is reported and left in place, and nothing is written over it
until the agent restarts.

The agent's backup state (`backups.json`) names each repository by a keyed
hash, with a random key in `/var/lib/sheerglass/names.key`, never by its URL
or a plain hash of it, which would let anyone who reads the file test a
guessed password. The first run of v0.20.0 renames what an older agent
wrote, keeping every last run, prune, check and size, and overwrites the old
file's blocks first (with the same caveat). If `names.key` is lost, a new one
is made; one that can't be read is set aside as `names.key.bad-<time>`, with
an error in the log. At worst a check or a size measurement runs early then.

## 8. Start the agent

```sh
systemctl enable --now sheerglass-agent
journalctl -u sheerglass-agent -n 20
systemctl enable --now sheerglass-update.path sheerglass-update-check.timer sheerglass-update-check.path
```

The last line turns on upgrades on request, and the release check, regular and on request;
leave it out (or `systemctl disable --now` them later) to upgrade only from
the laptop.

The agent never stops or removes a run's container
(`sg-<prefix>-<app>_run_<hex>`, or `sg-<app>_run_<hex>` for an app that
keeps its legacy names) while reconciling. While a run is using an app's
network, a deploy that changes that network's subnet fails for that app,
which is held back as it runs, the network and the run included; the
node's other apps, of every organisation, are applied (before v0.20.5 the
node's whole apply was refused). The error names the run and the command
that stops it, `sheerglass runs stop <id>`. The agent applies the change
again on its own once the run ends (within a poll, about 30 seconds).

A run's container carries `sheerglass.managed=true`, `sheerglass.run=<run id>`
and `sheerglass.run.deadline`, and is left alone by deploys, rollbacks and
reconciling. The control plane keeps the last 256 KiB of a run's output.

The agent runs at most 8 runs at once per node; further runs stay queued
on the control plane until a slot is free. It stops a run at its deadline (SIGTERM, then SIGKILL after 10
seconds) and when asked to, and removes each run's container once its end
is recorded. A run container the agent finds after a restart is picked
up and reported started: its output is followed from then on, marked
`[output may be missing while the agent restarted]`, and one that already
exited is recorded from its exit code. The agent's own log names runs,
apps and states, never a command's output or env.

`sheerglass cp` is served by the agent as root, but reads only a `volume:`
resource's directory (never a Postgres resource), and only read-only: each
path is resolved through an `os.Root` on the volume, so a symlink on the
way is followed only while it stays inside the volume, a symlink named by
the path is refused, and a symlink inside a copied directory is sent as a
symlink, never followed; a file is checked
through an `O_PATH` descriptor before it is opened, a directory is opened
with `O_DIRECTORY`, and FIFOs, sockets and devices are skipped. A run the
node took but did not start within an hour is marked failed ("lost").

## 9. Verify from the laptop

Create `sheerglass/cli.yaml` in your user config directory (`~/.config` on
Linux, `%AppData%` on Windows):

```yaml
server: https://<tailscale-ip>:7700
token_file: <path-only-you-can-read>
```

The address is `https://`: since v0.20.0 the CLI speaks plain `http://` only
to this machine (`localhost`, `127.0.0.1`, `[::1]`), so the box's own
address is refused over `http://` even on the box. The private listener's
certificate is pinned, not checked against a certificate authority: read its
pin on the box with `sudo -u sheerglass sheerglassd tls fingerprint` (see
"TLS on the private listener"). Then accept the invite from
`/etc/sheerglass/invite` with that pin, which is saved in `cli.yaml`:

```sh
sheerglass accept-invite <code> --pin sha256:<64 hex>
```

It asks for an account name (`owner`, `sheerglass`, `system`, `box`,
`anonymous`, `operator` and `root` are reserved) and a password (twice), prints the
authenticator URI once and asks for a code from it, then signs in and
writes a 12-hour token to `token_file`. Later, `sheerglass login` signs in
again, and `sheerglass org use <slug>` moves that sign-in to another of your
organisations without asking again.

`sheerglass status` should show the node with its arch, `no apps`, and,
until the state has an off-box backup, the warning
`SheerGlass state: not backed up off-box`.

To back the state up off-box: store the target's repository password with
`sheerglass backup secret set <PASSWORD_SECRET>` (read from stdin), then
add the target to `backup.targets` and set `backup.self_target` to its name
(step 11 and the reference below). Once `backup.self_target` names the
target, and it is marked off-box (`"offbox": true`), its password is the
box's own, and only an operator replaces it, with
`sheerglass platform secret set <PASSWORD_SECRET>`. A password can't be
deleted while `backup.targets` names it; once no target does, `sheerglass
backup secret delete <PASSWORD_SECRET>` deletes it, and the backups made with
it can't be opened any more. Its entry in
`backup.targets` needs an operator to change or remove whether or not it is
marked off-box. No restart is needed. The off-box copy of
`state.db` is a restic
snapshot, encrypted with that password; it is as secret-bearing as the
database itself. Each state backup also gives the repository a second
restic key, worked out from the recovery key, so that on a new box the
recovery key alone opens it: write the target's `repo` down beside the
recovery key, with whatever restic needs to reach it (for `s3:` the access
keys, for `sftp:` the ssh key). See "Recovering a lost box".

**Backup targets.** A target's `repo` is any restic repository. `sftp:`
(the ssh key of the user the server or agent runs as) and `rest:` (a password
in the URL is kept in the vault) need nothing more than the target's
password. `s3:`, `b2:`, `azure:`, `gs:` and `swift:` also need the cloud's
access keys, which SheerGlass doesn't keep: restic reads them from the
environment it runs in.

**Keys for a cloud repository.** Restic runs in the server's environment for
the control plane's own backup (`backup.self_target`), and in each agent's
for the backups of apps on its node, so the keys go to both units with a
systemd drop-in. The variables are, for `s3:`, `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY`; `b2:`, `B2_ACCOUNT_ID` and `B2_ACCOUNT_KEY`;
`azure:`, `AZURE_ACCOUNT_NAME` and `AZURE_ACCOUNT_KEY` (or
`AZURE_ACCOUNT_SAS`); `gs:`, `GOOGLE_PROJECT_ID` and
`GOOGLE_APPLICATION_CREDENTIALS`; `swift:`, `OS_AUTH_URL` and the rest of
restic's `OS_*` set. For `s3:` on the server:

```sh
sudo mkdir -p /etc/systemd/system/sheerglassd.service.d
sudo install -m 600 /dev/null /etc/systemd/system/sheerglassd.service.d/backup-keys.conf
sudoedit /etc/systemd/system/sheerglassd.service.d/backup-keys.conf
#   [Service]
#   Environment=AWS_ACCESS_KEY_ID=<access key id>
#   Environment=AWS_SECRET_ACCESS_KEY=<secret access key>
sudo systemctl daemon-reload && sudo systemctl restart sheerglassd
```

and the same in `/etc/systemd/system/sheerglass-agent.service.d/backup-keys.conf`
on every node whose apps back up there, restarting `sheerglass-agent`. Restic
also finds keys that an instance role or a credentials file in root's home
gives it, so SheerGlass refuses nothing for want of them: where a unit's
environment lacks the variables, the Backups page, `sheerglass backup status`
and `sheerglass status` say so, naming the variables and the drop-in (never a
value), until a backup to that target succeeds; and a run that fails there
says it first, raising `backup.failed`. Restores and reads of a repository
always run.

A `repo` that is a local folder (a mounted second disk, say) works only
once the unit that writes it may write there: the server's unit
(`ProtectSystem=strict`) writes only `/var/lib/sheerglassd`, and the agent's
only `/var/lib/sheerglass` and `/srv/sheerglass`. Until then a backup to it
fails at once, naming the folder. For the state backup to
`/mnt/offbox/restic`, owned by the server's user:

```sh
sudo mkdir -p /mnt/offbox/restic && sudo chown sheerglass:sheerglass /mnt/offbox/restic
sudo mkdir -p /etc/systemd/system/sheerglassd.service.d
printf '[Service]\nReadWritePaths=/mnt/offbox/restic\n' | sudo tee /etc/systemd/system/sheerglassd.service.d/20-backup-folder.conf
sudo systemctl daemon-reload && sudo systemctl restart sheerglassd
```

For app backups to such a folder, give the agent the same line in
`/etc/systemd/system/sheerglass-agent.service.d/20-backup-folder.conf`.
A folder on the box's own disk is no off-box copy: mark it `offbox` only
when the disk can be taken away from the box.

To copy every app's volumes and databases off the box as well, set
`backup.offbox_default` to an off-box target (the same one or another):
each resource whose spec names no `backup.offbox` of its own is then backed
up there too, besides its node's local repository. Each organisation has
its own local repository on a node, with its own password: the default
organisation's is `backups/restic` under the node's data root, as it always
was, and any other organisation's is `backups/restic-orgs/<organisation id>`. An
`sftp:` target runs ssh as the user doing the backup: `sheerglass` for the
state (keys in `/var/lib/sheerglassd/.ssh`), root for volumes and databases
(`/root/.ssh`). Accept the host key once by hand as each user.

One repository is shared by every resource backed up to its target, and by
every node (and the control plane) using that target. After each backup a
resource's old snapshots are forgotten (7 daily, 4 weekly, 6 monthly kept);
the data they leave unused is pruned once a week per repository, on Sunday
at 04:00 after the weekly checks (the control plane prunes its target once
a week too). The weekly check reads a twelfth of the repository's data, a
different twelfth each week, once per repository whatever the number of
resources. A command that finds the repository locked by another waits up
to an hour for it. A resource's size is measured once a week; between
measurements it grows by what each backup added.

A node runs its backups, checks and prunes one at a time, and the
organisations on it take turns, one piece of work each (a backup or a check
of one resource, an import, a restore): one organisation's work holds
another's back by one such piece at most, never by all of it, whatever the
number of its apps and volumes. Work asked for or come due meanwhile joins
its organisation's turns. Within them, work asked for runs in the order it
came, behind what was queued before it, so asking again and again holds
nothing back; a run or check asked for again while the same one still waits
is run once and answers both. Scheduled work runs dumps first, then volumes,
then weekly checks; imports, restores and full checks asked for let the
scheduled work queued after them go first. The weekly prunes run once the
work that was due with them and every weekly check are done, whatever is
asked for meanwhile. Each piece is bounded: a database's dump waits at most 10 minutes for a table another
session keeps locked (`pg_dump --lock-wait-timeout`), and one backup of a
resource (to all its targets), one scheduled check or one prune is stopped
after 6 hours. It then fails with that reason, raising `backup.failed`, and
the node goes on with the next. What it ran ends with it: the dump runs in
the database's container under `timeout`, set to what is left of the job's
time, so it ends there and leaves no session open, and from v0.20.5 a
command the agent runs in a container (a dump among them) whose job ends
early, or whose agent stops, is ended there at once (SIGTERM, once the
agent checked that the process is that command's in that container; on a
Docker in another pid namespace, such as Docker Desktop's, it is left to
its `timeout`); restic is asked to stop
(SIGINT, as Ctrl-C), which removes its lock and ends the ssh or rclone it
started, and is killed 30 seconds later if it has not. The next restic command
on that repository removes stale locks first (`restic unlock`, never
`--remove-all`; restic takes a lock as stale when it is over 30 minutes old,
or when it comes from the same hostname and its process is gone, so nodes
that share a repository need hostnames of their own), after a restart of the
agent too: from v0.20.5 the agent
keeps the mark in its state folder (`restic-unlock.json`, the repository by
a keyed name only), and writes it before each restic
command starts, and takes it away once restic exits by itself (which
removes its lock), so one killed (the out-of-memory killer, the agent or
the box gone) is followed by the unlock too. A full check asked for (`sheerglass backup check --full`),
an import and a restore are stopped after 24 hours, as above. Should a
large volume's first backup to a slow target need longer, raise the limit
in that node's `/etc/sheerglass/agent.yaml` (`backup_timeout: 12h`, or
`backup_long_timeout: 72h` for imports, restores and full checks, each at
least `1m`) and restart the agent.

## 10. Open the UI

The web UI is served by `sheerglassd` on the same address and port as the
API, so there is nothing more to install or open. From a browser on a
machine that can reach that private address (for example one on your
tailnet), open:

```
http://<tailscale-ip>:7700/
```

Sign in with your account name, its password and a code from your
authenticator app. The old owner token (from before accounts) and every other API token are
refused by the UI: they work for the API only. A box with no account yet
shows the command to run on the box, `sudo -u sheerglass sheerglassd
claim-owner --name <account>` (see "Upgrading a box that has an owner
token"); the account it makes is confirmed from the sign-in page's "Set up an
authenticator" link or with `sheerglass login --confirm`. An invite works in
the browser too: open its link (`/invite/<code>`, or `/invite` and paste the
code), choose a name and a password, add the secret shown (as a QR code and
as text, once) to an authenticator app, and confirm with a code from it.
Signing in starts a session in your first organisation (by name) in that
browser; the password is not kept. A session ends after 12 hours without
use, or 7 days after sign-in, whichever comes first; the session that
follows one whose organisation you deleted or left keeps both that end and the
count of codes tried in it. In the **Account**
menu, **Sign out** ends this browser's session; **Sign out everywhere** ends every session of your
account, in every organisation, denies the access you approved for an
agent that has not taken it yet (and a sign-in under way at that moment gets
no session), and ends every open invite you made. It leaves sign-in tokens and the access agents already hold:
changing the password ends those.

**The proof of who you are.** What leads to a secret's value from a web
session needs a session that proved who you are within the last 15 minutes:
the sign-in that started it, or a code from your authenticator entered there,
which gives another 15. Switching organisation ends the proof (the session has
proved nothing there yet), and a change of password ends the proof of the
session it keeps. Past it, the form asks for a code, or the Env page takes
one. Wrong codes count toward your account's limits as a sign-in's do. The
proof covers, in the web UI:

- showing a secret's value, and downloading an app's secrets as a `.env` file
  (its Env page);
- querying a database (its Resources page), and copying files out of a volume;
- a run given secrets (Run a command, with a secret ticked) or of a service
  whose env holds secrets, and reading the
  output of a run whose env holds secrets or of a database query;
- making a token, an integration token or an agent's access whose scopes
  include `secrets` or `admin`, which could read the values on their own, and
  a token or an integration token with `write`, which could get a webhook's
  signing secret;
- an invite, or a role given to a member, that reads secrets (owner or admin);
- an operator's: a join token (a plain one, and above all one that replaces a
  node), an operator invite, making an account an operator, granting a node
  to an organisation, and approving a node's new key, which let a node or an
  account receive the secrets;
- an operator's recovery of an account: unlocking it, and resetting its
  authenticator, which lets the next sign-in with the password alone set up
  a new one;
- moving an app into another organisation (its Move dialog): its secrets go
  with it, and that organisation's members who read secrets then read them;
- a webhook channel, and a new secret for one: its signing secret is shown
  once;
- a backup target that is new or has another repository, and another control
  plane backup target (Settings): backups carry the apps' data, and the
  control plane's the state and its recovery key.

It doesn't cover:

- a token's own use, and so the CLI and the API: a token is a credential of
  its own, and is never asked;
- what an app's own code does with its secrets: a deploy and a scheduled or
  started job still run with the service's env, so a deployer's image can
  print or send it;
- an app's logs, and the output of a run whose service holds no secret now:
  `logs.read` is a deployer's, who holds no `secrets.read`, so the proof
  could not keep from them what an app prints (keep secrets out of what an
  app writes);
- approving an agent's request, which asks for a code of its own, within
  5 minutes, whatever the proof.

A query's own session logs none of its SQL, and its statements end before the
run's timeout, or when the run is stopped (postgres 14 and newer), unless its
SQL sets the time otherwise (the read-only role may not change what is
logged; the owner, who runs a query that may write, may change both); what
other sessions and the server log can still name a statement (a deadlock's
report, a crashed process), and a commit that went through before stays (see
"Reaching an app's database and secrets" below, and "Query a database" in
docs/agents.md).

Each value shown, download and query is in the audit log, by name (a query by
a fingerprint of its SQL), never with a value.

The **Account** page changes your password (**Change password**: the current
one, a code from your authenticator and the new one, twice), as
`sheerglass account password` does. The new one follows the invite's rules
(at least 12 characters) and differs from the current one. A change ends your
other sessions and sign-in tokens, in every organisation, and the access you
granted agents (they ask you again), unless you tick **Keep the access I
granted agents** (`--keep-grants`). Every open invite you made ends too, in
every organisation. It keeps this session and the API tokens
you created: review those on the Tokens page (`sheerglass tokens`) when the
password was known to someone. Your verified address gets a mail
saying the password was changed, and each of your organisations finds
`account.password_changed` in its audit log. An operator of no organisation
has no Account page and uses the command. No one, an operator included,
changes another person's password.

The same menu holds the **theme**: **System** (the default) follows the
computer's light or dark setting, **Dark** and **Light** stay as chosen. The
choice is kept in this browser, for the address you opened: the private and
the public address each have their own. A page always prints in light.

When a change fails, a message says why, and stays until you dismiss it or
open another page. If it asks you to reload, the change may have been saved:
look before you do it again.

**New app** on the Apps page makes an app from a name and a first secret, for
one that needs its secrets before its first deploy. It is listed as "Not
deployed" until then. **Secrets** holds only what SheerGlass itself uses for
the organisation; an app's own are on its page.

The bell and the sidebar's **Notifications** show how many of your
notifications are unread, and open your inbox; the organisation's channels and
rules are beside it.

An invite for an organisation you are not yet in can be accepted with the
account you have: open its link while signed in and choose **Join with
this account** (or run `sheerglass accept-invite <code>` signed in). Your
account becomes a member with the invite's role, and the browser moves to
that organisation. Owners and admins make a new organisation from **New
organisation** in the top bar (a slug and a name); they become its owner,
and the browser moves to it.

With more than one organisation the top bar has a switcher. It lists only
the organisations you are a member of, an operator's too: operators see
other organisations through the Platform pages, not by switching. A switch
moves every tab of the browser: a page still open on the organisation you
left changes nothing any more (403), in either organisation; reload it. The
sidebar's **Members** page lists the organisation's members, one row per
role: on the whole organisation or on one app. Owners change an
organisation role, give a role on the organisation or on apps, remove one
role, or remove a member altogether there; owners and admins make invite
links (single use, 72 hours, shown once, at most your own role, on the
organisation or on the apps ticked). An app's Settings section lists who
has access to it.
**Tokens** lists API tokens (yours; owners and admins see all), makes new
ones (shown once) and revokes them. **Account** (the top bar's menu) shows
your role and leaves the organisation. A control shows only to a session
whose role allows it, and the server checks every action again.

A member whose roles are all on apps (app-scoped) sees a shorter sidebar:
**Apps**, **Notifications**, **Tokens** and **Approvals**, with **Account** in
the top bar.
Their apps' pages work as for anyone with their role; every other app
answers 404, as one that does not exist. Nothing of the organisation
itself is shown to them: not the node, the update notice, the setup
checklist (beyond deploying a first app), the control plane's own backup,
the audit chain's badge, the platform's secrets, the managed zones (the
domain form takes a whole host) or who else has access; Members, Nodes,
DNS, Secrets and Settings answer 403. The CLI and the API answer them the same way:
lists (`apps`, `status`, `backup list`, `audit`, `tokens`, `grants`) hold
only their apps, any other app is `app "<name>" not found`, and an
organisation route answers 403 `forbidden: this needs the <perm>
permission at organisation scope` (see [docs/agents.md](agents.md),
"Permissions and roles"). `sheerglass login` works for them as for anyone,
and a token they make on **Tokens** is limited to their apps.

A **viewer**, on the organisation or on an app, reads no app logs: an app's
output can carry its secrets, and SheerGlass has no redactor for it yet. An
app's own sidebar shows them **Metrics** (CPU and memory, no log lines) in
place of Logs and metrics; the main sidebar shows Logs only to whoever reads
the logs of at least one app, and a link to a log stream answers 403 as any
missing permission does. Give a person who needs logs the deployer role. A
viewer's token made before v0.19.0 is kept, and its log reads are refused.

A **deployer** can make the app's code read the secrets the app already has:
deploying runs the deployer's image with them, and its output reaches the logs
a deployer reads. The `secrets.read` that `sheerglass run` needs for a service
with secrets is no boundary against that. This is SheerGlass's current choice:
deploying an app means being trusted with its secrets, so give the deployer
role only to people who may have them.

An **operator** account also sees a **Platform** group at the foot of the
sidebar, under its own label: **Overview** (what needs attention, and every
node's disks, memory and state: see "Looking after the nodes" below),
**Organisations** (each one's members and roles, its apps
and their state, and its counts: never env, secrets, logs or its own audit),
**Nodes**, **Hosts**, **Notifications** and **Cleanup** (the box's own),
**Accounts** and **Platform audit** (the `_platform` log, filtered by actor
and action). An operator that belongs to no organisation (one made by an
operator invite) lands on `/platform` after signing in and has only those
pages. The account list counts each account's wrong authenticator codes
after its right password in the last 15 minutes (someone who sent them knows
the password; ten from one address refuse that address's codes for 15
minutes; a code from a place the account signed in from before, on the same
listener, is checked at once; codes from new places are checked one at a
time, at most one waiting from each network and four networks at once, so
that a new place can be refused while strangers keep those taken, and once
twenty wrong codes came from new places within a day, a network's next code
waits a minute after its last and the account's are checked one a minute
at most; see "Signing in while someone has the password") and has the row
actions: unlock
(clears the failed sign-ins and wrong codes), reset the
authenticator, make or remove an operator; the page also makes an operator
invite link (shown once). Each asks for a reason, then shows what it will do
and waits for your confirmation; the reason is written with the change to the
`_platform` log. Anyone who is not an operator gets a 404 for every
`/platform` page. These are the same operations as `sheerglass platform ...`
and `sheerglass invite --platform`.

**Looking after the nodes.** **Platform, Overview** starts with what needs
attention, the critical first: a disk that fills, a node that is gone or whose
Docker doesn't answer, SheerGlass's own backup, the public entry's certificate,
an older agent, a failed cleanup, a missing authenticator. Below it are all
nodes, the worst first. A node's name opens its page: its disks, how much of
them each organisation's volumes take, and buttons to clean up its images and
to grant it to an organisation or take it back. `sheerglass platform status` and
`sheerglass platform nodes show <node>` say the same. A figure is one of three:

- **Fresh**: the node is online and reported in the last 25 minutes. Only
  fresh figures raise an alarm and count in the disks' total, which says how
  many nodes it is of.
- **Old**: the last one known, with a striped bar, "Old" and its age. The node
  is offline, its report is late, or SheerGlass just restarted and waits for
  the next one. When Docker doesn't answer on a node, its disks can't be
  measured, and nobody knows how old the figure is.
- **Unknown**: there is none, and the page says why. It doesn't mean that all
  is well. An agent older than v0.18.0 reports no disks.

**Set aside** is what the containers' limits add up to, not what they use: a
node can be calm with everything set aside, or busy with little. A container
without a limit isn't in it and may take any amount; the pages count those.
What is really in use of the memory and the processor isn't measured for a
whole node yet.

Both pages read their figures again once a minute while they are open, and say
when they did. That doesn't keep you signed in: 12 hours after you last did
something the session ends, as on any page.

The private listener speaks plain HTTP, so keep it on a network you trust or
that encrypts for you (a Tailscale tailnet's WireGuard, a VPN, a LAN you
control); the session cookie there is not marked `Secure`. It is `HttpOnly` and
`SameSite=Strict`, every change needs a per-session CSRF token from the same
origin, and pages carry a strict Content-Security-Policy. Open the UI by
exactly the address in `listen` (your private address and port, such as the
Tailscale IP), not a MagicDNS name or any other host name: sign-in and every
other change made through another host name are refused, which guards
against DNS rebinding. The API (`/v1/`) refuses a browser (421) that reaches
it by any name but that address or an IP address; the CLI and the nodes
send no browser headers and may use a name. On the public listener it is the other way round: open
it by the public hostname (`public.hostname`) only, over https.

The private listener also answers TLS on the same port, with a certificate and key
that sheerglassd makes on first start under `<state_dir>/tls` (the key is
0600, owned like the state directory). `sudo -u sheerglass sheerglassd tls
fingerprint` prints its pin; `sudo -u sheerglass sheerglassd tls rotate` makes
a new one. Plain HTTP stays on until the setting `listen.plain_http` is turned
off; the web UI and the upgrade health checks work over TLS (the browser
must trust the certificate or be told to proceed). The self-backup does not
include the key, so a box rebuilt from backup gets a new pin.

### Reaching an app's database and secrets

Two permissions on an app lead into what it keeps (v0.20.6 on):

- `db.read` reads its database: a read-only query, `sheerglass db query
  <app> -- "SQL"`, or the **Query…** box in a database's Actions on the
  app's Resources page, without the **Let it write** tick. Owners, admins and
  deployers hold it; viewers do not.
- `secrets.read` reads its secrets: showing one (`sheerglass secret reveal`,
  **Show** on its Env page), downloading them all as a `.env` file
  (`sheerglass secret export`, **Download .env**), and a query that may write
  (`--write`, **Let it write**), which needs `deploy` too. Changing a secret
  needs `secrets.write`. Owners and admins hold both; deployers and viewers
  do not.

Whoever holds `secrets.read` and `deploy` queries as the database's owner, a
superuser, read-only by default (which its SQL can turn off), as before
v0.20.6. A read-only query of whoever holds `db.read` without both (a
deployer, a `db.read` token or agent, a token without `deploy`) runs as the database's **read-only
role**, on postgres 14 and newer: a role SheerGlass makes in the database
the first time one is asked for, named `sg_read_<data>_<hash>` after the
app's data (a rename or a move keeps it). Before each such query, the
database's owner sets the role up again in the same throwaway container: a
login with SheerGlass's own password for it, no superuser or other power, a
member of no role, the owner of nothing (its large objects and temporary
objects removed, never handed to another role), no right of its own but
`SELECT`,
at most 3 sessions at once, read-only transactions, a `search_path` of
`pg_catalog, public`, a `temp_file_limit` of 1GB (which it can't lift), a
60-second `idle_session_timeout`, nothing of its sessions in the server's
log, and `SELECT` on the tables, views and sequences of every schema that is
not postgres's own. It reads the app's data and nothing more: not the
server's files or programs, not another role's rights, not `pg_authid` (the
passwords' catalog), and it writes, creates and alters nothing, even with
read-only transactions turned off. What was done to it in between (a changed
password, a role or a right granted to it) is undone by the next query. Its
password is kept in the vault, apart from the app's secrets: no list,
export, show, copy or deletion of a secret reaches it, it goes with the app
when the app is removed or moved, and it is set with its SCRAM verifier, so
it is in no statement, log or answer. The grants show in the database
(`\dp`) and in a `pg_dump` of it; a restore with `--no-acl`, as SheerGlass's
own are, leaves them out.

Its sessions end with its run. When psql ends, or the run is stopped, the
run ends the role's sessions from its own container, as the owner; when a
run was stopped or timed out (its container may have been killed
before it could), SheerGlass starts a short run of its own, audited as
`db.query.end`, that ends every session of the role; and a read-only query
that starts when no other of the app is under way ends what is left. A
session that turns its own statement timeout off still holds what it took
(a lock, a snapshot, temporary tables) only as long as its run.

The read-only role holds what every role (`PUBLIC`) holds in the database,
so a database where `PUBLIC` may do more than read is refused for such a
query, with one sentence that says what to change, as the owner, first:

- create in a schema (postgres 14 lets every role create in schema
  `public`): `sheerglass db query <app> --write -- "REVOKE CREATE ON SCHEMA
  public FROM PUBLIC"`, the default from postgres 15 on;
- a function that runs as its owner (`SECURITY DEFINER`) which every role
  may run, or which a superuser owns outside postgres's own extensions (an
  aggregate, a type or a cast reaches one without the right to run it):
  `ALTER FUNCTION <the function> SECURITY INVOKER`;
- run a function in a language that is not trusted (`plpython3u`,
  `plperlu`, `pltclu`, or C outside postgres's own extensions): `REVOKE
  EXECUTE ON FUNCTION <the function> FROM PUBLIC`;
- an event trigger, whose function runs as its owner when the role makes a
  temporary object: `DROP EVENT TRIGGER <the trigger>`;
- an extension postgres does not ship (anything but its contrib and
  `plpgsql`; PostGIS and pgvector too, which the resource's image does not
  carry): `DROP EXTENSION <the extension>`;
- write to a table or a sequence (`INSERT`, `UPDATE`, `DELETE` or `TRUNCATE`,
  or a sequence's `USAGE` or `UPDATE`): `REVOKE INSERT, UPDATE, DELETE,
  TRUNCATE ON <the table> FROM PUBLIC`.

A session of the role that does not end, or anything it owns that is not
temporary, is refused too: as the owner, `DROP OWNED BY <the read-only
role>`. On postgres 13 and older a query with only `db.read` is refused ("this
database runs postgres 13; a query with only db.read needs postgres 14 or
newer"). A query that may write runs as the owner on every version.

From a web session each of these needs the **15-minute proof** ("The proof
of who you are" above): the sign-in or a code from your authenticator within
the last 15 minutes. A token is never asked. Every value shown, download and
query is in the audit log, a query by its SQL's fingerprint (`db.query`),
never its text. A query's run as the read-only role, its command,
fingerprint and output, is shown to whoever holds `db.read` on the app
(`logs.read` or not); a query run as the owner, to whoever holds
`secrets.read`; anyone else sees that it ran.

`db.read` limits what a query shows, not what a deployer can do. A deployer
can deploy code, and code the app runs reads the app's secrets (they are in
its environment) and can print them to the logs a deployer reads: so
"queries the database, never sees the passwords" holds against the
`secret` commands and the Env page, not against a deployer who sets out to
get them. Give the deployer role only to whoever may have the secrets. No
built-in role queries without deploying (a viewer holds no `db.read`); a
token or an agent's grant with the `db.read` scope alone does, for whoever
holds the role.

An **agent's** query is held for your approval whatever it asks, read-only or
not. An agent signs in (`sheerglass login --agent`) and its approvals are
shown only through the public entry ("Agent access" below): on a box with
the private listener alone, no agent gets this access. Give an agent that only reads data the `db.read` scope (`sheerglass
login --agent --scope db.read`) in place of `secrets`, which would let it
reveal every password and token of the app: the scope carries `db.read` and
`app.read` alone, so the agent follows its own queries (`runs logs`) and
reads none of the app's logs. The approval page shows the SQL whole, as
code, and whether it runs as the read-only role, as the owner read-only by
default (an agent that holds `secrets.read` and `deploy`), or may write; approving needs
`db.read` on the app, and `secrets.read` and `deploy` for one that may
write. An agent without them is refused at once, never held. An agent's
reveal or export of a secret is held (and needs `secrets.read`) as before.

## 11. Settings

Platform settings are stored in the database, not in `sheerglassd.yaml`. Set
them from the laptop with `sheerglass settings`, or in the web UI's
**Settings** page (`/settings`). A fresh install starts with every setting unset, and deploys refuse
until `domain` and `registry` are set. One `set` saves one group;
`--dry-run` shows what would change without saving it.

```sh
sheerglass settings list
sheerglass settings set domain=example.com registry=registry.example.com/team
sheerglass settings explain ingress.edge_subnet
```

**Ingress.** `ingress.node` is the agent's `node_name` on this box.
`ingress.edge_subnet` (default `10.254.254.0/24`) must not overlap any Docker
network already on the box. List them:

```sh
docker network inspect $(docker network ls -q) \
  --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
sheerglass settings set ingress.node=box
```

Caddy (`sg-caddy`) joins each app's network while it runs. Deploying or
removing an app connects or disconnects it and does not restart it, so other
apps' routes stay up. This needs the ingress node's agent to run v0.14.0 or
later: with an older agent, Caddy is still recreated when an app's network
comes or goes.

So an app's containers reach Caddy on their own network, and through it any
app it routes, by that app's domain (a `Host` header), without passing
Cloudflare: what you set up in front of a domain there (Access, WAF rules,
rate limits) doesn't stand between two apps on the ingress node. Caddy
deletes every header whose name begins with `Cf-` (Access's
`Cf-Access-Authenticated-User-Email` and `Cf-Access-Jwt-Assertion`,
`Cf-Ipcountry`, the client certificate's `Cf-Client-Cert-*` and any that
Cloudflare adds later) from every request that doesn't come from
`sg-cloudflared`, so such a request can't pass as a person Access signed in;
an app behind Access should still check the `Cf-Access-Jwt-Assertion` it
gets, not the email header alone. The same names written with `_` for `-`
(`Cf_Access_Authenticated_User_Email`), and the client-address ones so
written (`X_Forwarded_For`, `X_Real_IP`), are deleted from every request,
also from `sg-cloudflared`: some app servers read them as the headers with
`-`, and neither Cloudflare nor SheerGlass sends them. In direct mode no
Cloudflare stands in front: `sg-caddypublic` deletes all of them from every
request, with `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and
`X-Forwarded-Host`, and to an app domain sets exactly four headers:
`CF-Connecting-IP`, `X-Forwarded-For` and `X-Real-IP` to the client's address
(its TCP peer's), and `X-Forwarded-Proto` to `https`. `sg-caddy` takes the
client's address from `sg-caddypublic` as it does from `sg-cloudflared`. A
client on the box itself (from sg-edge, Docker's default address pools
172.16.0.0/12 and 192.168.0.0/16, or an app network's range on the ingress
node, as a request to the box's own published ports comes from sg-edge's
gateway) passes no `ips` entry, whatever range the entry names, and is no
entry's client for a token with `ips`: its address is the box's, not a
visitor's. The box's own public addresses (the public hostname's, last
looked up) count as the box's too: a process on the box that dials the box's
public address reaches `sg-caddypublic` from that address. On a box behind
NAT, such a process comes from its own LAN address instead, which is the
box's only when it is in one of the ranges above. A token alone still admits it.

Caddy's access logs (its container's output) keep of a request its host,
method, status, size and timing, and the client's address as SheerGlass took
it. They keep no request header: `Authorization`, `Cookie`,
`Cf-Access-Jwt-Assertion`, an app's own key headers and the `User-Agent` are
never written. The path and query are left out too, unless the service sets
`expose.log_paths`; that log keeps them and still no header.

The tunnel connector (`sg-cloudflared`) is replaced without a gap once the
ingress node's agent can roll containers: a new cloudflared image or tunnel
token starts a second connector beside the running one, and the old one
stops (with 35 seconds to finish its requests) only after the new one
reports ready to Cloudflare. The two take turns at two fixed addresses on
`sg-edge` (with the default subnet `10.254.254.2` and `10.254.254.5`), the
only peers Caddy trusts for the visitor's address. Its readiness and
metrics are served on port 20241 on `sg-edge` only, never on a host port.
That port also serves cloudflared's `/metrics`, `/debug/pprof` and `/config`
(the tunnel's hostnames and origins, never the token), and only the platform
containers on `sg-edge` and the host itself can reach it.
On an edge subnet smaller than /28, or with an older agent, it keeps one
address and is stopped before its replacement starts, as before.

**Cloudflare.** Create a Cloudflare API token with these permissions, nothing
else:

- **Zone - Zone - Read** on the account's zones, so SheerGlass can list them
  for you to pick from;
- **Zone - DNS - Edit** on each zone SheerGlass is to manage;
- **Account - Cloudflare Tunnel - Edit** on your account.

A user token and an account token both work. A secret setting is named bare
and its value is piped on stdin, so the token never lands on a command line
or in a file on the box. Set the token first:

```sh
sheerglass settings set cloudflare.account_id=<id> cloudflare.api_token < token-file
```

Then pick the zones SheerGlass may manage. Zones are opt-in: SheerGlass writes
DNS only in the zones listed in `cloudflare.zones`. Tick them on the UI's
Settings, Cloudflare page, which lists the zones the token can see, or set
the list with each zone's id and name. `domain` must be one of them. Then
turn Cloudflare on:

```sh
sheerglass settings set 'cloudflare.zones=[{"id": "<zone id>", "name": "example.com"}]'
sheerglass settings set cloudflare.enabled=true
```

**Give each box zones of its own.** The tag on a record SheerGlass made says
that SheerGlass manages it, not which box: a second box (a rebuilt one, a
staging box) with the same zone takes the first box's tagged records for its
own, repoints one a deploy or `domain set` names to its tunnel, and lists the
others as unused for `sheerglass dns delete`. Don't list one zone on two
boxes; give a second box another zone.

Without Cloudflare, deploys still run but warn that tunnel routes and DNS
records were not set.

**Backups.** Leave `backup.self_target` unset until an off-box target exists
and its password is set (step 9); until then `sheerglass status` warns that
the state is not backed up off-box. Set `backup.offbox_default` to the same
target to copy the apps' volumes and databases off the box too.

**Telemetry** (optional, off by default). To turn it on, pin the three
`telemetry.images` versions (`sheerglass settings explain telemetry.images`
shows the shape). `telemetry.node` must be the node sheerglassd runs on (this
box), because sheerglassd reads the metrics and logs stores on `127.0.0.1`;
left empty it follows `ingress.node`.
The collector (`sg-otel`) joins every app network on its node and receives
each app's OTLP on that app's network only, labelling it with the app and
organisation of the network it came in on: the app's data identity, the
organisation and name it was made under, which a rename or a move never
changes (so neither touches `sg-otel`).
Its configuration lists those networks, so adding or removing an app on
the telemetry node recreates `sg-otel`: telemetry pauses for the few
seconds that takes, while container logs wait in the log driver's buffer.
A redeploy of an existing app does not touch it; the first start after
upgrading to v0.17.0 recreates it once. A Docker network name that two apps
share (a name clash kept from before v0.16.0, shown as a warning in
`sheerglass status`) is not joined, so those apps' OTLP is not received
until the clash is resolved; their container logs still are.

```sh
sheerglass settings set --dry-run telemetry.enabled=true \
  'telemetry.images={"otel": "otel/opentelemetry-collector-contrib:<version>", "victoriametrics": "victoriametrics/victoria-metrics:<version>", "victorialogs": "victoriametrics/victoria-logs:<version>"}'
```

**Public entry** (optional, off by default). Sign-in, invites and the tenant
UI and API can be reached from the internet through a hostname of your own;
Platform, settings, upgrades and node registration never are. First set
`public_listen` (step 6) and make sure every owner, admin and operator has
set up two-factor sign-in. Then, for a hostname in one of `cloudflare.zones`
(Cloudflare must be on):

```sh
sheerglass settings set --dry-run public.mode=tunnel public.hostname=sheerglass.example.net
```

Tunnel mode routes the hostname through your Cloudflare tunnel to the public
listener and writes the same tagged DNS record apps get; a record SheerGlass
does not manage is left alone with a warning. `public.mode=off` removes the
route and deletes only the record SheerGlass tagged. The ingress node must be
this box. Turning it on is refused until every account that needs it has
confirmed two-factor sign-in (the refusal names them). Node routes are on the
public hostname only while `public.nodes` is true.

Direct mode answers on the box's own ports 80 and 443, from a second Caddy
container, `sg-caddypublic`, with its own certificate from Let's Encrypt.
Point an A record for the hostname at the box's public address
yourself (SheerGlass cannot know it and writes no record in this mode), keep
ports 80 and 443 open to the internet, then:

```sh
sheerglass settings set --dry-run public.mode=direct public.hostname=sheerglass.example.net
```

`sg-caddypublic` is a SheerGlass container on the edge network alone (no
app network) and publishes only ports 80 and 443. It serves the public
hostname and each app domain on the ingress node whose records all point at
the box (every address the name resolves to is one of the public hostname's),
at most 25 of each organisation at once, and at most 10 of them newly served
in any 7 days: any other host name gets a 404, and a TLS handshake for
another name is refused. So Caddy asks Let's Encrypt only for names whose
challenge reaches the box, and no organisation uses up the box's ACME account
(or Let's Encrypt's 50 certificates a week for one registered domain, which
tenants on one operator's domain share) for another. The names served
already rank first: a new name never pushes a live one out, it waits. The
count of names newly served is kept in `direct-names.json` in the server's
state directory (with the names whose record a publish found it did not
write, for `record-not-ours`), so a restart does not reset it; an entry goes once its 7
days are over and its name is no longer served. The file is not in the
control plane's backup (that holds the database alone): a box restored from
a backup, or one whose file is lost or damaged, counts afresh from the names
served at the time, so up to 10 more names can be newly served that week.

A deploy looks its domains up; sheerglassd looks every name up again every 5
minutes, each address family apart. A lookup that fails tells nothing, and
the public hostname's addresses never shrink from one lookup. A served name
is dropped only at the second lookup in a row that misses it, at least 2½
minutes after the first, and, once the box has its certificate, not before an
hour after the first, as resolvers keep the old record. After a restart or an
upgrade a name the box served is still a served one: its first miss is the
first of two. The pass that first serves a name checks no
certificate. Two things to know about how a name counts as the box's:

- **A proxied record never counts.** A Cloudflare record with the proxy on
  (the orange cloud) resolves to Cloudflare's addresses, never the box's:
  make an app domain's A (or AAAA) record DNS-only for the box to serve it.
- **The box's own resolver decides.** sheerglassd asks the resolver of the
  machine it runs on. With split-horizon DNS (a resolver on the box or the
  LAN that answers a name with a private address, or otherwise than the
  internet), the box can count a name as its own that Let's Encrypt cannot
  reach, or the reverse. Give sheerglassd a resolver that answers as the
  internet does.

It proxies the public hostname to the public listener and each app
domain to `sg-caddy`, which routes it to its app and checks its `allow` list
as it does for the tunnel. Either way it tells the next hop the client's
address (the TCP peer's; nothing a client sends can name it), and `sg-caddy`
trusts that from `sg-caddypublic`'s pinned address alone. Each name gets a
certificate of its own, by HTTP-01 (or TLS-ALPN-01): `public.dns01` proves
the public hostname alone. Point an A (or AAAA) record for each app domain at
the box yourself, as for the hostname: SheerGlass writes no record in direct
mode with Cloudflare off, and a deploy says so (for a host an operator
assigned to another organisation, the record is the operator's). A name
coming or going reloads the two Caddys: no container is recreated. The two
reload one after the other, in no order SheerGlass sets: while `sg-caddypublic`
serves a new name before `sg-caddy` has its route, the name gets a 404, and a
list refuses (a 403) until both have reloaded; no request passes a list it
should not.

Cloudflare decides nothing here: with Cloudflare on, a name whose record is
SheerGlass's points at the tunnel and goes through it, and a name whose
record its owner points at the box is still served by the box. Turning
Cloudflare on in direct mode publishes every app domain's tunnel route and
tagged record at once (never over a record SheerGlass did not write), and
each name stays served by the box until its record no longer points there.
Turning it off keeps the tunnel's routes (`sg-cloudflared` keeps its token),
and a name moves to the box once its record points at it. No app domain goes
unserved at either switch.

With Cloudflare on, an app the box serves in a zone SheerGlass does not
manage still deploys, and gets no record.

`sheerglass status` and the app's page name each app domain that is not
served as it should be, with one of these words in parentheses:
`waiting-for-record` (the name does not point at the box alone, and with
Cloudflare on has no record yet or is in no managed zone), `served-directly`
(Cloudflare is on and a record SheerGlass did not write points the name at
the box, which serves it: delete that record and deploy again to move it onto
the tunnel), `record-not-ours` (Cloudflare is on and a record SheerGlass did
not write, a proxied one too, points the name elsewhere), `over-cap` (the
organisation has more than 25 names that point at the box), `weekly-limit`
(10 of the organisation's names were newly served in the last 7 days; this
one waits for room), `certificate-missing` (the box presented no valid
certificate for the name when last checked: Caddy is getting one, or failing
to) and `public-entry-held` (the name points at the box, but `sg-caddypublic`
is held back because sg-edge's gateway is not `public_listen`; `status` names
why, and a deploy says the box does not serve the name yet).

Turning direct mode off is a stop you choose: nothing else can serve a name
while its record points at the box. The dry run names every app domain the
box serves itself, and the save is refused until you accept the stop of each:
`sheerglass settings set --accept-stop=shop.example.com,blog.example.com
public.mode=off` (`settings reset` takes the same flag; in the API,
`accept_stop` with the list; in the web UI, a box to tick in the preview). The
acceptance holds only for the domains it names: a domain the box began serving
after the dry run or the preview is refused, and the refusal gives the new
list. Moving `public.hostname` while staying in direct mode is the same kind
of stop for each app domain that doesn't resolve to the new hostname's
addresses alone (for example, the new name has no AAAA record and the app
domains do, or it is proxied, or it points at another of the box's
addresses): the dry run and the preview name those, and the save needs them
accepted. When the new hostname can't be looked up in full, every served
domain is named, and so is a served domain one of whose address families
(A or AAAA) can't be looked up then. A new hostname at the box's addresses
needs nothing. The dry run and the save each look the names up first: up to
5 seconds for the hostname, then up to 5 seconds for each 8 served names,
so about 25 seconds for an organisation at its 25, more with several
organisations (the web UI waits so at the preview and again at the save).
An agent
can't save either: `public.mode` and `public.hostname` are system settings.
The default
certificate challenge is HTTP-01 over port 80. `public.dns01=true` proves the
name through your Cloudflare zone instead. It needs its own secret,
`public.dns01_token` (a Cloudflare API token with one permission, Zone > DNS >
Edit, on the zone that holds the hostname only; `cloudflare.api_token` is never
used for this), and a Caddy image with the Cloudflare DNS module (the stock
`caddy` image does not have it, and the save is refused with it), set as
`ingress.caddy_image` (that one image runs both Caddy containers). The token
is the only secret in `sg-caddypublic`'s environment and never in its config
file; saving a new one recreates the container. Certificates and the ACME account
live in the managed volume `sg-acmedata` under the `_platform`
directory. Switching to `off` or `tunnel` removes the container and its
ports; switching from tunnel to direct removes the tunnel route and the DNS
record SheerGlass tagged. A port 80 or 443 that something else on the box
already holds is not checked here: the container fails to start. Apps cannot
publish host ports, so none can take 80 or 443. The container has a 256 MB
memory limit.

Things to know before opening the ports. Docker publishes ports itself, ahead
of host firewalls such as ufw: allowing or denying 80 and 443 there does not
affect `sg-caddypublic`. And `sg-caddypublic` is the one SheerGlass container
the internet talks to: if it were compromised, it could reach the box's own
addresses from the edge network, and what limits it is that the public
listener answers only the public routes, accepts only the pinned proxy
addresses, and everything on it needs sign-in. Keep the image current.

### Choosing tunnel or direct

Both modes put the same routes on the internet; they differ in who stands in
front of the box.

**A private setup, without Cloudflare.** Neither mode is private: both put
the box's routes on the internet. Without one, nothing off the box reaches an
app (its domains are served by `sg-caddy` on the box alone, which is what step
11's warning that routes and DNS were not set means). For services only your
own people reach, with no Cloudflare and nothing open to the internet, use
the box's tailnet ("The tailnet", under "Who may reach a service"): a list of
`tailnet: true` entries serves a service on the tailnet alone, with no
public mode at all. Direct mode, with Cloudflare off, is public: the names
you point at the box are served to everybody, and a list (`ips` or a token)
is what keeps a service closed there.

| | Tunnel | Direct |
|---|---|---|
| Open ports | none inbound (cloudflared dials out) | 80 and 443 |
| The box's address | hidden behind Cloudflare | public in DNS |
| Abuse and DDoS | Cloudflare absorbs it before the box | the box and its network absorb it |
| Who can read traffic | Cloudflare terminates TLS and can read it | only the box (TLS ends there) |
| Certificates | Cloudflare's | Let's Encrypt (ACME), obtained and renewed by the box; subject to its rate limits |
| Behind NAT or a home connection | works | needs port forwards and a reachable public address |
| DNS | SheerGlass writes the tagged CNAME | you point the name at the box |
| App domains | through the tunnel, SheerGlass writes each record | a name you point at the box is served by it with a certificate of its own (HTTP-01), at most 25 for each organisation, with Cloudflare on or off; with Cloudflare on, the others go through the tunnel |
| The address an `ips` entry is matched against | the one Cloudflare connected from (`CF-Connecting-IP`) | the TCP peer of the box's own Caddy |
| Needs Cloudflare | yes | no (only for DNS-01) |

Steps, for either mode:

1. Put the hostname's zone in `cloudflare.zones` (tunnel needs it; direct
   needs it only for DNS-01). A host in no managed zone is refused.
2. Set `public_listen` in `sheerglassd.yaml` (step 6: the address
   `docker network inspect sg-edge -f '{{(index .IPAM.Config 0).Gateway}}'`
   prints, port 7701), run
   `sheerglassd install-units`, `systemctl daemon-reload`,
   `systemctl enable sheerglassd-public.socket` and
   `systemctl restart sheerglassd.socket sheerglassd` (not `enable --now`
   while `sheerglassd` runs; see step 6).
   On a host with a firewall, allow the edge network to reach
   `public_listen` (below, "Host firewall").
3. Set the mode and hostname with `sheerglass settings set --dry-run
   public.mode=<tunnel|direct> public.hostname=<name>`, read the plan, then
   run it again without `--dry-run`.
4. Make sure every owner, admin and operator has confirmed an authenticator
   (TOTP); turning the entry on is refused until they have, and names who is
   missing.
5. Direct only: point an A (or AAAA) record at the box and keep ports 80 and
   443 open. Tunnel: SheerGlass writes the record, and in the Cloudflare
   dashboard turn on **SSL/TLS > Edge Certificates > Always Use HTTPS** for the
   zone: Cloudflare serves the hostname over plain http until you do. (As a
   second line, our Caddy redirects a request the tunnel reports as http to
   https, and the public listener answers 426 "use https" to one that
   reaches it.)

### Host firewall

The ingress proxies (`sg-caddy` in tunnel mode, `sg-caddypublic` in direct
mode) run in containers on `sg-edge` and connect to `public_listen` on the
host. A host firewall that drops incoming traffic by default (ufw with its
default `deny (incoming)`, an INPUT policy of DROP, firewalld's default
zone) drops those connections too: the site answers 502 while everything
in SheerGlass looks right. Allow TCP from the edge subnet (the
`ingress.edge_subnet` setting, `10.254.254.0/24` by default) to
`public_listen`'s address and port, and nothing more. Replace
`<edge_subnet>`, `<gateway>` and `<port>` with yours (for example
`10.254.254.0/24`, `10.254.254.1` and `7701`):

```sh
# ufw
ufw allow proto tcp from <edge_subnet> to <gateway> port <port>

# firewalld (Docker 20.10 and later already put its bridges in the
# accepting `docker` zone; add this only if the connection is still dropped)
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<edge_subnet>" destination address="<gateway>" port port="<port>" protocol="tcp" accept'
firewall-cmd --reload

# nftables (an inet filter table with an input chain). `insert` puts the
# rule first, before any final drop or reject rule; make it persistent in
# /etc/nftables.conf
nft insert rule inet filter input ip saddr <edge_subnet> ip daddr <gateway> tcp dport <port> accept

# iptables (INPUT policy DROP). `-I` puts the rule first; make it
# persistent with `netfilter-persistent save` or your distribution's
# equivalent
iptables -I INPUT -s <edge_subnet> -d <gateway> -p tcp --dport <port> -j ACCEPT
```

This is safe: the rule admits only the edge network, which holds only
SheerGlass's own containers, not the internet, and only to that one port.
The listener itself answers only the ingress proxies' pinned addresses
(403 to any other peer on `sg-edge`), and only the public routes. Nothing
else on the host is opened.

**Two more ports, when you use them.** The verifier's port (for a list with
a token or a tailnet entry) and a route's port (`routes`) need the same kind of
rule: see "The verifier's port" and "A route to the host" in "Who may reach
a service" below.

`sheerglass status` warns `public-entry-no-request` when the public entry
has been on and routed for 10 minutes and no request has reached the
listener from the proxies since it was routed (or since `sheerglassd`
started). That is expected if nobody has visited the hostname yet. If a
visit fails with 502, check that the public listener is running
(`systemctl status sheerglassd-public.socket`, and sheerglassd's journal
for an error about the public listener), then this firewall step.

To go back, `sheerglass settings set public.mode=off`: it removes the route or
container (and, in tunnel mode, only the DNS record SheerGlass tagged). To also
remove the socket, unset `public_listen` and run `sheerglassd install-units`.

What the public hostname serves: sign-in, invites, the tenant UI and API of
every organisation, each organisation's own settings (the Settings page and
`/v1/settings`), and `/llms.txt` with the docs. There Settings lists only the
settings of scope org (see the reference below); a server setting (scope
server: the general server keys, Ingress, Public entry, Telemetry) answers
as an unknown key does, and the default organisation's system settings are
shown read-only, since a request on the public hostname never acts as an
operator. The Cloudflare page there has no zone picker (listing zones is
`/v1/zones`, which is private): `cloudflare.zones` is typed as JSON. What
it never serves, and answers 404 to: Platform (`/platform`),
the server settings, the Updates page, upgrades and update requests, join
tokens, node registration, the box's self-backup and recovery key. Those
live on the private listener only; there, Settings says that updates are on
the private address. The agent routes of nodes are on the
private listener always and on the public hostname only while
`public.nodes` is true.

The client address comes from the ingress only: `CF-Connecting-IP` in tunnel
mode, the `X-Forwarded-For` our own Caddy sets in direct mode, and only when
the connection really comes from the ingress container. A header sent by a
client is never believed. Sign-in, invite and every per-address limit count
that address, IPv6 per /64; what only slows an account's answers, and the
sharing out of its codes from new places, counts an IPv6 address per /48.
Session cookies on the public hostname are `Secure`, and HSTS is sent.

A request's body must arrive within 60 seconds of its headers, on either
listener, and a request is checked again once its body is in: a token
revoked, or an access changed, meanwhile is refused. On the public hostname a
request without a valid token or session (a sign-in) has 10 seconds and 64 KiB
for its body, and such bodies coming at once are bounded: 8 from one address
(IPv6 per /64), 16 from one network (an IPv4 /24, an IPv6 /48), 512 in all,
and past that one more from each network that has none coming, up to 1024.
Past a bound the request is answered 503 at once. A signed-in caller's
requests are not counted.

**Signing in while someone has the password.** Wrong authenticator codes
after the right password (`account.codes_guessed`, mailed to the account and
to the operators) mean that someone knows the password: change it
(`sheerglass account password`, or the Account page) as soon as you are in.
Meanwhile:

- From a place the account signed in from before (the same address, IPv6
  per /64, on the same listener, within 180 days), the right password and
  code get in at once: the strangers' codes don't slow them. A known place
  shared with others (a VPN exit, carrier-grade NAT, an office's address)
  is known to everyone behind it, and can be refused when someone there
  sends wrong passwords or codes; sign in from another known place then.
- From a new place, a code can be refused (`sign-in refused`) while the
  strangers keep the account's places for new codes taken, and once they
  are slowed it waits a minute for each code queued ahead of it, which can
  be longer than a tunnel's 100-second timeout. Each listener has its own: the private
  listener's is not taken by what comes through the public hostname.
- An operator clears the account's counts with
  `sheerglass platform accounts unlock <account> --reason <why>` (or the
  Accounts page's unlock); this lifts the slowing until the strangers have
  sent 20 wrong codes again, and doesn't empty the queue, so change the
  password too.
- On a box reachable only through the tunnel, where no operator can sign
  in from a known place, reach the private listener over SSH from your
  own machine (`ssh -L 7700:<listen address> <box>`, read the pin on the
  box with `sudo -u sheerglass sheerglassd tls fingerprint`, then
  `sheerglass login --server https://127.0.0.1:7700 --pin <pin>`), sign in
  there, and change the password.

The public listener is not retried after a failed start: if it cannot open
(a missing socket, an address not yet on the edge network), the log says so,
the private listener keeps serving, and the public hostname answers nothing
until `sheerglassd` is restarted. Under systemd the socket unit holds the
address, so a restart of the service is enough; outside systemd, restart the
process once the address is usable.

Every setting is listed in the reference at the end of this page.

### Agent access

An AI agent can ask the box for access of its own, with the person's role at
most. This needs the public entry above: the agent registers and signs in at
`https://<public.hostname>`, and the box refuses the OAuth paths on the
private listener. The `agents.max_grant_days` and `agents.extra_risky`
settings (reference below) bound how long a grant may last and add actions
that wait for approval.

Connecting an agent, from your side:

1. The agent runs `sheerglass login --agent` with its server set to the
   public address. It needs no SheerGlass login of its own. It prints
   `https://<public.hostname>/device` and a code like `ABCD-EFGH` (valid for
   10 minutes).
2. Open that address. If your browser is not signed in there (a session
   ends after 12 hours idle), sign in with your password and authenticator
   code; you come back to the same page.
3. Type the code the agent printed, check the agent's name and what it asks
   for, then choose the organisation, the scopes (you can only narrow what
   it asked for), the apps when it asked for some (untick any you do not
   want it to reach) and how long it lasts (8 hours, 24 hours, 7 days or
   `agents.max_grant_days`), and approve with a fresh authenticator code.
   Approve only a code you saw the agent start just now. If your roles are
   on apps alone, the agent must name them with `login --agent --app <app>`.
4. The agent's access is now yours, limited to what you chose and never more
   than your roles. It renews itself hourly until it ends; your browser
   session ending does not end it. It ends at once if you revoke it
   (Tokens page, "Agent access", or `sheerglass grants revoke <id>`), or if
   you are removed, your roles are lowered, you replace your authenticator
   or end your tokens, or change your password (unless you keep it then).
5. Each risky request the agent makes (revealing a secret, deleting,
   changing domains or members, and so on) waits on the Approvals page for
   your approval, again with a fresh authenticator code.

Do not hand an agent a token from `sheerglass tokens create`: that token
acts with no approvals at all. Those tokens are for CI and integrations.

Changes to an app's environment (`SetEnv`, `ResetEnv`, or a deploy that
changes a service's env) are held when the app holds secrets, since an env
value can point the app's own hosts (a database, SMTP or storage endpoint)
elsewhere and the app would send its credentials there. An agent's env
change is checked again when it is written, and the approval of a deploy
names the variables it carries into a service with secrets. A variable an
agent set without approval (before this release too) is marked on the Env
page until you set it or confirm it there (or `sheerglass env confirm`),
with the value you saw. For an app with no
secrets they run without approval; to hold those too, add `SetEnv` and
`ResetEnv` to `agents.extra_risky`. Agents never mint tokens or invites,
approve their own requests or reach the platform routes.

## Who may reach a service

A service with a domain (`expose.domain`) answers everybody who reaches that
domain. A list in `expose.allow` narrows that to the requests it lets in.
Any one entry of the list is enough to let a request in, and an entry lets in
only a request that meets every condition it holds. SheerGlass's Caddy
refuses every other request with `403` and the body `Forbidden`, before it
reaches the service. A service without a list, or with the list taken away,
lets everybody in again. A route to the box's host (`routes`, "A route to the
host" below) takes the same list, as its `allow`.

The conditions an entry can hold:

| Condition | Written | Lets in a request that |
|---|---|---|
| `ips` | `ips: [203.0.113.0/24, 2001:db8::/48]` | comes from an address in one of the ranges (the visitor's address, see below) |
| `token` | `token: PARTNER_GATE`, the name of a secret of the app | carries that secret's value as `Authorization: Bearer <value>` |
| `header` | `header: X-Gate`, beside a `token` | carries the token as the whole value of that header instead |
| `tailnet` | `tailnet: true` | comes from a device of the box's own tailnet, through the box's tailnet node ("The tailnet" below) |
| `tailnet_tags` | `tailnet_tags: [tag:ci]`, beside `tailnet` | comes from a tagged device with one of those tags, never a person's untagged device |

The limits: at most 64 ranges and 8 tokens over the whole list, and 16 tags
in an entry. One address is a range of its own: `203.0.113.10/32` (IPv4) or
`2001:db8::10/128` (IPv6); a bare `203.0.113.10` is refused, and the
refusal names its `/32`. A range is written without host bits
(`10.0.0.0/8`, not `10.0.0.1/8`): `203.0.113.10/24` is refused, and the
refusal offers both `203.0.113.10/32` (that one address) and
`203.0.113.0/24` (all 256), never guessing which you meant. `0.0.0.0/0`
and `::/0` are refused: leave the list out to let everybody in.

What you need before you use one:

- **Every list:** a v0.21.0 server, and `version: 2` at the top of the
  `sheerglass.yaml` that has it. A server before v0.21.0 refuses such a file
  and names the version it lacks. Without `version: 2` a v0.21.0 server
  refuses it too, naming the key that needs it.
- **A token, or a tailnet entry:** the ingress node's agent at v0.21.0 or
  later, with its node key (agents follow the server by themselves, see
  "Agents on other nodes"), and the verifier's port open to the edge network
  on a box whose firewall drops incoming traffic ("The verifier's port"
  below). A deploy is refused, with the reason, while the node's agent is
  older or has no node key. A firewall that drops the port is not seen by
  SheerGlass: every request that carries a token then gets 403.
- **A tailnet entry:** also the default organisation (the one `sheerglassd
  init` made; another organisation's list with one is refused), the
  operator's tailnet settings, and Docker 28 or later on the ingress node.
- **`routes`:** an operator, the default organisation, and an ingress node
  whose agent has reported the edge network's gateway (v0.21.0 or later).

Who may change a list: whoever may deploy the app, from the spec file or, as
below, without a commit. A token is the name of a secret: naming one the
list does not name yet needs `secrets.read` on the app. Lists on an app with
`routes` are an operator's.

**Example: only the office's addresses.** The service `web` of the app
`shop` answers only the office's two ranges:

```yaml
version: 2
name: shop
services:
  web:
    image: nginx:1.27
    expose:
      domain: shop.example.com
      port: 80
      allow:
        - ips: [203.0.113.0/24, 2001:db8:42::/48]
```

```sh
sheerglass deploy --dir ./shop
curl -sI https://shop.example.com/    # from the office: the page; from elsewhere: 403
sheerglass app shop                   # ACCESS lists ips=203.0.113.0/24+2001:db8:42::/48
```

The deploy says what the list closes and what it opens, in warning lines
(`closes:` and `opens:`, the words of `sheerglass access set`'s plan), as it
starts: a first list on a service that is served cuts off everybody else,
live users included. It doesn't ask first, and goes on: read the list
against `sheerglass access show <app>` before you deploy it. `sheerglass
access set` (from the CLI or the app's Domains page) is the way to see a
change's plan first and confirm it.

**Which address counts.** The visitor's address as SheerGlass's own proxy
saw it, never a header the client sends. Through the tunnel it is the
address Cloudflare connected from (`CF-Connecting-IP`, which Cloudflare
sets); in direct mode it is the TCP peer of `sg-caddypublic`. A client on
the box itself never passes an `ips` entry, whatever range the entry names:
an app's container that connects to `sg-caddy` directly comes from no entry
proxy, and in direct mode a client address in the edge network
(`ingress.edge_subnet`, `10.254.254.0/24` by default), Docker's default
address pools (`172.16.0.0/12`, `192.168.0.0/16`), an app network's range or
the box's own public addresses counts as the box's. So a wide private range
lets in nobody on the box: `10.0.0.0/8` covers the default edge subnet, and
still admits none of SheerGlass's containers. In direct mode the same holds
for a visitor whose address is in one of those ranges, a LAN's
`192.168.1.0/24` for instance: list such callers by a token instead.
Through the tunnel a wide private range rarely
means what you want: visitors come from public addresses (a VPN or Cloudflare
WARP shows its exit's). Use the ranges your callers really come from, and
IPv6 ranges too when they have IPv6: a visitor who reaches the domain over
IPv6 comes from an IPv6 address. On the tailnet an `ips` entry alone lets in
nobody (below).

**Example: a token for one caller.** Make a token of at least 32 bytes and
keep it in a file only you can read, then store it as a secret of the app. The
value goes in on stdin, never on a command line:

```sh
umask 077
openssl rand -base64 32 > partner-gate.txt
sheerglass secret set shop PARTNER_GATE < partner-gate.txt
```

Name it in the list (here: the office by address, the partner by token):

```yaml
      allow:
        - ips: [203.0.113.0/24]
        - token: PARTNER_GATE
```

Deploy, and hand the file to the caller over a channel you trust. The caller
sends it as a bearer token:

```sh
curl -H "Authorization: Bearer $(cat partner-gate.txt)" https://shop.example.com/
```

With `header: X-Gate` beside the token, the caller sends `X-Gate: <value>`
instead, the value alone with no scheme. `Authorization` itself can't be
named. One entry may hold several conditions, each of which must hold: an
entry `{ips: [203.0.113.0/24], token: OFFICE_GATE}` lets in only the office,
and only with the token. More about tokens:

- **The token never reaches the service.** Caddy removes the token's header
  before it passes the request on, in every spelling an app server may read
  as it (each `-` written `-` or `_`). A request that sends the header twice
  is refused. A service that needs the caller's `Authorization` header for
  itself takes the token in a header of its own (`header:`).
- **A new value takes effect at once.** `sheerglass secret set` on the token
  needs no deploy and recreates no container: the ingress node admits the new
  value, and refuses the old one, once it has its new table (its agent's
  next poll). When it can't be told right then, the set still succeeds with a notice that
  the old value is admitted until it is, and `sheerglass status` warns
  `gate-pending` until then. Deleting the secret refuses the token at once;
  the list's other entries stay, and the next deploy is refused until the
  secret is set again or the entry is taken out.
- **Adding or taking away an entry is a deploy** (or a change without a
  commit, below). During the ingress node's apply, a token the list gains is
  refused until the apply ends; an unchanged one is admitted throughout.
  When a deploy takes a list's tokens away, a request with a token gets the
  403 for about a second, until Caddy has reloaded.
- **A token is refused before anything is stored** when its secret is
  missing, shorter than 32 bytes, holds a comma, a control character or a
  space or tab at either end, or when the ingress node can't check tokens.
  The refusal names the entry by its place and the secret by its name, never
  its value. `sheerglass secret set` (and a filled request) on a secret a
  deployed list names as a token refuses such a value the same way, in the
  same words: nothing is stored, and the token keeps the value it had.

**What a refused request gets.** `403 Forbidden` from Caddy, whatever the
reason: no entry fits, a wrong or missing token, or a gate that can't decide
now. Nothing else is said to the client. On the box the reason is in
`sheerglass status` and on the app's page: `gate-closed` names why the
ingress node can't check tokens, `access-unreadable` a stored list that can't
be read, `route-closed` a route that can't be served (each with a word in
parentheses; see docs/agents.md's table of warnings). None of them names a
caller. The address SheerGlass saw for a refused request is in the edge's
access log of the edge that refused it, on the ingress node: the output of
`sg-caddy` for a request on the public side (the tunnel or direct mode),
and of `sg-caddytailnet` for one that came over the tailnet. An operator
reads it there (it is no app's log, so `sheerglass logs` doesn't show it):

```sh
# the public side: the tunnel, or direct mode
sudo docker logs --since 15m sg-caddy 2>&1 | grep '"status":403' | grep '"host":"admin.example.com"'
# the tailnet
sudo docker logs --since 15m sg-caddytailnet 2>&1 | grep '"status":403' | grep '"host":"admin.example.com"'
```

Each line's `client_ip` is the address the list was matched against (the
visitor's, as "Which address counts" above says), beside its `host`,
`method` and time; no header and, unless `expose.log_paths` is set, no
path. An office whose requests get 403 compares that address with its
`ips` entries. When the ingress node
can't check tokens at all (a gate word of the node's: `agent-too-old`,
`no-node-key`, `verifier-key-missing`, `verifier-key-unreadable`,
`verify-port-clash`, `gateway-unknown` or `gateway-refused`), every route
whose list has a token is closed: every request to it gets 403, those its
`ips` entries would admit included. When its verifier has not listened at
its port for 10 seconds (`verifier-not-listening`: its agent's log says
why), the routes stay as they are: requests that carry a token, and the
tailnet entries, get 403, and `ips` entries still admit. When it is one
app's own gate word (`closed-until-deploy`, `token-not-admitted`), only that
app's token requests are refused, and its entries without a token still
admit. The checks of one service are limited by
the caller's network, an IPv4 /24 or an IPv6 /48: past about 500 a second
(in bursts of up to 1000) from one such network, requests that carry a token are
refused with 403 too. Callers behind a shared exit (carrier-grade NAT, a
mobile carrier's IPv6 pool, Cloudflare WARP, iCloud Private Relay, Cloudflare
Workers) share that bound. After the ingress node's agent restarts, while it
can't read the edge network from Docker, every request that carries a token
to that node's routes gets 403 (their `ips` entries still admit); the
agent's journal then says "the verifier cannot read
sg-edge's subnets" (`journalctl -u sheerglass-agent`).

**Example: change who may reach it without a commit.** The owner (or anyone
who may deploy the app) can replace the list from the CLI or the web UI. The
new list is kept as a dashboard override of `web.expose.allow`, the app is
redeployed with the images it runs, and later deploys from the repo keep the
override until it is cleared:

```sh
sheerglass access show shop                    # each exposed service: its entries, the file's or the dashboard's
sheerglass access set shop web --entry ips=203.0.113.0/24 --entry token=PARTNER_GATE
                                               # prints the plan (what it closes, then what it opens), then asks
sheerglass access set shop web --entry ips=203.0.113.0/24+2001:db8:42::/48 --yes
sheerglass access set shop web --everybody --yes    # anyone, whatever the file says
sheerglass access clear shop web --yes              # back to the list in sheerglass.yaml
```

An entry is the conditions joined by commas (`ips=` with ranges joined by
`+`, `token=`, `header=`, `tailnet`, `tailnet_tags=` with tags joined by
`+`), one `--entry` each. Without `--yes` and without a terminal to ask on,
the command prints the plan and changes nothing. A change is made only from
the list the plan showed: if somebody changed it meanwhile, the command is
refused (`plan_changed`, exit 5) with the list as it is now. In the web UI,
open the app's page, its **Domains** section: each exposed service shows its
list in the column "Who may reach it" (`Everybody`, `Limited` with its
entries, `Closed` or `Tokens refused` with the reason). The service's
actions menu (at the end of its row) offers **Change who may reach it…**,
which takes the entries one per line in the same form; **Preview the
change** shows the plan, which you then confirm. **Open to everybody…** and
**Back to the file's list…** are confirmed with their own plans. The menu is
there only for whoever may deploy the app, and only for a service with a
domain. An AI agent's change waits for its person's approval. A route's list
(`routes.*.allow`) changes by its file alone; `sheerglass access show <app>`
and the Domains page list each route with its list.

**The verifier's port.** A list with a token or a tailnet entry is checked
by the verifier, which the ingress node's agent runs on the edge network's
gateway at `ingress.verify_port` (`702` by default, always below 1024, so
that only root can open it). `sg-caddy` asks it from `sg-edge` in every
mode, with or without `public_listen`, so a host firewall that drops incoming
traffic by default (see "Host firewall") needs a rule for that port too.
Replace `<edge_subnet>`, `<gateway>` and `<verify_port>` with yours (by
default `10.254.254.0/24`, `10.254.254.1` and `702`):

```sh
# ufw
ufw allow proto tcp from <edge_subnet> to <gateway> port <verify_port>

# firewalld (only if the connection is still dropped, as above)
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<edge_subnet>" destination address="<gateway>" port port="<verify_port>" protocol="tcp" accept'
firewall-cmd --reload

# nftables
nft insert rule inet filter input ip saddr <edge_subnet> ip daddr <gateway> tcp dport <verify_port> accept

# iptables
iptables -I INPUT -s <edge_subnet> -d <gateway> -p tcp --dport <verify_port> -j ACCEPT
```

Without it every request that carries a token is refused with 403, never let
through; a list's `ips` entries are matched in Caddy before the verifier is
asked, so they still admit. Its socket is bound to `sg-edge`'s bridge (the
interface that holds the gateway), so a connection that comes in on any
other interface (another network's container, the host's own processes)
never reaches it. When it can't listen there (another program has the port
on that address, or the bridge can't be found) its agent tries again each
second and logs why, and after 10 seconds `sheerglass status` says
`verifier-not-listening`. The verifier answers only the ingress proxies' addresses, and holds
keyed hashes of the tokens, never a token. Its key is made once for each
ingress node and kept; when `sheerglass status` says
`verifier-key-unreadable` or `verifier-key-missing`, look for what damaged
it, then an operator runs `sheerglass platform verifier-key replace <node>`.
A settings save that would put `ingress.verify_port` on another listener's
port is refused.

**A route to the host.** An app's `routes` entry sends a domain to a port of
the ingress node's host, for something SheerGlass doesn't run, such as a
backoffice that listens on port 9100 of the box:

```yaml
version: 2
name: office
routes:
  backoffice:
    domain: backoffice.example.com
    port: 9100                        # on the ingress node's host
    allow:
      - ips: [203.0.113.10/32]
```

```sh
sheerglass deploy --dir ./office      # as an operator, in the default organisation
curl -sI https://backoffice.example.com/   # from 203.0.113.10: the backoffice; from elsewhere: 403
```

Write a port in decimal without a leading zero: YAML reads `port: 0702` as
the octal number 450 (and `0x2BE` as 702), for a route as for
`expose.port`. The checks below and the connection use the number YAML read.

`sg-caddy` dials sg-edge's gateway (as the ingress node reported it) at that
port, never loopback, a container or another node, and checks the route's
`allow` list as it does a service's. Only an operator deploys an app with
`routes` (an agent's is held for its person's approval, and refused at once
when that person is no operator), changes its routes or
takes them away, only in the box's organisation, and such an app is not
moved to another one. A route never reaches a port of SheerGlass's own
(`listen`, `public_listen`, `ingress.verify_port`, `ingress.local_port`,
`telemetry.vm_port`, `telemetry.vl_port`, a port given by its service name
counting as its number, 80 and 443), Docker's API (2375, 2376), Docker
swarm's port (2377) or dockerd's metrics port (9323): the deploy is
refused, naming whose port it is, and so is a settings save that would give
a route's port to one of them. The deploy is refused until the ingress node
has reported sg-edge's gateway. The route's domain is an exposed domain as a
service's is: no other app may have it, with Cloudflare on it must be in a
managed zone and gets its tunnel route and record, and in direct mode the box
serves it when it points at the box. Adding, changing or removing a route
reloads Caddy and recreates nothing.

Bind the program behind the route to sg-edge's gateway address, not to
every address: one that listens on every address (`0.0.0.0`, or a port
published the same way) is reachable on the box's own addresses with no list
in front of it. The gateway is the IPv4 address this prints on the ingress
node, and the subnet beside it is `<edge_subnet>` below:

```sh
sudo docker network inspect sg-edge --format '{{range .IPAM.Config}}{{.Subnet}} {{.Gateway}}{{"\n"}}{{end}}'
```

For example, with the default `10.254.254.1`, `python3 -m http.server 9100
--bind 10.254.254.1`, or `listen 10.254.254.1:9100` in nginx. The address
exists once sg-edge does, so start the program after SheerGlass (for a
systemd unit, `After=docker.service`, and `Restart=on-failure` for the
moments before sg-edge is made). Binding is not the whole guard: Linux
answers for a local address on any interface, so a machine on the box's own
network that routes `<edge_subnet>` through the box still reaches it. Keep a
firewall that drops incoming traffic by default, with the same rule for the
route's port as for the verifier's. Replace `<route_port>` with yours:

```sh
# ufw
ufw allow proto tcp from <edge_subnet> to <gateway> port <route_port>

# firewalld (only if the connection is still dropped, as above)
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<edge_subnet>" destination address="<gateway>" port port="<route_port>" protocol="tcp" accept'
firewall-cmd --reload

# nftables
nft insert rule inet filter input ip saddr <edge_subnet> ip daddr <gateway> tcp dport <route_port> accept

# iptables
iptables -I INPUT -s <edge_subnet> -d <gateway> -p tcp --dport <route_port> -j ACCEPT
```

The list stands only in front of `sg-caddy`: a process on the host, or a
container whose traffic the firewall lets reach the port another way, gets
to the program without it. Keep the firewall's default to drop, with only
this rule for the port.

To check, from a machine off the box (not through the route's domain), try
the port on each of the box's addresses; each must time out or be refused,
and the domain must still answer as its list says:

```sh
nc -vz -w 5 <box address> <route_port>        # want: timed out, or refused
curl -m 5 http://<box address>:<route_port>/  # want: no answer
curl -sI https://backoffice.example.com/      # want: the list's answer (200 from an admitted address, else 403)
```

A route that can't be served answers 403 to every request, never lets one
through, and `sheerglass status` and the app's page warn `route-closed` with
a word in parentheses: `gateway-unknown` (the ingress node has not reported
sg-edge's gateway yet: start its agent),
`gateway-refused` (the ingress node reported as sg-edge's gateway an address
that is none of `ingress.edge_subnet`'s gateway addresses, so no route dials
it: check the node; its next report of the real gateway routes it again),
`port-refused` (a listener of SheerGlass's took the route's port, as a
changed `listen` would: give the route another port and deploy again),
`list-unbuildable` (deploy the app again), `spec-unreadable` (the app's
stored spec can't be read, so its routes can't be checked: deploy it again)
or `outside-box-org` (routes are the box's organisation's alone: take them
out of the spec and deploy again).

**The tailnet.** A list entry with `tailnet: true` lets in the devices of the
box's own tailnet (Tailscale's, or a Headscale server's at
`tailnet.control_url`): without `tailnet_tags` the untagged ones (people's),
and with `tailnet_tags` only those tagged with one of them. Only the
default organisation's apps may have one. Once one of its routes on the
ingress node has such an entry, that node runs the tailnet pair: `sg-tailnet`,
the box's device in the tailnet (named `tailnet.hostname`, by default
`sheerglass-<node name>`), and `sg-caddytailnet` in its network namespace,
which serves those routes to the tailnet alone, on port 443. Neither
publishes a port or mounts the Docker socket, and both drop every capability
Docker gives a container. The verifier asks
`sg-tailnet`'s tailscaled who each device is, and admits only a member of
the tailnet: never a device of another tailnet (one the box's device is
shared to), a tagged device (a server, not a person's) only when the
entry names one of its tags, and an untagged device only by an entry that
names none. The questions under way at once are bounded:
the bound is shared by the box (16), and one organisation's routes have at
most 8 of them; as only the default organisation has tailnet entries, 8 is
the one that binds. On the tailnet edge a list's `ips` entry alone admits
nobody: a tailnet address is not what a public range means. Its tailnet
entries hold there (with `ips` beside `tailnet: true` in one entry, a device
in those ranges of the tailnet's addresses), and so do its token entries.

What it needs, once:

- the ingress node's agent at v0.21.0 or later, with its node key;
- Docker 28 or later on the ingress node: on an older engine the pair is not
  started, and the node says "the tailnet routes need Docker 28 or later on
  this node". A `DOCKER_API_VERSION` below 1.48 in the agent's environment
  gets the same sentence on a new engine: remove it;
- outbound IPv4 from the ingress node to the control server and the DERP
  relays (HTTPS on 443, and UDP 3478 for STUN). `sg-tailnet` has IPv6 off:
  an IPv6-only control server, DERP region or host can't be used;
- a native Docker engine on the host: on Docker Desktop, whose containers
  run in a pid namespace of its own, the pair stays stopped ("the node could
  not read the routes of the tailnet's network"), and on a Docker that runs
  in a container of its own (nested, rootless, sysbox) too, said as "Docker
  on this node runs in a process namespace of its own";
- a tag for the box's device, a grant that lets your people reach that tag on
  port 443 alone, and a single-use auth key for the tag, from your tailnet;
- the operator's settings: `tailnet.auth_key`, and `tailnet.control_url` for
  a Headscale server (empty is Tailscale's own).

On Tailscale: in the admin console's **Access controls**, add the tag and the
grant to the policy (merge them into what is there):

```json
{
  "groups":    { "group:sheerglass-users": ["alice@example.com", "bob@example.com"] },
  "tagOwners": { "tag:sheerglass-ingress": ["autogroup:admin"] },
  "grants": [
    { "src": ["group:sheerglass-users"], "dst": ["tag:sheerglass-ingress"], "ip": ["tcp:443"] }
  ]
}
```

Keep the grant to port 443. Tailscale's default policy lets every device
reach every port of every other: with it, every peer also reaches whatever
listens inside `sg-tailnet`'s namespace, tailscaled's own peer API among
it. Replace that default with grants that name what each group needs. Then,
under **Settings > Keys**, generate an auth key: not reusable, not
ephemeral, pre-approved, with the tag `tag:sheerglass-ingress`. A tagged
device's key does not expire.

On Headscale (v0.29.9 tried), the policy file (`policy.path` in its
`config.yaml`) holds the same, in its form:

```json
{
  "groups":    { "group:sheerglass-users": ["alice@"] },
  "tagOwners": { "tag:sheerglass-ingress": ["alice@"] },
  "acls": [
    { "action": "accept", "src": ["group:sheerglass-users"], "dst": ["tag:sheerglass-ingress:443"] }
  ]
}
```

and the key is a tags-only one, single use by default:

```sh
headscale preauthkeys create --tags tag:sheerglass-ingress -e 1h
```

Give the key to SheerGlass, as an operator, from a file (it is a secret:
stdin, never the command line). For Headscale, set its address in the same
save:

```sh
sheerglass settings set tailnet.auth_key < tailnet-key.txt                          # Tailscale
sheerglass settings set tailnet.control_url=https://headscale.example.net tailnet.auth_key < tailnet-key.txt
```

Nothing starts until a deploy has a tailnet entry: a deploy with one is
refused without the key, the node key or a v0.21.0 agent, with the reason.
The key is in `sg-tailnet`'s container config (`docker inspect`, and Docker's
files on the node) until the device first joins, and while it joins (up to a
minute) it is on `tailscale up`'s command line, which any user of the host
can read: that is why it must be single use. Once the node reports it joined
(a report of the device running on the control server `tailnet.control_url`
names, from an assignment that carried the key), `sg-tailnet` is made again
without it: a short stop for the tailnet's routes only, once, during which they
refuse (403); SheerGlass's public routes and apps aren't affected (the
deploy or the save that sends a key says so). Until then the server asks the
node for a report at each of its polls, so that happens within about 30
seconds (one poll) of the device running.

A pair stopped while its device first joins (by hand, by Docker, or by the
agent, as `tailnet-route-unread` does) can spend the single-use key: the
control server took it, but tailscaled had not yet saved its state, so the
next start finds no login and `sheerglass status` says
`tailnet-needs-login`. Make a new single-use key and save it
(`sheerglass settings set tailnet.auth_key < tailnet-key.txt`): the old one
is used up and can't be sent again. Its state in
`sg-tailnetstate-<hash>`, a volume of that control server's, keeps it joined
from then on. A key saved while the device is joined is not sent to it
(nothing stops); one saved after the device said it needs a login is, and
leaves again at the next join.

Changing `tailnet.control_url`, once the device has joined, resets the pair:
the save needs a new `tailnet.auth_key` with it. `sg-tailnet` starts on an
empty state volume of the new server's (never the old server's state), and
from the save until the device has joined the new server the routes on the
tailnet answer 403, so that the old tailnet's devices keep no access;
`sheerglass status` says `tailnet-server-changed` meanwhile. Once it has
joined, the key leaves its config (a short stop, as above) and the old server's
state volume is removed from the node. The old device stays in the old
server's admin: delete it there. If the node
can't run the pair later (its agent rolled back, the key can't be read),
those routes are served on no edge, never open, and `sheerglass status`
warns `tailnet-off` with the reason in parentheses; the other routes go on.
The verifier decides a tailnet entry as it does a token, so a list with a
tailnet entry and no token needs it too: a deploy is refused while
`ingress.verify_port` clashes or the verifier key can't be read, and when
that happens later the routes answer 403 on the tailnet and `tailnet-off`
(and `gate-closed`) carry the gate's word. An agent older than v0.21.0 is
never sent the pair: its polls get the rest of its assignment (its apps,
the ingress, its runs and backups go on), and `sheerglass status` says
`tailnet-agent-too-old`. When the record of the pair's state volumes can't
be read, the pair alone is held (its routes are served on no edge) and
`sheerglass status` says `tailnet-state-unreadable`: save
`tailnet.auth_key` again, and the pair starts its record anew (a state
volume the lost record named stays on the node until it is removed by
hand). When the tailnet's state can't
be read, `sheerglass status` says `tailnet-unknown` and the rest as ever.
A device that has needed a login for five minutes (a used or expired key)
is the warning `tailnet-needs-login`: save a new `tailnet.auth_key`, or
approve the device in the admin. A device that has run for five minutes,
not joined, on another control server than `tailnet.control_url` names, or
without saying which (its local API does not answer its prefs), is the
warning `tailnet-other-server`: its join is not counted, so `sg-tailnet`
keeps its key. Check that `tailnet.control_url` names the server as the
device logs in to it (scheme, host and port), and that `tailnet.image` is
a Tailscale release. A tailscaled that does not answer the agent within a
second is the warning `tailnet-not-answering` at once: the agent's reports
ask it again only after two minutes, so a stuck `sg-tailnet` slows the
node's loop by a second, not more, and the routes on the tailnet answer
403 meanwhile.

The pair keeps its traffic off the apps' networks: its default route is the
edge network's (which is why it needs Docker 28). When the node finds a way
out of the pair's namespace through an app's network, it stops the pair, and
tries again when the tailnet's settings or the routes' apps change; when it
can't read the namespace's routes, it stops the pair and tries again within
a minute. Tailnet peers see `sg-tailnet`'s addresses on the edge network and
the app networks among its endpoints (they can't reach those networks).

**Example: a service for the tailnet alone.** Every entry holds `tailnet`:

```yaml
version: 2
name: wiki
services:
  web:
    image: ghcr.io/example/wiki:1.4
    expose:
      domain: wiki.example.com
      port: 3000
      allow:
        - tailnet: true
        - tailnet: true
          tailnet_tags: [tag:ci]          # and, in an entry of its own, the CI servers' tagged devices
```

```sh
sheerglass deploy --dir ./wiki         # in the default organisation, after the tailnet's settings
# from a device of the tailnet, once the name resolves there (below):
curl --cacert sheerglass-tailnet-root.crt https://wiki.example.com/
```

Such a service gets no tunnel route, no public DNS record and no direct
route: it is not on the internet at all. Devices on the tailnet reach it at
the box's tailnet address, so its name must resolve there for them. Find the
address in the tailnet's admin (Tailscale's **Machines** page lists the
device `sheerglass-<node name>`, or `tailnet.hostname`, with its addresses),
with `headscale nodes list` on Headscale, or on the ingress node's host (as
root or a member of the `docker` group):

```sh
docker exec sg-tailnet tailscale --socket /run/sg/tailscaled.sock ip -4
```

To try the service from a device of the tailnet before any DNS is set up,
give the name its address on that device alone:

```sh
curl --resolve wiki.example.com:443:100.64.0.1 --cacert sheerglass-tailnet-root.crt https://wiki.example.com/
# or, for every program on the device, a line in /etc/hosts
# (C:\Windows\System32\drivers\etc\hosts on Windows):
#   100.64.0.1  wiki.example.com
```

For every device, use split DNS in the tailnet:

- **On Headscale**, with `magic_dns` on, add the name to `dns.extra_records`
  in its `config.yaml`:

  ```yaml
  dns:
    extra_records:
      - name: wiki.example.com
        type: A
        value: 100.64.0.1               # the box's tailnet address
  ```

- **On Tailscale**, the tailnet's DNS can't hold a record of its own: it
  sends a domain to a name server you run. As Tailscale's documentation
  describes it (not tried here): in the admin console's **DNS** page, under
  **Nameservers**, choose **Add nameserver**, then **Custom**, give the name
  server's address, turn on **Restrict to domain** (split DNS) with the
  domain (`wiki.example.com`, or a zone of your own such as
  `tailnet.example.com`), and save. The name server must be reachable from
  the tailnet's devices (one of them, for instance, on its tailnet address)
  and answer the name with the box's tailnet address; with dnsmasq that is
  `address=/wiki.example.com/100.64.0.1`. Nothing here needs Cloudflare.
- **With Cloudflare on** and the domain in a managed zone, you can instead
  give the service `tailnet_dns: public` beside its `allow`: SheerGlass
  then writes DNS-only A and AAAA records of the tailnet address in that
  zone, tagged as its own, and removes them when the service no longer asks.
  The name and the tailnet address are then visible to anybody, though only
  the tailnet can reach them. `tailnet_dns: public` is refused on a service
  that has an entry without `tailnet`.

A list that mixes tailnet and public entries is served both ways: on the
internet as before, and on the tailnet to devices that resolve the name to
the box's tailnet address (split DNS; the deploy says so, with the address
once the node has reported it).

**The tailnet's certificates.** A name on the tailnet gets a certificate by
DNS-01 only in direct mode, with `public.dns01` on and its token, for a name
in `public.hostname`'s zone. Any other is served with a certificate of
Caddy's own CA (the deploy names those), whose root each device must trust.
Copy it out on the ingress node's host, as root or a member of the `docker`
group, then copy the file to each device and add it to that device's trusted
roots (its system store, or the browser's):

```sh
docker cp sg-caddytailnet:/data/caddy/pki/authorities/local/root.crt sheerglass-tailnet-root.crt
```

That root has no name constraint: a device that trusts it trusts it for
every name, so whoever reads `sg-tailnetcerts` (the volume it is in) or takes
over `sg-caddytailnet` can impersonate any site to that device.
`sg-caddytailnet` shares `sg-tailnet`'s namespace, which is on the app
networks of the tailnet routes, and with DNS-01 it holds the Cloudflare
DNS token too. Prefer DNS-01 where you can, and trust the root only on the
devices that need the tailnet's services.

**Stops and changes.** Every start or recreate of `sg-tailnet` (a new
`tailnet.image`, a restart by hand or by Docker's policy) makes
`sg-caddytailnet` again: a short stop for the tailnet's routes only, while
tailscaled (from its saved state) and Caddy start, during which they refuse
(403). SheerGlass's public routes and apps aren't affected. A save that
makes the pair anew while it runs (`tailnet.image`, `tailnet.control_url`
with its new key, `tailnet.hostname`, `ingress.caddy_image`, or
`public.dns01` and its token where they cover the tailnet's names) says so:
the same short stop, longer when the routes of the pair's network namespace
can't be read at once. A new `ingress.caddy_image` also restarts the other
Caddies, the public routes' among them. When no route needs the tailnet any more, the
pair is removed and its volumes stay; its device stays in your tailnet until
you delete it there. "Removing SheerGlass from a box" names what to remove.

## Notifications and cleanup

Neither needs setting up: every organisation starts with two rules that put
its failures in its owners' and admins' inboxes, operators find the box's in
theirs, and each node removes the images SheerGlass left behind once its
Docker disk fills up. What raises a notification, the rules, the webhook
signature and the commands are in [docs/agents.md](agents.md), "Notifications"
and "Operators: the platform".

**The mail server.** Email needs one. The default organisation's is the
box's: it carries every organisation's mail and the mail that verifies an
address. An operator sets it:

```sh
sheerglass settings set smtp.host=smtp.example.net smtp.port=587 smtp.tls=starttls \
  smtp.username=notifications@example.net 'smtp.from=SheerGlass <notifications@example.net>'
sheerglass settings set smtp.password < password.txt
```

A stored mail password stays with the server it was given for: changing
`smtp.host`, `smtp.port`, `smtp.username` or `smtp.tls` later needs the
password again in the same save, from everyone, in the web UI too:

```sh
sheerglass settings set smtp.host=smtp2.example.net smtp.password < password.txt
```

Another organisation may set its own `smtp.*`, which then carries its mail;
verification mail always goes through the box's. Each person then adds and
verifies an address (`sheerglass account email set`, or the Account page):
mail goes to verified addresses only. With no mail server, inboxes and
channels work all the same.

**Private addresses are refused.** Channels are an organisation's, but their
connections leave from the box. So a channel or mail server that is, or
resolves to, a loopback, private, link-local, CGNAT (Tailscale included),
multicast, cloud metadata or other special-purpose address, or one of the
box's own addresses (its public ones too), is refused, when it is saved and
again at every connection, and no redirect is followed. To reach one on
purpose, such as an ntfy server on your LAN, an operator lists its host on the
private address:

```sh
sheerglass settings set 'notify.allowed_private_hosts=["ntfy.lan.example.net"]'
```

Every organisation may then send to that host, so list one only if that is
fine. A webhook must be `https://`; `http://` is taken for a listed host only.

An organisation may have 20 channels, and the box 20 of its own. Turning a
channel off drops the messages waiting to go through it. **Send test** sends at
most 10 test messages in 10 minutes for an organisation (the box's channels
count apart); past that it is refused with 429 (`rate_limited`).

SheerGlass reads at most 64 KiB of any provider's or mail server's answer, and
gives up a send that takes longer than its limit. A message may quote another
tool's output, so in a chat channel its mentions and links are written so that
they notify nobody and are not links; the only link is SheerGlass's own.

**The box's channels.** A node down goes to the organisations granted that
node. A disk filling up, a failed cleanup, a failed control plane backup, the
public certificate expiring and a new release go to the operators: to their
inbox, to their verified email, and to every box channel, which an operator
adds:

```sh
sheerglass platform notify channels add pager --service ntfy < url.txt
sheerglass platform notify channels test pager
```

SheerGlass cannot say that the box itself is down: watch it from outside too.

**How soon.** A node's agent reports a container's exit, restart or health
change at once, then at most every 15 seconds. It also looks at every
container each minute, for what the engine's events miss (a health check
SheerGlass runs itself among them), and sends a full report with its disks
every 10 minutes. That minute's look costs one inspection per container and
one request per such health check. The server checks every 30 seconds and
sends within about 5 seconds; a service must be down or unhealthy for 2
minutes first, and a node silent for 3. A report older than 25 minutes, or
than SheerGlass's last start, is not used.

**During a deploy.** In the first 15 minutes of a deployment, a rename or a
move, what happens to the app's containers raises nothing. After that it is
watched as usual, though the work still runs: a bad deploy that never settles
raises `service.down` or `service.unhealthy` then. A node that pulls a large
image for longer raises nothing while the old container serves, and is not
taken for down: its agent says it is alive. One older than v0.18.0 cannot,
so a node with such an agent gets 30 minutes from when it was given work (as
does any node after SheerGlass starts, until its agent has polled). While a
node applies, it reports nothing: a container of another app on it that goes
down is told of once the apply is done. The 2 minutes of a container that was
down before pause meanwhile and then go on, so frequent deploys delay its
alert but do not prevent it. SheerGlass counts a node as applying for 2 hours
at most without a break, whatever its agent says. A node that polls but has
spent 90 minutes applying, its breaks of less than 15 minutes between
applies not counting as an end, raises `node.apply_stuck` (a warning) to
every organisation granted it, once until it is done, and the Platform page
says so; `node.recovered` closes it.

**One app a node can't apply.** A node applies its assignment app by app as
far as it can: an app it can't apply is held back, and every other app, of
any organisation, is applied. An app is held back when a network of it pins
a range the node refuses (see "A pinned range the node uses"), or when the
image of one of its services can't be had: the registry refuses it, it does
not exist, the pull is given up, or the registry's address lies in the
range of a network on the node (see "A pinned range the node uses"). It is
held back too when the node refuses a value of its own: a volume's
directory or owner, a NUL byte in an env value or a secret it is given, a
mount, log setting or file of one of its containers. It is
held back too when one of its containers can't be created or started (a
command that isn't in the image, a port taken), when a dependency does not
get ready within 2 minutes, or when a roll's new container never gets
healthy. Each app is applied in its own turn, beside the others (an app and
those it depends on, or that depend on it, in one): one app's wait for a
dependency never comes before another app's containers, and the apply ends,
and is reported, once every turn has, 2 minutes after its start at most for
a dependency's wait. What an app held in its turn keeps: a roll's old
container, which serves on; for a stop-first update, the old container,
which is stopped and set aside, not removed, until its replacement runs
and is ready by its check (Docker's, or the agent's HTTP probe), waited for
in the app's turn as long as a roll waits; it is started again under its
name when the replacement can't be created or started or doesn't get ready
in that time (the app is down for that moment, as for any stop-first
update), and the deploy fails with why. The node records such an update
before it stops anything: an agent that dies in the middle settles it at
its next apply, the first after a restart included. Until then the app
waits as it is and its deploy stays `deploying`; the node then removes the
old container once the replacement is ready, or, when it isn't in time,
removes the replacement and starts the old one again, and the deploy
fails. Should the old one not start again (its port taken meanwhile, say),
the deploy fails with that reason, the node tries to start it at each
apply of the same deploy, and a new deploy of the app replaces it. Once the
replacement was ready, the update is never undone: an old container left
over (its removal failed, or the agent stopped first) is removed at the
next apply, never started, whatever the replacement's state by then. The
two never run at once, and an app removed meanwhile has both
removed, the old one never started again; a
new service's container that can't start is removed. Its routes stay as
they were before the apply. The node does not try that container again for
the same deploy until 15 minutes have passed, when it tries by itself; a
stop-first update that failed is tried again only by a new deploy (or an
agent restart), as each try stops what runs for a moment; a wait for a
dependency that failed is tried again at the node's first apply after the
dependency is ready (it applies a held app again a minute later, then
after twice as long each time). Meanwhile any apply holds the app at once
with the same reason, touching nothing.

An app held in its turn may be partly changed. Its turn goes service by
service, in dependency order, and stops at the one that fails: the
services before it already run their new containers, the one that failed
and those after it are as they were (or, new, absent), and a network of the
app that had to be made again (a pin changed) was made again before the
turns, its containers with it. Nothing is undone. What the operator sees:
the deploy fails, with the reason of the service that failed; that service
says the reason in `ps` and on the app's page, and each other one of the
app, updated or not, says `Not changed: another service or resource of its
app could not be applied, so the node left the app as it was.` until a
deploy of the app goes through; `ps` shows which run the new image or
digest. Fix the cause and deploy again: the services already updated are
kept as they are.

An apply never waits for a registry. An image the node lacks is pulled
beside the apply, and so is a check, with an organisation's own registry
login, that it may use an image the node already has (each organisation is
checked for itself, whatever another's check came to). Meanwhile the app
waits: it is held back as it was, its deploy stays `deploying` with
`Not applied yet. The node is pulling ...`, and its containers raise no
alert for up to 2 hours from the deploy's start (a pull's hour, and as long
again for its turn); the node applies everything else at once. What the
registry or Docker said of a failed pull is put in SheerGlass's own words
on the node at once, and the node keeps nothing more of it. While an image
of a repository is being pulled, or pulled and not yet applied, image
cleanup removes no image of that repository. When the pull ends, the
node applies again: the app is applied, or its deploy fails with the reason.
A pull is given up once it has made no progress for 5 minutes (a registry
that starts sending and then sends next to nothing), or after an hour from
when it started; a registry's check is given up after 5 minutes without an
answer. The node makes three at once. One organisation's take at most its
share of them while another's wait, and one app's at most two, and one
while another app's wait; a pull asked for by several organisations counts
for whichever of them may start it, so it never waits behind the first
asker's queue. Once one of an app's images is given
up (another organisation's use of the same image is then checked on its
own), the node pulls none of that app's for 15 minutes, then 30 after the
next, doubling up to 4 hours, also after the agent restarts (it keeps this
in its record) and also for a deploy of the app with another image; when
it ends, the node tries again by itself at once. A pull refused for another
reason (the image does not exist, the login is refused) is tried again 15
minutes later, at once too. The operators get `node.pull_given_up`, naming
the node, the app and its organisation, once a day while it goes on. The
node also applies a held app again by itself, a minute after the apply
that held it; when that retry holds it again for the same reasons, the next
comes twice as long after, up to every 6 hours, and a change of reasons
starts again from a minute (other applies meanwhile change nothing). So a
pin refused because what the node reaches could not be told then is applied
once it can be; a new assignment starts again from a minute. A held
container's reason is logged and audited once, when it changes, not at
each retry. A
held app is left as it was, whole:
none of its containers is created, changed, started or removed, a network
one of them is on is not made again (what else joins it is held with it),
and its health checks stay as they were, so what ran before the deploy runs
on. Caddy keeps routing its domains where they went before, though the
deploy changed a port or a service, with their redirect to https and the
logging of their paths as they were. A held app's network is never Caddy's
to wait for: Caddy keeps the network the app has, or joins none until the
app's is made. When the platform itself is held
(Caddy's new image can't be had), the running Caddy is kept and still takes
the other apps' route changes; a new app's domain is served once Caddy is
applied. Its deploy fails with the reason, and until a deploy of it goes
through its containers say "Not applied yet." with it. An apply's length
depends on no registry; if a node still applies for long
(`node.apply_stuck`: the engine, a health check, a volume), `journalctl -u
sheerglass-agent` on it says what it does; `sudo systemctl restart
sheerglass-agent` ends the apply, and the agent applies its assignment again
without touching a container that is as it should be.

After a failed deployment, `service.down` waits 15 minutes for the containers
it left down, since `deploy.failed` said it, and follows if they still are.
It then says `Down since deployment <id> failed.`, when SheerGlass knows that
the container stopped during that deployment and has not run since.

**A value no node takes.** Some values a node can't apply: a volume's owner
it can't read, an env variable it can't set (an empty name, one with `=`, a
NUL byte in a name or a value), a mount at a relative path, a value it can't
open. A node of v0.20.2 or before refused its whole assignment for one, every
organisation's apps on it with it. The server refuses each first, before anything is stored, so that one organisation's value never
stops another's deploys on a shared node: `volume.owner` is `uid` or `uid:gid`
(decimal, below 4294967295), no value of a spec, a secret, an env override or
a setting holds a NUL byte, an env variable is at most 128 KiB with its name,
and a secret at most 64 KiB. An app stored before v0.20.5 with such a value
runs as it was; its next deploy is refused, naming what to change.

**What cleanup removes, and when.** At `cleanup.time` each node's agent looks
at its Docker disk. Only if it is fuller than `cleanup.threshold` percent does
it remove old images, and then again at most hourly while it stays so.
`sheerglass platform cleanup run <node>`, or the Cleanup page, runs one
whatever the disk. A cleanup removes only images SheerGlass pulled or deployed
on that node. It keeps:

- every image a container uses, running or stopped, and every image of what
  the node should run now;
- the images of each service's latest `cleanup.keep` deployments, so a
  rollback needs no pull;
- every image used in the last 7 days;
- every image, until the agent has recorded 7 days of use without a gap. So a
  cleanup removes nothing in the first week after the upgrade to v0.18.0.

It never touches build cache, volumes or networks, and never starts while a
deploy, run or backup works on the node. If a disk fills up for another
reason (volumes, build cache, other software's images), `disk.low` still says
so. What starts the 7 days again, and what each kept image is counted as, are
in [docs/agents.md](agents.md), "Operators: the platform".

## Recovering a lost box

When the box is gone, its replacement is rebuilt from two backups: the
control plane's own state, from `backup.self_target`, and each app
resource's volumes and databases, from the off-box target it is backed up
to (its spec's `backup.offbox`, or `backup.offbox_default`). Keep, off the
box and together:

- the recovery key;
- the `repo` of the `backup.self_target` target, and what restic needs to
  reach it (for `s3:` the access keys in the environment, for `sftp:` an ssh
  key the repository accepts).

Every off-box target's password is in the vault inside the state backup, so
the recovery key is the only secret you need: SheerGlass gives the state
repository a second restic key, worked out from the recovery key, at each
state backup. A box upgraded from a release before this one adds that key
at its first scheduled state backup after the upgrade (`backup.schedule`;
`sheerglass status` shows when the last one ran). Older snapshots in the repository
open with it too, since a restic key opens the whole repository. Until that
first run, or if a state backup ever fails to add the key, the state
backup's run shows failed; `sheerglassd restore --repo-password-file`
then opens the repository with the target's own password instead, if you
kept it.

1. **Install the box** as in steps 1 to 4: the data volume, restic and
   rsync, the `sheerglass` user and directories, the binaries and units, and
   the same `sheerglassd.yaml` (in particular `state_dir` and `org_default`).
   Do not run `sheerglassd init`.
2. **Restore the state**, as root, with restic's credentials for the
   repository in the environment ("Keys for a cloud repository" names them;
   `sudo -E` keeps them). For an `s3:` repository:

   ```sh
   read -r AWS_ACCESS_KEY_ID && read -rs AWS_SECRET_ACCESS_KEY   # typed, the second not shown
   export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
   sudo -E sheerglassd restore --repo 's3:https://s3.example.com/bucket'
   # Recovery key: (typed, not shown; or piped on stdin)
   ```

   Without them, the restore fails and says which variables are missing.

   It writes `state.db` from the newest state snapshot (`--snapshot <id>`
   for another) and the master key from the recovery key, checks that the
   key decrypts the restored vault, and prints the next steps. It refuses
   to run over an existing `state.db` or master key, never creates a
   repository, and removes what it wrote if anything fails, as it does with a
   wrong recovery key. If it is killed, it leaves files that the next run
   refuses: early, an empty `state.db` and `state.db.restore`, which can hold
   the whole database; later, a whole `state.db`, perhaps with `state.db-wal`
   and `state.db-shm`, and the master key. Make sure that no restore is still
   running, remove those that are there, then run it again.
3. **Bring the server up.** `chown -R sheerglass:sheerglass` and
   `chmod -R go=` the state directory, mint the box token with
   `sudo sheerglassd box-token`, and start `sheerglassd`. The TLS key is
   new, so every client needs the new pin
   (`sudo -u sheerglass sheerglassd tls fingerprint`): `sheerglass login
   --pin <pin>` on the laptop, `sheerglass-agent pins add <pin>` on nodes
   that survived.

   Then have the audit log signed again: `sudo -u sheerglass sheerglassd
   audit-accept --reason "restored the backup of <date>"`. Until then new entries
   have no signature, and `sheerglass audit --verify` reports it: the signing key
   is in no backup, and what was logged after this one is gone ("The audit log's
   signatures"). Every surviving node that kept a head of a log raises
   `audit.broken` too, once for each node and log (again when it names other
   entries a day or more later): it saw entries that the restored database
   doesn't have. The alert names a backup that was put back
   first; that is the cause here.
4. **Re-register the lost nodes** with
   `sudo -u sheerglass sheerglassd join-token --replace <node-name>` and
   `sheerglass-agent join --token <join-token>` (step 7), then redeploy the
   apps: the deploy recreates their containers, empty volumes and empty
   databases.
5. **Restore each resource's data** from its off-box target:

   ```sh
   sheerglass backup list                         # each resource's targets
   sheerglass backup restore galerie/db --from offsite --replace
   sheerglass backup restore galerie/media --from offsite --replace
   ```

   A restore reads only the resource's own snapshots (tagged with its
   organisation, app and resource), the newest unless `--snapshot <id>`
   names one. It downloads the snapshot whole into a scratch directory under
   the node's data root before it touches the resource, so a broken
   download leaves the resource as it was; the scratch directory needs as
   much free space as the snapshot. A database is listed by `pg_restore
   --list`, then restored (`--replace`: `pg_restore --clean --if-exists`);
   a volume is copied in with rsync (`--replace`: `--delete`, in the volume
   only), given to the volume's owner, and its file count and size are
   compared with the snapshot's. Without `--replace` a restore is refused
   over a database with tables or a volume with files. Stop the app's other
   services first if they write to the resource. The node runs restores one
   at a time with backups, and the audit log records each as
   `import.postgres` or `import.volume`, from `backup <target>`.

`sheerglass backup restore` also puts back a resource's own earlier
snapshot on a box that was not lost, from any of its targets, `local`
included.

**Access taken away since the backup is back.** The restored database is
the state of its day: a token revoked, a member removed, a role lowered, a
password or authenticator changed, an invite revoked or an agent's access
ended after that day is as it was then. Once the server runs, have each
person sign out everywhere and change their password if theirs changed
since, list the tokens (`sheerglass tokens`), members, invites
(`sheerglass invites`) and agents' access (`sheerglass grants`), and take away again what you had
taken away.

## Restoring a backup from before a move

When an app moves to another organisation (`sheerglass apps move`), its
backup runs move with it, but their snapshots stay where they were taken:
in the source organisation's repositories, tagged with the source
organisation's id. After the move SheerGlass backs the app up to the
target organisation's repositories and reads only those, so `sheerglass
backup restore` cannot reach a snapshot from before the move: a restore
that would need one is refused, or fails as not found, with a pointer
here. `sheerglass backup list --json` shows how
many there are (`pre_move_snapshots`) and when the last was taken
(`pre_move_last_ok`). SheerGlass does not record each run's snapshot id
yet, so you find the snapshot with restic by its tags.

An operator restores one held in an off-box target by hand (one only in
the node's local repository cannot be restored in this release, see the
password below), as root on the node that holds the
resource (`sheerglass ps --app <app>` names it). You need:

- **The source organisation's id** (`<source id>`). An app moves at most
  once in this release, so it is the organisation of the app's data
  identity: the first directory of its volumes' paths. `docker inspect
  --format '{{json .Mounts}}' <container>` on any of the app's containers
  with a volume shows `/srv/sheerglass/volumes/<source id>/<data
  name>/...` (`/srv/sheerglass` is the node's `data_root`; the default
  organisation's id is `default`).
- **The app's data name** (`<data name>`): the second directory of the
  same paths. It is the app's name before its first rename or move, and
  snapshots are tagged with it (`app=<data name>`).
- **The repository and its password.** For an off-box target, the
  `repo` of its entry in the source organisation's `backup.targets`
  (`sheerglass settings get backup.targets` there), with what restic
  needs to reach it (for `s3:` the access keys, for `sftp:` root's ssh
  key), and its password: SheerGlass never shows a backup password
  again, so take it from where it was kept when it was set (`sheerglass
  backup secret set`, or `sheerglass platform secret set` for the target
  `backup.self_target` names in the default organisation, the box's own).
  The node's local repository
  (`/srv/sheerglass/backups/restic` for the default organisation,
  `/srv/sheerglass/backups/restic-orgs/<source id>` for another) has a
  password SheerGlass made and never shows, so a snapshot only there
  cannot be restored by hand in this release (docs/follow-ups.md). Before
  moving an app whose old backups you may need, make sure each of its
  resources is backed up off the box, and take a backup in the target
  right after the move (`sheerglass backup run <app>/<resource>`).

Put the password in a file only root reads, never on a command line or
in your shell history, and point restic at it:

```sh
umask 077
export RESTIC_REPOSITORY='s3:https://s3.example.net/backups'   # the target's repo
export RESTIC_PASSWORD_FILE=/root/source-backup.pass             # its password, one line
# and for s3: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
restic snapshots --tag org=<source id>,app=<data name>,resource=<resource>
```

Pick a snapshot id from the list (the newest is last). Work in a scratch
directory on the data volume, which has room for the snapshot:

```sh
d=$(mktemp -d /srv/sheerglass/manual-restore-XXXXXX)
```

**A postgres resource.** Its snapshot holds one file,
`<data name>-<resource>.dump`. Download it, check that `pg_restore` can
read it, then restore it into the running database, as `sheerglass
backup restore --replace` does (`<db container>` is the resource's
container in `sheerglass ps --app <app>`; its role and database are the
data name):

```sh
restic dump <snapshot id> <data name>-<resource>.dump > "$d/dump"
docker exec -i <db container> pg_restore --list < "$d/dump" | head
docker exec -i <db container> pg_restore --no-owner --no-acl --role=<data name> \
  -d <data name> -U <data name> --clean --if-exists < "$d/dump"
```

**A volume.** Its snapshot holds the volume's directory under its full
path. Restore it into the scratch directory, then copy it over the
volume, as a restore with `--replace` does (`--delete` removes, in the
volume only, files the snapshot does not have), and give it back to the
volume's owner if its spec names one (`chown -R <uid>:<gid> "$v"`):

```sh
restic restore <snapshot id> --target "$d"
v=/srv/sheerglass/volumes/<source id>/<data name>/<resource>
rsync -aHAX --numeric-ids --delete "$d$v/" "$v/"
```

Either way, stop the app's other services first if they write to the
resource, as for any restore, and remove the scratch directory and the
password file afterwards (`rm -rf "$d" /root/source-backup.pass`): both
hold the app's data or the key to it.

**When the target uses the same repository.** If the target
organisation's off-box target has the same `repo` as the source's, the
snapshots from before the move are in the repository the app now backs up
to, still tagged `org=<source id>`. The move's plan treats it as any other
target, and nothing changes above: SheerGlass reads, restores and prunes
only the snapshots tagged with the app's current organisation, so it
never restores one of them, and its retention never removes them; forget
them by hand (`restic forget --tag org=<source id>,app=<data
name>,resource=<resource> ...`) once you no longer need them. Both
organisations then also share that repository's password, and with it
each other's snapshots.

## Upgrading

Releases are numbered `vMAJOR.MINOR.PATCH` (docs/releasing.md), built and
signed by GitHub Actions. A box upgrades itself to a signed release:

```sh
sheerglass upgrade                 # the latest release the box knows; asks first
sheerglass upgrade --to v1.2.3 --yes
```

or the UI's Updates page, or `updates.auto_patch` for patch releases. When
the latest release is of a newer minor and the running one has a newer patch
(from v1.0 on, a serious security fix goes to both for 30 days), the box offers that patch too:
the command and the page name it, and `--to` installs it. The
laptop sends nothing but the version: the box downloads the release,
verifies its signatures and installs it (see "How a box upgrades itself"
below). A box older than v0.5.0 has no update units yet and needs one SSH
copy first (docs/releasing.md).

**Recovery: the SSH copy.** When a box cannot upgrade itself (no network,
update units off, a build of your own), copy a build over SSH:

```sh
sheerglass upgrade --ssh <user>@<tailscale-ip> [--from <dir>]
```

It copies `sheerglassd` and `sheerglass-agent` (from `bin/linux-<arch>/`
next to the CLI, or `--from`, matching the box's architecture) to a staging
directory on the box. Then it runs `sheerglassd upgrade` there as root, in
its own systemd unit (`sheerglass-upgrade`), so a dropped connection or
Ctrl-C on the laptop does not stop it halfway. The SSH user needs `sudo`. If
it asks for a password, `sheerglass upgrade --ssh` opens a terminal over SSH
and `sudo` asks once, so run it from a terminal; if it does not (`NOPASSWD`,
as for the default user on most cloud images), it runs without one.

Either way, the upgrade itself (`sheerglassd upgrade` on the box):

1. Refuses a downgrade: a release older than the running one (unless
   `--allow-downgrade`), and always a database whose schema is newer than
   the release.
2. Refuses to start when the running release fails the same checks the new
   one must pass (its API, the audit chain and, for the agent, a report in the
   last 10 minutes), so a problem that predates the upgrade is never blamed on
   it. Only one upgrade runs at a time.
3. If it replaces the server, makes sure that this can work, while the running
   release goes on: the master key opens the database, and there is enough free
   space. If the release changes the database's schema, it first does so to a
   copy. The copy is in memory (`/run/sheerglass-upgrade`) if there is enough of
   it, otherwise in `/root/sheerglass-backups/.sheerglass-work`, which the
   upgrade then says in its log, and is overwritten with zeros and removed
   again. That copy is plain text: on an SSD or a copy-on-write file system its
   blocks on the disk may stay all the same. If the upgrade is killed, it stays until the
   next `sheerglassd` command that runs as root (any of them removes it), or the
   one in memory until a reboot. Without either, remove it yourself:
   `umount /run/sheerglass-upgrade; rm -rf /run/sheerglass-upgrade /root/sheerglass-backups/.sheerglass-work`. From that it says for about how long the control plane (its API, web UI and
   CLI) will pause, its restart included, and refuses when that estimate is
   more than 2 minutes: `--max-pause 5m` (with `--ssh`) allows more. It checks
   the estimate, not the pause itself, which can be a little longer (a cold
   disk cache, the checks of the new server's first start). In the trial with real binaries
   a 13 MB database paused the control plane for about 7 s, and one of 309 MB
   for about 30 s. Apps keep running and serving during the pause. Whatever it refuses here, nothing was
   stopped or changed, and the message says what to do.
4. Installs the new release into its own directory,
   `/usr/local/lib/sheerglass/releases/<version>/`. A release directory is
   never written to again: `/usr/local/bin/sheerglassd` and
   `/usr/local/bin/sheerglass-agent` are links to the release that runs, and
   the upgrade only switches the links.
5. Records `upgrade.started` in the audit log, through the running release,
   and copies that release aside to `/root/sheerglass-backups/<UTC time>/`
   (`<UTC time>-0002` and on for another one of the same second, as after a
   stopped run; after a rollback to v0.19.x or older, that release's prune and
   rollback don't see the numbered folders: they stay until the next upgrade to
   v0.20.0 or later prunes them, and the older release's rollback picks the
   newest plain name, which is right for it): the units, both binaries and a consistent copy of the database, encrypted
   with the master key (`state.db.enc`). The key itself isn't in it. The copy
   is opened again and compared before anything changes. It keeps the last 5 such
   directories, counting agent-only upgrades (an agent upgrading itself,
   `--agent-only`) apart from the others, so agent upgrades never push out
   a backup the server could roll back to. `upgrade.log` there keeps the upgrade's output, and
   `manifest.v2.json` (`manifest.json` for an agent-only upgrade) what was done.
6. Upgrades the server. It writes the units, switches the link and restarts
   sheerglassd. The socket holds the address meanwhile, so requests wait
   instead of failing. Right before the switch it asks SQLite whether the
   server has written to its database since the copy of step 5, and if so
   copies it again, up to three times while it still runs. So a rollback loses
   only what the server wrote between that last look and its restart, and
   `upgrade.log` says how long that was. Usually it is well under a second; on
   a busy server with a large database it can be as long as one copy with its
   encryption. Where the socket is new or
   changes, the server is stopped first and copied then, so nothing is lost.
   Older backups and releases are pruned only after the switch. It then waits up to 60 seconds
   (`--health-timeout` on the box) for the API to answer with the new
   version and the audit chain to verify, and checks that the server is
   still running 3 seconds later. While the new server brings its database up to
   date, the 60 seconds begin again each time that it gets further, for 30
   minutes at most.
7. Upgrades the agent: it switches its link, restarts the agent, waits up to
   60 seconds for the node to report again, and checks that the agent is
   still running 3 seconds later.
8. Records the outcome in the audit log: `upgrade.completed`, or
   `upgrade.failed` with the error, each with what happened to the server and
   to the agent (`upgraded`, `unchanged`, `rolled_back`, `rollback_failed`,
   `not_attempted`), both versions and the backup directory. A release from
   before these records cannot write them; `upgrade.log` still has them.
9. Once the server runs the new release, looks at the older backups of upgrades
   to releases before v0.20.0. They hold the database as plain text, with a copy
   of the master key beside it. Removing that copy leaves the recovery key as
   the only way back when `master.key` is lost, so it happens only after you
   have shown that you have the recovery key:

   ```sh
   sudo sheerglassd check-recovery-key     # type or paste the recovery key; it isn't shown
   ```

   It compares the key with `/var/lib/sheerglassd/master.key` and changes
   nothing if they differ. If they match, it encrypts those backups in place
   (`state.db` becomes `state.db.enc`) and removes the copies of the key, and
   every later upgrade does the same for this key; the plain files are
   overwritten with zeros before they are removed. Until then the upgrade leaves
   them as they are, kept as a way back, and its last line says so, with how
   many there are: **until you run it, a copy of that folder opens everything.**
   `sheerglass status`, the Overview and the Updates page say so too, and the
   operators get one notification (`upgrade.plain_backups`). **From then on only
   `/var/lib/sheerglassd/master.key` and your recovery key open the database and
   its backups.** `sheerglass rollback` goes back to them as before. One with
   another master key in it, or that SheerGlass may not have made, stays as it
   is; `upgrade.log` and `warnings` in the manifest name it. On an SSD the old
   blocks keep their contents until they are used again.

Apps keep running throughout: they run in Docker, not inside sheerglassd or
the agent. **What an upgrade restarts:** sheerglassd and the agent, and no
app container. A release that changes how containers are built applies at
each app's next deploy (`sheerglass status` names the apps still waiting).
The box's platform containers are left running too, unless the release
changes one of their images: a new Caddy image restarts `sg-caddy`, and
routes drop for its restart (a few seconds). The release's notes in
docs/releasing.md name such a change. In tunnel mode with an edge subnet
(`sg-edge`) of /28 or larger (the default is a /24), the first time the
ingress node's agent can roll containers (v0.14.0 or later), the tunnel
connector (`sg-cloudflared`) is replaced once, start-first, to take its two
addresses. A /29 edge keeps the connector's single address, so it is not
replaced then, and later changes to it are stop-first (docs/follow-ups.md,
"A /29 edge keeps one connector slot").

**When a step fails, it rolls back on its own, and the previous release
stays intact.** A failed upgrade never changes the previous release's
binaries: rolling back switches the links back.

- If the server fails its check, the upgrade stops it, restores the units,
  the link **and the database as it was copied in step 5**, starts the previous release, and
  reports the failure and the backup directory. Restoring the database
  together with the binary matters: the previous binary must never run on a
  database the new one migrated (see Rolling back below). Anything the new
  release wrote while it ran is lost with it.
- If the agent fails its check, only the agent is rolled back: a new server
  with the previous agent is a supported pair, and rolling the server back
  would lose what it wrote since.

Nothing changes when the installed binaries and units already match the
staged release.

**The update units and `release.yaml`.** Every upgrade first writes
`/etc/sheerglass/release.yaml` with the release's defaults when the box has
none (as `sheerglassd release-config` does; an existing file is never
touched, and a failure to write it is a warning, not a failed upgrade). A
server upgrade installs the five update units (see step 6) with the
server's own units, and copies them aside the same way. Once the new server
is healthy, it enables and starts `sheerglass-update.path`,
`sheerglass-update-check.timer` and `sheerglass-update-check.path`, each
only if this upgrade installed it (the last one under a condition, below); units that
were already there are only rewritten when they changed (and restarted if
running), never enabled again, so a disabled one stays off. If enabling
them fails, the upgrade still succeeds: `upgrade.log` and the manifest
(`warnings`) say so, and `systemctl enable --now sheerglass-update.path
sheerglass-update-check.timer sheerglass-update-check.path` finishes the job. A rollback disables and
removes the update units the upgrade installed, and puts back those that
were there before (a unit it cannot put back is a warning; the server's
rollback goes on). Deleting the unit files does not opt a box out: the next
server upgrade installs them again, and `systemctl mask` is undone the same
way (the upgrade rewrites the unit file). `systemctl disable --now
sheerglass-update.path sheerglass-update-check.timer
sheerglass-update-check.path` is the opt-out. The last one is new in
v0.19.0. On a box that had the others, the upgrade enables it only if
`sheerglass-update-check.timer` is enabled; otherwise `upgrade.log` says that
it stays off. Turn it on by hand with
`systemctl enable --now sheerglass-update-check.path`. An
`--agent-only` upgrade does not touch them.

**How a box upgrades itself.** Once the update units run, a box can upgrade
to a signed release without the laptop. sheerglassd (unprivileged) only
writes the version it was asked for to
`/var/lib/sheerglassd/upgrade-request.json`; `sheerglass-update.service`
then runs `sheerglassd upgrade --request` as root, which:

1. Reads the request and removes it, valid or not, before anything else. It
   trusts nothing in it but the version: a symbolic link, a file that is not
   regular or larger than 1 KiB, anything but strict JSON with a
   `vMAJOR.MINOR.PATCH` version is refused.
2. Refuses a version that is not newer than the running one (a downgrade goes
   through `sudo sheerglassd rollback`), and for an automatic request
   anything but a newer patch of the running `MAJOR.MINOR`. A build without
   a release version (`dev`) refuses every request: upgrade it with
   `sheerglass upgrade --ssh`. Only one upgrade runs at a time; a request
   while another runs is refused (in the journal only: `status.json` keeps
   the running upgrade's progress), and can be made again afterwards.
3. Downloads the release's `sheerglassd` and `sheerglass-agent` for the box's
   architecture (only `sheerglassd`, and a `--server-only` upgrade, on a box
   without `/etc/sheerglass/agent.yaml`) into a fresh `/var/lib/sheerglass-update/stage-<random>/`
   (root only), and verifies them as `release.yaml` says: the signing keys
   under one of the root keys, `SHA256SUMS` under a signing key, every file
   against `SHA256SUMS`, and `release.json`'s version. For an automatic
   request, `release.json`'s database schema must also equal the database's.
4. Hands over to the verified new `sheerglassd upgrade`, which does exactly
   what an SSH upgrade does (above): backup, health checks, rollback, audit
   records. The stage directory is removed at the end; one left by a killed
   upgrade is removed by the next request after a day.

Its progress is in `/var/lib/sheerglass-update/status.json` (`state` is
`fetching`, `verified`, `upgrading`, then `completed`, `failed` or
`rolled_back`, with `from`, `to`, a `message` saying why, and the `backup`
directory once there is one). The web UI shows `fetching` as Downloading,
`verified` as Release verified and `completed` as Done. A refused request leaves the service
successful, with the reason in `status.json`; nothing on the box changes
before step 4. Whoever upgrades the box holds `/run/sheerglass-upgrade.lock`
until the outcome is written. A `fetching`, `verified` or `upgrading` status
older than 75 minutes (the service's 60-minute limit plus time to stop), or
dated more than 2 minutes in the future because the clock was wrong,
therefore counts only while that lock is held. Otherwise the upgrade was cut
off: the server shows it as `failed`, "interrupted", at once and takes a new
request, and the next check writes that into the file. If the server already
runs the version it was for, it is shown as `completed`, with a note that the
outcome could not be recorded; the file stays as it is. The newest backup's `upgrade.log` says how far it
got. The full log is in the journal:

```sh
journalctl -u sheerglass-update             # requests and upgrades
journalctl -u sheerglass-update-check       # the regular release check
cat /var/lib/sheerglass-update/status.json
```

**On v0.18.0 or older: "an update is already running", and none is.** When
an upgrade was cut off hard (a power cut, a kill) while the server's clock was
ahead, those versions count it as running until 75 minutes after the date in
`status.json`. Until then they refuse every upgrade, install no patch by
themselves, and the Updates page shows "Downloading" without a button. A
restart doesn't help. Look at the clock, at `at` in the file, and whether an
upgrade runs after all:

```sh
date -u
cat /var/lib/sheerglass-update/status.json
systemctl is-active sheerglass-update.service
```

If `at` is in the future and the last command says `inactive` or `failed`, set
the clock right, delete the file, and ask for the upgrade again:

```sh
sudo rm /var/lib/sheerglass-update/status.json
sheerglass upgrade
```

The file only holds the last upgrade's progress; the next one writes it anew.

A newer version can need the same way out, if the server can't see the lock:
it reads `/proc/locks`, which `ProcSubset=pid` in a change of your own to
`sheerglassd.service` hides. It then counts the lock as held. The next check
(`sudo systemctl start sheerglass-update-check.service`) clears the status
too, as it runs as root and takes the lock itself. Leave `PrivatePIDs=` out of
that unit as well: the lock then looks free while an upgrade runs. Two
upgrades still can't run at once.

`sheerglass-update-check.service` runs `sheerglassd upgrade --check`: it
asks the API for the newest published release (drafts and pre-releases are
ignored) and writes it, with the time, to
`/var/lib/sheerglass-update/latest.json`. A failed check is logged in the
journal and leaves `latest.json` as it was.

The same check reads the list of security fixes that comes with each release
(`security-notice.json`), from at most three releases: the newest, the newest
of the minor before it, and the newest of the running minor. It verifies the
signatures as an upgrade does, down to the root keys in `release.yaml`, and
keeps the newest list in `/var/lib/sheerglass-update/security.json`.
Without a `token_file` it downloads the files from the release page
(`github.com`), because GitHub allows only 60 API requests an hour from one
address; a check then makes at most 4. GitHub answers downloads with a redirect
to a third host (`release-assets.githubusercontent.com`), with a token too. A
strict firewall must let all of them through: see "Security updates" below.
`checked_at` is the last check and `ok_at` the last one that found everything
in order. When one doesn't, the last good list stays, `ok_at` stays, the unit
fails, and `problem` says why:

| `problem` | Meaning |
|---|---|
| `unreachable` | GitHub gave no usable answer, or `release.yaml` or the token could not be read |
| `signature` | A release is not what its keys signed, or its list was taken out |
| `malformed` | A signed list breaks the list's own rules |
| `format` | A signed list is of a newer format than this version reads: upgrade |
| `older` | What GitHub offers is older than what this server has: every list found is older than the one kept or built in, no release has a list, or the running release is missing. Somebody may be hiding newer releases |

With several problems, the first of `signature`, `malformed`, `format`,
`older`, `unreachable` is recorded. That every list found is older counts only
if every release could be checked; otherwise it is `unreachable`, or what else
went wrong. A missing running release always counts. Only a development build can find no list
at all without a problem; `problem` is then empty and `ok_at` is not set. Two
checks never run at once: the second ends without doing anything.

**Checking now.** A new release can be out for hours before the regular check
sees it. An operator asks for a check with "Check now" on the Updates page, or:

```sh
sheerglass upgrade --check        # follows the check and says what it found; installs nothing
```

sheerglassd writes `/var/lib/sheerglassd/check-request.json`, and
`sheerglass-update-check.path` starts `sheerglass-update-check.service`, the
same check as the regular one. Root only sees that the file was written and
never opens it, so nothing in it can choose a source, a version or a file. The
page and the command show the check as requested, running, finished or failed,
with the reason; `/var/lib/sheerglass-update/check.json` has when the last one
began and ended, however it was started. Only one check runs at a time, and a
new one can be asked for a minute after the last.

If the box doesn't begin within a minute, or can't take the request (the unit is
off, an older release's, or changed by hand), the page and the command say so. Then
run the check on the box, and turn the unit on again if you want to:

```sh
sudo systemctl start sheerglass-update-check.service
sudo sheerglassd install-units                                  # only if the unit is missing or was changed
sudo systemctl enable --now sheerglass-update-check.path
```

On systemd before 250 (`systemctl --version`), the unit can't limit how often
it starts a check. That matters only if somebody takes the server over: they
could start one check after another. With a `token_file` (a private repository)
this can use up the token's requests for the hour, though the server can't read
the token. Checks and upgrades then fail until it stops, and after 3 days the
security answer is "not known". Nothing is installed by it, and nothing reads as
safe. `systemctl disable --now sheerglass-update-check.path` ends it.

**When `older` stays.** Compare the releases on GitHub with the one the server
runs.

- A published release was deleted: servers that run it, or saw its list, say
  `older`. Upgrade them to a release that is there.
- A list with far too high a serial was signed, by mistake or with a stolen
  key: servers that saw it refuse every lower one. First take that release off
  GitHub: while it is there, the next check takes its list again. Then publish
  a release whose list has a higher serial still, and they accept it by
  themselves. Where no higher one is possible, each server has to forget the
  number, which it also keeps in its database. Stop it, delete both, and start
  it again (it needs the `sqlite3` package):

  ```sh
  sudo systemctl stop sheerglassd.socket sheerglassd.service
  sudo rm /var/lib/sheerglass-update/security.json
  sudo -u sheerglass sqlite3 /var/lib/sheerglassd/state.db \
    "DELETE FROM notify_state WHERE key='seen/security-serial'"
  # Only if an alert is open for a problem that only the wrong list names. Put its id here:
  sudo -u sheerglass sqlite3 /var/lib/sheerglassd/state.db \
    "DELETE FROM notify_state WHERE key='box/security.affected///SG-2026-999'"
  sudo systemctl start sheerglassd.socket sheerglassd.service sheerglass-update-check.service
  ```

  Do that only when you know why: the number also keeps anyone from showing
  the server an old list. A list built into the running release stays in
  force, so if that one is wrong, install a corrected release first.

  Such an alert also stays open after a release with a higher serial. Once
  the next check is done (`sudo systemctl start sheerglass-update-check.service`
  runs it at once), run only the statement with the alert's id. The server can
  keep running; if it says `database is locked`, run it again.

What the server makes of it, and what to do, is in "Security updates" below.

The server takes the published releases from `security.json` (`versions`). It
offers the newest, and the newest patch of the running minor when the newest
is of another. It also checks on demand: when that file is older than 10
minutes or in doubt, `sheerglass upgrade` and the Updates page make
`sheerglassd` read the published releases from the API (repository and URL
from `release.yaml`, cached 10 minutes, a failure falls back to what it knew).
In doubt means that the file can't be read, has a `problem`, names no release
or is dated more than 2 minutes in the future. What it names is then still offered, but the time
shown as "checked" is that of the last check in order. Before the first check
wrote the file, `latest.json` is used in its place, unless it names a newer
minor than the running one.

`updates.auto_patch` looks hourly in the same way. Without it, the server reads
the list itself once a day while `security.json` is in doubt or a day old, so
that a patch raises `upgrade.available` even when nobody looks. With
`token_file` set (a private repository) the server cannot read the token and
relies on the regular check. Only the versions are taken this way, and they are
not signed; the root side still verifies the release before installing it.

Automatic updates (`updates.auto_patch`) never retry a version listed in
`/var/lib/sheerglass-update/skipped.json` (the last 50): one whose upgrade
failed or was rolled back after it began changing the box (it has a
backup), or that `sheerglassd rollback` rolled back from. Nor do they install
an older patch instead, even when that release was withdrawn: they wait for a
newer one. A manual upgrade is not blocked by it. Delete the file, or an entry in it, to allow
automatic retries. If the file is damaged, automatic updates are paused, and
`sheerglass status`, `sheerglass upgrade` and the Updates page say so. Delete it
(`sudo rm /var/lib/sheerglass-update/skipped.json`): the next failed upgrade
writes a new one. Until then a version that failed before may be tried once more. Apart from that list, they look only at the last
`status.json`: they do not ask again for the version it names (as `from`
or `to`) when it completed, rolled back or failed, except a failure before
anything changed (no `backup`: a refusal, a download or verification that
failed), which they ask for again once 24 hours have passed since it, or at
once when it is dated in the future. One that was cut off while it downloaded
they ask for again at once too, unless the regular check has marked it
`failed` first. One that was cut off once it was changing the box waits the 24
hours, as the release itself may be the reason; a person can ask for it at
once. The release token
(`token_file`), when set, is read by both and sent only to the API host; it
never appears in `status.json`, `latest.json`, the journal or the new
release's command line or environment.

**Agents on other nodes.** The agents on the other nodes follow the server's
version by themselves, one node at a time. Each poll carries the agent's
version; when the server runs a release and a node's agent is an older one,
the server asks that node (the one seen longest ago first) to upgrade to its
version, and asks the next node once this one reports the new version or 15
minutes have passed. A node that timed out is not asked again for 6 hours
(sooner if its reported version changes, or the server's does); the other
older nodes get their turn meanwhile. The agent runs sandboxed, so it only starts a transient
root unit:
`systemd-run --unit sheerglass-agent-update --collect sheerglass-agent self-upgrade --to <version>`.
That takes the box's upgrade lock (`/run/sheerglass-upgrade.lock`; busy, or
`/var/lib/sheerglass-update/status.json` saying an upgrade runs: the agent
tries again 5 minutes later if it is still asked), reads
`/etc/sheerglass/release.yaml` (and the token file it names), downloads
`sheerglass-agent-linux-<arch>` into a fresh
`/var/lib/sheerglass-update/agent-stage-<random>/` (root only), verifies it
exactly as the update units do, and hands over to the verified binary's
`self-upgrade --stage <dir>`. That copies the agent and its unit aside to
`/root/sheerglass-backups/<UTC time>/`, installs the agent into
`/usr/local/lib/sheerglass/releases/<version>/`, switches the
`/usr/local/bin/sheerglass-agent` link, restarts the agent and waits up to 2
minutes for it to write `/var/lib/sheerglass/last-report` (the agent writes
it after each successful poll and report) as the new version; if it does
not, the previous agent is put back and restarted. The stage directory is
removed at the end. The outcome goes to
`/var/lib/sheerglass/upgrade-result.json`; the agent reports it at its next
poll, and the server audits it as `upgrade.completed`, `upgrade.rolled_back`
or `upgrade.failed` with the node id as target, in the platform log
(`sheerglass platform audit`): a node is the box's, whichever organisations
it serves. A version whose self-upgrade
rolled back (or failed after changing something) is not tried again on that
node; remove `upgrade-result.json` to allow it, or upgrade the node by hand.
A self-upgrade that fails before anything changed (no agent for this
architecture in the release, a download that fails or does not verify, a
refusal before the backup) is recorded there too, as `failed` with no
backup and a count of attempts, and audited; the agent then waits 1 hour
before trying that version again, 6 hours after a second failure and 24
hours after each one after that. A different target version is tried at
once. A busy lock or a running upgrade is not a failure.

So a node needs `release.yaml` to follow; without it the agent logs that
once and does nothing. On a node without sheerglassd:

```sh
sheerglass-agent release-config     # writes /etc/sheerglass/release.yaml unless it exists
```

and, while the repository is private, the token as in step 4. Agents from
before this release send no version and are never asked: upgrade such a
node once by hand, as below. An agent without a release version (`dev`)
never follows.

To upgrade an agent-only node by hand, lay the verified agent out the way
the upgrade does (a release directory, and a link to it). On the laptop,
download and verify the release as in
[docs/releasing.md](releasing.md) ("Boxes older than v0.5.0"), then copy
the agent for the node's architecture over:

```sh
scp "$d/sheerglass-agent-linux-<arch>" <user>@<node>:sheerglass-agent
```

On the node (`v0.5.0` stands for the release; if
`/usr/local/lib/sheerglass/releases/v0.5.0` already exists, use a new name
such as `v0.5.0-manual`: a release directory is never written to again):

```sh
sudo install -d -m 0755 /usr/local/lib/sheerglass/releases/v0.5.0
sudo install -m 0755 sheerglass-agent /usr/local/lib/sheerglass/releases/v0.5.0/sheerglass-agent
sudo cp -L /usr/local/bin/sheerglass-agent /root/sheerglass-agent.before-v0.5.0   # to go back by hand
sudo ln -sfn /usr/local/lib/sheerglass/releases/v0.5.0/sheerglass-agent /usr/local/bin/sheerglass-agent
sudo sheerglass-agent release-config     # writes /etc/sheerglass/release.yaml unless it exists
sudo systemctl restart sheerglass-agent
sheerglass-agent version                 # prints v0.5.0
journalctl -u sheerglass-agent -n 20     # it polls and reports again
```

This keeps the node's `sheerglass-agent.service` as it is (the unit has not
changed since v0.3.0). To go back: `sudo rm /usr/local/bin/sheerglass-agent
&& sudo install -m 0755 /root/sheerglass-agent.before-v0.5.0
/usr/local/bin/sheerglass-agent && sudo systemctl restart sheerglass-agent`.
From then on the node follows the server by itself. On the server's own box, the update units upgrade the agent along
with the server; the agent's own attempt then finds the lock taken or a
running `status.json`, and after the upgrade it already runs the version.
The log is in `journalctl -u sheerglass-agent` (why it does not follow) and
`journalctl -u sheerglass-agent-update` (the self-upgrade).

`--server-only` and `--agent-only` limit the upgrade to one part. Upgrade the
server first when a release changes both: a new agent may send reports an
older server refuses, and then fails its check. `sheerglass version` prints
the CLI's version (see "Updating the CLI on your computer"); on the box, `sheerglassd version` and
`sheerglass-agent version` print what is installed.

The first upgrade from a release without `sheerglassd.socket`, and any
upgrade after `listen` changed, restart the socket too, so those upgrades
refuse requests for a moment.

**Rolling back an upgrade.** To go back to the release an upgrade replaced,
after the fact or when the upgrade reports that its own rollback failed:

```sh
sheerglass rollback --ssh <user>@<tailscale-ip>
```

It shows which backup it uses, what it rolls back and the time the database
goes back to, and asks first (`--yes` skips the question). It puts back the
previous links and units and, when the upgrade snapshotted the database, the
snapshot: **anything done since is lost**. It is recorded as
`upgrade.rolled_back`. On the box, the same is `sudo sheerglassd rollback
[--yes]`.

**A rollback that would open a service is refused.** Before it puts a
database back, the rollback compares copies of the database now and of the
one it would put back (it changes neither). Each exposed service and route
to the host that has an access list now (from `sheerglass.yaml` or `access
set`) and that the database put back serves to everybody, or with a list
that admits more, is named and the rollback is refused. It is compared with
what the database put back has of the same app, found by its id (so an app
renamed or moved since is still found), and of whatever app serves the same
domain there (one that had the domain before, or an app of that name made
again). Names only, quoted, never an entry or a token; a route shows as
`routes.<name>`:

```
The database it puts back has no such list: the rollback serves to everybody, or more widely, 1 service that a list closes now, once the ingress node takes an assignment from the rolled-back server:
  app "perline" of organisation "acme": service "caddy" on "galerie.example.net", served after the rollback as app "galerie" of organisation "default", service "caddy" on "galerie.example.net"
refused: the rollback would open 1 service that a list closes now (named above); put a sign-in of the app's own in front of each, or run it again with --accept-open to roll back all the same
```

A rollback past v0.21.0 opens every list, as the release before has none: a
service on the tailnet alone counts too. A domain that the database put back
serves nothing on is no opening: it stops being served, and the look names
each such one, with the service or route on it now, under its own line, `It
stops serving N domains ...` (an app, a service, a route or a domain made or
changed since the upgrade), for information: that alone refuses nothing. A rollback below
v0.21.0 also says that a box in direct mode no longer serves app domains
itself. When either copy can't be made or read (a key that doesn't fit, a
damaged backup, no room for the copies, an app whose spec can't be read,
the 5 minutes below run out), it is refused too, saying which and why.
`--accept-open` (`sheerglass rollback --ssh ... --accept-open`, or `sudo
sheerglassd rollback --yes --accept-open`) rolls back all the same, after
naming them. Ctrl-C on `sudo sheerglassd rollback`, or a SIGTERM, while
the copies are compared ends the rollback, whatever `--accept-open` says:
nothing was changed. A closed SSH session does not: it ignores the hangup
and goes on. `sheerglass rollback --ssh ... --yes` runs it in the unit
`sheerglass-upgrade` on the box, which a Ctrl-C on your machine does not
reach; to call it off while the copies are compared, run `sudo systemctl
stop sheerglass-upgrade` on the box (a SIGTERM). Without `--yes`, `sheerglassd rollback` names them and exits
with the refusal, so `sheerglass rollback` asks nothing. Nothing found says
nothing. On a box no upgrade ran on, it says `nothing to roll back`. The copies are made in root's working folder; SQLite's temporary
files, for the copies and the rollback after them, go to the state folder,
deleted as they are opened.

What it does not check:
- a rollback of the agent alone, or one that puts no database back: neither
  changes a list;
- the rollback an upgrade does by itself when the new server fails its
  health check (see "When a step fails, it rolls back on its own" above):
  its copy of the database was taken as the upgrade switched over, so only
  a list made in the moments the new server ran is lost, and nobody is at a
  prompt to accept anything;
- a list changed while the copies are compared (the server keeps running):
  it is lost with the rest of what was done since the upgrade;
- a token whose value changed since the upgrade: the list is the same, but
  the old value comes back with the database put back, so a value replaced
  because it leaked admits again. Replace it again after the rollback;
- "Rolling back by hand" below.

The copies and SQLite's temporary files are made in the upgrade's working
folder: in memory (a ramfs) when the free memory holds twice the sizes of
`state.db` and of the backup's database, plus 256 MiB, and the look stops
if the free memory runs low; otherwise in `/root/sheerglass-backups`, which
then needs twice those sizes free, or the rollback is refused, saying how
much it needs. Nothing is written beside `state.db`. The copies are
overwritten and removed when the look ends, also when it is refused or
stopped with Ctrl-C; after a `kill -9` the next `sheerglassd upgrade` or
`rollback` removes them. The look takes at most 5 minutes, the copying and
the migration of the database put back included.

Apps keep running. But containers that changed since the upgrade are made again
at the next deploy on their node, because the database that comes back doesn't
know them. A database container is then restarted too, if it is one of them.

The audit log goes back too. If the newer release ran for more than 15 minutes,
its signing key has moved on and no longer fits the older database: `sheerglass
audit --verify` says so until you run `audit-accept` ("The audit log's
signatures"). Releases before v0.20.0 have no signatures. When you upgrade again
after rolling back to one, do the same.

Rollbacks go one upgrade at a time, newest first: an upgrade is rolled back
only while the box still runs the release it installed, so run it again to
go back further. `--server-only` and `--agent-only` limit it to one part (for
example after a failed agent upgrade, whose server upgrade stands), and
`--backup <UTC time>` names the backup instead of the newest. Without
`--agent-only` or `--backup`, it takes the newest upgrade that changed the
server, even when the agent upgraded itself since; only when no upgrade has
a server part to roll back does it take the newest agent upgrade. A newer
agent upgrade that changed the same agent must then be rolled back first
(`--agent-only`). An upgrade cut short (a reboot mid-upgrade) can be rolled
back the same way.

The database is opened with the box's master key before anything stops. If that
fails, the server runs on and the message says how to go on ("Rolling back by
hand"). A rollback that is stopped while it replaces the database (a reboot,
say) leaves `.state.db-wal.aside` in the state folder; until it is gone the
server refuses to start and says to run `sudo sheerglassd rollback`, which
finishes the job. After a rollback to a release before v0.20.0, env values, old error
texts and the like are in the database as plain text again, as that release
keeps them. That release doesn't know the encrypted backups: its own `rollback`
can't use them, and its upgrade to a v0.18.x patch prunes them among the oldest,
and the v0.20.0 release folder with them (docs/follow-ups.md).

A rollback uses `/etc/sheerglass/box.token` once it exists. A rollback that
restores a database without that token gets 401 on its health check and
audit record; what to do depends on where it went back to:

- **To a release with accounts** (a `--backup` from before `box-token`
  ran): once the rollback finished, run `sudo sheerglassd box-token` (the
  restored release's, which matches the restored database).
- **To a release before accounts** (v0.7.0 and older): that database knows
  only the owner token, so pass the copy kept in step 5 of "Upgrading a box
  that has an owner token": `sudo sheerglassd rollback --owner-token-file
  /root/owner.token.pre-accounts`, and put it back as
  `/etc/sheerglass/owner.token` (0600, owned by root) for the older
  release's upgrade path. Never run a newer `sheerglassd` (`serve`,
  `box-token`, `claim-owner`) against the restored database: `serve` would
  migrate it forward again. `box-token`, `claim-owner`, `join-token` and
  `revoke-legacy-tokens` refuse a database whose schema is not their own
  and leave it untouched.

**Only the server brings a database up to date.** `serve` migrates the state
database when it starts (`init` makes a new one, and `restore` migrates the
one it restores). `join-token`, `claim-owner`, `box-token` and
`revoke-legacy-tokens` work on an up-to-date database only. After you put a
newer `sheerglassd` in place, they stop with "start sheerglassd first" until
the server has started once, and change nothing.

**If you swap the binaries by hand** and the new server fails to migrate, the
database can be left with a schema that the old server doesn't know: from
v0.15.3, for example, schema 22. Before you swap, stop the
server and copy `state.db`, with `state.db-wal` if there is one. To go back, put
the copy in place of both files before you start the old server.
`sheerglass upgrade` does this by itself.

**The master key is missing.** Every `sheerglassd` command that opens the
state database needs `/var/lib/sheerglassd/master.key`. If the file is
missing, can't be read or isn't 32 bytes long, the command stops, names the
file and changes nothing. It never makes a new key, because a new key opens
nothing in the database you have. If the file is there, check its owner
(`sheerglass`) and its mode (0600). Otherwise put back this box's own key, as
root. Write it to a new file first: a bad copy must not replace a key that
may still be good.

1. Get the key, in one of two ways:

   - **From an upgrade backup, if one has it.** Only upgrades to a release before
     v0.20.0 put it there, and the upgrade to v0.20.0 removes it again. So this is
     for a box that didn't get that far, or a backup that was left as it was:

     ```sh
     ls -d /root/sheerglass-backups/*/master.key | tail -n 1     # the newest
     install -m 0600 -o sheerglass -g sheerglass <that file> /var/lib/sheerglassd/master.key.new
     ```

   - **From the recovery key,** which is the same key written as text. Type or
     paste it twice (it isn't shown). Run the two blocks one after the other: a
     terminal may hand lines pasted after the first block to its question.

     ```sh
     cd /var/lib/sheerglassd && {
       for f in master.key.new master.key.again; do
         read -rs -p 'Recovery key: ' recovery; echo
         (umask 077; printf '%s====' "$(printf %s "$recovery" | tr -d ' -' | tr a-z A-Z)" | base32 -d > $f)
         unset recovery
       done
     }
     ```

     A wrong letter nearly always still gives 32 bytes, so the length doesn't
     prove that the key is right. `different` means that you made a mistake in
     one of the two: run the first block again.

     ```sh
     cmp master.key.new master.key.again && stat -c %s master.key.new || echo different     # want: 32
     rm master.key.again
     chown sheerglass:sheerglass master.key.new
     ```

2. If an upgrade backup has a key, compare: `cmp <that file>
   /var/lib/sheerglassd/master.key.new` prints nothing when they are the same.
   If they differ, only one of them can be this database's key: keep both files
   until step 4 has told you which.
3. Put it in place. The old file, if there is one, is kept as
   `master.key.old`. When you come back here with another key, that file stays
   as it is, because it may be the only copy of the right key:

   ```sh
   cd /var/lib/sheerglassd
   [ ! -e master.key ] || [ -e master.key.old ] || mv master.key master.key.old
   mv master.key.new master.key
   systemctl restart sheerglassd
   ```

4. Check that the server started: `systemctl status sheerglassd`. With a key
   that isn't this database's it refuses to start, says `the master key is not
   this database's`, and changes nothing. If that happens, stop `sheerglassd`
   and its socket, and begin again at step 1.
5. Once the server runs, remove the old file: `rm
   /var/lib/sheerglassd/master.key.old`.

A database from before this version in which no secret was ever set has no
key to check against: the upgrade then takes whatever master key is there.
Make sure that it is the one your recovery key gives.

**A damaged record.** When the stored state or the latest spec of an app can't
be opened, only that app is affected, and the server's log names it. Its
containers keep running as they are, and other apps deploy as before. Its
scheduled jobs don't start while the spec can't be read. Deploy the app again
from its `sheerglass.yaml`: that replaces the record. Compare the file with
what runs first, because SheerGlass can't tell what a deploy over a damaged
spec takes away. An agent's deploy is held for that reason.
`sheerglass redeploy` needs the stored spec, so it is refused.

Other damaged values are named when something needs them, and setting them
again repairs them:

- **A domain or an env value set in the dashboard:** the app can't be deployed
  until you set the value again or reset it (`sheerglass domain`,
  `sheerglass env`). Its containers and its host name stay as they are.
- **A backup password:** the deploys of its organisation are refused. Set the
  same password again. `RESTIC_LOCAL_PASSWORD` was generated. If nobody kept a
  copy, it is in the backups of the state database. Backups made with the old
  password still need the old one.
- **A setting of an organisation:** after the next start of the server, that
  organisation can't deploy and its backup jobs stay as they are, until the
  setting is saved again. If several are damaged, save each.
- **A setting of the default organisation:** the server still runs until it is
  restarted, and saving the setting again repairs it. After that it doesn't
  start, and names the setting. Since v0.20.0, put that one setting back to its
  default, with the server stopped, as its user:

  ```sh
  sudo systemctl stop sheerglassd.socket sheerglassd
  sudo -u sheerglass sheerglassd clear-setting <key>
  sudo systemctl start sheerglassd.socket sheerglassd
  ```

  With the master key bound to the TPM, run it as root (`sudo sheerglassd
  clear-setting <key>`). It asks first, and clears only a setting that can't be
  opened; without a key it names those. What the setting held is lost, so set it again once the
  server runs. The next start writes `settings.cleared` to the audit log, with
  who ran the command. Or put back a backup of the state database ("Rolling
  back by hand", "Recovering a lost box").
- **A notification channel's URL or signing secret:** the channel is turned
  off, its waiting messages are dropped, and its list entry says what to do.
  Set the URL again, or make a new signing secret, and turn the channel on. The
  organisation's other channels go on, and tell of it. A mail server's password
  that can't be read is like a mail server that is down: mail is tried again for
  a day.
- **A run, an import or a request that waits for approval:** it can't be
  carried out. Start it again. In a list, what can't be opened is shown as
  `(can't be opened)`.

A node's stored assignment that can't be opened is made again from its apps'
records at its first use. No container is made again for it, except one whose
change was still waiting. The server's log and the audit log
(`node.assignment_repaired`) say so. It needs a report from the node since the
upgrade to this version, and every other record of the node's apps intact.
Otherwise nothing can be deployed to that node, its containers keep running,
and the log names the reason.

If the node's stored assignment can't stand in for an app's record, no other
app on that node can be deployed until this one is, because its containers
would be removed. The deploy fails with an internal error, and the server's log
names the app and the reason.

**An organisation's key is lost.** Each organisation's records are encrypted
with a key of their own, which is stored in the state database, encrypted with
the master key. If that entry is gone or altered, the organisation's records
can't be opened and nothing encrypted can be written for it, its audit entries
included. So it can't deploy or change anything. No new key is made, because
that would keep the old one from being put back. The other organisations go on.

- **If a backup of the state database still has the key,** restore that backup:
  from an upgrade ("Rolling back by hand") or from off-box ("Recovering a lost
  box"). What was done since that backup is lost, for every organisation.
- **If none has it,** the records stay closed for good. The containers that run,
  their volumes and the snapshots in the backup repositories aren't encrypted
  with this key. Create another organisation, deploy the apps there from their
  `sheerglass.yaml` files, set their secrets again, and copy the data from the
  volumes, or from the repositories with `restic` and their passwords. The old
  organisation can't be emptied or deleted, and its apps keep their host names
  and subnets, so the new ones need others.

**Rotating the data keys.** Each organisation's records and secrets, and the
box's own, are encrypted with data keys kept in the state database.
`sheerglassd rotate-keys` (as the server's user, `sudo -u sheerglass`, or as
root) replaces every one of them but the hash key, and encrypts every value
again with the new keys, 50 values to a transaction, while the server runs; a
write waits for one such batch at most. Each old key is deleted once no value
needs it. The hash key stays; `rotate-keys --master` replaces it too (below). A run that is
stopped (a power cut, a full disk) loses nothing: run it again, or let the
server finish it, at its start and once a minute. It is also the remedy for a
key that has encrypted very many values: random nonces are safe for about 4
billion values per key, which no box here comes near. A value that doesn't open
keeps its old key, and the command names it. The upgrade backups and the
off-box backups keep the old keys inside their copies of the database, so they
open as before. Audited as `keys.rotated`, without any key.

**Rotating the master key.** `sudo sheerglassd rotate-keys --master` makes a
new master key, and with it a new recovery key, new data keys and a new hash
key. Do it when the old key or the recovery key may have been seen by someone
else: whoever has the old key and a copy of the database from before then opens
nothing written after the rotation, nor tests a guess against a keyed hash made
more than a minute after it. It refuses, changing nothing, while a
`bind-key` or `bind-key --undo` that was stopped half way left both
`master.key` and the binding (`master.key.bound`): run that command again
first. It asks you to confirm, then:

1. writes the new key to `master.key.next` (the server's user's, mode 0600);
2. shows the new recovery key, once, and asks you to type it back. Store it
   outside this box first. Until you have typed it, nothing is under the new
   key: a run you stop here is shown the same key again by the next one. To
   give such a rotation up instead, remove `master.key.next`; that is safe
   only now, before the key was typed back. Never remove it, or
   `master.key.old.enc`, later;
3. restarts the server, which then opens the database with either key, and
   wraps the data keys with the new key, in one transaction with a new hash key
   and new data keys under it (audited as `keys.master_rotated`, with the key's
   id and no key). The old hash key is kept so that every hash made with it
   still matches: no container is recreated, and the audit log checks out
   across the rotation. The running server reads the hash keys again once a
   minute, and at its restart: it makes no new hash with the old key more than
   a minute after the new one was made. Then the command keeps the old key in
   `master.key.old.enc`, encrypted with the new one, retires the old recovery
   key (below), encrypts the audit log's
   signing key (`audit.key`, and `audit.key.next` if it is there) with the new
   key, puts the new key in place of `master.key` (or into the TPM's
   credential, if the key is bound), and restarts the server with it alone.
   The server opens the signing key with any of the keys meanwhile, so the log
   keeps its log id and stays signed. A server that knows the new key seals
   what it writes of the signing key with it, and notes at its start which key
   that is (`master.key.sealing`, a key id, nothing secret);
4. moves every upgrade backup in `/root/sheerglass-backups` to the new key: the
   key its database opens with is kept in the folder
   (`master.key.db.enc`, encrypted with the new key), and only then is the
   backup's file rewrapped. A rollback, and `decrypt-backup`, make such a
   database open with the box's key before it is used;
5. encrypts the audit log's signing key with the new key once more (the server
   may have moved it meanwhile), and removes `master.key.old.enc` once every
   backup is done. While the running server started before the new key was
   known, and so would seal the signing key with the old one, the old key is
   kept instead, and the command says to restart the server and run it again;
6. encrypts every value again with the new data keys, as `rotate-keys` does,
   and deletes the old data keys (audited as `keys.rotated`). If it is stopped
   here, the server finishes it, once a minute.

The control plane restarts twice; apps keep running. Whatever stops it, the
server starts with the keys that are there, every backup opens, and the next
run of the command finishes the work and says so. Until then the server logs
a warning, and an upgrade or a rollback is refused. A backup folder that can't
be read, or is under a third key (copied from another box), keeps it
unfinished: the command names it, and you move it out of
`/root/sheerglass-backups`. It holds the upgrade's lock, so it waits
for no upgrade or rollback, and they for it.

A command's fingerprint in the audit log (`command_fp`) is made with the hash
key, so the same command has another fingerprint after the rotation.

What the old recovery key still opens:

- **Off-box state backups taken before the rotation.** Their databases are
  under the old key. The repository has a restic key that the old recovery
  key gives; the next state backup adds the new one's and takes the old one
  off (it waits, sealed with the new key, in the state folder until then, as
  `retired-recovery-<id>.enc`). From then on the old recovery key alone no
  longer opens the repository: to restore a snapshot from before the
  rotation, give `sheerglassd restore` the target's own password
  (`--repo-password-file`) and the old recovery key. Keep both for as long as
  you may restore one of them. To keep the old recovery key's restic key
  instead, so that it alone still opens the repository (and every snapshot in
  it, also those taken after the rotation, whose databases it can't open), run
  the rotation with `--keep-old-recovery`. A retired key's file is forgotten
  only once restic says that the key opens nothing there; any other failure
  keeps it for the next state backup. One that can't be opened is set aside as
  `retired-recovery-<id>.enc.damaged`, said and audited
  (`keys.retired_recovery_set_aside`), and stops no rotation; its restic key
  then stays on the repository.

  Taking the old recovery key off stops only someone who has that key and
  nothing else. A restic repository has one master key of its own, which each
  of its keys opens, and taking a key off doesn't change it: whoever opened
  the repository with the old recovery key, or kept a copy of its key file
  (anyone who can read the repository's files can), can still read the
  repository and, where they can reach its files, write to it. So when the old
  key or the recovery key may have been seen, also point `backup.self_target`
  at a new, empty repository, which gets a master key of its own, and keep the
  old one only to restore from, with `--repo-password-file` and the old
  recovery key.
- **Upgrade backups of before v0.20.0 that still hold a copy of the key**
  (`master.key` beside `state.db`, waiting for `check-recovery-key`). They keep
  their own copy; a rollback to one makes its database open with the box's key
  and leaves the box's key in place.

Nothing on this box opens with the old key alone after the rotation.

**A rotation root did not start.** Root records each rotation it starts, by
its new key's id (no secret), in `/root/sheerglass-backups/master-rotation`,
before it writes `master.key.next`, and a later run goes on only with that
key. The state folder is the server's user's: code running as that user could
put a key of its own there, and a rotation that went on with it would move the
database, and every backup after it, to a key they know. So `rotate-keys
--master` refuses, changing nothing, when `master.key.next` is there and root
has no record of it. Unless you began that rotation yourself (by hand, or with
a release before v0.20.2, which kept no record; upgrades are refused during a
rotation, so that is rare), treat the box as entered by someone with the
server's user: check what else changed, and remove `master.key.next`
(`sudo rm /var/lib/sheerglassd/master.key.next`), then rotate again. If you did
begin it, `sudo sheerglassd rotate-keys --master --adopt-next` goes on with it:
it shows that key's recovery key and asks you to type it back first, whatever
was done with the key already, and records it. The same holds once the new
key is in place and only the upgrade backups are left to move
(`master.key.old.enc` there, `master.key.next` gone): root goes on only when
the key in place is the one it started with, or with `--adopt-next`, which
shows that key's recovery key first. Only then does root note the key as your
recovery key's.

**The master key is not the recovery key's.** Your recovery key opens only the
master key it was made from. Each time you show it on the box
(`check-recovery-key`, `rotate-keys --master`), root records which key that is,
in its own `/root/sheerglass-backups/recovery-key-checked`, and notes the key's
id for the server in `/var/lib/sheerglass-update/recovery-key.json`, which the
server reads and can't write; every upgrade writes the note again from root's
record. Should the master key in place be another (put there by someone with
the server's user, who owns the state folder, and who could have moved the
database to it), the server's start logs a warning, `sheerglass status` and the
Overview tell operators (`master-key-changed`), and every upgrade says so, all
before a restore would find out: the state backups taken since open only with
that other key. Unless you replaced the key yourself without showing its
recovery key, run `sudo sheerglassd check-recovery-key` with the recovery key
you hold. If it is refused, the key was replaced: treat the box as entered,
keep the state backups from before (they open with your recovery key: `sudo
sheerglassd restore --snapshot <id>` takes an older one), and rotate the master
key once the box is clean. A box where no recovery key was ever shown has no
record, and says nothing.

**Binding the master key to the TPM.** By choice, and off by default:
`sudo sheerglassd bind-key` moves the master key from `master.key` into a
systemd credential that only this machine's TPM opens
(`/etc/sheerglass/master.cred`, with the drop-in
`/etc/systemd/system/sheerglassd.service.d/10-master-key.conf`). A stolen disk
then holds no current copy of the key in a file. It is bound to the TPM alone, not to boot
measurements (PCRs), so a firmware or Secure Boot update locks nobody out.
What it doesn't do:

- **The blocks of the old file may stay.** `master.key` is overwritten with
  zeros before it is removed, but an SSD or a copy-on-write file system
  (btrfs, ZFS) may keep the old blocks. A disk that held the key in a file
  before may still give it away; on such a disk, think of binding as
  protecting from now on, and rotate the master key after binding
  (`rotate-keys --master` puts the new key straight into the credential).
- **A rotation of a bound key keeps the new key in `master.key.next`** until it
  reaches the credential, and for as long as an unfinished rotation waits.
  Finish a rotation you start.
- **Other copies.** bind-key refuses while an upgrade backup from before
  v0.20.0 still holds a plain `master.key` (`check-recovery-key` removes
  them). Copies you made yourself are yours to remove.
- **The apps' secrets on the node.** Docker's own files still hold every
  container's environment (see "Sealed secrets").
- **Somebody who can write the disk.** Binding keeps a disk that is taken
  from being read, not from being written: whoever can write the state folder
  while the machine is away from you can take control of SheerGlass once it
  runs again (see "The state database is encrypted with the master key").

It needs:

- **systemd 250 or newer.** An older one ignores `LoadCredentialEncrypted=` and
  would start the server without its key; it is refused.
- **A systemd that opens what it encrypted.** bind-key encrypts, opens the
  result again and compares, before anything changes. systemd 252 to 254
  (Debian 12) encrypt without PCRs but can't open the result: refused, with
  the version named. Use 255 or newer (Debian 13, Ubuntu 24.04).
- **A TPM, and the tpm2-tss libraries.** systemd reaches the TPM through
  them, and a minimal or cloud image may lack one (Ubuntu 24.04's cloud image
  lacks `libtss2-rc0t64`). Install them first: `sudo apt install
  libtss2-rc0t64` on Ubuntu 24.04, `sudo apt install libtss2-rc0` on Debian (or
  `tpm2-tools`, which brings them). `systemd-creds has-tpm2` shows
  `+libraries` once they are there. Without them, or without a TPM, a plain
  refusal that says which; nothing changes.
- **Root, and the recovery key typed in.** Nothing changes without it.

It then installs the credential, the drop-in and `master.key.bound` (which
holds no secret, only the fact), restarts the server, and waits until the
server says that its key came from the TPM and is ready. Only then is
`master.key` overwritten and removed. If the server doesn't start so, the
credential and the drop-in are taken away again and the server runs with the
file as before. Whatever stops it, `master.key` is still there until that
start, and the next run finishes.

**If this machine or its TPM is lost, the recovery key is the only way back.**
A TPM that is reset or replaced, or this disk in another machine, opens
nothing: `sudo sheerglassd bind-key --undo` asks for the recovery key, checks
that it opens the state database, writes `master.key` back, and removes the
drop-in, the credential and `master.key.bound`. A server that has neither its
file nor its credential (the drop-in was removed, or systemd ignored it)
refuses to start before it opens anything, makes no key, and says this.

When the TPM no longer opens the credential at boot, systemd itself stops the
unit before SheerGlass runs, so SheerGlass's own message never shows:
`systemctl status sheerglassd` says `status=243/CREDENTIALS`, and
`journalctl -u sheerglassd` says "Failed to set up credentials", again every 5
seconds. Apps keep running; the control plane is down until you run
`sudo sheerglassd bind-key --undo` with the recovery key.

With a bound key, the commands that open the state database (`join-token`,
`claim-owner`, `box-token`, `rotate-keys`, `upgrade`) run as root, which opens
the credential with `systemd-creds`; they leave the database's files the
server's. `rotate-keys --master` puts the new key into the credential. A
rollback to a release before v0.20.0, which doesn't know a bound key, writes
`master.key` back, removes the drop-in and says so: bind it again after the
next upgrade.

`bind-key` and `bind-key --undo` each write an entry to the platform's audit
log (`keys.master_bound`, `keys.master_unbound`), with where the key went and
no key. While the server can't start, `sheerglass status` waits 30 seconds at
most, then says that the server took the connection and didn't answer, and
where to look.

**The audit log's signatures.** Every entry's hash covers the entry before it,
and the server signs the newest entry of each log as it writes it.
`sheerglass audit --verify` checks both. The signing key is
`/var/lib/sheerglassd/audit.key`, encrypted with the master key. It moves on
every 15 minutes in which something was logged, otherwise once a day: a new key
is made, the old one signs it together with the state of every log, and is then
erased. The key is in no backup, so that nobody can sign another history with
one.

For the first 15 minutes after a start the key stays as it is, and after the
upgrade to v0.20.0 there is none yet. (A key that is more than a day old, as
after a long stop, moves after two minutes.) The same holds after a start that
follows a rollback or a restore that put the key aside. Until the first key is
made the log is **not signed yet**, which is no break: `sheerglass status` and
`sheerglass audit verify` say so, with about when the server signs it, and
change nothing. A computer or a node that saw the log signed before (as after a
rollback) says that it can't compare until then; a node waits up to an hour
for the signature, counted from when it first saw the log unsigned (a restart of
the agent doesn't start it again), before it calls it a conflict, and warns when
the log is then signed under another log id. The first key isn't made at
once on purpose: an upgrade that fails in those 15 minutes is rolled back
without a log id that a computer or node could have remembered, so it raises
no alarm.

Beside the key is `/var/lib/sheerglassd/audit.heads`, signed with it. It has the
number and the hash of the newest entry of each log, and nothing secret. The
server writes it once a minute while something is logged, when the key moves and
when it stops, and compares the database with it when it starts. After the first
signature, and after a break is accepted, the first one is `audit.heads.next`
until `audit.heads` is written.

**The server checks by itself:** everything once it has run for a quarter of an
hour and then once a day, and what is new every 15 minutes. Once the check of
everything takes longer than a minute, it is done once a week, and daily only
what came since. A break raises `audit.broken` to the owners and admins of the
organisation whose log it is, and `audit.box_broken` to the operators. The Audit
pages say when the log was last checked. Nothing else stops: deploys, backups
and upgrades go on.

**What the check finds.** Somebody who can write the database, but has neither
the keys nor control of the server, can't change what was logged unseen:

- An entry that was changed, added, removed or put elsewhere is found.
- Triggers and views in the database have no effect on the server, and the check
  names everything in the database that SheerGlass didn't make. Until a person
  has looked at it, nothing is signed.
- An entry is read back before the action it is about goes through. If something
  in the database keeps the entry out, the action fails.
- When the newest entries are cut off, the running server notices, because it
  remembers them, and a server that starts finds it with `audit.heads`. So it
  does when entries that it could not sign are deleted later. Only after a crash
  or a power cut can the last minute before it be missing unseen.

**What it doesn't find:**

- **The newest entries cut off by somebody who can also write to
  `/var/lib/sheerglassd`:** the ones since the key last moved. They can put an
  older `audit.heads` back. That is the server's user and root. The command line
  tool on your own computer finds it, below.
- **What somebody does who has taken over the server.** They can't change what
  was logged before the key last moved: the signatures no longer fit. But they
  can rewrite what came after, write false entries from then on, or leave entries
  out, and they can make the server itself say that all is well. Nothing on the
  server can prevent that. Somebody who was there for a moment can also leave
  something behind that goes on working.
- **A whole new log** with a key of their own. It has another log id, which only
  somebody who noted the old one can notice: the command line tool does.
- **What is done through SheerGlass by whoever could write its state.** Somebody
  who can write the database, or a state snapshot that is later restored, can
  take control of SheerGlass (see "The state database is
  encrypted with the master key"). What they then do through the server is
  logged and signed like any other action, in the name they act under. The
  check shows what was changed in the log, not who should have been able to
  act.

**What your own computer remembers.** `sheerglass status`, `sheerglass audit`
and `sheerglass audit verify` keep the newest entry they saw of the organisation's
log, and its hash, in the file `audit-heads` beside `cli.yaml` (mode 0600, one line
for each server and organisation, nothing secret). The organisation is the one
you signed in to with `sheerglass login` (or, for a token file written by hand,
the one the server first answered for): a server that answers for another one is
a conflict, not a new log. Signing in again, as when the token runs out, changes
nothing, and neither does switching between your organisations with `sheerglass
org use`: each organisation's head is kept, and compared again when you switch
back. Only a sign-in whose organisation has another id than the one whose log you
saw under that name says so, and the log stays the old one's until you run
`audit verify --accept-restart --reason "..."`, which checks the new one entry by
entry. A line in the file that can't be read is passed over,
and said. Each time they check that the
server's log continues it: the tool computes the hashes itself, from what each
entry since adds, and `audit verify` also checks every entry since against its
hash. A server that is somebody else's can sign anything, but it can't show a log
that continues what you saw unless it does. `audit verify` prints the time of
the newest entry, so a log that stands still is noticed too.

- **The first look** at a server trusts what it shows, and says so. A second
  computer, or one whose file was lost, starts afresh; another server has lines
  of its own, and signing in to it changes nothing of the first one's.
- **A conflict** is never accepted by itself: the log went back, an entry has
  another hash, the entries don't lead to the newest one, or the log id changed.
  `audit verify` fails with exit code 1 and says what this computer saw;
  `status` warns. What the server showed is kept in the file as a `refused` line.
  A backup of the database that was put back explains the first two as well as
  somebody removing entries; ask an operator before you think the worst.
- **Another log id** comes with every accepted break, as after a restore, and with
  a server that was installed anew at the same address. Once an operator has told
  you of it, `sheerglass audit verify --accept-restart` checks that the entry you
  saw is still in the new log, with its hash: an accepted break keeps every entry.
  Then it remembers the new log; the old line stays as `replaced`. If the entry
  isn't there (a reinstalled server, or a break accepted after entries were gone),
  it asks for your reason: `--accept-restart --reason "..."`, kept in the file.
- **A server that answered proofs before** to this sign-in, and now answers none,
  whatever it answers instead (a refusal, an error, nothing), is reported: `audit
  verify` fails and `status` warns. A sign-in that never saw the log, such as one
  without `audit.read`, hears nothing. A token that lost its right, a server that is down,
  an older release that was put back and a server that hides something all do
  that. One that never answered is an older release, and nothing is kept.
- **Text from the server** is shown with every character that a terminal acts on
  escaped, line breaks too.
- **A server that moves to another address** starts afresh there, as a new one.
- **A sign-in that may no longer read the log,** because its permissions were
  taken away, makes every `status` warn. If that is the cause, `sheerglass audit
  forget` gives up this sign-in's head on this server (it shows the head and asks
  first, or takes `--yes`); the line stays in the file, marked `forgotten`, and the
  next look begins afresh. Don't use it to silence a warning whose cause you don't
  know.
- **A head kept elsewhere:** `sheerglass audit head --out FILE`, or "Download
  head" on the Audit page, writes one line. `audit verify --head FILE` compares
  the server with it later, from any computer, and leaves the memory as it is.
- **Nodes remember too.** Every agent from v0.20.0 on keeps the newest head of
  each log its node may see (its organisations', and the platform's on a node
  of the default organisation) in `audit-heads` in its state folder, and checks
  every quarter of an hour that each log only grew. A log that doesn't continue
  what the node saw is an ERROR in the node's journal, stays in its file for
  good, and is told to the server, which raises `audit.broken` once for each
  node and log, and again when the node names other entries of that log a day or
  more after its last alert (a later problem, after a restore that was accepted
  for one), and lists it on the Platform audit page. The node's journal and
  `sheerglass-agent audit-heads` are the record that nothing on the server's
  side can remove: what the server keeps of it is in memory and in alerts, which
  whoever controls the server can silence. A node that is taken over can claim
  a conflict in the logs of the organisations it is granted, and so raise one
  alert for each of their logs a day; it can't reach any other.
- **What it can't see:** the part of the log before the first head it saw, and
  what a power cut takes back: a head can be shown just before its entry is safe
  on the server's disk, so after one the log may end a few entries before what you
  saw. Without `audit.read` on the whole organisation nothing is compared.
- **What happened before the log was first signed.** The first signature vouches
  for the log as it was that day. Each log then has an entry `audit.sealed` with
  the number of entries and the first broken one, if any, and `--verify` says up
  to which entry that goes. The seal also makes one thing permanent: the time (in
  the table `at_rest`) up to which old reasons for failures are hidden, because
  they may hold secrets. Somebody who changed that time in the database before the
  first seal has it sealed so, and whoever reads that organisation's log then sees
  the old reasons.
- **An old key that was left on the disk.** It is overwritten in its file, but an
  SSD, a copy-on-write file system or a snapshot of the disk may keep the old
  blocks. Whoever has those and the master key can sign for that period.

A problem with the log's signatures or its key doesn't stop SheerGlass. Entries go
on being written, without a signature where one isn't possible, and the server's
journal and `--verify` say from which entry on. What each reason means, and what
to do:

- **`the signing key is missing or can't be opened`:** make the file readable
  again. If you moved it, put it back, and give it to the server's user: `chown
  sheerglass:sheerglass` and `chmod 600`. If it is gone, accept the break, below.
- **`the signing key does not belong to this database`:** an older database was
  put back, by a rollback, by restoring a backup, or by somebody else. The
  entries written since that copy are gone. If it was you, accept the break.
- **`the log was never signed`:** if there is an `audit.key`, the database is from
  before v0.20.0, as after a rollback and a second upgrade. Accept the break.
- **`the signing key has not moved for two days`:** the journal says why. Often the
  file belongs to another user, or the disk is full. A wrong clock does it too,
  when a command looks while the server is stopped. Nothing needs to be accepted,
  and `audit-accept` refuses to: it goes on by itself when the cause is gone.
- **`the file with the newest entries' numbers is missing, or can't be read or
  written`:** `audit.heads`. If you moved it, or it belongs to another user, put
  that right. If the disk is full, make room. A file that was gone or damaged when
  the server started is made anew, but nobody can tell then whether the newest
  entries are still there, so this stays until you accept it. A damaged one is
  kept as `audit.heads.damaged`.
- **`entries that this server wrote are gone`:** the log ends before the newest
  entry that the server wrote. A backup of the database that was put back, or a
  rollback, does that. If it was neither, somebody removed them.
- **`the database is not as SheerGlass made it`:** something was added to the
  database, or changed in it. The journal and `audit-accept` name it. This
  includes an index that somebody made by hand to speed something up. While it is
  there, nothing is signed, and the entries written meanwhile stay `not signed`
  also when it is gone, until you accept that. Accepting removes what was added,
  and keeps the text that made it in a file `audit.removed-….json` in the state
  directory, which the entry names. The rows of an added table are gone then, so
  copy the state directory first if you don't know where it came from. If the
  text can't be kept whole, because it is very long or the disk is full, nothing
  is removed. Then copy the directory, with the server stopped, and go on with
  `--without-text`; the entry says that the text is incomplete. The file then has
  triggers and views whole first, as far as 8 MiB go, and of everything else the
  beginning and the end of each text. A table that was
  changed can't be put right so: put a backup of the database back.
- **`this version of SheerGlass expects the database's tables in other words`:**
  the tables are word for word as they were when the server last found them right,
  so it is probably a fault of the last update, and needn't be an attack. Nothing
  was lost, but entries aren't signed until it is put right. Please report
  it. Go back with `sheerglass rollback`, or wait for the next patch, and then
  accept the break if it is still named. If the tables themselves changed around
  an update, the server says `the database is not as SheerGlass made it` instead,
  and that it can't tell who did it. Then copy the state directory, report it, and
  treat it as a break-in if nobody can explain it.
- **`the logs do not fit the list that was signed when the key moved`:** the list
  is one hash over all logs, so every organisation's check says this, also when
  only one log was changed.
- **Any other reason** means that entries or signatures were changed or damaged.
  Find out how before you accept it, and keep a copy of the state directory.

To accept a break, run as the server's user, while the server runs:

```sh
sudo -u sheerglass sheerglassd audit-accept                        # lists the problems, changes nothing
sudo -u sheerglass sheerglassd audit-accept --reason "restored the backup of 3 May"
```

Nothing is repaired in the log. Each log is sealed as it is now, and signed with
a new key under a new log id. What changes after that is found again. The break
stays visible: the platform's log has `audit.break_accepted` with the reason, the
problems and the old log id, each log has another `audit.sealed`, and every later
check names it. The entry also has the name of the user who ran `sudo`, but that
name isn't proven: the server's user can set it to anything. Until you accept a
break, the log it is in stays unsigned from there on.

If an organisation's key is missing from the database, its entries can't be
judged, and nothing is accepted. It may be back with a backup of the database. If
it is lost for good, add `--leave-out-locked`.

**After a rollback or a restore.** Both write
`/var/lib/sheerglassd/audit.went-back.json`: when, why (`rollback` or `restore`),
the backup folder or snapshot, the heads of the log they replaced, the entries of
each log that the database put back lacks (`lost`), and the files they put aside.
The rollback also writes the heads it replaces and the entries it takes away into
its `upgrade.log`; the restore prints them. The file is an explanation for a
person, never a proof: no check skips anything because of it. The state directory
is the server's user's, so that user can write the record too. Root keeps a copy
in `/var/lib/sheerglass-update/audit.went-back.json`, which that user can only
read, and the sentence below says whether root's copy confirms the record, is
missing (the record is then only the server user's word), or differs (somebody
changed one of them; root's copy counts). The server's alert
of entries that are gone, a node's alert and `sheerglass audit verify` say whether
it fits what is missing, or that more is missing than it took, which you should
treat as a break-in until somebody knows why.

- **A rollback between two releases that both sign** (from v0.20.0 on) carries
  the audit log over: the newer database's entries, signing periods and signed
  heads, and the data keys they need, go into the database put back, when these
  tables are alike in both. The log doesn't go back, the key still fits, and there
  is nothing to accept; entries about things the older database doesn't have stay,
  as they did happen. Their entries are sealed again with the older database's own
  data keys. Those keys come back with any rollback: if the newer release ran
  `rotate-keys`, run it again after rolling back. When the tables differ, the rollback puts the backup's heads
  back with its database instead, and says why; the check then reports the entries
  written since as gone, as the record says.
- **A rollback to a release that signs nothing** (before v0.20.0) puts `audit.key`,
  `audit.key.next`, `audit.heads` and `audit.heads.next` aside: each is renamed
  `<name>.aside-<backup folder>` (`-2`, `-3` when that name is taken), never
  deleted. The next upgrade begins a new log, and its first seal names the keys
  that were put aside.
- **A restore** puts the same files aside as `<name>.aside-restore-<snapshot>`, so
  nothing is signed until you accept the break, which begins a new log. On a lost
  box there is nothing to put aside, and nothing names the entries written after
  the snapshot.

The files put aside, `audit.heads.damaged` and `audit.removed-….json` stay in the
state directory until you remove them; none of them is in a backup. Keep them as
long as a break they tell of may still be looked into. An upgrade backup has
`audit.heads` and `audit.heads.next` as they were when its database was copied,
never `audit.key`; the state backup has the database alone.

**Checking a copy on another machine.** `sheerglassd audit-check --state-dir DIR`
checks the audit logs of a stopped server's state directory, or of a copy of it,
and needs its master key (`master.key` in `DIR`, or `--master-key-file`). It
changes no byte of the directory and migrates nothing: it works on a copy of its
own in the temporary folder, which it removes, and refuses a database of another
release's schema (use that release's `sheerglassd`). `--log-id ID` fails when the
log id isn't the one you noted, and `--head FILE` when the log no longer holds an
entry of a head line kept elsewhere (`sheerglass audit head`, `sheerglass-agent
audit-heads`). It exits with 1 when anything doesn't check out. On a machine you
trust, it shows what a server that was taken over can't hide from it.

Take the copy while the server is stopped (`systemctl stop sheerglassd.socket
sheerglassd`): a copy taken while it writes can catch the database and its WAL at
different moments, and then reports a break that isn't one, or doesn't open.
`audit-check`'s own copy is in the temporary folder (`$TMPDIR`, else `/tmp`), in a
folder `sheerglass-audit-check-…` that only the user who ran it can read. It is
removed when the check ends or is interrupted with Ctrl-C or SIGTERM; after a
SIGKILL or a power cut, delete it yourself: it is a copy of the database.

**Moving to another machine.** Stop the server, copy the whole state directory,
`audit.key` included, and never start both. A copy made while the server runs may
have a key that doesn't belong to its database.

**The state database is missing.** `serve` doesn't start when
`/var/lib/sheerglassd/state.db` is missing or empty while the master key is
there. An empty control plane would look healthy with every organisation
gone. If `state.db` is a link to another disk, check that the disk is mounted.
Otherwise:

- **If SheerGlass ran on this box,** put the database back, with its own key.
  Either take it from the newest upgrade backup that has a `state.db.enc`, or a
  `state.db` with its `master.key` ("Rolling back by hand"), or move every file of the state directory aside
  and restore the off-box backup ("Recovering a lost box"). Keep the files you
  moved until the box works again.
- **On a new box,** where nothing has run yet, run `sheerglassd init` in an
  empty state directory.

**A database from a newer release.** A migration only goes forward, so from
v0.18.0 on `sheerglassd` refuses a state database that holds a migration it
does not know: `serve`, `join-token`, `claim-owner`, `box-token`,
`revoke-legacy-tokens` and `restore` stop with "this database was written by
a newer SheerGlass", name the migration, and change nothing in it. It happens
when an older binary was put in place without its database, or an older
release restores a state backup a newer one took. Run the newer release, or
go back with `sheerglass rollback`, which puts the older release's own
database back with it. An older release than v0.18.0 does not check.

**Upgrading to v0.15.0 (scoped access).** v0.15.0 is a minor release with
a migration (0020). It gives every member a role on the whole organisation,
the one they had, so nobody's access changes, with one deliberate
exception: a token of an owner or an admin that has neither the `write`
nor the `admin` scope (`read`, `deploy` or `secrets` alone) no longer lists
or revokes other people's tokens and agent grants, and no longer makes
integration tokens; it still sees and revokes its own. Agent requests
waiting for approval, and approvals not yet used, expire at the upgrade:
the agent asks again. Going back from v0.15.0 to v0.14.0 needs the
database the upgrade snapshotted, which `sheerglass rollback` restores
(anything done since is lost, roles on apps included). Restoring that
snapshot is the only supported way back. Never run v0.14.0 on the v0.15.0
database (a rollback by hand that keeps `state.db`), and do not count on
reinstalling v0.15.0 to repair it:

- v0.14.0 reads only a member's role on the organisation, so a member
  whose roles are all on apps loses all access.
- It ignores app limits, so a token, an agent grant or a pending invite
  limited to apps acts on (or gives a role on) the whole organisation.
- `audit --verify` fails for good: v0.14.0 refuses the v0.15.0 entries,
  and v0.15.0, once back, reports v0.14.0's entries as tampering.
- v0.15.0 reinstalled afterwards ignores the member changes v0.14.0 made:
  a demotion is undone (the member has the old role again), and members
  added or invites accepted under v0.14.0 get no access.

**Upgrading to v0.16.0 (shared nodes).** v0.16.0 is a minor release with
a migration (0021). Nodes become the box's, shared between organisations;
every Docker object SheerGlass made is recorded by name; an operator
assigns hostnames in the box's zones to organisations. In short:

- **The upgrade restarts nothing and renames nothing at once.** Migration
  0021 records every existing container, volume and network under the
  name it has, and the first assignment each node gets afterwards is the
  one it ran: no container is stopped, created, recreated or pulled.
  Volumes and networks keep their names for good.
- **A postgres consumer changes at its app's next deploy.** A postgres
  resource's `host` and `url` outputs now carry the resource's name (`db`,
  its alias on the app's networks) instead of the database container's
  name. A service whose `DATABASE_URL` (or another env value) comes from
  them gets the new value at its app's next deploy, like any env change:
  that deploy replaces the consumer's container, rolled start-first where
  it has a health check. Nothing changes until you deploy.
- **Containers that hold no data are renamed live to the organisation's
  prefix** (`sg-<app>-<service>` becomes `sg-<prefix>-<app>-<service>`) by
  Docker's rename of the running container, once the upgrade is recorded
  as complete and nothing the app stores names the old name. A service
  whose env named another container by its name (a postgres consumer's
  `DATABASE_URL`) stops naming it at its app's first deploy on v0.16.0
  (above). Details below ("organisation prefixes").
- **Containers with volumes or files keep their names in v0.16.0.** A
  container that mounts a volume (a postgres database, a service with
  `volumes`) or has files is never renamed: it keeps `sg-<app>-<service>`
  for good in this release, so `docker ps` shows both forms side by side.
  Its name is recorded, unique, and reached by its alias as before. Some
  others keep their names too: a container whose legacy name lost a name
  clash at migration 0021 (two organisations' `shop`, or app `a`'s `b-c`
  and app `a-b`'s `c`: the clashing names alone, or every container of an
  app none of whose containers was recorded), and one that a value you
  wrote by hand still names, until that value changes. Two apps of one
  organisation whose legacy names already met on a node (app `a`'s
  network `b-c` and app `a-b`'s network `c`, one Docker network for both)
  run as before, and Status warns of it (`shared-name`, naming the two
  apps): remove one, or deploy it under another name. A deploy that would
  add such a meeting is refused (409), as is any between two
  organisations. A box whose new
  binaries were put in place without SheerGlass's upgrader (which
  `sheerglass upgrade`, the Updates page and automatic updates all run)
  has no `upgrade.completed` record of v0.16.0 and keeps every old name
  until it is upgraded through it. See "Containers on a node" in the
  Notes.
- **Node events move to the platform log.** A node's registration, key
  changes, raised generations, self-upgrades, rolls and renames
  (`node.*`) are written to `sheerglass platform audit` (operators), no
  longer to the default organisation's log: a node is the box's, and its
  events name every organisation's containers.
- **Cloudflare is the box's organisation's.** Other organisations can no
  longer turn `cloudflare.enabled` on or set `cloudflare.zones`; an
  operator gives one a host in the box's zones with `sheerglass platform
  hosts assign <host> --to <org>`, and the box publishes it. An app of
  another organisation that served its own domain keeps running, but its
  next deploy is refused until the host is assigned. Details below.
- **Nodes are shared with `sheerglass platform nodes grant <node>
  <org>`** (from v0.20.0 the grant waits for an owner of the organisation to
  approve the node's key, unless that organisation's join token registered
  the node: see "7. Join the agent"), and only once the node's agent runs
  v0.16.0: a grant to a
  second organisation is refused until the agent has polled as this
  release (an older agent cannot keep two organisations' backups apart).
  It is refused too while one of the organisation's Docker names is one
  another organisation's app already uses on the node (two apps of one
  name that ran before v0.16.0 share their legacy names); the refusal
  names the organisation's app to remove or deploy under another name.
  An upgraded box shares nothing until an operator grants.
- **Rolling back to v0.15.x needs the pre-upgrade snapshot.**
  `sheerglass rollback` restores the database the upgrade snapshotted
  (anything done since is lost: grants, assigned hosts, recorded names).
  The older agent then recreates only the renamed containers under their
  old names, one restart each; none of them holds a volume, since
  containers with volumes or files keep their names in v0.16.0. Restoring
  that snapshot is the only supported way back: never run v0.15.x on the
  v0.16.0 database (a rollback by hand that keeps `state.db`). From
  v0.16.0 `members.role` is written empty, so on such a database a
  release older than v0.15.0, which reads only that column, gives no
  access to a member added or changed since the upgrade.

`sheerglass platform orgs` and the Platform's Organisations page show each
member's roles as their bindings (`owner`, `deployer on shop`), and the
`member.access` and `member.remove` audit entries record a member's
previous roles the same way.

**Upgrading to v0.16.0 (organisation prefixes).** Containers deployed
before v0.16.0 are named `sg-<app>-<service>`; v0.16.0 names an
organisation's new ones `sg-<prefix>-<app>-<service>`. Once the upgrade is
recorded as `upgrade.completed` (to v0.16.0), the server renames each
existing container to its prefixed name with Docker's rename of the
running container: nothing is stopped, recreated or pulled, and volumes and
networks keep their names. A container is renamed only when:

- every node holding its app runs an agent of this release (it says
  `rename=1` when it polls);
- no env value, command argument, health check command or file of its
  app (or of its organisation's other apps on the same nodes) names it,
  checked again when the rename is sent. A service whose
  `DATABASE_URL` named the database container (`sg-<app>-db`) gets the
  alias `db` at the app's next deploy. A value you wrote by hand that
  names a container keeps it waiting: the audit log says `app.names` with
  `waiting` and the container's name (never the value), written again
  only when the list of waiting containers changes (an empty list once
  none waits);
- it mounts nothing (no volume, no host directory) and has no files,
  checked again when the rename is sent: containers with volumes or
  files keep their names in v0.16.0. Such a container (every postgres
  database, any service with `volumes`) is listed in `app.names` with
  `kept`, written again only when that list changes. An agent of this
  release refuses such a rename too, whatever it is sent: the container
  keeps its name and runs.

An exposed container's Caddy route first dials the new name, then the old
one, and the rename is sent only after the ingress node reports that
configuration applied, so a request is never left without a container to
reach. Backups and log reads use the name a container runs under until its
node reports the rename. The server checks once at start, every hour, and
soon after the completion record, a node's first `rename=1` poll, or the
ingress node's report; a rename not reported within 30 minutes is sent
again, and one still not reported 6 hours after it was sent is listed once
in `app.names` with `stuck` (its route keeps dialling both names until it
is reported). When an app's renames are reported, the audit log says `app.names`
with `renamed` (old and new names), and, once every container of the app
has the prefix, `names: prefixed` (never, in v0.16.0, for an app with a
volume). Rolling back to v0.15.x afterwards (`sheerglass rollback`
restores the database from before the upgrade) makes the older agent
recreate only the renamed containers under their old names, one restart
each; none of them holds a volume, since containers with volumes or files
keep their names in v0.16.0.

**Upgrading to v0.16.0 (hosts and subnets between organisations).** From
v0.16.0 an organisation other than the default serves only hostnames an
operator assigned to it (`sheerglass platform hosts assign <host> --to
<org>`). A deploy or `domain set` naming any other host is refused before
anything is stored, with the same text whoever holds the host, Cloudflare
on or off; an app that served its own domain before keeps running, but its
next deploy is refused until the host is assigned. Its own domains come
later, with custom domains. The default organisation keeps its hosts, but
is refused a host another organisation's app serves, and, while it is
assigned, a host an operator assigned to another organisation (a deploy,
`domain set`, `public.hostname`, `dns delete` of its record, or a
`cloudflare.zones` save dropping its zone). An assigned host is published
with the box's Cloudflare (the default organisation's client, zones and
tunnel), through the box's Caddy; the organisation it is assigned to never
sees the box's credentials. `platform hosts assign` refuses a zone's own
name, and a subtree holding a zone. Every organisation is
refused a network subnet pinned over another organisation's network on a
node they share, or over the box's edge network (`ingress.edge_subnet`) on
the ingress node. Hosts are compared in one form: lowercase, without a
trailing dot (`Shop.Example.net.` is `shop.example.net`). Managed zones are
the default organisation's: another organisation's `cloudflare.zones` save
is refused unless it is empty (an empty save clears zones it listed
before), and the default organisation is refused a zone another
organisation still lists. `ingress.node` and `telemetry.node` must name a
node the default organisation is granted, and whose grant doesn't await an
owner's approval of the node's key (`sheerglass nodes approve-key`); a name no
node has yet saves, and takes effect only once a node of that name is granted
to the default organisation (a node of that name registered under another
organisation's join token never runs the box's platform). A node's containers
are set as one, so moving the ingress or telemetry can restart other
organisations' containers on the nodes it leaves or reaches: the plan
(`--dry-run`) says how many, and each of those organisations finds
`node.platform_recompose` in its audit log, naming the node, the setting and
its own containers.

**A pinned range the node uses.** A node makes a network that pins an
address range (`ipv4_subnet`, `ipv6_subnet`) only over a range it does not
use or reach, and checks every such network it keeps again at each apply,
against what it reads then: its addresses and routes, the gateway of each
route (the default one's too), its other networks, the control plane's
address, and what it reaches through a gateway: the DNS resolvers in
`/etc/resolv.conf` (behind systemd-resolved's stub, the servers in
`/run/systemd/resolve/resolv.conf`), the host of each backup target of its
assignment and of each registry its images come from (Docker's registry
mirrors included), resolved then, and, on a node granted to the default
organisation, the host of the control plane's own backup target
(`backup.self_target`). The server tells that host as its own restic reaches
it: an sftp host alias through the server's ssh config (`ssh -G`, as the
server's user), an rclone remote through its rclone config; an alias is never
taken for its host. When the server can't tell it (no ssh or rclone there, a
`ProxyJump` or `ProxyCommand`, a remote whose config names no host, one given
on the spot), the node is told so, with the reason in its journal, and makes
no pin on that node. What it can't read or resolve, or a backup target
whose host it can't tell (`rclone:`, or `swift:` and `azure:` without their
endpoint in the agent's environment), refuses pins: a backup target or a
registry of one organisation's refuses that organisation's pins only, and
what is the node's (its resolvers, Docker's mirrors, the control plane's
target) every pin on that node. The node checks again right before it
connects: a pull, a registry's access check and every restic command
resolve where they go first, and send nothing (no login, no repository
password) to an address inside the range of any network SheerGlass made on
the node, as Docker holds it (pinned or not, a pin made before v0.20.0
included; the gateway Docker names of a network that pins nothing, the
node's own address there, excepted: a pinned network's gateway is the pin's
choice, and one made before v0.20.0 may be a pin's), nor, while one of those networks pins a range or may (one made
before v0.20.0, until the node has applied its spec), to a host that can't
be resolved or told. That
app is held back, or that backup fails, with the reason, until the pin or
the address changes. The ingress node's `sg-edge` always pins
`ingress.edge_subnet`, so this holds on that node whatever the apps pin.
From v0.20.2 the node tells the host behind an `sftp:` host alias by ssh's
own config (`ssh -G <alias>`, as root, as restic runs ssh; from v0.20.5
with the repository's user and port, `-l <user> -p <port>`, as restic gives
them, so that a `Match user` or `Match localuser` block sends both to the
same host; a user or a port that isn't plain is refused), and behind an
`rclone:` remote by rclone's (`rclone config dump`, for `sftp`, `ftp`,
`smb`, `webdav`, `http`, `s3` with an `endpoint`, `swift` and `b2` remotes,
and through `crypt`, `alias`, `chunker`, `compress`, `hasher` and `cache`
remotes to the one they wrap). Where neither can tell it (an alias reached
through a `ProxyCommand` or `ProxyJump`, an `ssh -G` that fails or takes
more than 10 seconds, a cloud remote such as Google Drive, an `s3` remote
without an `endpoint`), the refusal says why; the alias's own name is never
taken for its host. Name the
host it reaches in that node's `/etc/sheerglass/agent.yaml`, by the alias or
the remote's name, and restart the agent:

```yaml
backup_hosts: {gdrive: www.googleapis.com, offsite: jump.example.net}
```

On every node, from v0.20.2, an `rclone:` repository must name a remote of
rclone's config (`rclone:<name>:<path>`, the name of letters, digits, `_`,
`.` and `-`): a remote given on the spot (`rclone::sftp,host=...`) or a name
with options (`rclone:offsite,ssh=...:path`) is refused, as rclone could be
made to run a program as root. Put such options in the remote's section of
root's `rclone.conf` instead. A backup job's names (organisation, app,
resource, container, user, database) are plain names too, or the node runs no
such job.

The host so named is checked as any other: a backup into a pinned range is
still refused. The control plane's own backups are not checked this
way; a pin over its target, made before it, is reported as below.
A pin it refuses is not made: the app it belongs to is held back as it was,
its deploy fails with the reason, and the node applies every other app (see
"One app a node can't apply"). A network made before v0.20.0 (pinned
then, or with a pin taken away under v0.19, or whose range Docker chose
around a host the node reaches, such as a backup store on its gateway), or
before the node took the range (a VPN's route added later, a new backup
server or registry), may overlap. The node keeps such a network as it is, so
nothing stops, never makes it again by itself, sends no login, password or
backup into its range, and says so: the operators get
`node.network_conflict`, naming the node, the app, its organisation, the
network and the range, once a day while it holds, and the agent's journal
names it. The app's next deploy that pins the same range there is refused.
A network is made again only by a deploy that changes or takes away its
pinned range, and that deploy's answer says so ("... the node makes this
network again, which stops and starts the app's containers on it once"), as
does the approval of an agent's deploy that does it. A new network's pin
restarts nothing and says nothing of it.
What the operator does:

1. Find what the range overlaps on the node: `ip addr`, `ip route show table
   all`, `cat /etc/resolv.conf` (and `resolvectl status`), the hosts of the
   backup targets and registries (`getent hosts <host>`), and `docker network
   inspect` of its other networks.
2. If the node's own use is right (its LAN, a VPN, the control plane, a
   backup store), have the app's owner deploy with another range pinned that
   is free on the node, or with none where the app pins one now (a network
   made before v0.20.0 whose spec already pins nothing needs a free range
   pinned; a later deploy may take it away): the network is made again,
   which restarts its containers once. A backup store on that network's
   own gateway (a `rest:` target at the address Docker gave the node there)
   is the one case this does not fix by itself: the network made again on
   another range takes that address away. Move the target to an address of
   the node outside the range (its LAN address, or `docker0`'s gateway,
   with the store listening there) and save the target, then deploy. Until
   the target moves, every backup to it fails, with the reason: the node
   sends no repository password into the range, its gateway included.
3. If the app's range is the right one, change the node's side instead; its
   next apply, at the next deploy to the node or when the agent restarts
   (`sudo systemctl restart sheerglass-agent`, which applies the assignment it
   has and touches no container that is as it should be), finds the
   conflict gone.

**Upgrading to v0.16.0 (Cloudflare is the default organisation's).** Until
organisations have tunnels of their own, only the default organisation
turns `cloudflare.enabled` on. Another organisation's save of it as `true`
(a dry run too) is refused with `cloudflare.enabled: only the box's
organisation uses Cloudflare for now; an operator assigns this organisation
a hostname in the box's zones (sheerglass platform hosts assign <host> --to
<slug>)`; `false` and its other Cloudflare keys save as before. Another
organisation's own Cloudflare publishing stops: an organisation whose
stored settings already have it on is treated as off, and `sheerglassd`
logs `organisation <slug> has cloudflare.enabled on; it is ignored until
per-organisation tunnels exist` at each start. Its deploys and `domain set`
ensure no tunnel, put no route and write no record in its account, and
store no tunnel token. Its hosts are the ones an operator assigned to it,
published with the box's Cloudflare instead; only while the default
organisation's Cloudflare is off does a deploy with a domain warn `tunnel
routes and DNS were not set (only the box's organisation uses Cloudflare
for now)`.
Nothing is withdrawn either: records, tunnels and routes it published
before stay in its Cloudflare account until it deletes them. Its DNS page, `sheerglass dns delete` and the zone picker still read
and delete in its own account with its token. Its first-run checklist has
no Cloudflare step. The default organisation's Cloudflare works as before.

**Upgrading to v0.17.0 (renaming and moving apps).** v0.17.0 is a minor
release with a migration (0022). An app can be renamed inside its
organisation, or moved into another organisation on the same nodes, by
changing records only: see "Rename or move an app" in
[docs/agents.md](agents.md). In short:

- **The upgrade restarts no app container.** Migration 0022 records each app's
  data identity: the organisation and name its data was made under, set
  to what they are today (its organisation and name). Volume paths, the
  postgres role and database, backup tags and dump names, and the names
  of Docker objects an app makes later are read from it from now on,
  never from the app's name, so they stay what they were. No app container
  is recreated, renamed or pulled by the upgrade, and no data moves. With
  telemetry on, `sg-otel` alone is recreated once, for a few seconds
  (see **Telemetry** in "11. Settings"); with telemetry off nothing is.
- **Renaming and moving.** `sheerglass apps rename` (`app.manage` on the
  organisation) and `sheerglass apps move` (the owner role in both
  organisations and the operator flag; never an agent), or the app page's
  Actions menu. Neither stops, creates, recreates or renames a container,
  volume or network: the containers keep the names they have for good, and
  the app's data stays where it is. In this release an app moves at most
  once, and a move back into its first organisation is refused.
- **The first deploy after a rename or a move can replace containers.**
  On a node whose agent does not roll, or for a container built before
  v0.14.0, it recreates the app's containers, because their hash then
  covers the labels the change rewrote. With telemetry on, it replaces
  the app's services, whose env names the app: those with a health check
  roll, the database is kept, and a service without a health check is
  replaced stop-first. Check both before you deploy a renamed or moved
  app that must stay up (see "Rename or move an app" in
  [docs/agents.md](agents.md)).
- **History follows the app, not its name.** An app's logs and metrics
  are selected by the names recorded for its containers and by its runs,
  and its audit entries (`audit --app`, the app's Audit page) by its id.
  So a renamed app keeps its history, and a new app given a freed name
  starts with none. With telemetry on, lines an app sends itself over OTLP
  carry no container name and are no longer shown with its logs. An
  app's audit entries from before v0.15.0 carry no id: they are matched
  by name only while the app was never renamed or moved (they stay in the
  log either way).
- **Backups before a move stay where they are.** A move takes the app's
  backup history with it, but the snapshots taken before it stay in the
  source organisation's repositories. An operator can restore one held in
  an off-box target by hand (see "Restoring a backup from before a
  move"). One held only in the node's local repository cannot be
  restored in this release: its password is never shown. Before a move,
  make sure each resource whose old backups you may need is backed up
  off the box, and take a backup in the target right after it
  (`sheerglass backup run <app>/<resource>`).
- **Rolling back to v0.16.x needs the pre-upgrade database snapshot
  restored**, not only the old binaries over the v0.17.0 database. The
  upgrade copies the database aside before it migrates it, to
  `/root/sheerglass-backups/<UTC time>/`, and `sheerglass
  rollback` restores it with the binaries: every rename and move made
  since is forgotten, with anything else done since. The containers a
  rename or a move left running still carry the labels they were made
  with, so they match the restored database again and are kept; a
  container a deploy replaced since is replaced once more, as the
  restored database describes it. Backups taken since in a move's target
  stay in its repositories, unlisted. Restoring that snapshot is the only
  supported way back. v0.16.x run on the v0.17.0 database (a rollback by
  hand that keeps `state.db`) starts and migrates nothing, but:
  - **Making an app fails.** v0.16.x records a new app without a data
    identity, and migration 0022 keeps data identities unique: the first
    app it makes takes the empty one, and every app made after it is
    refused.
  - **A renamed or moved app starts on an empty database.** v0.16.x reads
    an app's volume paths, postgres role and database and backup tags from
    its current organisation and name, so its next deploy points it at
    new, empty volumes and a fresh database, and its backups at new tags.
  - **A new app on a freed name takes the moved app's data.** An app made
    on v0.17.0 under a name a rename or a move freed (galerie again) has
    its own data name (`galerie-<id>`), which v0.16.x ignores: its next
    deploy there points it at `<org>/galerie/...`, the data the renamed or
    moved app still runs on (a second postgres on the same data
    directory), and its backups and restores at that app's snapshots.

**Upgrading to v0.18.0 (notifications and image cleanup).** v0.18.0 is a
minor release with a migration (0023). The upgrade restarts no app container.
In short:

- **People start to get notifications.** Every organisation gets the rules
  `Critical alerts` (owners and admins, inbox and email) and `Warnings`
  (their inbox). Nobody is mailed before an operator sets `smtp.host` and the
  person verifies an address. Change or remove the rules on the
  Notifications page. See "Notifications and cleanup" above.
- **Nodes clean up old images** once their Docker disk is more than 80% full.
  Nothing is removed in the first 7 days after a node's agent is upgraded,
  while it records which images are in use. To keep more than the latest 3
  deployments, set `cleanup.keep` in that time.
- **Upgrade every node's agent.** An older one reports no disk use and no
  restarts, and cleans up nothing.
- **More of what agents do waits for approval.** If an agent works in your
  organisation, its save of any setting but `ui.checklist.dismissed` and
  `cleanup.time` now waits for a person, and so does a deploy of its that
  changes where a service runs (`placement`, or a node that no longer fits
  it), changes a network's pinned address range (`ipv4_subnet`,
  `ipv6_subnet`), removes a service, a volume or a database, turns backups off
  or changes their schedule or off-box target, or changes a database's
  version or a volume's `owner`.
  People's own saves and deploys are as before. See "What is held" in
  [docs/agents.md](agents.md).
- **Changing `registry` to another host, or `registry.username`, needs the
  pull token again** in the same save, from everyone, if one is stored:
  `sheerglass settings set registry=<host>/<namespace> registry.username=<user>
  registry.pull_token < token.txt`, or all three on the General settings page.
  Another namespace on the same host does not.
- **CPU figures may jump.** With a metrics collector of v0.150.0 or later they
  were far too low; they are right now, in the graphs of the past too. For
  about 2 minutes after a container restarts there is no figure: `-` in
  `sheerglass metrics`, a gap in a graph.
- **A failed upgrade of an agent that rolls back** starts its 7 days again.
- **If `sheerglassd` alone was rolled back and upgraded again,** restart each
  node's agent that stayed on v0.18.0 (`systemctl restart sheerglass-agent`).
  It left out its disk use and restart counts for the older server, and does
  so until it restarts.
- **Errors are in SheerGlass's own words from now on.** What Docker says of a
  failed container, run or cleanup is no longer stored, audited or shown; an
  operator reads it on the node with `journalctl -u sheerglass-agent`. This
  holds for nodes whose agent is older too. The errors of backups and imports
  are kept without secret values. Entries and deployments from before keep
  their text and may still quote a secret that a failing container printed;
  audit entries cannot be changed. If one does (look at `deploy.failed`,
  `run.finished`, `backup.failed` and `import.*`), set a new value for the
  secret.
- **Going back to v0.17.x** restores the pre-upgrade database snapshot, as
  `sheerglass rollback` does: channels, rules, inboxes, mutes and email
  addresses are lost, with anything else done since. An older agent removes
  no images.

**Upgrading to v0.19.0 (security updates).** From v0.19.0 on a server knows
whether its version has a known security problem. See "Security updates" below.

- **A server that stays on v0.18 finds no later v0.18 patch by itself.** Once
  v0.19.0 is out, automatic patches on v0.18.x look at the newest release
  alone; install a later v0.18 patch with `sheerglass upgrade --to v0.18.N`,
  or upgrade to v0.19.
- **Before the upgrade: a strict firewall needs more open.** If the server may
  only reach hosts you listed, allow `github.com` and
  `release-assets.githubusercontent.com` beside `api.github.com` (table in
  "Security updates"). Until now the regular check needed the API alone. If you
  forget it, nothing stops: apps and the server run on. But the first check,
  within hours of the upgrade, fails with `unreachable`, and from then on the
  server warns that it doesn't know whether it is affected. Allow the hosts
  then, and start the check.
- **After the upgrade: look once.** Within 7 hours the first check has run. To
  run it at once and see that it works:

  ```sh
  sudo systemctl start sheerglass-update-check.service && echo in order
  ```

  It prints `in order`, or fails; then `journalctl -u sheerglass-update-check`
  says why. If the server has a known problem, `sheerglass status` says so and
  names the version to install.
- **Automatic patches stay as they were** on this server: off, unless somebody
  turned them on. To have security fixes install themselves from now on, run
  `sheerglass settings set updates.auto_patch=true`.

**Upgrading to v0.20.0 (encryption at rest and a signed audit log).** v0.20.0
is a minor release with a migration. What to do and expect, in order:

- **Before the upgrade, know where your recovery key is** (`sheerglassd init`
  showed it). From v0.20.0 the upgrade's backups no longer carry `master.key`,
  so the recovery key is the way back when that file is lost. The release you
  upgrade from has no command that checks the key; nothing is at risk in
  between, as the older upgrade backups keep their copy of the key until the
  key is checked.
- **After the upgrade, check it:** `sudo sheerglassd check-recovery-key`. It
  reads the key you type, and once it fits, encrypts the older upgrade backups
  (from before v0.20.0) and removes their plain copies of the key (step 9 of
  "Upgrading" above); until then the Encryption page and `sheerglass status`
  say how many wait.
- **Free space beside the database:** up to 5.5 times its size for the first
  start, and as much again as 1 GB at most for the apps on that disk ("The
  first start of v0.20.0 takes longer"). The upgrade checks it first and
  refuses, changing nothing, when it isn't there.
- **The control plane pauses once,** while the new server encrypts the
  database and writes it anew. The upgrade says for about how long first, its
  restart included, and refuses when that estimate is more than 2 minutes,
  unless `--max-pause` allows it: it checks the estimate, not the pause itself. In the trial, a 13 MB database paused it for about 7 s and one of 309 MB
  for about 30 s. Apps keep running and serving; the agents wait and go on.
- **Telemetry:** once each telemetry node's agent is upgraded, `sg-otel` is
  recreated once, without the Docker socket, and a few log lines of that
  moment can be lost ("sg-otel and the Docker socket"). No app container is
  recreated or restarted by the upgrade.
- **The audit log is signed from this upgrade on.** For the first 15 minutes
  it isn't yet, and `sheerglass audit verify` says so. New: `sheerglass audit
  verify`, `audit head`, `audit forget`, `platform audit verify`, `platform
  audit accept`, and on the box `sheerglassd audit-accept` and `audit-check`.
  A rollback or a restore later raises an alert that an operator accepts, once
  the cause is known ("After a rollback or a restore").
- **Old error texts** from before v0.18.0 are gone or hidden ("Reasons from
  before v0.18.0"). Off-box state backups from before v0.20.0 hold the database as
  plain text inside restic's encryption until they age out of the retention.
  Change existing secrets only if a copy of the database or an upgrade backup
  may have left the box.
- **A rollback to a release before v0.20.0** puts the database back as plain
  text, as that release keeps it, and undoes what was changed since ("Rolling
  back an upgrade"). That release's own `rollback` doesn't see the new
  encrypted backups: use the `rollback` of v0.20.0 while it runs.
- **By choice, afterwards:** bind the master key to the TPM (`sudo sheerglassd
  bind-key`; install the tpm2-tss libraries first, see "Binding the master key
  to the TPM"), and rotate the keys (`rotate-keys`, `rotate-keys --master`).
- **Docker 25 or newer** on every node, as since v0.18.1.
- **Settings saved in a form a save now refuses:** a release before v0.20.0
  took a JSON key in another case than its field's (`CPUs` for `cpus`), or
  given twice, and kept the last, a `backup.schedule` that never fires
  (the 30th of February) or fires less than once a year, and a backup
  target's repo URL with a port and an `@` in its path
  (`rest:http://host:8000/alice@example.com/sg`), which a save reads as a
  password holding a `/` (save it with the `@` written `%40`). From v0.20.2
  a save also refuses a repo URL with a password and an `@` after its host
  (`rest:https://u:pw@host/a@b`), and one whose user name holds an `@` that
  isn't written `%40`: each could be shown with another host than the one
  backups go to. One stored before is read as before, and named so too. Such a stored value
  is still used, read as
  that release read it, and the server starts; each start logs it, the first
  start that finds it writes `settings.save_again` to the organisation's audit
  log, and the operator's overview names the organisation and the setting.
  Save that setting again (`sheerglass settings set <key>=<value>`, or its
  page): it is then stored as a save writes it.
- **Volumes an image asked for:** an agent of v0.20.0 removes, with each
  container it removes, the volumes without a name that Docker made for its
  image's `VOLUME`s ("Volumes without a name"). What an app wrote at such a
  path, where no volume of its spec is mounted, never reached its next
  container, and now goes with the old one: if it matters, copy it out before
  the next deploy and mount a volume of the spec there. Those of containers
  removed before stay on the node until you remove them.

**Upgrading to v0.21.0 (who may reach a service).** v0.21.0 is a minor
release with migrations. What to know:

- **Nothing is recreated.** The upgrade, and the first deploy after it,
  start, stop and recreate no container, in tunnel mode and in direct mode.
  Turning a list on, changing it or taking it away later is a reload of
  Caddy and of the verifier's table, never a container made again, with one
  exception: the first tailnet entry starts the tailnet pair, whose
  `sg-tailnet` is made again once without its key after it joined (the
  short stop for the tailnet's routes only, during which they refuse (403),
  as the deploy says; public routes and apps aren't affected), and the last
  one removes the pair ("The tailnet").
- **Specs stay valid.** A `sheerglass.yaml` without `version` is version 1,
  as before. Only a file that uses `allow`, `routes` or `tailnet_dns` says
  `version: 2` ("Who may reach a service").
- **Agents.** `ips` lists work with any agent. A token or a tailnet entry
  needs the ingress node's agent at v0.21.0 or later: agents follow the
  server by themselves ("Agents on other nodes"), and until the ingress
  node's has, a deploy with one is refused and says why. A tailnet entry
  also needs Docker 28 or later on the ingress node.
- **Direct mode serves app domains.** With `public.mode=direct`, the box
  now also serves each app domain whose records all point at it, with
  Cloudflare on or off ("Public entry" in step 11 above). Nothing
  changes for a name that points elsewhere. In direct mode, a client on the
  box itself passes no `ips` entry.
- **Newly refused:** a list or `routes` without `version: 2`; a token whose
  secret is missing or shorter than 32 bytes; a token or tailnet entry while
  the ingress node can't check it; `routes` by anyone but an operator, or
  outside the default organisation; a tailnet entry outside the default
  organisation. See "v0.21.0" in docs/changes.md.
- **A rollback below v0.21.0 opens what the lists closed.** Every upgrade
  copies the database first, and a rollback puts that copy back ("Rolling
  back an upgrade"): it holds no list, no route and no tailnet entry, as a
  release below v0.21.0 (v0.20.6, or v0.20.5) knows none, and nothing done
  since the upgrade. (Such a release never reads v0.21.0's database: it refuses one with migrations it does not
  know.) The ingress node keeps serving what it runs, lists included, until
  it takes an assignment from the rolled-back server (after a deploy on it,
  or a save that recomposes it). From then on each service is served as
  that database says: one that got a list since the upgrade is open to
  everybody, a route to the host is gone, and a service on the tailnet
  alone is gone, or public again if it was public before the upgrade. In
  direct mode the box stops serving app domains itself (`sg-caddypublic`
  answers them no more): each is reached through the tunnel alone, as before
  v0.21.0, so a domain that points at the box gets no answer until it points
  at the tunnel again. While
  the ingress node's agent is back below v0.21.0 before that, a request
  with a token gets 403 (there is no verifier), and `ips` entries still
  admit. Only what the app checks itself (its own sign-in) holds through a
  rollback: before you roll back past v0.21.0, put that in front of each
  service that must stay closed, or don't roll back.
  `sheerglassd rollback` checks this before it changes anything (see
  "Rolling back an upgrade"): it names each service it would open and
  refuses without `--accept-open`, and names, for information, the domains
  it stops serving (made or changed since the upgrade) and that direct mode
  no longer serves app domains.
- **An agent rolled back below v0.21.0 keeps the tailnet pair as it runs.**
  It starts from the assignment it kept, pair included, and does not know
  the pair's `network_of`, `sysctls`, `gateway_network` and `cap_drop_all`.
  The pair keeps running as it was made until the server's next assignment
  takes it away (an older agent is never sent the pair). A pair container
  the older agent has to make meanwhile is made without them: it serves
  nothing (`sg-caddytailnet` on Docker's default bridge), and a tailnet
  entry is still refused, as no verifier of that agent decides one. Deploy
  once after the rollback to take the pair away.

**Log drivers.** A node passes a container's log driver to Docker only as
SheerGlass sets it: `local` with a size cap (every app's container),
`json-file` (runs), and `fluentd` to sg-otel on the node's loopback (the
telemetry node). From v0.20.2 any other driver, an option besides theirs, or a
fluentd address off the loopback makes the node refuse its assignment, with
the reason, changing nothing; a server's own assignments never have one.

**Network names.** A container's first network is its network mode, and
Docker reads some names as a mode, not a network: `host`, `none`, `bridge`,
`default`, `container:<id>`. From v0.20.5 a node refuses, with the reason and
changing nothing, an assignment or a run with a network so named, or one
whose name is not of Docker's form (letters, digits, `_ . -`); a server's
own networks are always `sg-...`.

**A volume's directory is its own.** A volume is a directory under
`<data root>/volumes`, and its container writes in it, as root if its image
runs so. From v0.20.2 a node therefore refuses, with the reason, an
assignment where one volume's directory lies inside another's, and a volume
whose path goes through a link or a file; it makes each step of the path
itself, never following a link, and checks it again right before the
container is made. A volume's path is `<organisation>/<data name>/<resource>`,
as a server lays volumes out, or a single name (a volume laid out before
v0.16.0), each step a plain name (never `.`, nor one beginning with `..`);
any other is refused, and so is one that lies inside or around a
directory any container on the node binds (an app's, a held or dropped app's
old container, a run's). Runs go by the same rules, and an import or a
restore into a volume writes nowhere around or inside a directory a
container binds (and nothing while that can't be told).

A volume directory replaced by a link (to put its data on another disk) is
refused from v0.20.2: the node's applies fail, with the reason, until it is
a plain directory again. Put another disk under a volume with a bind mount
of the disk's folder at the volume's path, not a link: stop the app's
containers, move the data, then for example
`mount --bind /mnt/disk2/media /srv/sheerglass/volumes/<org>/<app>/media`
with its line in `/etc/fstab` (`/mnt/disk2/media /srv/sheerglass/volumes/<org>/<app>/media none bind 0 0`),
and deploy again. A mount point is a plain directory, so it passes.

**Links in a volume.** A backup reads a volume, and an import or a restore
writes it, as root, while the app's containers can change it. A container
that swaps a directory of its volume for a link to the host (`/etc`, the
state folder, another organisation's volume) while restic or rsync walks the
volume could so have root read a host file into the app's backup, which the
app's members can restore and read, or write an imported file outside the
volume. From v0.20.5 the agent runs each such restic and rsync in a mount
namespace of its own, where the volume is mounted on itself with
`nosymfollow`, `nosuid`, `nodev` and `noexec`, and read-only for a backup.
Paths stay as they are, so snapshots name the same paths as before and the
next backup reads only what changed; links in the volume are still backed up
and restored as links; but none is followed on the way to a file. What is
mounted inside the volume (another disk, a tmpfs, a directory bound there) is
mounted so too, and is backed up, imported into and restored as the node
sees it: a mount the host made inside the volume after a container of the
app started is not in that container's view (Docker binds a volume
privately), but backups, imports and restores see it, as they did before
v0.20.5. A mount that is read-only stays so for an import or a restore. The
mounts are the command's alone: nothing else on the node sees them.

This needs Linux 5.10 or later. On an older kernel, where the agent can't
make a mount namespace, or where a mount inside the volume can't be mounted
so, the node refuses every backup, import and restore of the volume, with
that reason: a backup's failure raises `backup.failed`. Upgrade
the kernel. To run them there all the same, as before v0.20.5, at the risk
above, set in that node's `/etc/sheerglass/agent.yaml`

```yaml
backup_allow_symlink_follow: true
```

and restart the agent; it logs a warning at the first command it runs so.
It then runs a command unguarded whenever the guard can't be set up, also
when only one mount inside the volume can't be mounted so: the whole
command, the volume itself included, then follows links.
Only do that on a node whose apps you all trust with the node. Dumps of
databases, checks (which read the live volume through its own root, never
following a link out of it) and copies out of a volume are not concerned.

**A volume's measured size.** A node measures each volume it is assigned
every few minutes, walking it as a backup does (never opening a FIFO or a
device, and no deeper than 4096 levels; what lies deeper is not counted,
and the node's journal says how many directories were left out). When a
measurement fails or takes over 10 minutes, the volume keeps the size
measured last, and the node's journal says why: an app's containers can so
keep their volume's size from growing for as long as they keep its walk
from ending.

**Volumes without a name.** An image may declare a `VOLUME` that the app's
spec doesn't mount. Docker then gives each container of it a volume of its
own, without a name or a label, outside the data root; the container's
writes there are kept only while it lives: a new container of the service,
at a deploy or an update, never got them. From v0.20.0 a node removes those
volumes with the container, whenever it replaces or removes one (Docker's
`docker rm -v`), so what was written there is gone for good. Docker never
removes a named volume with a container, and SheerGlass's own volumes are
directories of the data root: neither is touched. To keep what an app
writes at such a path, mount a volume of the spec there, by name. Before the
deploy that does so (it replaces the container, and with it the old volume),
copy what is there out, with `docker cp <container>:<path> <dir>` or from
the volume's mountpoint (`docker inspect <container>` names it), and back
into the new volume's directory afterwards. A container's volume of this
kind is not limited while it runs.

Volumes left by containers removed before v0.20.0 can no longer be told apart
from anyone else's, so nothing removes them. To find them, on each node:

```sh
docker volume ls --filter dangling=true          # volumes no container uses
docker volume inspect <name>                     # where its files are, when made
sudo du -sh "$(docker volume inspect -f '{{ .Mountpoint }}' <name>)"
```

Look at each before you remove it (`docker volume rm <name>`): one of yours, or
of another tool on the node, is listed there too.

**Stopping sheerglassd by hand.** While `sheerglassd.socket` runs, the next
request (the agent polls every few seconds) starts `sheerglassd` again. To
keep it stopped, stop both: `systemctl stop sheerglassd.socket sheerglassd`.

**Rolling back by hand.** Only if `sheerglassd rollback` itself cannot run.
It checks nothing of who may reach a service: what a list closes now may
be opened by it (see "A rollback that would open a service is refused"). 
`manifest.v2.json` in the backup directory (`manifest.json` in one of an upgrade
to a release before v0.20.0) names the release directory that the upgrade
installed (`release`), and the one each binary linked to before (`links`). The
database in it is encrypted. Write it to a file first, with the `sheerglassd` of
v0.20.0 or later, while the server still runs:

```sh
b=/root/sheerglass-backups/<UTC time>
/usr/local/lib/sheerglass/releases/<installed>/sheerglassd decrypt-backup $b --out /var/lib/sheerglassd/state.db.back
```

It uses the box's master key. If that is lost, add `--recovery-key-stdin`, and
type or paste the recovery key. It needs `manifest.v2.json` in the same folder,
because the label that opens the database is in it; the folder may have another
name or be on another computer. Then, as root:

```sh
systemctl stop sheerglassd.socket sheerglassd
rm -f /var/lib/sheerglassd/state.db-wal /var/lib/sheerglassd/state.db-shm
chown sheerglass:sheerglass /var/lib/sheerglassd/state.db.back
mv /var/lib/sheerglassd/state.db.back /var/lib/sheerglassd/state.db
ln -sfn /usr/local/lib/sheerglass/releases/<previous>/sheerglassd /usr/local/bin/sheerglassd
#   (or, before release directories: install -m 0755 $b/sheerglassd /usr/local/bin/sheerglassd)
install -m 0644 $b/sheerglassd.service /etc/systemd/system/
# If $b has a sheerglassd.socket, keep the current one: its address comes
# from listen. If $b has none (the release before the socket), remove it:
#   systemctl disable sheerglassd.socket && rm /etc/systemd/system/sheerglassd.socket
systemctl daemon-reload
systemctl start sheerglassd.socket sheerglassd   # or just sheerglassd, without a socket
```

Skip the lines about `state.db` when the manifest says `"db": false`: the
database was never touched. A backup that has a `state.db` and a `master.key` is
from before v0.20.0 and isn't encrypted: `install -m 0600 -o sheerglass -g
sheerglass` both into `/var/lib/sheerglassd` instead of the line with `mv`. Use the paths in
your `sheerglassd.yaml` if `state_dir` differs. The agent
rolls back the same way, from its link (or `$b/sheerglass-agent`) and
`$b/sheerglass-agent.service`.

## Updating the CLI on your computer

`sheerglass upgrade` updates the server and its agents. The `sheerglass`
program on your own computer (Windows, macOS or Linux) is updated with:

```sh
sheerglass self-update                # the newest release; asks first
sheerglass self-update --check        # say what would happen, change nothing
sheerglass self-update --to v1.2.3    # that release; it may be an older one
```

It downloads the file for your computer from the release on GitHub and
checks it as a server does: the signatures up to the root key built into
the program you run, the file's hash and the release's version. It starts
the new program once to see that it works there, and only then puts it in
the old one's place. If anything fails before that, the old program stays as
it is. It sends no token, and it never asks for administrator rights.

- **A folder you may not write to** (`/usr/local/bin`, `C:\Program Files`):
  it changes nothing and says so. Install the new version there the way you
  installed the old one, or keep the program in a folder of your own that is
  on your `PATH`.
- **A copy that winget, Scoop, Chocolatey or Homebrew installed** is theirs
  to update: you get the command for it, and nothing changes. It is known by
  its folder. If you put your own copy in such a folder, move it out first.
- **On Windows** the old program stays next to the new one as
  `sheerglass-self-update-old.exe` until you next start `sheerglass`. While
  an older `sheerglass` is still running (`logs -f`, say), it can't be
  removed, and the next update asks you to close it.
- **If an update is cut off** (the computer loses power), the next one clears
  what it left, a folder named `.sheerglass-update`. Only the user who updates
  may use that folder. If it belongs to somebody else, or an update with
  `sudo` or as administrator left it, you are asked to remove it. On a disk
  where Windows can't replace a running program in one step (FAT, some network
  drives, Windows before 2016), there is one moment in which only
  `sheerglass-self-update-old.exe` is there: start that file once, and it
  takes its own name back.

**The reminder.** The server tells its version to whoever is signed in, and
to nobody else on its public address. When your `sheerglass` is older, a
command that worked ends with a line that says so, once a day at most. It never
comes with `--json` or when the error output is no terminal, as in a pipe or a
scheduled job. An AI agent signed in with `sheerglass login --agent` gets its
own line, also without a terminal: it is told to ask you before it updates the
program, and how to read what changed. `sheerglass upgrade` also offers to update
your `sheerglass` once the server is done. `self_update` in `cli.yaml`
changes this:

| `self_update` | When your `sheerglass` is older than the server |
|---|---|
| `remind` | the line above; the default |
| `auto` | it updates to the server's version, where the line above would come and as seldom. It says so, and Ctrl-C stops it. It gives up when nothing arrives for 10 seconds, and after 5 minutes in any case. The command's exit code stays what it was |
| `off` | nothing, for an agent too |

A `sheerglass` from before v0.19.0 refuses a `cli.yaml` with this key. Remove
the line before you go back to one; `self-update --to` reminds you.

**The last update by hand.** A `sheerglass` from before v0.19.0 has no
`self-update`. Replace it once. The file for your computer is on the page of
the release you want, <https://github.com/TheSphynxoid/SheerGlass/releases>:
`sheerglass-windows-amd64.exe`, `sheerglass-darwin-arm64` (a Mac with Apple
silicon), `sheerglass-darwin-amd64`, `sheerglass-linux-amd64` or
`sheerglass-linux-arm64`. On Linux, for example:

```sh
curl -fLO https://github.com/TheSphynxoid/SheerGlass/releases/download/v0.19.0/sheerglass-linux-amd64
sha256sum sheerglass-linux-amd64       # compare with its line in the release's SHA256SUMS
install -m 0755 sheerglass-linux-amd64 "$(command -v sheerglass)"   # with sudo if the folder isn't yours
sheerglass version
```

On a Mac, `shasum -a 256` prints the hash. On Windows,
`Get-FileHash sheerglass-windows-amd64.exe` does. Close every running
`sheerglass` there, then give the new file the old one's name and place.

**Removing the CLI.** Delete the program, and next to it
`sheerglass-self-update-old.exe` and `.sheerglass-update` if they are there.
Its settings are in the folder `sheerglass` under your user config directory
(`~/.config` on Linux, `~/Library/Application Support` on a Mac, `%AppData%`
on Windows). Delete that too, and the token file that `token_file` in
`cli.yaml` names. This removes nothing from the server.

## Security updates

Every release carries a signed list of all security fixes so far, with the
versions each problem is in. Every 6 hours the box reads the newest list, checks
its signatures, and the server compares its own version, and that of the agent
on each node, with it. The release a
server runs has a list built in too, so a server that never reaches the internet
still knows every problem published before its own release.

There are three answers. The Updates page shows the one you have, and `sheerglass
status` warns of the first and the last:

| Answer | It means | What to do |
|---|---|---|
| Affected (`affected`) | This version, or the agent on a node, has a known security problem | Update: "When a server is affected", or "When an agent is affected" |
| No known problem (`not_affected`) | The list says that this version and every agent have none of its problems, and a check was in order in the last 3 days | Nothing |
| Not known (`unknown`) | Nobody can say. It never means safe | "When the answer is not known" |

Operators see it, and whoever reads the whole default organisation. The public
address never says what a server is open to.

**When a server is affected.** Operators and the box's channels get a critical
alert for each problem, again every 7 days, and every page of the private
address shows a red banner that can't be closed. Both last until the server runs
a version without the problem.

1. Read what the problem allows and what to do about it, on the Updates page or
   in `sheerglass upgrade`. Both name the version that fixes it. If that version
   still has another known problem, they say so.
2. Install that version, with the page's button or:

   ```sh
   sheerglass upgrade --to v1.2.4
   ```

   A patch of your own minor version only fixes things. If only a newer minor
   has the fix, read its part under "Upgrading" first: it may change more.
3. Do what the text says beyond that. Some fixes reach an app only at its next
   deploy; `sheerglass status` names the apps that still wait for one.
4. Check that the banner is gone. The agents on other nodes follow within
   minutes, and until the last one has, the banner names them. Then a message
   (`security.fixed`) ends the alert, or later, once a check is in order.

If the upgrade fails, it goes back to the version before it, which is still
affected, and says why ("Upgrading"). Once an upgrade has failed that way,
automatic patches don't try that version again; you can, with the same command.
If no version fixes the problem yet, the text says how to limit it, and the
banner stays until there is one. A patch that only limits the problem is offered
as that: install it, and the fix when it comes.

**When an agent is affected.** The agent runs as root on every node, and has the
same list of problems as the server. `sheerglass status`, `sheerglass upgrade`
and the Updates page name each node whose agent has a problem that the server no
longer has, with the agent's version. Agents follow the server by themselves
("Agents on other nodes"), so the alert comes only when one has stayed behind for
an hour. An alert that is open already stays open.

- The agent stays on its old version: `journalctl -u sheerglass-agent -u
  sheerglass-agent-update` on the node says why. To upgrade it by hand, see
  "Agents on other nodes".
- "It is not older than the server": upgrade the server to a version without the
  problem that is newer than the agent's, and the agent follows. If there is
  none yet, install one on the node by hand.
- "SheerGlass has just started": look again in a few minutes.
- "has not been heard from": the node is off or can't reach the server, and its
  agent was last heard from with the problem, or never. That counts as not known.
  Start the node.
- "does not say which release it runs": a development build, or an agent too old
  to follow. Install a release by hand, as above.
- The node is gone for good: move its apps to another node or delete them, then
  take the node from every organisation that has it. From then on it counts only
  if its agent polls again:

  ```sh
  sheerglass platform nodes                      # which organisations have it
  sheerglass platform nodes revoke <node> <org>
  ```

Whoever reads the default organisation without being an operator sees only that
a node of another organisation is affected, not which one. Other organisations
see nothing of it, also when they use the node.

**When the answer is not known.** The Updates page gives the reason. If it names
a node, the answer about that node's agent is missing, and no check brings it: go
to "When an agent is affected". If it names something else, mostly the check
failed: no network, a firewall, or a signature that is wrong. Run it again with
"Check now" or `sheerglass upgrade --check`, or on the box, where the journal
says more:

```sh
sudo systemctl start sheerglass-update-check.service
journalctl -u sheerglass-update-check -n 50
```

- It ends without an error: if the reason was that the last check was too old or
  that none had finished, the answer is right again at once. Any other reason
  can stay, so look at the page again.
- "The list of security problems does not say whether this version is affected":
  the check works, and running it again changes nothing. Install the newest
  release; `sheerglass upgrade` offers it.
- `unreachable`: check the network and the firewall (below), then run it again.
- Any other problem: the table under "How a box upgrades itself" says what it
  means. `format`: upgrade. `signature` or `older`: find out why before you
  install anything; "When `older` stays" there has the harmless causes.
- An older list than one seen before, or a file that is gone: the server
  remembers, warns at once, and keeps an open alert open until the newest list
  is back.
- A development build is never called safe. Install a release.

If the box can't be made to check, compare by hand, from any computer:

1. The Updates page, or `sheerglassd version` on the box, gives the running
   version, and `sheerglass-agent version` on each node its agent's. Compare
   each of them.
2. Open the newest release on
   [GitHub](https://github.com/TheSphynxoid/SheerGlass/releases) and its file
   `security-notice.json`. Each entry has the versions that have the problem
   (`affected`, both ends included), those that fix it (`fixed`), and the one
   from which on every version has the fix (`fixed_from`, empty while there is
   none).
3. Your version is safe from a problem if it is in no range of that entry, and
   one of these holds too:
   - it is lower than every range;
   - it is `fixed_from` or higher;
   - it is in `fixed`, or is a later patch of the same minor version as one
     there (v0.18.6 after v0.18.5), with no range between the two.

   If that doesn't hold for every entry, update. If the box can't download the
   release itself, use the SSH copy ("Upgrading").

By hand you trust GitHub's page alone; the box also checks the signatures.

**What a strict firewall must allow,** out from the box, all on port 443:

| Host | For |
|---|---|
| `api.github.com` | The list of releases, and the files of an upgrade. With a token, also the files of the regular check |
| `github.com` | The files of the regular check, without a token |
| `release-assets.githubusercontent.com` | Every file of either: GitHub redirects the download there |

GitHub names the last one in its
[list of hosts for runners](https://docs.github.com/en/actions/reference/runners/self-hosted-runners)
and may change it. If a check fails although all three are open, `curl -sIL` on
a file of a release shows where its download goes now. With another `api_url` in
`release.yaml`, allow that host and where it sends downloads instead.

**Automatic patches** (`updates.auto_patch`). A server set up with v0.19.0 or
later has them on: it looks every hour and installs newer patch releases of its
own minor version by itself, with the same checks and the same way back as an
upgrade by hand. Every other server keeps its setting, which is off unless
somebody turned it on; an upgrade or a restore never does. An operator turns it
on or off in the general settings, or with:

```sh
sheerglass settings set updates.auto_patch=true    # or false
sheerglass settings get updates.auto_patch
```

A new minor version never installs itself, not even when only it has the fix.
Then the alert says that it needs a person. Off means that nothing is installed
without you; the alert and the banner still come.

**What this can't do.** Nobody without the signing key can forge the list or
change it, and a server refuses a list older than the one it has. But whoever
controls the releases on GitHub could hold a new list back: a list has no end
date, so the check would stay in order and the server would say "no known
problem". The list also holds only problems that are known and published. If it
matters to you, follow the repository's releases and security advisories from
somewhere else as well (on GitHub: Watch, then Custom, then Releases).

## Upgrading from a YAML-configured release

Earlier releases kept every setting in `sheerglassd.yaml`, with the
Cloudflare token in the file `cloudflare.api_token_file` named. Settings now
live in the database. To upgrade:

0. Copy everything aside first. Stop `sheerglassd`, then copy
   `/var/lib/sheerglassd/state.db` together with its `state.db-wal` and
   `state.db-shm` files (when present), `/var/lib/sheerglassd/master.key`,
   `sheerglassd.yaml`, the Cloudflare token file and the old
   `/usr/local/bin/sheerglassd` binary to a directory only root can read
   (mode 0700: `state.db` and `master.key` are secret-bearing, see section 5):

   ```sh
   systemctl stop sheerglassd.socket sheerglassd   # just sheerglassd on releases without the socket
   install -d -m 0700 /root/sheerglass-pre-upgrade
   cp -a /var/lib/sheerglassd/state.db* /var/lib/sheerglassd/master.key \
     /etc/sheerglass/sheerglassd.yaml /usr/local/bin/sheerglassd \
     /root/sheerglass-pre-upgrade/
   ```

   Also copy the token file `cloudflare.api_token_file` names.
1. Replace `/usr/local/bin/sheerglassd` with the new binary, and start it.
2. The first start imports the settings in `sheerglassd.yaml` and the token
   file, exactly once (recorded as a `settings.imported` entry in the audit
   log). From then on the database wins, and edits to those keys in the file
   are ignored. While they remain, `sheerglassd` logs
   `values in sheerglassd.yaml are ignored; remove them: <yaml keys>`. An
   empty or zero value (`""`, `0`) counts as unset, as it did before, and
   takes the setting's default; so do the Cloudflare account and zone ids
   when `api_token_file` is empty. The file's `cloudflare.zone_id` becomes
   the one zone in `cloudflare.zones`, named by `domain`.
3. An invalid legacy value stops the start with a message naming the key, the
   file and the rule. Fix the file and start again.
4. Check what was imported with `sheerglass settings list`, then check the
   box works: `sheerglass status`, `sheerglass audit --verify`, the UI, and
   that your apps still answer.
5. Upgrade the server before the agents, never the other way round. The new
   agent adds a `registry_hosts` field to its report of its registry login,
   and an older server refuses a report with a field it does not know, so an
   agent upgraded first cannot report until the server is upgraded too. After
   the server is upgraded, upgrading each agent is safe at any time.
6. Only once everything checks out, as the last step: remove the
   database-owned keys from `sheerglassd.yaml` (everything except
   `org_default`, `listen`, `state_dir` and `restic_path`) and delete the
   Cloudflare token file: the token is in the vault now. Until then the old
   file still works for a rollback.

**Rolling back.** To go back to the earlier release, stop `sheerglassd`
(and `sheerglassd.socket`, when present: see Stopping sheerglassd by hand)
and restore every copy from step 0 (the database with its `-wal` and `-shm`
files, the master key, `sheerglassd.yaml`, the token file and the old
binary), deleting any `state.db-wal` and `state.db-shm` the new release left
that you have no copy of, then start it. Never run the old binary on the
upgraded database: it keeps running, but it writes audit entries in the old
format after entries in the new one, and the audit chain check reports that
as tampering, on both releases, for good; it cannot be cleared afterwards.
Anything done after the upgrade (deploys, settings changes, new secrets) is
lost by a rollback, so roll back early or not at all.

## Upgrading a box that has an owner token

A box set up before accounts (v0.7.0 and older) has an owner token
(`/etc/sheerglass/owner.token`) and no accounts. The upgrade itself
(`sheerglass upgrade`, schema 16) changes nothing you rely on:

- the owner token is kept (as a `legacy-owner` token) and still works for the
  API and the CLI with every permission, as before, so deploys and CI
  keep going;
- it is refused by the web UI, which signs in with an account only; until
  an account exists the sign-in page shows the command below;
- until it is linked to an account, the audit log names its actor `owner`.

Moving to accounts takes five steps, in this order. Run them on the box
unless one says otherwise; each one needs the one before it.

1. Create your account, on the box (it asks for a password twice):

   ```sh
   sudo -u sheerglass sheerglassd claim-owner --name <account>
   ```

   It creates an operator account that owns the default organisation. The
   old owner token still works and now counts as you (the audit names the
   account, not `owner`). It prints the authenticator once, as a QR code, a
   setup key (Google Authenticator: + then "Enter a setup key") and the
   URI, then these steps. It refuses once any operator account exists. The password comes from the terminal (or one
   line of stdin), never a flag, so a person runs it, not an agent.
2. Sign in, on the laptop, which confirms the authenticator:

   ```sh
   sheerglass login --confirm
   ```

   It asks for the account, the password and a code from the
   authenticator app. Check that `sheerglass apps` works with the token it
   wrote, and that the UI signs you in. `sheerglass login` replaces the
   owner token stored on the laptop with the account's token: from here on
   the box's `/etc/sheerglass/owner.token` is the only copy of the owner
   token (see step 5).
3. Give the upgrade path its own token, as root, while `sheerglassd` runs
   (or `chown sheerglass:sheerglass` the state directory's files after):

   ```sh
   sudo sheerglassd box-token
   ```

   It writes `/etc/sheerglass/box.token` (0600), replacing any earlier
   one, and never shows it. `sheerglassd upgrade` and `rollback` use it
   instead of the owner token whenever the file exists. It reaches only
   `GET /v1/info`, `GET /v1/status`, `GET /v1/audit/verify` and
   `POST /v1/upgrades`.
4. Retire the old owner tokens, as root, again while `sheerglassd` runs:

   ```sh
   sudo sheerglassd revoke-legacy-tokens
   ```

   It refuses, and deletes nothing, while `box.token` is missing or its
   token no longer works (the upgrade path would be left with a revoked
   token); in that case go back to step 3. Anything still using the old
   owner token (a script, CI) stops working at this step: give it a
   token from `sheerglass tokens create --integration` first.
5. Keep a root-only copy of the owner token, then delete the file
   `/etc/sheerglass/owner.token`, which the command leaves for you:

   ```sh
   sudo install -m 0600 -o root -g root /etc/sheerglass/owner.token /root/owner.token.pre-accounts
   sudo rm /etc/sheerglass/owner.token
   ```

   The token no longer works on this box (step 4 revoked it), but a
   rollback to a release before accounts restores a database in which it
   is the only credential: without the copy that box has no working token
   at all. Keep it until you no longer want to roll back past accounts,
   then delete it (`sudo rm /root/owner.token.pre-accounts`).

Do not run step 4 before step 3. A box that never runs steps 4 and 5 keeps
a working old owner token; it is not a vulnerability the upgrade
introduces, but accounts, roles and the audit's actor names only mean
something once it is gone. A rollback to a release older than accounts
restores a database without the box token or any account: see "Rolling
back an upgrade" above for what to do then.

## Sealed secrets, node keys and TLS on the private listener

Two protections arrive together with the release that added them. Neither
changes anything until you act, and nothing here restarts a container.

### Sealed secrets: what is sealed, and where it is not

Each node has a key pair. The agent makes it the first time it runs this
release (`<state_dir>/node.key`, mode 0600, 32 raw bytes) and sends the
public half to the control plane. From then on the control plane **seals**
every secret value bound for that node to its public key: the container
environment marked secret (env from the vault, resource passwords such as a
database password, tunnel tokens), the registry pull login, backup
passwords, and the secret values of runs sent to it. Only the agent holding
`node.key` can open them, and it does so just before it hands them to Docker.
What is stored in `state.db` for the node's assignment is the sealed form, so
a copy of the database no longer shows those values for a keyed node.

What is stored in `state.db` is also encrypted with the master key, for every
node. What can still be read, on purpose or for now:

- the assignment of a node that has **no key yet** (an agent not upgraded),
  on its way to that node;
- SQLite free pages and the write-ahead log hold values written before this
  version until the scrub has written the file anew (`VACUUM`, run by the first
  start, and tried again by later ones; "The first start of v0.20.0 takes
  longer"). Status warns until then (`scrub-pending`);
- the node itself: once opened, the values are in Docker's container config
  and the running processes' environment, as with any Docker host. Docker
  writes that config file anew often, so the node's disk also keeps old
  copies in freed blocks, of earlier values too: a changed or deleted secret
  can still be read there by whoever reads the raw disk, until the blocks are
  used again. Treat a node's disk as holding its apps' secrets, also after a
  change; full-disk encryption on the node keeps them from a disk that is
  taken.

See [follow-ups.md](follow-ups.md#sealed-secrets-a-nodes-key).
Keep `state.db` private as step 5 says.

**Reasons from before v0.18.0.** Until then the error of a failed deployment,
run, backup or import was kept as Docker or another tool gave it, and it could
quote a secret. The upgrade that encrypts the database replaces these texts: a
deployment's or a run's by SheerGlass's own words where it knows the reason, any
other by `This reason was recorded before v0.18.0 and is not shown.` The old
text is gone then. Only the audit log keeps it, encrypted, since its entries
never change; it shows the same sentence instead.

### Upgrading a box and its nodes

1. Upgrade the box (`sheerglass upgrade`, see "Upgrading"). The control plane
   keeps working with agents that have no key: they get plaintext assignments,
   as before, and `sheerglass status` and the UI warn
   `Secrets bound for <node>, <node> are not sealed: upgrade the agent on
   each`. The warning names exactly the nodes without a key.
2. The agent on the box's own node is upgraded with it. Upgrade every other
   node's agent (it follows the server by itself when `release.yaml` is set,
   see "Agents follow the server"; otherwise copy the new `sheerglass-agent`
   over and restart `sheerglass-agent`).
3. On its first start the new agent makes `node.key` and reports the public
   key. The control plane seals that node's assignment at once and raises its
   generation once (the assignment gains the list of secret names). No
   container is stopped or recreated for this.
4. You know every node is keyed when `sheerglass status` shows no "are not
   sealed" warning. For one node, `sheerglass status --json` has `"sealing":
   true` under it.

**Apps deployed before 0.11.** A release before 0.11 stored each app's
containers without the names of their secret env, so 0.11.0 sealed nothing
in them: on a keyed node their secret values (vault secrets, database
passwords and URLs) still travelled and were stored in the clear. From
0.11.1 the control plane fills those names in at its start, with no redeploy
and no container recreated: from the spec the app was deployed with and its
overrides, the data driver's resource containers and the app's vault values.
It seals them and raises the generation of the nodes that run such an app
once; the audit log records `app.legacy_sealed` for each. When the names
cannot all be told (the spec of that deployment cannot be read, for
example, or a database password missing from the vault), every env value of
the container is sealed instead and `sheerglass status` warns (kind
`legacy-app-sealed-whole`) `App <app> was deployed before sealing and which
of its env values are secret could not all be told, so all of them are
sealed: redeploy it to seal its secrets by its spec` until it is deployed
again. The backfill only reads: it never creates or changes a secret. A
stored app that cannot be checked at all is recorded as
`app.legacy_unchecked` and warned of (kind `legacy-app-unchecked`: `App <app>
was deployed before sealing and could not be checked for secret env values:
all of them are sealed when sent to a keyed node, but they may still be
stored unsealed; redeploy it to seal its secrets`); redeploy it. A node whose stored assignment holds in the clear a
value its apps name secret is sealed again at the next start, and is never
served as it is.

A node that has a key is never sent plaintext again: an agent too old to
open sealed values (for example after a rollback of the agent) is refused with
`agent too old to open sealed secrets` until it is upgraded. If the agent
cannot open an assignment (it lost `node.key`), it leaves what is running
alone, rejects the assignment and says so in its log and in the control
plane's audit log.

The first key a node reports is trusted when it arrives (there is nothing to
check it against); a later key is accepted only with proof that the sender
holds the current one. `sheerglass status` warns for 7 days after a key
changed (`The sealing key of node <node> changed in the last 7 days; check
that the change was yours`).

### Rotating a node key

On the node, as the user the agent runs as:

```sh
sheerglass-agent rotate-key
```

This stages a new key (`node.key.next`). The running agent notices it at its
next poll, proves it holds the old key by opening a challenge the control
plane sealed to it, and sends the new public key. The control plane re-seals
the node's secrets to the new key; the agent switches when it has applied that
assignment, keeps the old key (`node.key.prev`) until then and removes it
afterwards. Check with `sheerglass status` (the key-changed warning names the
node, as expected) and the agent's journal. A node's key changes, its
generation raises, its self-upgrades and its events (`node.*`) are audited in
the platform log (`sheerglass platform audit`), not in an organisation's: a
node is the box's, and its events name containers of every organisation it
serves. If the agent is stopped when you
run `rotate-key`, it does the same on its next start. `rotate-key` refuses
while a previous rotation is still finishing.

### Recovering a lost node key

A node that lost `node.key` cannot open its sealed assignment. It leaves its
containers running, applies nothing new, and logs that the key is gone.
Nothing can replace a key without proof of the old one, so the recovery is to
register the node again with a token that is allowed to replace it:

```sh
sudo -u sheerglass sheerglassd join-token --replace <node-name>     # on the box
sheerglass-agent join --token <join-token>                          # on the node
```

(`sheerglass join-token --replace <node-name>` from your laptop does the
same.) The node keeps its id, gets a new key, and receives its assignment
sealed to it once every other organisation granted the node has approved the
key (see "7. Join the agent"). Its previous node token stops working. This
also covers a wiped state directory.

### TLS on the private listener

The private listener (the Tailscale address and port in `listen`) answers TLS
and plain HTTP on the same port. The certificate (ECDSA P-256, valid ten
years) and key are made on first start under `<state_dir>/tls`. Clients do not
trust a certificate authority; they pin the certificate's **public key**,
written `sha256:<64 hex>`. Nothing about that costs a domain or a public
certificate.

```sh
sudo -u sheerglass sheerglassd tls fingerprint      # prints the pin
```

New join tokens look like `sgj1.<pin>.<secret>` and carry the pin, so a node
that joins with one learns the pin by itself: it joins over `https://` on the
same host and port (even if you gave it an `http://` URL), saves the pin in
`<state_dir>/server-pin`, and from then on talks only to a server with that
key. A token from before this release has no pin and still joins over plain
HTTP. Join tokens minted from the CLI, the API or the UI carry the pin too.

Turning TLS-only on is safe in this order. Nothing is cut off until the last
step, and each step can be undone.

1. **Upgrade every node** so each has a key (see above). This is not needed
   for TLS itself, but a fully keyed installation is the one you want to
   finish with.
2. **Get the pin.** `sudo -u sheerglass sheerglassd tls fingerprint`. (Or
   mint a join token and read the part between the first two dots.)
3. **Pin every node.** A node that joined with a new token has its pin
   already: `sheerglass-agent pins list` shows it. For an older node, set
   the https address and the pin in `/etc/sheerglass/agent.yaml` and restart
   the agent:

   ```yaml
   server: https://100.64.0.1:7700
   server_pins:
     - sha256:0123abcd...
   ```

   Alternatively run `sheerglass-agent pins add sha256:...` and set only
   `server`. An agent configured with `https://` and no pin at all refuses to
   start; an agent that knows a pin never talks plain HTTP.
4. **Pin every CLI.** On each laptop:

   ```sh
   sheerglass login --server https://100.64.0.1:7700 --pin sha256:0123abcd...
   ```

   The pin is saved in `cli.yaml` (`server_pins`) once the server answered
   under it. A CLI with a pin trusts only that key, never the system
   certificate roots, and never falls back to plain HTTP. (Without `--pin`, an
   `https://` server is checked against the system roots, which is what a
   server on a public name wants.) Since v0.20.0 the CLI speaks plain
   `http://` only to this machine (`localhost`, `127.0.0.1`, `[::1]`): to
   another address it refuses, `login` included, unless the command is given
   `--insecure-http`, and then it warns on every command that the password,
   codes and tokens cross the network in the clear. A host name over
   `http://` is refused whatever the flag. See "Open the UI" for the browser:
   it must be told to trust the certificate.
5. **Check that everything arrived over TLS.** Restart each agent and see it
   report: `sheerglass status` shows each node's LAST SEEN moving, and
   `journalctl -u sheerglass-agent -n 20` on a node shows no connection
   errors. Run `sheerglass status` from every laptop with the https address.
   A node that still polls over plain HTTP from another machine is marked
   since v0.20.0: `sheerglass status` warns `node-plain-http` with the fix,
   the Platform page has an item for it, and the operators get
   `node.insecure` once. A node that joined with a token from before the pin
   has none: re-join it with a new token (`sheerglass join-token --replace
   <node>`, then `sheerglass-agent join --token <token>` on the node), or give
   it the pin and the https address as above.
6. **Turn plain HTTP off.**

   ```sh
   sheerglass settings set listen.plain_http=false
   ```

   It takes effect at once. A plain connection is now answered with
   `HTTP/1.1 426` and closed. The upgrade health checks, the web UI and
   `sheerglass upgrade` work over TLS, so run one afterwards to confirm
   (`sheerglass upgrade` with nothing newer says so, and a health check that
   cannot reach the box over TLS fails and rolls the upgrade back). **To roll
   back**, run `sheerglass settings set listen.plain_http=true` from a CLI
   that is pinned. Do step 6 from a laptop you have just checked in step 4,
   and keep that laptop to hand: once plain is off, only a pinned client can
   turn it back on.

If the certificate or key breaks while plain HTTP is off, the private
listener refuses connections rather than quietly reopening plain HTTP. Repair
it over SSH: `sudo -u sheerglass sheerglassd tls rotate`, then give clients
the new pin.

### Rotating the certificate

`sheerglassd tls rotate` replaces the certificate and key at once, and every
client pinned to the old key is refused until it has the new pin. To rotate
without cutting anyone off, stage it:

1. `sudo -u sheerglass sheerglassd tls rotate --stage` makes the new pair and
   prints its pin; the server keeps serving the old one. (It refuses while a
   pair is already staged; `--force` replaces it and voids the pin you gave
   out.)
2. Add the new pin next to the old one: on each node,
   `sheerglass-agent pins add <new pin>` (or add it to `server_pins` in
   `agent.yaml`) and restart the agent; on each CLI,
   `sheerglass login --pin <new pin>`, which adds it to `server_pins`. A join
   token minted while a pair is staged carries only the old pin; that node
   needs `pins add <new pin>` before step 3.
3. `sudo -u sheerglass sheerglassd tls rotate --activate`. The server serves
   the new certificate from the next connection.
4. Once every node and CLI works, retire the old pin so a leaked old key is
   worthless: on a node `sheerglass-agent pins remove <old pin>` (it refuses
   to remove the last pin), edit `server_pins` in `agent.yaml` by hand if it
   lists the old one, and restart the agent; on a CLI, remove it from
   `server_pins` in `cli.yaml`.

The self-backup does not include `tls/server.key`. A box rebuilt from backup
makes a new key and so a new pin, and every client needs the new pin. Keep the
pin written down with your recovery key.

## Removing SheerGlass from a box

Nothing here happens by itself, and no program does it for you: you stop, then
remove, then delete, and can end after any step. Run the commands as root on the
box. Until step 5 no volume, database or backup is deleted. Step 3 already
deletes what an app wrote outside its volumes, and its Docker logs. The paths are
the defaults; if `state_dir`, `data_root` or `token_file` in
`/etc/sheerglass/*.yaml` name others, use those.

| Step | What ends | What is still there |
|---|---|---|
| 1. Save | nothing | everything |
| 2. Stop SheerGlass | deploys, the UI, backups, alerts, upgrades | the apps go on running |
| 3. Stop and remove the apps | the apps are down; files outside volumes and Docker's logs are gone | volumes, databases, backups, and the way back |
| 4. Remove the programs | the way back without a new install | all data, backups, configs and keys |
| 5. Delete the data | **for good, each part by its own command** | what you leave out, and everything off the box |

**1. Save what you need.** Do this while SheerGlass still runs: later its
passwords are harder to get, and the on-box backups need them.

- **The recovery key.** Check that you have it, off the box. Without it and
  without `/var/lib/sheerglassd`, the control plane's own backup can't be used,
  and the passwords of the apps' backups are in there.
- **A last backup off the box**, of every resource, and a look at the result.
  You can open it later only with the password of the target, which SheerGlass
  never shows again. So before you go on, have one of these, or make plain
  copies (next point):
  - that password, in a password manager;
  - the recovery key, and a backup of the control plane off the box that is
    newer than the last change of that password. `sheerglass status` shows when
    the last one ran, or `not backed up off-box`. It needs the setting
    `backup.self_target` and runs at `backup.schedule`.

  The repository on the box (`/srv/sheerglass/backups`) is no substitute: its
  password is only in the control plane's vault, and SheerGlass never shows it.

  ```sh
  sheerglass backup run <app>/<resource>
  sheerglass backup list               # each one's last good backup, and where
  ```

- **Or plain copies**, which need no SheerGlass to read. Copy them off the box,
  and open one to see that it is whole. `sheerglass ps` names the containers.

  ```sh
  umask 077
  docker exec <db container> sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > /root/<app>-<resource>.dump
  ls /srv/sheerglass/volumes/*/*       # <organisation id>/<app>/<resource>; a database's ends in -pgdata
  tar -C /srv/sheerglass/volumes/<organisation id>/<app>/<resource> -czf /root/<app>-<resource>.tgz .
  ```

  Save a database with `pg_dump`, never by copying its folder while it runs.
  An app that writes meanwhile can leave such a volume copy half old, half new.
  If that matters, make it after the app has stopped (step 3).
- **Secrets and settings** that exist nowhere else: `sheerglass env <app>`,
  `sheerglass secret export <app> > <app>.env` (every value, as a `.env` file;
  keep it as you would the vault), or one at a time with
  `sheerglass secret reveal <app> <NAME>`.
- **What to clean up elsewhere**: with Cloudflare on, the output of
  `sheerglass dns list`. And the list of images, for step 5:

  ```sh
  docker ps -a --filter label=sheerglass.managed=true --format '{{.Image}}' | sort -u > /root/sheerglass-images.txt
  ```

**2. Stop SheerGlass itself.** No upgrade may be running: `systemctl is-active
sheerglass-update.service` says `inactive`. The first line is only for a box
with `public_listen` set; elsewhere it fails and does no harm.

```sh
systemctl disable --now sheerglassd-public.socket
systemctl disable --now sheerglass-update.path sheerglass-update-check.timer sheerglass-update-check.path
systemctl disable --now sheerglassd.socket sheerglassd.service
systemctl disable --now sheerglass-agent.service
```

systemd may warn that `sheerglassd.socket` is still active; it stops in the same
command. The apps go on, also after a reboot: Docker starts them. Nobody backs them up,
deploys them or sends an alert any more. They still need `/srv/sheerglass`. To
go back, run the lines again with `enable` in place of `disable`.

**3. Stop and remove the apps.** This takes them down. If their addresses move
to another server, change the DNS records first. Look at the list: it must hold
nothing you want to keep running. SheerGlass labels every container and network
it makes, so nothing else is in it.

```sh
docker ps -a --filter label=sheerglass.managed=true
docker ps -q --filter label=sheerglass.managed=true | xargs -r docker stop -t 600
```

This gives each container up to 10 minutes to finish, the longest `stop_grace` a
spec may ask for; most take seconds. If no spec asks for more than the usual 30
seconds, `-t 30` is enough. It also ends runs that are under way.

Stopped, they can still be started again (`docker start`). Removing them deletes
what an app wrote outside its volumes and its Docker logs, and leaves the volumes'
directories alone:

```sh
docker ps -aq --filter label=sheerglass.managed=true | xargs -r docker rm
docker network ls -q --filter label=sheerglass.managed=true | xargs -r docker network rm
```

Docker keeps a network that a container of yours is still connected to, and says
so. Some images ask for a volume of their own that the app's spec doesn't name.
Docker then made one without a name or a label, and keeps it when the container
is removed here (a node removes it with the container since v0.20.0): `docker
volume ls --filter dangling=true` lists those that no container uses, yours included.
`docker volume inspect` shows where its files are. Look before you remove one by
its name ("Volumes without a name").

With Cloudflare on, remove in its dashboard, by hand: the DNS records with the
comment `managed-by: sheerglass`, the tunnel `sheerglass-<node name>`, and the
API tokens you made for SheerGlass.

With a route on the tailnet, the ingress node ran the tailnet pair,
`sg-tailnet` and `sg-caddytailnet`: the commands above stopped and removed them
with the others. Its device (`tailnet.hostname`, by default
`sheerglass-<node name>`) stays in your tailnet: delete it in your tailnet's
admin (Tailscale's or Headscale's), and the auth key you made for it if it can
still be used.

**4. Remove the programs.** The data, the configuration and the keys stay.

```sh
cd /etc/systemd/system
rm -f sheerglassd.service sheerglassd.socket sheerglassd-public.socket sheerglass-agent.service
rm -f sheerglass-update.service sheerglass-update.path
rm -f sheerglass-update-check.service sheerglass-update-check.timer sheerglass-update-check.path
cd /
systemctl daemon-reload
systemctl reset-failed 'sheerglass*'                              # forgets a failed check or upgrade
rm -f /usr/local/bin/sheerglassd /usr/local/bin/sheerglass-agent
rm -rf /usr/local/lib/sheerglass                                  # the installed releases
rm -rf /var/lib/sheerglass-update                                 # what the release checks found
rm -rf /var/cache/sheerglassd /var/cache/sheerglass-agent         # restic's cache
```

If you changed a unit with `systemctl edit`, its folder (`<unit>.d`) is in
`/etc/systemd/system` too. Take back the firewall rule of "Host firewall" if you
added it. Docker, restic, rsync and Tailscale stay: SheerGlass never installed
them.

To use SheerGlass again with this data, install the same version or a newer one:
step 4 of installing, then start the units as in its steps 7 and 8, without
`init` and `join`. The agent makes the apps' containers anew on their old data.

**5. Delete the data.** Nothing brings it back but a copy off the box. Each
block stands alone; leave out what you want to keep.

*The control plane:* accounts, settings, the audit log, and the vault with every
secret and backup password. **After this the backups in
`/srv/sheerglass/backups` can't be opened, and those off the box only with the
password you kept in step 1**, or after restoring the control plane from its own
off-box backup with the recovery key ("Recovering a lost box"). **With neither,
all of them are lost.** `/root/sheerglass-backups` holds copies of the same
database, made by upgrades, which nothing opens without the key.

```sh
rm -rf /var/lib/sheerglassd /root/sheerglass-backups
rm -rf /var/lib/sheerglass                                        # the agent's state
rm -rf /etc/sheerglass                                            # configs, tokens
userdel sheerglass
```

*The apps' volumes and databases:*

```sh
ls /srv/sheerglass/volumes/*/                                     # what goes
rm -rf /srv/sheerglass/volumes
```

This also deletes the tailnet pair's volumes, under
`/srv/sheerglass/volumes/<organisation id>/_platform/`: `sg-tailnetstate-<hash>`
(`tailnetstate-<hash>`, the device's identity in the tailnet of one control
server, named for its URL: one for each server the box used until it joined
another), `sg-tailnetrun`
(`tailnetrun`) and `sg-tailnetcerts` (`tailnetcerts`, the tailnet edge's
certificates).

*The backups on the box:*

```sh
rm -rf /srv/sheerglass/backups
```

*The rest of the data root.* If it is a volume of its own (step 1 of
installing), delete that volume. This also deletes whatever else somebody put
there, so look first. The names are those you gave `host-setup-plan.sh`:

```sh
ls -A /srv/sheerglass
umount /srv/sheerglass
lvremove <vg>/sheerglass                                          # asks; names the volume
$EDITOR /etc/fstab                                                # remove the line of /srv/sheerglass
rmdir /srv/sheerglass
```

Without a volume of its own: `rm -rf /srv/sheerglass/platform`, then `rmdir
/srv/sheerglass`, which refuses if anything is left.

*Images.* Docker keeps them, and other programs may use them too. Remove those of
`/root/sheerglass-images.txt` that you don't need, one at a time: `docker image
rm <image>`. It refuses one that a container still uses.

*The registry login* in `/root/.docker/config.json`, if nothing else uses it:
`docker logout ghcr.io`.

**What stays elsewhere.** The backups off the box, until you delete them there
(keep the recovery key as long as you keep them, and check that no other server
uses the same repository); a personal copy of a dump or secret from step 1; and
the `sheerglass` program on your computers: see "Removing the CLI" under
"Updating the CLI on your computer".

**A node without the server.** Move its apps to another node first, or save their
data as in step 1. Then do steps 2 to 5 on that machine; it has only the agent's
unit (`sheerglass-agent.service`), `/var/lib/sheerglass`,
`/etc/sheerglass` and `/srv/sheerglass`, and perhaps the folders of step 4. Its
on-box backups can't be opened by hand either.
The server can't forget a node yet: it stays in the list as not seen, and
`node.down` is raised once.

## Settings reference

Generated from the settings registry; `go test ./internal/settings/ -run
TestInstallDoc -update` rewrites it. Defaults are JSON.

<!-- settings:begin -->

### General

#### `domain`

Domain. Type: string. Default: required. Scope: org. Applies: live.

The default zone: the one preselected for new domains; must be one of cloudflare.zones when Cloudflare is on.

Example: `example.com`

#### `registry`

Image registry. Type: string. Default: required. Scope: org. Applies: live.

Where `sheerglass deploy` pushes the images it builds, as host/namespace; each service's image is <registry>/<app>-<service>. Deploys are refused until it is set, also those of an app whose every service names an `image:` and builds nothing: set it to where you would push.

Example: `ghcr.io/example`

#### `registry.username`

Registry user. Type: string. Default: `""`. Scope: org. Applies: live.

The user nodes log in to the registry as to pull your images, with the pull token below. Empty works on ghcr.io only (which takes any user with a token); other registries need it. Changing it, or the registry's host, needs the pull token again in the same save.

Example: `octocat`

#### `registry.pull_token`

Registry pull token. Type: secret. Default: secret, set-only. Scope: org. Applies: live.

A token that may read your images (for ghcr.io, a GitHub token with read:packages). Nodes fetch it from the control plane at each pull, so a new token is used at once; a node's own docker login is still tried when this one fails. It stays with the registry host and user it was given for: changing either needs it again in the same save. It is kept in the vault and can be replaced but never shown.

#### `ui.checklist.dismissed`

Dismissed checklist items. Type: list. Default: `[]`. Scope: org. Applies: live.

First-run checklist items you chose to skip, so the Overview stops listing them. Related status warnings still show; the domain and registry item cannot be dismissed.

Example: `["telemetry"]`

#### `agents.max_grant_days`

Longest agent access. Type: int. Default: `30`. Scope: org. Applies: live.

The longest a person may let an AI agent act for them in this organisation, in days (1 to 365). The consent page offers 8 hours, 24 hours, 7 days and this maximum, never more. Lowering it does not shorten access already given.

Example: `7`

#### `agents.extra_risky`

More actions held for approval. Type: list. Default: `[]`. Scope: org. Applies: live.

Actions an AI agent may only do after the person approves them, on top of the built-in ones (revealing a secret, deleting, changing domains and members, and so on). Each is the name of an API action, such as RunJob; an unknown name is refused. The built-in ones cannot be removed.

Example: `["Deploy", "RunJob"]`

#### `updates.auto_patch`

Automatic patch updates. Type: bool. Default: `false`. Scope: server. Applies: live.

Install newer patch releases of the running minor version automatically, also once a newer minor is out. A patch only fixes things; a new minor version is never installed this way. A server set up with v0.19.0 or later starts with this on. An upgrade or a restored backup never turns it on.

System setting: an operator saves it.

Example: `true`

#### `listen.plain_http`

Plain HTTP on the private listener. Type: bool. Default: `true`. Scope: server. Applies: live.

Let clients that do not use TLS connect to the private listener. The listener always also answers TLS, with a certificate SheerGlass keeps; clients pin its key. Turn this off once every node and CLI has the pin: plain connections are then answered with HTTP 426 and closed. It takes effect at once, without a restart.

System setting: an operator saves it.

Example: `false`

### Cloudflare

#### `cloudflare.enabled`

Use Cloudflare. Type: bool. Default: `false`. Scope: org. Applies: reconnect.

Turns on Cloudflare: deploys then create tunnel routes and DNS records for exposed domains. When it is off, exposed domains still deploy, with a warning that routes and DNS were not set. Only the default organisation turns it on, until organisations have tunnels of their own: another organisation is served hostnames an operator assigns it in the box's zones.

System setting in the default organisation: an operator saves it there.

Example: `true`

#### `cloudflare.account_id`

Account ID. Type: string. Default: `""`. Scope: org. Applies: reconnect.

The Cloudflare account that owns the tunnel. It is shown on the account's overview page in the Cloudflare dashboard.

System setting in the default organisation: an operator saves it there.

Example: `0123456789abcdef0123456789abcdef`

#### `cloudflare.zones`

Managed zones. Type: list. Default: `[]`. Scope: org. Applies: reconnect.

The Cloudflare zones (your domains) SheerGlass may write DNS records in, each as its id and name. Zones are opt-in: a zone the token can see is left alone until it is listed here. Cloudflare needs at least one to be on.

System setting in the default organisation: an operator saves it there.

Example: `[{"id": "0123456789abcdef0123456789abcdef", "name": "example.com"}]`

#### `cloudflare.api_token`

API token. Type: secret. Default: secret, set-only. Scope: org. Applies: reconnect.

A Cloudflare API token allowed to read the account's zones (Zone:Read), edit DNS in the managed zones (DNS:Edit) and edit the account's Cloudflare Tunnel. It is kept in the vault and can be replaced but never shown or cleared; turn Cloudflare off instead.

System setting in the default organisation: an operator saves it there.

### Ingress

#### `ingress.node`

Ingress node. Type: string. Default: `""`. Scope: server. Applies: recompose.

The node that runs public ingress (Caddy and cloudflared). Empty means no ingress, and deploying an app that exposes a domain fails.

System setting: an operator saves it.

Example: `box`

#### `ingress.edge_subnet`

Edge subnet. Type: string. Default: `"10.254.254.0/24"`. Scope: server. Applies: recompose.

The private IPv4 subnet of the Docker network between cloudflared, Caddy and your apps; /29 or larger. It must not overlap any other Docker network on the ingress node.

System setting: an operator saves it.

Example: `10.254.254.0/24`

#### `ingress.local_port`

Local port. Type: int. Default: `18080`. Scope: server. Applies: recompose.

The port Caddy listens on at 127.0.0.1 on the ingress node, for checking routes from the box itself. It is never reachable from outside.

System setting: an operator saves it.

Example: `18080`

#### `ingress.verify_port`

Verifier port. Type: int. Default: `702`. Scope: server. Applies: recompose.

The port the ingress node's agent checks gate tokens on (an expose.allow entry with a token), at sg-edge's gateway. It is below 1024, so that only root can open it, and is never 80, 443 or a port of SheerGlass's own listeners. Caddy alone asks it; see "Host firewall" in docs/install.md.

System setting: an operator saves it.

Example: `702`

#### `ingress.caddy_image`

Caddy image. Type: string. Default: `"caddy:2"`. Scope: server. Applies: recompose.

The container image for Caddy, the web server that routes each domain to its app.

System setting: an operator saves it.

Example: `caddy:2`

#### `ingress.cloudflared_image`

cloudflared image. Type: string. Default: `"cloudflare/cloudflared:latest"`. Scope: server. Applies: recompose.

The container image for cloudflared, which connects the ingress node to Cloudflare's tunnel.

System setting: an operator saves it.

Example: `cloudflare/cloudflared:latest`

### Public entry

#### `public.mode`

Public entry mode. Type: string. Default: `"off"`. Scope: server. Applies: recompose.

Whether the sign-in page, invites and the tenant UI and API are reachable from the internet, and how: off (only the private listener), tunnel (a route for public.hostname through your Cloudflare tunnel) or direct (the box answers on its own ports 80 and 443 with its own certificate). It needs public.hostname and the ingress node, which must be the box sheerglassd runs on, and `public_listen` set in sheerglassd.yaml. Turning it on is refused until every owner, admin and operator account has confirmed two-factor sign-in. Platform, server settings, upgrades and node registration stay on the private listener; an organisation's own settings are on both.

System setting: an operator saves it.

Example: `tunnel`

#### `public.hostname`

Public hostname. Type: string. Default: `""`. Scope: server. Applies: recompose.

The host name people use to reach SheerGlass from the internet. In tunnel mode it must be in one of cloudflare.zones (SheerGlass adds its tunnel route and a DNS record it tags, and never changes a record it does not manage); it must not be a domain an app exposes.

System setting: an operator saves it.

Example: `sheerglass.example.net`

#### `public.nodes`

Node routes on the public entry. Type: bool. Default: `false`. Scope: server. Applies: recompose.

Whether nodes may reach the control plane through the public hostname. Off, node routes exist only on the private listener (a node over Tailscale or a LAN). Registering a node stays private-only. Turning this on is refused for now: it waits for bring-your-own-node.

System setting: an operator saves it.

Example: `true`

#### `public.dns01`

Certificates by DNS challenge. Type: bool. Default: `false`. Scope: server. Applies: recompose.

Direct mode only. Off (the default), the box's Caddy gets its certificate with the HTTP challenge, which needs port 80 reachable from the internet. On, it proves the host name through your Cloudflare zone instead, so the certificate does not depend on port 80. It needs Cloudflare on, public.hostname in cloudflare.zones, public.dns01_token, and an ingress.caddy_image that includes the Cloudflare DNS module (the stock caddy image does not). Note that ingress.caddy_image runs both Caddy containers.

System setting: an operator saves it.

Example: `true`

#### `public.dns01_token`

DNS challenge token. Type: secret. Default: secret, set-only. Scope: server. Applies: recompose.

A Cloudflare API token for the certificate's DNS challenge (public.dns01), with one permission only: Zone > DNS > Edit, on the zone that holds public.hostname alone. It is the only secret given to the internet-facing Caddy container (its environment, never its config file); SheerGlass never uses cloudflare.api_token for this. It is kept in the vault and can be replaced but never shown or cleared; saving it recreates that container.

System setting: an operator saves it.

### Tailnet

#### `tailnet.auth_key`

Tailnet auth key. Type: secret. Default: secret, set-only. Scope: server. Applies: recompose.

The key the box's tailnet node joins your tailnet with, once: a tagged, pre-approved, single-use auth key made in the tailnet's admin (or `headscale preauthkeys create --tags tag:<name>`), whose tag the tailnet's policy lets your people reach on port 443 alone. It is given only to the tailnet node's container, and sent only to tailnet.control_url's server: changing that server needs a new key in the same save. It is in that container's config (and Docker's files on the node) only until the device first joins, when the container is made again without it: one stop of the tailnet's routes. A key saved while the device is joined is not sent; one saved after the device says it needs a login (tailnet-needs-login) is. It is kept in the vault and can be replaced but never shown.

System setting: an operator saves it.

#### `tailnet.control_url`

Tailnet control server. Type: string. Default: `""`. Scope: server. Applies: recompose.

The tailnet's control server, as an https:// URL with no user, query or fragment: a Headscale server's. Empty is Tailscale's own (controlplane.tailscale.com). The auth key was made for one server: changing this needs tailnet.auth_key again in the same save. A change resets the box's tailnet device: it starts on an empty state of the new server's, the tailnet's routes answer 403 until it has joined there, and the old server's state is removed then. Only operators see its value.

System setting: an operator saves it.

Example: `https://headscale.example.net`

#### `tailnet.image`

Tailnet image. Type: string. Default: `"tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4"`. Scope: server. Applies: recompose.

The container image of the box's tailnet node (Tailscale's official image), pinned by its digest. Changing it restarts that node: a short stop for the tailnet's routes only, during which they refuse (403); SheerGlass's public routes and apps aren't affected.

System setting: an operator saves it.

Example: `tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4`

#### `tailnet.hostname`

Tailnet host name. Type: string. Default: `""`. Scope: server. Applies: recompose.

The name the box's tailnet node takes in the tailnet, a lowercase DNS label. Empty is `sheerglass-<ingress node>`, the ingress node's name after sheerglass-. Only operators see its value.

System setting: an operator saves it.

Example: `sheerglass-box`

### Backups

#### `backup.schedule`

Control plane backup schedule. Type: string. Default: `"0 3 * * *"`. Scope: org. Applies: reschedule.

When the control plane backs up its own state, as a cron schedule in the box's local time. It schedules only that backup: apps' volumes and databases follow the schedule in each app's spec.

System setting in the default organisation: an operator saves it there.

Example: `30 2 * * *`

#### `backup.targets`

Backup targets. Type: list. Default: `[]`. Scope: org. Applies: reschedule.

Restic repositories backups can go to, besides each node's own "local" target. Each names the _platform secret holding its password (at most 4 KiB; not a secret a setting keeps); mark the ones off the box with offbox. A repo is at most 1024 bytes. A password in a repo URL (rest:https://user:password@host/) is kept in the vault, not in the setting, and shown masked. The other credentials a repo can carry are shown masked too, in the settings, the audit log and an approval: a URL's query and fragment, a password before an sftp host, and the options of an rclone connection string but host, user, port, provider, region, endpoint and type. Adding a target or changing its repo needs an operator, in every organisation: the nodes' backup agent runs against it. An s3:, b2:, azure:, gs: or swift: repository also needs its access keys in the environment of the server and the agents (see "Keys for a cloud repository" in docs/install.md).

Example: `[{"name": "offsite", "repo": "sftp:backup@example.com:/srv/restic", "password_secret": "RESTIC_OFFSITE_PASSWORD", "offbox": true}]`

#### `backup.self_target`

Control plane backup target. Type: string. Default: `""`. Scope: org. Applies: reschedule.

The backup target the control plane's own state goes to; it must be one of the targets above. While it is empty, the status warns that the state is not backed up off the box. A target whose repo is a local folder (a mounted disk) needs a drop-in that lets the server write it: its unit may write only its state folder.

System setting in the default organisation: an operator saves it there.

Example: `offsite`

#### `backup.offbox_default`

Off-box copy of app backups. Type: string. Default: `""`. Scope: org. Applies: reschedule.

The off-box target that every app's volumes and databases are also backed up to when the app's spec names no backup.offbox of its own. It must be one of the targets above, marked offbox, with its password secret set. While it is empty, a resource whose spec names no backup.offbox is backed up on its node only.

Example: `offsite`

#### `backup.recovery_key_confirmed`

Recovery key stored. Type: bool. Default: `false`. Scope: org. Applies: live.

Whether you confirmed that the recovery key is stored somewhere off the box. Set it with `sheerglass recovery-key confirm` or the confirm button on the Overview checklist.

### Notifications

#### `smtp.host`

Mail server. Type: string. Default: `""`. Scope: org. Applies: live.

The SMTP server notification mail is sent through, as a host name or address (no scheme or port). The default organisation's mail server is the box's: every organisation's mail goes through it, unless an organisation sets a mail server of its own, which then carries that organisation's mail. A server that is or resolves to a private address is refused, at save and at each connection, unless an operator lists it in notify.allowed_private_hosts. Empty, the organisation uses the box's.

System setting in the default organisation: an operator saves it there.

Example: `smtp.example.net`

#### `smtp.port`

Mail server port. Type: int. Default: `587`. Scope: org. Applies: live.

The mail server's port: usually 587 with starttls, 465 with tls.

System setting in the default organisation: an operator saves it there.

Example: `465`

#### `smtp.username`

Mail server user. Type: string. Default: `""`. Scope: org. Applies: live.

The user SheerGlass signs in to the mail server as, with smtp.password. Empty sends without signing in. It never signs in over a connection without TLS (smtp.tls none).

System setting in the default organisation: an operator saves it there.

Example: `notifications@example.net`

#### `smtp.password`

Mail server password. Type: secret. Default: secret, set-only. Scope: org. Applies: live.

The password of smtp.username on the mail server. It is kept in the vault and can be replaced but never shown. Changing smtp.host, smtp.port, smtp.username or smtp.tls needs it again in the same save.

System setting in the default organisation: an operator saves it there.

#### `smtp.from`

Sender address. Type: string. Default: `""`. Scope: org. Applies: live.

The address notification mail comes from, alone or with a name. It is needed with a mail server.

System setting in the default organisation: an operator saves it there.

Example: `SheerGlass <notifications@example.net>`

#### `smtp.tls`

Mail server TLS. Type: string. Default: `"starttls"`. Scope: org. Applies: live.

How the connection to the mail server is encrypted: starttls (the server upgrades a plain connection, usually on port 587; a server that does not offer it is refused), tls (TLS from the start, usually on port 465) or none (no encryption, and no sign-in: only for a relay on a trusted network, which must also be allowed in notify.allowed_private_hosts if it is private).

System setting in the default organisation: an operator saves it there.

Example: `tls`

#### `notify.allowed_private_hosts`

Private hosts notifications may reach. Type: list. Default: `[]`. Scope: server. Applies: live.

Host names (or addresses) that notifications may reach though they are or resolve to a private address. Every other notification connection (a chat channel, a webhook, a mail server) is refused when its host is loopback, private, link-local, CGNAT (Tailscale included), multicast, a cloud metadata or other special-purpose address, or one of the box's own addresses (its public ones too), checked when it is saved and again at each connection. The list is the box's: every organisation's channels and mail servers may then reach a listed host, so list a host here only if any organisation on the box may use it. Only operators see the list; others see whether it is set.

System setting: an operator saves it.

Example: `["ntfy.lan.example.net", "10.0.0.25"]`

### Cleanup

#### `cleanup.time`

Daily cleanup check. Type: string. Default: `"04:00"`. Scope: server. Applies: live.

When each node checks, once a day, whether to remove the images SheerGlass left behind, as HH:MM in the node's own time. It removes them only while the node's Docker disk is fuller than the cleanup threshold, and then checks again at most hourly while it stays so. Clean up now (on the Cleanup page, or sheerglass platform cleanup run) runs at once whatever the disk.

System setting: an operator saves it.

Example: `03:30`

#### `cleanup.threshold`

Cleanup threshold. Type: int. Default: `80`. Scope: server. Applies: live.

How full a node's Docker disk must be, in percent (50 to 99), before the daily check removes old images.

System setting: an operator saves it.

Example: `85`

#### `cleanup.keep`

Deployments kept. Type: int. Default: `3`. Scope: server. Applies: live.

How many of each service's latest deployments keep their images on a node (1 to 20), so a rollback needs no pull. A cleanup also keeps every image a container uses, running or stopped, and every image used in the last 7 days.

System setting: an operator saves it.

Example: `5`

### Telemetry

#### `telemetry.enabled`

Collect telemetry. Type: bool. Default: `false`. Scope: server. Applies: recompose.

Turns on logs and metrics: a collector and two stores run on the telemetry node. It needs all three images pinned below.

System setting: an operator saves it.

Example: `true`

#### `telemetry.node`

Telemetry node. Type: string. Default: `""`. Scope: server. Applies: recompose.

The node that runs the telemetry containers. Empty means the ingress node. It must be the node sheerglassd runs on, which reads the stores on 127.0.0.1.

System setting: an operator saves it.

Example: `box`

#### `telemetry.images`

Telemetry images. Type: map. Default: `{}`. Scope: server. Applies: recompose.

The pinned container images for otel, victoriametrics and victorialogs. SheerGlass never picks versions for you, so all three are needed to turn telemetry on.

System setting: an operator saves it.

Example: `{"otel": "otel/opentelemetry-collector-contrib:<version>", "victoriametrics": "victoriametrics/victoria-metrics:<version>", "victorialogs": "victoriametrics/victoria-logs:<version>"}`

#### `telemetry.metrics_retention`

Metrics retention. Type: string. Default: `"30d"`. Scope: server. Applies: recompose.

How long metrics are kept, as a number and a unit: h, d, w or y (30d is thirty days).

System setting: an operator saves it.

Example: `90d`

#### `telemetry.logs_retention`

Logs retention. Type: string. Default: `"14d"`. Scope: server. Applies: recompose.

How long logs are kept, as a number and a unit: h, d, w or y (14d is two weeks).

System setting: an operator saves it.

Example: `4w`

#### `telemetry.vm_port`

Metrics store port. Type: int. Default: `18428`. Scope: server. Applies: recompose.

The port VictoriaMetrics, the metrics store, listens on at 127.0.0.1 on the telemetry node. Change it only if another program already uses it.

System setting: an operator saves it.

Example: `18428`

#### `telemetry.collector_docker_socket`

Collector reads Docker. Type: bool. Default: `false`. Scope: server. Applies: recompose.

Off: from v0.20.0 the agent measures the containers on the telemetry node and sends the figures to the metrics store, and sg-otel has no Docker socket, which would let it read every container's environment. On: sg-otel keeps the Docker socket and measures them itself, as before v0.20.0. Changing it recreates sg-otel. From v0.20.2 the telemetry node's agent binds the socket only into an image its own agent.yaml names under docker_socket_images: name sg-otel's image there first, or the node refuses its assignment.

System setting: an operator saves it.

Example: `true`

#### `telemetry.vl_port`

Logs store port. Type: int. Default: `19428`. Scope: server. Applies: recompose.

The port VictoriaLogs, the logs store, listens on at 127.0.0.1 on the telemetry node. It must differ from the metrics store port.

System setting: an operator saves it.

Example: `19428`

### Sizes

#### `sizes`

Service sizes. Type: map. Default: `{"large":{"cpus":2,"memory_mb":4096},"medium":{"cpus":1,"memory_mb":1024},"small":{"cpus":0.5,"memory_mb":512}}`. Scope: org. Applies: next-deploy.

The CPU and memory limits each `size:` in an app spec stands for. Saving replaces the whole list, and it must keep small, which managed Postgres uses. Changes apply from each app's next deploy; if you remove a size an app uses, its next deploy will fail validation.

Example: `{"small": {"cpus": 0.5, "memory_mb": 512}, "medium": {"cpus": 1, "memory_mb": 1024}}`

<!-- settings:end -->

## Notes

**Core dumps.** `sheerglassd` and `sheerglass-agent` hold the master key,
repository passwords and app secrets in memory, so they never write a core
dump. Their units, and the update units, set `LimitCORE=0`. The programs also
do three things first thing:

- they mark themselves not dumpable (`PR_SET_DUMPABLE` 0). That is what works
  where the kernel pipes dumps to a program (Ubuntu's Apport,
  systemd-coredump), which ignores the core limit; it also makes their `/proc`
  files root's, so another process of the same user can't read their
  environment or memory;
- they set their core limit, soft and hard, to 0;
- they empty their `coredump_filter`.

A program they run, such as restic with a repository's password, is dumpable
again after its exec, as Linux does: it keeps only the core limit of 0 and the
empty filter. If it crashes, systemd-coredump stores nothing for a limit of 0;
Apport may still write a report to `/var/crash`, but the empty filter leaves
its memory out (no environment, stack or heap), so the report holds the
program's name and registers, not its secrets. `pg_dump` runs inside the
app's database container (`docker exec`), not under these units: none of this
applies to it. An agent that upgrades itself sets it all again after the
exec. If you must debug a crash on purpose, on a box that holds no real
secrets, allow dumps with a drop-in, for the unit you debug
(`systemctl edit sheerglassd`, `systemctl edit sheerglass-agent`, or
`systemctl edit sheerglass-update` for an upgrade):

```ini
[Service]
LimitCORE=infinity
Environment=SHEERGLASS_ALLOW_CORE_DUMPS=1
```

The program then logs a warning at every start. Remove the drop-in, and any
dump, when you are done: a dump holds the master key.

**App logs, with and without telemetry.** `sheerglass logs <app>
[service|resource] [--since D]` and the UI's Logs page work with telemetry
off. They read past logs from the nodes' own containers: `--since` defaults
to 1h and is at most 24h (a larger value is refused, not clamped), and one
read returns at most 10 MiB, split evenly across the nodes asked. At the cap
the newest lines win and a `# older lines were cut at the size limit` line
says so. The 24h limit on `--since` holds with telemetry on too: before this
release a store read could reach further back, and now `sheerglass logs`
never shows more than the last 24 hours. Lines are `<time> <service>
<message>`; a resource's container (such as an app's Postgres) shows its
container name in place of the service. Name a resource to read its lines
alone (`sheerglass logs galerie db`, or `db` on the Logs page); a service of
the same name wins. Lines starting with `# ` are notices (a node that did
not answer within 1m, a node's refusal, the store not answering or
stopping), and `grep -v '^#'` drops them. Telemetry adds search and, within
those 24 hours, lines the nodes no longer hold (of containers a deploy
removed, or rotated out of a node's log cap). With telemetry on, a past
read takes the telemetry node's containers from the logs store and reads
the other nodes directly, merged by time; if the store does not answer,
that node is read directly too, with a notice.

An app's logs and metrics are selected by what belongs to the app itself:
the names recorded for its containers, and its runs. They never go by the
app's name. Running containers keep the `sheerglass.org` and
`sheerglass.app` labels they were created with, so after a rename or a move
those labels still name the old organisation and name. Selecting by
container name means the renamed or moved app still shows its lines and
metrics from before and after, and a new app given the freed name shows
none of them. Lines an app sends itself over OTLP carry no container name,
so they are not shown.

Following (`-f`, and the live tail of the UI's log panels) works with or
without telemetry. The follow shows the past lines up to the moment it
opened, then follows every node holding the app, the telemetry node too
(the store is read for the past only). Every 10 seconds it checks the app's
nodes: a node the app moves to joins (`# node <name> joined`), a node that
no longer holds it leaves (`# node <name> left`), and a node whose follow
ended is asked again after the last line it showed (`# node <name>: its
follow ended`). A container that appears after the follow opened shows
`# following <container>` when its follow starts, and any container shows
`# <container> stopped` when its follow ends; one that is not running is
followed again once it runs. At most 16 log
streams are open per organisation (`too many log streams are open; close
one`) and a node follows at most 8, over every organisation using it
(`node <name> is already following 8 log
streams; close one`); close a tab or a `-f` to free one. A follow needs the
node's agent to be at this release: an older agent shows `# node <name>:
its agent cannot follow logs; upgrade it`, and its past lines are still
read; once its agent is upgraded the open follow asks it again. An agent
older than v0.9.0 ignores log reads, so its node shows `# node <name> did
not answer within 1m0s`; upgrade that node's agent. A node holding a
container of the app deployed before v0.6.0 and never redeployed (it has
no `sheerglass.org` label) refuses the app's past reads and follows,
naming the container: redeploy the app. A node reads only the containers
its current assignment gives the organisation's app (whatever the running
containers' own labels say), so a node shared by several organisations
never serves one the other's logs; a read that reaches a node before the
node has picked up the deploy that made a container is refused, naming
the container (`container <name> is not one of <app>'s`): try again once
the deploy is applied.

**Containers on a node.** `sheerglass ps [--app A] [--node N]` lists an
organisation's containers across its nodes, from what each node last
reported: app, service (or resource), container, node, state, how long it
has been up and how old the node's report is. It shows only the
organisation's own containers (an app-scoped member sees only their apps'),
never another organisation's on a shared node, and a container no
organisation records is shown to nobody. An operator adds `--all-orgs` to
list every organisation's containers with its slug (`ORG`); it is refused to
everyone else and recorded as `ps.all_orgs` in the platform log. On the box
itself, `docker ps` shows every container; the label columns tell them
apart:

```sh
docker ps --format 'table {{.Names}}\t{{.Label "sheerglass.org"}}\t{{.Label "sheerglass.app"}}\t{{.Status}}'
```

`sheerglass.org` is the organisation's id, not its slug (the default
organisation's is `default`). An operator maps an id to a slug by finding a
container of the organisation in `sheerglass ps --all-orgs` and reading its
`sheerglass.org` label with `docker inspect`.

**Node log cap.** App containers get Docker's `local` log driver with
`max-size=10m` and `max-file=5`, about 50 MB per container. It is applied
when the app is next deployed: redeploy an app to cap its logs. Upgrading
SheerGlass does not recreate apps. Run containers keep `json-file` with 2
files of 20 MB. The ingress containers (caddy, cloudflared) are not capped by
this. On the telemetry node app containers keep the fluentd driver to feed
the store; Docker's dual logging (Docker 20.10 and newer) keeps `docker logs`
working there.

**Minimum Docker version.** Use Docker 25 (API 1.44) or newer. The agent's
Docker client negotiates the API version with the daemon and refuses only one
below API 1.40 (Docker 19.03), but Docker before 25 cannot create a container
on more than one network. `sg-caddy` joins `sg-edge` and the network of every
app with a domain, so on an older Docker it is not created and the apps are
not served, although their deployments end as done: the apps' own containers
run. `sheerglass ps --all-orgs` then lists no running `sg-caddy`, and only
the agent's log (`journalctl -u sheerglass-agent`) says why: `Docker before 25
(API 1.44) cannot create a container on more than one network`. Upgrade
Docker on the node. Telemetry's container figures need API 1.44 too.

Reading the telemetry node through the node when the store does not answer
needs Docker 20.10 or newer there, for dual logging. On older Docker that
node's fluentd containers cannot be read, so the node refuses the whole
read and shows only `# node <name>: the node could not read the logs of
container <container>`.

**sg-otel and the Docker socket.** Before v0.20.0 the collector container
`sg-otel` had `/var/run/docker.sock` mounted read-only to read container
stats. Read-only refers to the file mount: anything that can talk to the
Docker socket is root-equivalent on the box, and can read every container's
environment. From v0.20.0 the agent of the telemetry node measures the
managed containers itself, every 30 seconds, and sends their CPU counter,
memory and restarts to VictoriaMetrics on 127.0.0.1 (`telemetry.vm_port`),
with the labels sg-otel gave them, so the graphs go on. An agent of v0.20.0
says so on its poll (`stats=1`); the server then recomposes the telemetry
node once: sg-otel is recreated without the socket and without its
`docker_stats` receiver, and nothing else on the node changes; no app
container restarts. Until the node's agent is upgraded, sg-otel keeps the
socket, so the metrics never go dark. What the upgrade does to running
things: sg-otel is stopped (with its grace time, so it sends what it holds)
and started again, once. The apps' log driver keeps what it can't send
meanwhile, but lines sg-otel had taken and not yet stored are lost: a
handful, at most a few dozen. For a minute or two after the switch both
sg-otel's last figures and the agent's are in the store; the summary and
the graphs take one per container, and "Restarts (1h)" counts a series from
its own first value, so the switch shows no restarts. Run containers
(`sheerglass run`) are not measured any more: sg-otel measured them, but
nothing showed their figures (a run has no series in an app's summary), and
they come and go faster than one measurement every 30 seconds sees. To give sg-otel the socket again on purpose (a collector
receiver of your own that needs it), first name sg-otel's image in the
telemetry node's `/etc/sheerglass/agent.yaml`, exactly as
`telemetry.images.otel` gives it (best pinned by digest), and restart that
agent:

```yaml
docker_socket_images: ["otel/opentelemetry-collector-contrib@sha256:<64 hex digits>"]
```

Then set `telemetry.collector_docker_socket=true`: sg-otel is recreated with
the socket and measures the containers as before, and the agent sends
nothing. From v0.20.2 the agent binds the socket into no image its own
`agent.yaml` does not name, whatever the control plane sends: the socket is
root on the node, so a control plane taken over, or whoever answers for it
on a node that still polls over plain http, could otherwise run an image of
its choosing with it. A node asked for the socket for any other image
refuses its whole assignment, with the reason, and changes nothing. Keep
the list empty (the default) unless you need it, and change the entry when
you change `telemetry.images.otel`.

`docker_socket_images` pins the image, and only the image: the control
plane still sends the rest of the container that gets the socket, its
command and entrypoint, its environment, its files and its other mounts.
An image's own program can be swapped for any command it holds (a shell, in
most images), so a node that names an image there gives the socket, and with
it root on the node, to whoever can send that node its assignment: the
server's own user, someone who took the server over, or whoever answers for
it to a node that polls over plain http. On that node you are back to what
v0.20.2 closed for the others. Name an image there only on a node whose
control plane you trust as you trust the node, have that node speak https
to the control plane (`server_pins`), and take the entry out once you no
longer need the socket.

**Docker daemon settings.** SheerGlass never edits `/etc/docker/daemon.json`,
never restarts Docker and only touches Docker objects labelled
`sheerglass.managed=true`. The one exception is
`sheerglass resource import postgres`, which reads a database in a container
it does not manage: it runs only `pg_dump` and `psql` there, by argv, with
every transaction read-only, and never starts, stops or changes that
container.

**restic round trip, once on the box.** The restic integration test has not
run against a real Linux restic yet. Build it on the laptop and run it on
the box once, as any user, with restic on `PATH` (or `RESTIC=<path>`):

```sh
# laptop
GOOS=linux GOARCH=amd64 go test -c -tags restic -o backup.test ./internal/backup
# box
./backup.test -test.v -test.run TestBackupAndRestoreRoundTrip
```

It works in a temporary directory and leaves nothing behind.
