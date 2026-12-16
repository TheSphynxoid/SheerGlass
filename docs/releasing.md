# Releasing

SheerGlass versions follow [semantic versioning](https://semver.org):
`vMAJOR.MINOR.PATCH`. Before 1.0, a MINOR release may change how things work
(a milestone), and a PATCH release only fixes.

A release is an annotated git tag on main:

```sh
git tag -a v0.3.0 -m "v0.3.0: one-command upgrade"
git push origin v0.3.0
```

A release that changes the tunnel connector (its image, command, health
check or addresses) or how it is rolled gets one more check before it is
called done. A box installs only signed releases, so the check follows
the release: upgrade a box to it, then roll a real connector there while a
client sends requests through the tunnel without pause. No request may
fail; if one does, the next patch release fixes it.

`sh build.sh` stamps the version into every binary (`scripts/version.sh`):

- on a clean checkout of a tag, the tag itself: `v0.3.0`;
- otherwise the newest tag with build metadata: `v0.3.0+4.gabc1234` is 4
  commits after `v0.3.0`, at commit `abc1234`, with `.dirty` added when the
  tree has uncommitted changes. Semver orders build metadata equal to its
  tag, so such a build is never taken for a downgrade of `v0.3.0`, nor for
  `v0.3.1`;
- with no tag at all: `v0.0.0+g<commit>`.

`sheerglass version`, `sheerglassd version` and `sheerglass-agent version`
print it, and so does the UI and `GET /v1/info`. `sheerglass upgrade --ssh`
(the SSH copy) refuses binaries older than the release running unless
`--allow-downgrade`; a database the newer release already migrated is
refused regardless. `sheerglass upgrade` without `--ssh` (the box upgrades
itself) has no such flag: it only installs a release newer than the
running one, and going back is `sheerglass rollback`.

A release adds its row to the table below and names itself in the README's
**Status** line, in the same commit (`internal/docs` checks the two agree).

Released so far:

| Version | What |
|---------|------|
| v0.1.0  | Milestone 1: Galerie end to end from a spec and the CLI |
| v0.2.0  | The UI; settings in the database |
| v0.2.1  | One Save changes button per settings group |
| v0.3.0  | `sheerglass upgrade` and `sheerglass rollback`: socket-held restarts, release directories, audited upgrades |
| v0.3.1  | Registry pull login set in the UI (`registry.username`, `registry.pull_token`), fetched by agents at each pull |
| v0.4.0  | Domains: Cloudflare zones listed from the token and opted into (`cloudflare.zones`), DNS by zone, domain overrides from the UI and `sheerglass domain set` and `reset` with `${expose.url}` and `${expose.host}`, the DNS and routes page (`sheerglass dns list` and `delete`), and the app sections under a sidebar |
| v0.4.1  | `sheerglass zones`; every box serves `llms.txt` and the docs it links (no sign-in, tailnet only), and `sheerglass docs` prints them offline |
| v0.9.0  | App logs without telemetry: `sheerglass logs` and the Logs page read an app's past logs (at most 24 h and 10 MiB) from every node holding it; with telemetry on, the store covers the telemetry node and the other nodes are read directly. App containers' logs on a node are capped (`local` driver, 5 × 10 MB) from their next deploy. `--since` is now at most 24 h with telemetry on too, and `-f` needs telemetry. Agents older than v0.9.0 don't answer log reads: upgrade them |
| v0.10.0 | Tagged, not released: a failing test found the invite-code bug fixed in v0.10.1, which carries everything below |
| v0.10.1 | A UI pass: less helper text, a foldable first-run checklist, each deployed app's secrets (with Rotate) on its own Env and secrets page, audit data folded to one line. The Overview's backup strip no longer counts nights before an app's first deploy as failures. Release binaries are about a third smaller (debug symbols stripped). Invite and claim codes never start with "-", which the CLI read as a flag (one code in 64); a code issued earlier that starts with "-" still works as `sheerglass accept-invite -- <code>` |
| v0.12.0 | Following logs without telemetry: `sheerglass logs -f` and the UI's live tail stream from every node holding the app, pick up redeploys and nodes that join, and say when an agent is too old to follow (upgrade agents to follow). System settings: every server setting, and in the default organisation the control plane's backup schedule and target and (until a later release) the Cloudflare settings, need an operator to save; the UI shows them read-only to others. Platform secrets: the box's own (the tunnel token, the control plane backup target's password) are set with `sheerglass platform secret set` (operator); an organisation's backup passwords with `sheerglass backup secret set`; secrets a setting owns only with `sheerglass settings set`. `sheerglass secret set _platform` still works this release, with a notice, and goes away in a later one |
| v0.13.0 | Tagged, not released: a timing-sensitive test failed on the release runner (fixed in v0.13.1, which carries everything below) |
| v0.13.1 | Agent access: an AI agent signs in as you through OAuth (`sheerglass login --agent`, or an MCP client on the public entry), after you consent on the box with a fresh authenticator code, and acts with your permissions. Risky requests (new images, domains, secrets, settings that move traffic, env changes in an app with secrets, one-off commands you have not run, revealing secrets, copying files out) wait for your approval on the Approvals page, bound to the exact request; the CLI waits and resends. Secrets can be piped between apps or filled in by you without passing through the agent. Grants are listed and revoked on the Tokens page. The DNS page no longer shows the public entry's hostname as unused, and its delete buttons fit their row. The control plane's TLS key exchange is post-quantum (X25519MLKEM768), now pinned by a test |
| v0.13.2 | The DNS page's records table fits without scrolling sideways: the type and target sit under the host (a long tunnel id shortened, whole on hover), each zone is a heading, and the created date is on the updated date's hover |
| v0.14.0 | Upgrades and deploys without downtime: an upgrade restarts no app container, a deploy rolls each service with a health check start-first (the new container serves before the old one stops), the box's Caddy no longer restarts when an app comes or goes, and the tunnel connector rolls between two fixed addresses. Migration 0019. In tunnel mode on an edge subnet of /28 or larger (the default /24), the first time the box's agent can roll, its tunnel connector is replaced once, start-first; a /29 edge keeps one connector address and is not replaced (see docs/follow-ups.md) |
| v0.15.0 | Scoped access: a member holds a role on the organisation or on one app (`members set --app`, `members unset`, `invite --app`), with named permissions and four built-in roles (`sheerglass roles`). A member whose roles are on apps alone sees only those apps, in the CLI, the API and the UI: any other app answers as one that does not exist (404), and organisation routes answer 403. Tokens and agent grants can be limited to apps (`tokens create --app`, `login --agent --app`), and a held request names its app. An existing account joins another organisation from an invite (`accept-invite` signed in, or "Join with this account"); owners and admins create an organisation from the UI, and an agent's is held for approval. Every organisation's and app's rows go through a scoped store handle. Migration 0020, so a minor release. Nobody's access changes at the upgrade, but for one decision: a token without the `write` or `admin` scope no longer sees or revokes other people's tokens and grants. Pending and approved agent requests expire at the upgrade. Going back to v0.14.0 needs the pre-upgrade snapshot restored (`sheerglass rollback`), the only supported way back: without it v0.14.0 ignores app limits on tokens, agent grants and invites, which would widen them, members whose roles are on apps alone lose access, `audit --verify` fails for good, and v0.15.0 reinstalled ignores member changes made meanwhile (a demotion is undone; new members and accepted invites get no access) (see docs/install.md, "Upgrading to v0.15.0") |
| v0.15.1 | Web UI polish, no migration: buttons and text fields share one height, so a button beside a field lines up; a table row's actions sit on one line, 12px apart, and wrap between groups on a narrow screen; the Redeploy button sits in its panel's corner, not against its edge; checkboxes and radio buttons are drawn in the UI's style, and an on/off setting is a switch that says On or Off. Tests, CI and internal clock plumbing since v0.15.0 (the nightly stress pass) change nothing on a box. |
| v0.15.2 | Web UI, no migration: a table row shows its data and one Actions menu, and each action opens a dialog with its form (Members, Tokens, Backups, DNS, Runs, Secrets, Domains, platform accounts; Approvals keeps Approve and Deny in view). Members shows one row per person with all their roles; a role on an app can be changed in place; Invite someone is a dialog. New token is a dialog with one ordered form, the apps picked from a list. |
| v0.15.3 | Restore and placement, no migration: `sheerglassd restore` rebuilds a lost box's state from its off-box state backup with the recovery key alone (each state backup now adds a restic key worked out from the recovery key, so older snapshots become recoverable once the first state backup runs), and `sheerglass backup restore <app>/<resource> --from <target>` puts a volume or a Postgres database back from its own backup (`--replace` over existing data; an agent older than v0.15.3 refuses it). `backup.offbox_default` (off by default) copies every app's backups to an off-box target. An app now stays on the node it runs on while its placement admits that node, so a node that joins later takes no running app, whatever its name; before, a node whose name sorted first made every run and job of an unpinned app fail, and the redeploy moved the app there without its data |
| v0.16.0 | Shared nodes, recorded names, assigned hosts. Migration 0021, so a minor release. Nodes are the box's: an operator shares one with another organisation (`sheerglass platform nodes grant <node> <org>`, `revoke`), only once its agent runs v0.16.0, and two organisations' apps of one name keep their own containers, networks, volumes, runs, logs and backups there; one organisation never sees another's. `sheerglass ps` lists an organisation's containers across its nodes (`--all-orgs` for operators). Every Docker object SheerGlass made is known by a recorded name. The upgrade restarts and renames nothing: a postgres resource's `host` and `url` now name the resource (`db`), reaching a consumer at its app's next deploy, which replaces it (a roll where it has a health check); containers are then renamed live to `sg-<prefix>-<app>-<service>` once nothing the app stores names the old name (volumes and networks keep theirs; a container with files, or of an app that lost a name clash at the migration, keeps its name). Cloudflare is the box's organisation's: another organisation can no longer turn it on or set zones, its next deploy on a host of its own is refused, and an operator assigns it a host in the box's zones instead (`sheerglass platform hosts assign <host> --to <org>`), published through the box's tunnel and Caddy. Node events move to the platform log (`sheerglass platform audit`). `platform orgs` shows members' roles as their bindings. Going back to v0.15.x needs the pre-upgrade snapshot (`sheerglass rollback`); the older agent then recreates each renamed container under its old name (one restart each, volumes kept) (see docs/install.md, "Upgrading to v0.16.0") |
| v0.17.0 | Renaming and moving an app. Migration 0022, so a minor release. `sheerglass apps rename <app> <new>` renames an app inside its organisation (`app.manage`; an agent's rename is held for approval), and `sheerglass apps move <app> --to <org> [--name N]` moves it into another organisation on the same nodes (the owner role in both and the operator flag; never an agent), both also in the app page's Actions menu. A move shows its plan first (nodes granted, hosts assigned, access dropped in the source, secret names, backups left behind) and runs only on that plan's digest, in one transaction. Neither stops, creates, recreates or renames a container, volume or network: containers keep their names for good. Each app now has a data identity, the organisation and name its data was made under: volume paths, the postgres role and database, backup tags and dump names, and the names of objects it makes later come from it, so they never change with a rename or a move, and a new app given a freed name starts clean. Logs and metrics follow an app's recorded container names and runs, and `audit --app` its id (an app renamed or moved no longer lists its entries from before v0.15.0; with telemetry on, lines an app sends over OTLP are no longer shown). Backups taken before a move stay in the source organisation's repositories: one in an off-box target is restored by an operator by hand ("Restoring a backup from before a move" in docs/install.md), one only in the node's local repository cannot be restored in this release. An app moves at most once in this release; a move back is refused. The upgrade records every app's data identity at today's values and recreates no app container (with telemetry on, `sg-otel` is recreated once); data paths are unchanged. Going back to v0.16.x needs the pre-upgrade database snapshot restored (`/root/sheerglass-backups/<UTC time>/state.db`, which `sheerglass rollback` restores with the binaries), not only the old binaries; it forgets every rename and move since. v0.16.x run on the v0.17.0 database refuses every new app after its first, starts a renamed or moved app on an empty database at its next deploy, and points a new app made on a freed name at the data and backups of the app that held it (see docs/install.md, "Upgrading to v0.17.0"). Also in this release: every API error carries a stable `code`, `/v1/info` lists the capabilities, a 500 names its log line, and docs/openapi.json is generated from the route table. The CLI exits with codes that say why (a bad command line now exits 2, not 1) and prints errors as JSON with `--json`. `sheerglass.yaml` takes a `version` key and has a JSON Schema; a v0.16.x box refuses a spec that carries the key, so add it only after the upgrade. Backups: database dumps are uncompressed and taken before volumes, a full volume check restores in batches, each repository gets one prune and one data check a week, and volumes are measured in the background; restic 0.16 or later on every node lets a backup wait for another node's lock on a shared repository (`--retry-lock`); an older restic still works but fails at once on a held lock, and the agent logs a warning. Images are pulled with each organisation's own registry login. Tighter rules: backup target repositories need an operator, runs of a service with secrets need `secrets.read`, an agent's new value for a secret an app uses is held, imports from a node's containers or paths are the box owner's, a volume import never gives a host file to the volume's owner, requests on the public listener never act as an operator, the private API answers a browser only at its listen address, and app domains must be plain host names. A release is built only from a commit whose race and Docker tests pass |
| v0.17.1 | The web UI does everything the API does, no migration. The Apps page deploys a pasted `sheerglass.yaml` (a new app too) and an app page deploys a new spec of it, each previewed (images now and after) and deployed only once the preview is confirmed; an app page runs a one-off command; each resource imports from a backup (or, for the box's owner and operators, a node's container or directory), and each volume downloads a file or a tar of a directory. The Account page renames and deletes the organisation (not the box's). The Backups page sets a target's repository password. Operators grant and revoke nodes (`/platform/nodes`), assign and unassign hosts (`/platform/hosts`) and set a box secret. Each action sits in an Actions menu, in a dialog, shown only to whoever the service would allow. A test keeps every service write reached by a UI route, or exempt as machinery, a credential reveal or an agent-only flow. Also: a past logs read no longer misses the end of its table, and a deployment waiting on a node asks it to report |
| v0.17.2 | The SheerGlass brand, no migration: a pixel-art SG icon (the browser tab's favicon, and the mark in the sidebar and on the sign-in pages) and a pixel SheerGlass wordmark beside it; the README opens with the banner. The new-organisation form is padded and says what happens to the other organisations |
| v0.17.3 | An organisation's own settings on the public hostname, no migration. The Settings page and `/v1/settings` (list, read, preview, save) are served on the public listener too, with the settings of scope org only (domain, registry and its login, the agent limits, Cloudflare, backups, sizes), so the owners of a second organisation set their own; Settings shows in the sidebar to whoever may open it (`settings.read`, `app.read` and `org.read`). There a server setting answers as an unknown key and a group of server settings is not offered, the Updates page stays private, and the default organisation's system settings are shown read-only with a note that an operator changes them on the private address (a request there never acts as an operator). Also: a move from the wrong organisation says so (the app is not in the organisation you are signed in to: switch to the app's own with `sheerglass org use`, then move it) instead of calling the app already in the target |
| v0.17.4 | Security fix for agent approvals, no migration. An agent could word a request so that the approved action ran with a different value from the one shown. An agent's request that names a key twice in one JSON object, also in another case, is now refused (400). It affects v0.13.1 to v0.17.3: upgrade if agents use your organisation. People's own requests are unchanged |
| v0.18.0 | Notifications and image cleanup. Migration 0023, so a minor release; the upgrade restarts no app container. SheerGlass says when something goes wrong, and when it is right again: a deploy, backup or job failed, a backup missed, a service down, restarting or unhealthy, a node down, a token or the public certificate expiring, a disk filling up, a cleanup failed, a new release. Each person has an inbox (`sheerglass notifications`, the bell in the web UI) and can verify an email address (`sheerglass account email`) and mute kinds. An organisation adds channels (chat and push services, or a signed webhook; `notify channels`) and rules that say who hears what (`notify rules`), with two rules to start from; operators have the box's own channels (`platform notify channels`) and set the mail server (`smtp.*`). Private addresses are refused unless an operator lists the host (`notify.allowed_private_hosts`). Once a node's Docker disk is fuller than `cleanup.threshold`, its agent removes images that SheerGlass pulled and nothing needs, never in the first 7 days (`cleanup.*`, `sheerglass platform cleanup`). Errors are in SheerGlass's own words: what Docker says of a failed container, run or cleanup is replaced by the reason it means and no longer stored, audited or shown, and the errors of backups and imports are kept without secret values. An agent's settings save now waits for approval unless the setting is on a short safe list, and an approval shows where a masked address sends to. An agent's deploy that pins, changes or drops a network's address range (`ipv4_subnet`, `ipv6_subnet`) waits for approval too, and the approval names the network and the range; so does one that changes where a service runs (`placement`, or a node that no longer fits it), one that removes a service, a volume or a database, one that turns backups off or changes their schedule or off-box target, and one that changes a database's version or a volume's `owner`. Changing the host of `registry`, or `registry.username`, needs the pull token again in the same save, from everyone. The Updates page, the CLI and automatic patches find the newest patch of the running minor, also when a newer minor is out. `sheerglassd` refuses a state database from a newer release before it writes anything. CPU figures are right with every version of the metrics collector: from v0.150.0 of it on they were far too low. Upgrade every node's agent: an older one reports no disk use and no restarts, and cleans up nothing |
| v0.18.1 | Fixes, no migration. Upgrade the server and every node's agent: the fix for health checks is in the agent. On Docker 25 to 28, a deploy of a service with a health check waited until it timed out, because those versions list no health; SheerGlass now reads it from the container itself. After the upgrade, deployments still waiting there finish, a service that has been unhealthy for a long time alerts at once, and a `HEALTHCHECK` in an image counts too. A stopped service with a health check alerts once, as down, and no longer as unhealthy as well. SheerGlass needs Docker 25 or newer, and the docs say so; nothing new is refused on an older one. A command, deploy, secret or override under an app's former name does nothing and answers with the name the app has now (still a 404 `not_found`, now with `renamed_to`), so a project or an agent that kept the old name no longer makes a second app by accident. A new app on a name that another app once had needs `--new-app` (`"new_app": true` in the API), which waits for approval when an agent asks; a script that renames an app and deploys a new one under its old name has to add it. Renaming an app back works, also when a refused deploy left its old name behind. `audit --app <former name>` is an error (exit 3) instead of an empty list. An upgrade that was cut off and left a status dated in the future no longer blocks the next one. The Secrets page no longer lists a group for the notification channels |

## How a release is built

Pushing a tag `vX.Y.Z` starts `.github/workflows/release.yml`. It vets and
tests the code (the plain run, the race detector, and the tests tagged
`docker` against the runner's Docker), then in a build job (no secrets, read-only) runs
`sh scripts/release.sh build <tag>`: every binary, `release.json` and an
unsigned `SHA256SUMS`. A second job, the only one that sees the signing key,
signs `SHA256SUMS`, checks the whole signature chain against the built-in root
keys (`releasesign verify`), and publishes the GitHub Release (`gh release
create`; notes from the tag's row in the table above, or "Release <tag>" if
there is none). The script refuses a checkout that is not clean and exactly at
the tag, and one where the build changed a tracked file.

The runner has one version of Docker. After a change to the Docker driver, run
its tagged tests on Docker 25 and 28 too, in throwaway Docker-in-Docker
containers, before the tag: the list of containers and the inspect of one
differ between versions.

`sh scripts/release.sh <tag>` with `RELEASE_SIGNING_KEY` set builds and signs
into `dist/` on your own machine; it does not publish.

The release holds these assets:

- `sheerglassd-linux-amd64`, `sheerglassd-linux-arm64`
- `sheerglass-agent-linux-amd64`, `sheerglass-agent-linux-arm64`
- `sheerglass-linux-amd64`, `sheerglass-linux-arm64`, `sheerglass-darwin-amd64`,
  `sheerglass-darwin-arm64`, `sheerglass-windows-amd64.exe` (the CLI)
- `release.json`: the version, the git commit and the database schema number
- `SHA256SUMS` and `SHA256SUMS.sig`
- `signing-keys.pub` and `signing-keys.pub.sig`

### The patch rule

A patch release (`vX.Y.Z` with Z above 0) may not carry a database migration:
`releasesign patch-rule` fails the build if `internal/store/migrations`
differs from `vX.Y.0`. A change that needs a migration is a minor release.

### Keys

- The **root key** is kept offline by the owner. It signs the signing-key
  bundle, never a release. Its public key is built into the binaries
  (`internal/release/rootkeys.txt`, one key per line, so a second root key
  fits beside the first) and can be pinned per box (`root_keys`) in
  `/etc/sheerglass/release.yaml`.
- The **signing key** lives only in the `release` GitHub Environment, as the
  secret `RELEASE_SIGNING_KEY` (base64 private key), not as a repository
  secret. The environment is limited to tags matching `v*` and needs approval
  from a required reviewer (the owner), so a workflow on another branch cannot
  read the key and no tag is signed without approval. It signs `SHA256SUMS`. Its
  public key is in `release/signing-keys.pub`, signed by the root key in
  `release/signing-keys.pub.sig`.

To rotate the signing key:

1. `go run ./tools/releasesign keygen <prefix>`, with a prefix outside the
   checkout (so the private key can never be committed), makes `<prefix>.pub` and
   `<prefix>.key`.
2. Put the new public key in `release/signing-keys.pub` (keep the old line
   too until boxes have moved to a release signed by the new key).
3. Sign the bundle with the root key, on the owner's machine:
   `go run ./tools/releasesign sign-keys --root-key <root.key> release/signing-keys.pub`
   (writes `release/signing-keys.pub.sig`).
4. Set the new private key as the `RELEASE_SIGNING_KEY` secret of the `release` environment, delete the
   local `<prefix>.key`, and commit `release/signing-keys.pub` and
   `release/signing-keys.pub.sig`.

To rotate the root key (rare; do it before the old one is lost or suspected):
add the new root public key as a second line of `internal/release/rootkeys.txt`
and ship a release (a box trusts either root while both are listed), sign the
bundle with the new root key, wait until the boxes have upgraded, then remove
the old line. A box that pins `root_keys` in `release.yaml` needs that
file edited by hand. A lost root key with no second root means every box needs
its pinned key changed by hand (see the follow-ups).

### Boxes older than v0.5.0

A box before v0.5.0 has no update units, so it cannot upgrade itself. Upgrade
it once by the old way, the SSH copy, with the v0.5.0 release's own verified
binaries. Not a local build: one built from anything but a clean checkout of
the tag is stamped `v0.5.0+N.g<commit>`, and a box running such a version
refuses every update request ("this build has no release version").

From a checkout of this repository (the verify tool uses the root keys built
into it), with `<arch>` the box's (`amd64` for x86_64, `arm64` for aarch64):

```sh
d=$(mktemp -d)                                   # the release, as published
gh release download v0.5.0 --repo TheSphynxoid/SheerGlass --dir "$d"
go run ./tools/releasesign verify --dir "$d" --version v0.5.0
s=$(mktemp -d)                                   # the two binaries, under the names the upgrade copies
cp "$d/sheerglassd-linux-<arch>" "$s/sheerglassd"
cp "$d/sheerglass-agent-linux-<arch>" "$s/sheerglass-agent"
sheerglass upgrade --ssh <user>@<box> --from "$s"
ssh <user>@<box> sheerglassd version              # must print exactly v0.5.0
```

`verify` checks the whole signature chain and that every file in the
directory is listed in `SHA256SUMS` with the right digest, which is why the
renamed copies go into a second directory rather than beside the originals.
Use a v0.5.0 CLI for the `upgrade` (the release's `sheerglass-<os>-<arch>`
from the same directory will do). If `sheerglassd version` prints anything
other than `v0.5.0`, stop: the box will refuse update requests.

That upgrade installs the update units and writes `/etc/sheerglass/release.yaml`
(with the built-in root keys, only when the file is absent). While the
repository is private, turn the token on next, as below. Every upgrade after
that is `sheerglass upgrade` (or the UI's Updates page, or
`updates.auto_patch` for patches), with nothing copied from the laptop.
`--ssh` stays as the recovery path when the box cannot upgrade itself.

### The box's token while the repository is private

While the GitHub repository is private, the box needs a read-only token
(a fine-grained token with read access to the repository's contents) to list
and download releases. In this order:

1. Before the SSH-copy upgrade above, or any time: put the token in
   `/etc/sheerglass/release.token`, root-owned, mode 0600
   (`sudo install -m 0600 -o root -g root /dev/null /etc/sheerglass/release.token`,
   then `sudo $EDITOR /etc/sheerglass/release.token`). Do not make
   `release.yaml` by hand: one without `root_keys` is refused.
2. After the upgrade wrote `release.yaml`: its last line is the comment
   `# token_file: /etc/sheerglass/release.token`. Uncomment it:

   ```sh
   sudo sed -i 's|^# token_file: /etc/sheerglass/release.token$|token_file: /etc/sheerglass/release.token|' /etc/sheerglass/release.yaml
   sudo grep -n '^token_file:' /etc/sheerglass/release.yaml
   ```

3. `sudo systemctl start sheerglass-update-check.service`, then
   `cat /var/lib/sheerglass-update/latest.json` names the newest release
   (`journalctl -u sheerglass-update-check` says why if it does not).

Keep the token file under `/etc/sheerglass`: the check service runs with
`ProtectHome=yes`, so a file under `/home` or `/root` cannot be read. A
token file not owned by root, or readable by anyone but its owner, is still
used, with a warning in the journal. See [docs/install.md](install.md). The
token is only ever sent to the GitHub API host, never to the storage host a
download redirects to, and never appears in logs, status files or audit
entries. Delete both the file and the `token_file` line when the repository
is public.

## v0.4.0: still to do after the release

The owner released v0.4.0 on 2026-12-04 without the rehearsal; the box
kept its zone through the migration. These remain:

- Cloudflare API token: checked after the upgrade, it lists zones and is
  active. For more domains, give it Zone:Read
  on them and DNS:Edit on the ones to manage.
- Rehearse against a spare Cloudflare zone on a throwaway SheerGlass (not
  the box). Not run yet. The scenarios:
  - migrate a database with `cloudflare.zone_id` set (as the box has) and
    check the first managed zone;
  - list the zones and opt in a second zone, and deploy into it;
  - override the domain and move it;
  - move onto a host that already has an untagged record (a hand-made A or
    CNAME): it must be refused, with nothing stored and no redeploy;
  - move with "delete the old record" (`--delete-old`) and check the record
    is gone and `dns.delete` audited;
  - use a token without Zone:Read and check whether `GET /zones` answers 401
    or 403, or 200 with an empty list (the settings page relies on the
    former to report the missing permission);
  - reset a domain to a file with no `expose.domain` and check the old
    host's tunnel route is removed;
  - clean up.
- The migration turns `cloudflare.zone_id` into the first managed zone,
  named by `domain`. A box whose `domain` is a subdomain of its zone must
  tick its zone again once after upgrading.
- Done 2026-12-04: merged, tagged `v0.4.0`, pushed, and the box upgraded.
