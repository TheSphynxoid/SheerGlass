# Releasing

SheerGlass versions follow [semantic versioning](https://semver.org):
`vMAJOR.MINOR.PATCH`. Before 1.0, a MINOR release may change how things work
(a milestone), and a PATCH release only fixes.

A release is an annotated git tag on main (a patch of an older minor: on its
[maintenance branch](#patches-for-an-older-minor)). Push the branch, tag, check
the tag against the rules a release must meet, then push the tag:

```sh
git push origin main
git tag -a v0.3.0 -m "v0.3.0: one-command upgrade"
git fetch origin
go run ./tools/releasesign patch-rule --tag v0.3.0 &&
  go run ./tools/releasesign branch-rule --tag v0.3.0 &&
  go run ./tools/releasesign notice-rule --tag v0.3.0 &&
  git push origin v0.3.0
```

The build checks the same rules and stops at the first that fails. A tag that
fails one is never released: delete it, because its list of security fixes
can stand in the way of the next release.

**Never delete a published release or its tag, however bad it is.** That can't be
undone. A tag without a release may go; a release may not. See "When a release is
bad, or a job fails".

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

A release adds its row to the table below, names itself in the README's
**Status** line and has its entry in [changes.md](changes.md), in the same
commit (`internal/docs` checks that they agree). That entry says what somebody
who operates SheerGlass must do differently, in a few short lines, or "Nothing
to do differently."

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
| v0.19.0 | Not published: the tag was made, but its release run failed on tests before signing, so nothing was released under it. Its content shipped as v0.19.1 |
| v0.19.1 | The first published release of v0.19 (v0.19.0 was tagged, but its release run failed before signing, so nothing was published under it). Beyond what v0.19.0 was to bring, a `sheerglass.yaml` that SheerGlass replaces keeps its group as well as its mode. Everything else: Security updates. **Before you upgrade a server behind a strict firewall, let it reach `github.com` and `release-assets.githubusercontent.com` as well as `api.github.com`**: the regular check now downloads a file too, and without them the server soon says that it does not know whether it is safe (see "Upgrading to v0.19.0 (security updates)" in docs/install.md). Every release carries a signed list of all security fixes so far, and each server compares its own version with it every 6 hours. A server with a known problem says so until it is updated: a critical alert to the operators and the box channels, a red banner on every page of the private address, and warnings in `sheerglass status` and `sheerglass upgrade`, each with the version that fixes it. "Not known" is a warning, never "safe". A server set up with v0.19.0 or later installs patch releases by itself (`updates.auto_patch`); an existing one keeps its setting. Also: "Check now" on the Updates page and `sheerglass upgrade --check` look for a new release at once; `sheerglass self-update` updates the CLI on your computer, from the signed release; `sheerglass docs` prints the documents of the server in use, which name their release, and `sheerglass docs changes` says what is different since the release an agent knows; `sheerglass.exe` has its icon, name and version in Windows' file properties; docs/install.md says how to remove SheerGlass from a box, step by step; and an upgrade that was cut off is recognised also after the server's clock was wrong, so the next one can start. No migration. **A server on v0.18.x with automatic patches (`updates.auto_patch`) won't find a later v0.18 patch by itself once v0.19.0 is out**: its check looks only at the newest release, so an operator who stays on v0.18 installs one with `sheerglass upgrade --to v0.18.N`. Also in v0.19.0: a new web UI (every page redrawn, a Platform page with what needs attention and each node's figures, an icon rail in a narrow window, a sidebar that scrolls on its own); deleting a secret (`secret delete`, `backup secret delete`, `platform secret delete`, each showing first what still uses it) and an app that was never deployed (`apps remove`); approvals that say first what a deploy takes away, line by line, with every name as code, and a request that could never go through refused at once instead of held; an agent's refused deploy in the audit log; a domain served by an app out of the caller's reach no longer names that app; `apps rename --update-spec` (or yes on a terminal) changes the project's `sheerglass.yaml`, a move never does, and a rename or move onto another app's former name warns; a move's plan warns when the target lacks `domain`, `registry` or the pull token, and "setting ... is not set" names the organisation; in an organisation other than the default, Settings, the Updates page and `sheerglass upgrade` say where updates are, and on the public address Settings says they are on the private one; and `sheerglass org use <slug>` moves your sign-in to another of your organisations without asking for the password again. An agent's env change is checked again as it is written, and an env variable an agent set that no person has seen is marked (`sheerglass env`, the Env page) until a person confirms it (`sheerglass env confirm`, or Confirm on the Env page); approvals name the variables a deploy carries into a service with secrets, with their values. Variables an agent set before v0.19.0 start as not seen, so an agent's next deploy of such an app may wait until a person has confirmed them. **Viewers no longer read app logs, because logs can carry secrets**: give a person the deployer role if they need them; a viewer's existing token is kept, and refused for logs at use. Encryption of the state at rest is not in v0.19.0; it comes with v0.20.0. |
| v0.20.0 | Tagged, not released: tests that the release runner runs as another user and on a fresh machine failed (fixed in v0.20.1, which carries everything below) |
| v0.20.1 | Secrets encrypted at rest, and an audit log that can't be rewritten unseen. The first release of v0.20 (v0.20.0 was not released), with a migration: see "Upgrading to v0.20.0" in docs/install.md. **Before you upgrade, know where your recovery key is**: upgrade backups no longer carry `master.key`, so the recovery key is the way back when that file is lost. **After the upgrade, check it** with `sudo sheerglassd check-recovery-key` (the release you upgrade from has no such command): once it fits, it encrypts the older upgrade backups and removes their plain copies of the key, which they keep until then. **Free space:** the first start needs up to 5.5 times the database beside it, plus as much again as 1 GB at most for the apps on that disk; the upgrade checks it and refuses, changing nothing, without it. **The control plane pauses once** while the new server encrypts the database and writes it anew: the upgrade says for about how long first, its restart included, and refuses an estimate of more than 2 minutes unless `--max-pause` allows it (it checks the estimate, not the pause as it happens) (in the trial about 7 s for 13 MB, 30 s for 309 MB). Apps keep running and serving. What is encrypted: secrets, env values, specs, settings, audit details, run commands and outputs, and text from outside, in `state.db`, its state backups and the upgrade backups; free pages and the WAL are written anew by the first start (and by later starts until that has worked), so that no old plain text is left. **What encryption at rest protects:** the secrets against a copy of the database without its master key, and against a copy of the whole state folder on a box whose master key is bound to a TPM. **What it doesn't:** the control plane itself (code running as the server's user opens every organisation's secrets), and, without the TPM binding, a copy of the whole state folder, where `master.key` sits beside the database. Docker's own files on the nodes still hold each container's env. **A rollback to a release before v0.20.0 puts the database back as plain text** and undoes what was changed since; that release's own `rollback` doesn't see the encrypted backups. Old error texts from before v0.18.0 are gone or hidden. Off-box state backups from before hold plain text inside restic's encryption until they age out; change existing secrets only if a copy of the database or an upgrade backup may have left the box. `sg-otel` is recreated once per telemetry node, without the Docker socket (the agent measures the containers), and a few log lines of that moment can be lost; CPU figures are right with newer collectors. No app container is recreated. **The audit log is signed from this upgrade on**, by a key that moves on every 15 minutes, and checked by the server, each node and the CLI; for its first 15 minutes it is not signed yet, and is said so. A later rollback or restore raises an alert that an operator accepts once the cause is known. A node re-registered with a join token of one organisation is sealed to, or sent anything, only once an owner of each other organisation granted it approves its new key (`sheerglass nodes approve-key`), and the whole node waits until then; a node an operator grants to an organisation is used by it only once an owner of it approves the node's key the same way, unless that organisation's join token registered it; every change of a node's key is in each such organisation's audit log. New: `sheerglass audit verify`, `audit head`, `audit forget`, `platform audit verify`, `platform audit accept`, `platform encryption`, `nodes approve-key`; on the box `sheerglassd rotate-keys [--master]`, `scrub`, `decrypt-backup`, `check-recovery-key`, `audit-accept`, `audit-check`, `clear-setting`, and by choice `bind-key [--undo]`, which binds the master key to the TPM (systemd 250 or newer, except 252 to 254, and the tpm2-tss libraries: `libtss2-rc0t64` on Ubuntu 24.04, `libtss2-rc0` on Debian). `rotate-keys --master` replaces the data keys and the hash key with the master key, so that the old key and an old copy of the database open nothing written afterwards, and the next state backup takes the old recovery key off the state repository unless `--keep-old-recovery` is given. That stops only someone who has the old recovery key alone, as the repository's own master key doesn't change: after a leak, also point `backup.self_target` at a new repository and keep the old one only to restore from (see "Rotating the master key" in docs/install.md). An image reference with a password in it is refused always. A backup target on `s3:`, `b2:`, `azure:`, `gs:` or `swift:` still takes its access keys from the environment of the server and the agents (a drop-in, see "Keys for a cloud repository" in docs/install.md); where a unit lacks them, the status, the Backups page and a failed run now say so, naming the variables and the drop-in. Docker 25 or newer on every node, as since v0.18.1. A node removes the volumes without a name of an image's `VOLUME`s with their container; those from before stay until an operator removes them (see "Volumes without a name" in docs/install.md). A node's report is read before its database transaction, within a budget of 256 KiB of text: past it a reason says the report was too large to read whole (logged once an hour for the node), a report keeps at most 100 events, and one whose node's assignment changes each time it is read is refused (409) and sent again. A backup's or an import's error is read likewise, its first 16 KiB, before its transaction. A service's or resource's name may not begin with `sg-`, SheerGlass's own. A pinned network range (`ipv4_subnet`, `ipv6_subnet`) is a private range no wider than a /16 (IPv6: a /48), refused where it overlaps an address, a route, a gateway or another network of its node, the control plane's address, or what the node reaches through a gateway: its DNS resolvers, the hosts of its backup targets and registries (resolved), and on a node of the box the control plane's own backup target; a host of one organisation's that can't be resolved refuses only that organisation's pins (the agent reads them when it makes the network, and again at each apply for a network it keeps: one that overlaps is kept as it is, operators get `node.network_conflict`, and its app's next deploy with that pin is refused). A node sends no pull, registry login or restic command to an address inside the range of any app network on it, pinned or not (a pin made before v0.20.0 included), or, while one pins a range, to a host it can't resolve: that app's deploy, or that backup, fails with the reason. A network whose pin changes or is taken away is made again by that deploy, which restarts its containers once and says so in its answer; a network made before v0.20.0 is never made again by itself: one over what the node uses or reaches is kept, sent no secret, and reported (`node.network_conflict`). A node holds back an app it can't apply (a pin it refuses, an image it can't have, a container it can't create or start, a dependency not ready within 2 minutes, a rolled container that never gets healthy) and applies every other app, each app in its own turn: that app's deploy fails with the reason, its containers run on as they are (one that failed mid-way keeps the services updated before it; a stop-first update's old container is started again, and that update is tried again only by a new deploy; anything else after 15 minutes), and Caddy keeps its routes to them; a held Caddy keeps running and still takes the other apps' routes, and an app's refused network never holds Caddy. A node pulls images beside its apply, never in it: a deploy whose image is being pulled stays deploying (`Not applied yet. The node is pulling ...`) and is applied, or fails, once the pull ends. A pull that makes no progress for 5 minutes, or takes an hour, is given up, as is a registry's check that doesn't answer in 5 minutes; the node then pulls none of that app's images for 15 minutes, doubling up to 4 hours, even after the agent restarts and for a deploy with another image, and tries again by itself; one organisation's pulls take only their share of a node's slots, one app at most two of the three and one while another app's wait, each organisation's access to an image is checked with its own login, and operators get `node.pull_given_up`. A held app is applied again by the node on its own: when an image's wait ends, and after 1 minute, doubling at each retry that holds it for the same reasons, up to every 6 hours; its reason is audited once per change. A node that has spent 90 minutes applying, with no break of 15 minutes, raises `node.apply_stuck`. `sheerglass cp` shows the names it prints with their control characters escaped. `GET /v1/audit` and `/v1/platform/audit` answer at most 500 entries a page (fewer when they are large), with `more` and `after`/`before` cursors: a script that read the whole log reads it page by page, as the CLI does; refused sign-ins and refused writes are written once per window, with `signin.refuse.counted` and `auth.refuse.counted` entries for the rest. A request's body must arrive within 60 s of its headers; on the public address a caller who isn't signed in has 10 s and 64 KiB for it, and only so many at once (503 with Retry-After past that). A token made with a token that expires may not outlive it (403). An invite is void once its maker may no longer make it, and removing a member, changing their access or taking the operator flag revokes their open invites (`invites_revoked` in the answer). New: `sheerglass invites [--platform]` and `invites revoke <id> [--platform]`. A setting saved before in a form a save now refuses (a key in another case, or given twice, or a backup schedule that never fires) is still read as before, and named on the operator's overview and in the audit log until it is saved again. Upgrade every node's agent for that. Only an operator imports from a container or a host path, in the default organisation too. Fixes SG-2026-002, SG-2026-003, SG-2026-004, SG-2026-005, SG-2026-006, SG-2026-007, SG-2026-008, SG-2026-009, SG-2026-010, SG-2026-011, SG-2026-012, SG-2026-013, SG-2026-014, SG-2026-015, SG-2026-016, SG-2026-017, SG-2026-018, SG-2026-019, SG-2026-020, SG-2026-021, SG-2026-022, SG-2026-023, SG-2026-024, SG-2026-025, SG-2026-026 and SG-2026-027. |
| v0.20.2 | Security and reliability fixes, no migration. A node's agent binds the Docker socket only for an image its own `agent.yaml` names under `docker_socket_images` (see "v0.20.2" in docs/changes.md before you upgrade a telemetry node that uses it); each backup, check and prune has a time limit, so one app no longer stops its node's other backups; `sftp:` aliases and `rclone:` remotes back up from the ingress node, and an `rclone:` repository must name a remote of rclone's config; root notes which master key your recovery key opens and says when another is in place. Caddy reloads once on the ingress node, and a page open across an organisation switch asks to be reloaded. Security fixes: SG-2026-028, SG-2026-029, SG-2026-030, SG-2026-031, SG-2026-032, SG-2026-033, SG-2026-034, SG-2026-035, SG-2026-036, SG-2026-037, SG-2026-038, SG-2026-039, SG-2026-040, SG-2026-041, SG-2026-042, SG-2026-043, SG-2026-044, SG-2026-045, SG-2026-046, SG-2026-047, SG-2026-048, SG-2026-049, SG-2026-050 |
| v0.20.3 | Tagged, not released: two tests failed on the release runner, which runs them as another user than root (fixed in v0.20.5, which carries everything below) |
| v0.20.4 | Tagged, not released: a test that the release runner runs with the race detector failed on its timing (fixed in v0.20.5, which carries everything below) |
| v0.20.5 | Security fixes, no migration (v0.20.3 and v0.20.4 were not released). A node backs up a volume, and copies an import or a restore into it, where no link inside the volume is followed (Linux 5.10 or later on the node, or `backup_allow_symlink_follow` in its `agent.yaml`); organisations take turns at a node's backups, and imports and full checks stop after 24 hours (`backup_long_timeout`); Caddy's access logs keep no request header, and every `Cf-` header from a peer other than cloudflared is deleted; an organisation's deploy is refused (409) when its apps would take more than their share of a node's assignment; an assignment that names a network `default` or `container:` is refused. Caddy reloads once; no container is recreated. See "v0.20.3" in docs/changes.md. A value of one app's that a node refuses holds back that app alone, and the server refuses such values (a volume's owner, a NUL byte, an env name) before storing them; a mount inside a volume is backed up and restored with the same guard; an organisation's share of a node counts the sealed size. Security fixes: SG-2026-051, SG-2026-052, SG-2026-053, SG-2026-054, SG-2026-055, SG-2026-056, SG-2026-057, SG-2026-058, SG-2026-059, SG-2026-060, SG-2026-059, SG-2026-061, SG-2026-062, SG-2026-063, SG-2026-064, SG-2026-066, SG-2026-067, SG-2026-068, SG-2026-069 |
| v0.20.6 | `db.read`, read-only database queries without the app's secrets, no migration. A permission and a scope, `db.read` (owners, admins and deployers hold it; viewers do not), let `sheerglass db query` without `--write` and the web UI's Query… run without `secrets.read`: on postgres 14 and newer as the database's read-only role, which SheerGlass makes in the database and sets up again before each query (a member of no role, `SELECT` on the app's schemas, read-only, nothing logged; its password kept apart from the app's secrets), so its SQL reads and nothing more. On postgres 13 and older such a query needs `secrets.read` and runs as the owner, as before; `--write` needs `secrets.read` and `deploy` and runs as the owner. A query's run carries nothing of its service but its networks. An agent asks for `--scope db.read` in place of `secrets`; its query is held as before. See "v0.20.6" in docs/changes.md and "Reaching an app's database and secrets" in docs/install.md |
| v0.21.0 | Who may reach a service, with six migrations, 0035 to 0040, so a minor release. A service's `expose.allow` lets in only the requests one of its entries admits (address ranges, a token of 32 bytes or more, the devices of the box's own tailnet), and an operator's `routes` send a domain to a port of the ingress node's host; both need `version: 2` in `sheerglass.yaml` (spec format 2: an older server names the version instead of a key it does not know), and tokens and the tailnet need the ingress node's agent at v0.21.0 (agents follow the server). `sheerglass access show`, `access set` and `access clear`, and the web UI's Domains section, change a list without a commit; `sheerglass platform verifier-key replace` is new for operators. In direct mode the box also serves the app domains that point at it, with Cloudflare on or off. Nothing is recreated by the upgrade. Newly refused: a list, `tailnet_dns` or `routes` without `version: 2`; a token whose secret is missing or shorter than 32 bytes; a token or tailnet entry while the ingress node's agent is older than v0.21.0; `routes` by anyone but an operator; `secret set` of a short value for a gate token; and a rollback that would open what a list closes, one where that can't be told, or one stopped by hand while it compares ("v0.21.0" in docs/changes.md). A rollback below v0.21.0 (to v0.20.6, or v0.20.5) puts back the database from before the upgrade, which has no list, route or tailnet entry: once the ingress node takes an assignment from the rolled-back server, every service that got a list since the upgrade is open to everybody. So `sheerglassd rollback` first compares copies of both databases, names each service and route it would open (and refuses when that can't be told), and refuses without `--accept-open`. See "v0.21.0" in docs/changes.md, "Who may reach a service" and "Upgrading to v0.21.0" in docs/install.md |

## How a release is built

Pushing a tag `vX.Y.Z` starts `.github/workflows/release.yml`. It vets and
tests the code (the plain run, the race detector, and the tests tagged
`docker` against the runner's Docker), then in a build job (no secrets, read-only) runs
`sh scripts/release.sh build <tag>`: every binary, `release.json`, the
security notice and an unsigned `SHA256SUMS`, and checks that servers on
v0.17.4 and v0.18.0 would take the result (`sh scripts/compat-release.sh`).
Other jobs run the race detector, and the CLI's tests on Windows and macOS,
where `sheerglass self-update` replaces a running program.

A last job, the only one that sees the signing key, starts once all of them have
ended well (`TestPublishWaitsForEveryJob`) and the owner approves. It runs nothing that the build made, because a bad test or dependency
there could otherwise take the key: it builds the release tool from the tag
before it fetches the build, unpacks that outside the checkout and takes the
release's files by name (`TestSigningJobRunsNothingFromTheBuild`). It keeps the
tool's hash from before the fetch and checks it before the tool first runs and
again before it gets the key. It compares the notice with the commit's, checks
that the tag still points to the commit it signs, and checks the rules again,
with the tags of that moment. Then it signs `SHA256SUMS`, checks the whole signature chain against the
built-in root keys (`releasesign verify`), and publishes the GitHub Release (`gh
release create`). The release's notes are the tag's row in the table above, or
"Release <tag>" if there is none, and then what the security notice says about
each problem the release fixes or limits.

`release.sh` refuses a checkout that is not clean and exactly at the tag, and
one where the build changed a tracked file.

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
  `sheerglass-darwin-arm64`, `sheerglass-windows-amd64.exe` (the CLI; its icon
  and the version in its file properties come from `tools/winres`)
- `release.json`: the version, the git commit and the database schema number
- `security-notice.json`: the list of every security fix so far
- `SHA256SUMS` and `SHA256SUMS.sig`
- `signing-keys.pub` and `signing-keys.pub.sig`

### When a release is bad, or a job fails

**A published release is bad: leave it there, and release the next patch.** Don't
delete it or its tag, and don't turn it into a draft or a pre-release:

- GitHub keeps the tag name of a deleted
  [immutable release](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
  blocked for good, so the version can never be published again.
- Servers that run it, or have seen its security notice, no longer find it. They
  say `older`, "Somebody may be hiding newer ones", until they get a newer
  release. That alarm is false, and nobody can call it back.

Instead, at once:

1. Put a warning at the top of its notes on GitHub. Title and notes can still be
   changed; the files can't.
2. Take the bad change back on its branch (`git revert`) and release that as the
   next patch, v0.19.2 after v0.19.1. Until then servers go on being offered the
   bad one, and those with automatic patches install it. They never go back by
   themselves to an older one.
3. If the bad release has a security flaw, it is a security fix: follow "The order
   of a security fix".

**Nothing is published yet, and a job failed.** First look at the releases page,
signed in, so that you see drafts too.

| What you find | What to do |
|---|---|
| The release is published; only the job's answer was lost | Nothing. Don't run the job again |
| A draft of it, left by a cut-off upload | Delete the draft (nobody has seen it), then go on with the next lines |
| The job stopped for a reason outside the commit: network, GitHub, a runner, a wrong `RELEASE_SIGNING_KEY` | Correct that, then "Re-run failed jobs" |
| "Check the rules again" names a stray tag, one that was never released | Delete that tag, then "Re-run failed jobs" |
| A test, a build step or a rule fails because of what is in the commit | Delete the tag, correct it, tag again: the whole build |
| The tag was moved, or the run is older than 30 days | Delete the tag and push it again: the whole build |

"Re-run failed jobs", in the run on GitHub or with
`gh run rerun <run id> --failed`, uses the same commit and tag. If only the
publishing job failed, it takes the files that the build job saved, so it needs
minutes and no new tests. It checks the rules and the signature chain again, and
may ask for the approval again. Use it whenever nothing in the commit has to
change. With a security fix, that is the fastest way out: the problem is already
public.

### The patch rule

A patch release (`vX.Y.Z` with Z above 0) may not carry a database migration:
`releasesign patch-rule` fails the build if `internal/store/migrations`
differs from `vX.Y.0`. A change that needs a migration is a minor release.

### The branch rule

`releasesign branch-rule` fails the build unless the tag is on the branch its
version is released from, as pushed to GitHub: `main` for the newest minor,
`release/vX.Y` once a newer minor has a tag. The tag must contain the release
before it in its own minor, and no newer release. It warns, in the summary of
the workflow's run, when an older minor gets a patch at all before v1.0 (only
the newest minor gets fixes then), and from v1.0 on when one gets a patch after
the 30 days that `SECURITY.md` promises, or when two newer minors are out.

### The security notice

`release/security.json` lists every security fix and the versions each flaw
is in. Every release carries it as `security-notice.json`, signed through
`SHA256SUMS`, and it is built into the server. The comment at the top of
`internal/release/sign.go` says what may change in its format. To add a flaw:

1. Find the commit that brought it in, and add a line with the flaw's id and
   that commit to `release/security-origins.txt`. Did it come back after a
   fix, or was it copied to an older minor? Add a line for that commit too.
   If the older minor got the copy and its correction before its next release,
   no release of it had the flaw. Then write
   `SG-2026-002 <copy> harmless <correction> <a short reason>`. The correction
   is the full commit of the one on `main`, if the older minor got it by
   `git cherry-pick -x`, or else the older minor's own. If the copy already
   holds the correction, name the copy twice.
2. `affected`: ranges with both ends included, from the first release with
   that commit up to the release before each fix.
3. `fixed`: the first release with the fix in each minor that gets one. Also
   vX.Y.0, if it does not have the flaw and `fixed_from` names it, or an affected
   release of that minor comes later.
4. `fixed_from`: look at the newest tag. If it doesn't have the fix, write
   `""`. Otherwise name the release in which the newest minor got it. From
   there on, every higher version counts as safe.
5. `limited`: the releases that make the problem smaller and don't fix it. They
   are still affected, so they stay inside a range, and their servers still warn.
   Every later release of that minor without the fix has the limit too: add it as
   well. Leave the key out if there is none.
6. `do`: what people should do, in each supported minor. If one has neither a fix
   nor a limit, name it: "On v0.18, upgrade to v0.19.1."
7. Raise `serial` by one. Never take an entry out. While a flaw has no fix,
   every new release extends its range.
8. Name the id in the fixed release's row in the table above, and in that of one
   that limits the problem.

`releasesign notice-rule` fails the build if the list does not fit the tags:

- a release whose history has the flaw's commit, and no version listed as fixed
  after it, must be in a range, and no other release may be. A higher number is
  no proof of a fix: v0.19.0 may be older than the fix in v0.18.5;
- servers on the release being made, or on any release of the two newest
  minors, must be able to tell whether they are affected;
- `fixed_from` may be `""` only while one of those two minors is still affected;
- a `git cherry-pick -x` of a commit that brought the flaw in must be in
  `security-origins.txt` too, also when it is harmless;
- every release with a harmless copy must have the named correction, or a
  `cherry-pick -x` of it, and have got it after the copy;
- every key must be one the format has, and every id in `security-origins.txt`
  one of the list;
- `serial` is one higher than in the list before it if anything changed, and
  the same if nothing did. No entry is gone or has become another flaw (another
  title and other commits), and no other tag has a newer list;
- a fixed release's row in the table names the flaw.

It warns, in the summary of the workflow's run, so read that before approving:

- a copy is marked harmless, and the list before had no such mark or another
  one. Check that the commit named as the correction really corrects the flaw:
  if not, servers with the copy are told that they are safe;
- an entry newly names as fixed a release that was out before and has the
  flaw's commit;
- an entry no longer calls a release affected that the list before it did;
- the newest release of a supported minor still has the flaw, isn't in `limited`,
  and `do` doesn't name that minor (as `v0.18`);
- a release has no list, though it was made after the first one that has;
- the list reaches 128 KiB or 250 fixes, half of what servers accept.

**What it cannot prove, so check it yourself:** that the commits in
`security-origins.txt` are the right ones and none is missing, above all when a
flaw came back in a later patch, and that each release in `fixed` really has the
fix. A copy made without `cherry-pick -x`, or rewritten, leaves no trace that a
tool could follow.

**Tags.** The rules compare with the tags there are:

- They can't see a tag that was deleted or moved. On GitHub, let only the owner
  create, move or delete `v*` tags.
- A stray tag with a high version can refuse a release, or keep one from
  becoming GitHub's "Latest", which the quick check of servers on v0.17 reads.
  The same happens while a newer tag exists whose release failed. Delete a stray
  tag; after a failed release, finish that one first or mark the latest release
  by hand.

`releasesign notice-notes --tag <tag>` prints the security section of the
release's notes, which `release.sh` adds to them: each problem that the release
fixes, limits, or still has.

### The order of a security fix

The release notes, the notice and the advisory on GitHub all come from the
entry in `release/security.json`, so write the texts there and nowhere else.
Everyone can read this repository: from the push in step 4 on, the problem is
public. Until then nothing about it leaves your machine but the private draft.

The steps name one fix for two minors, v0.19.1 and v0.18.5, as from v1.0 on.
Before v1.0 only the newest minor gets the fix: leave out the other, and say in
`do` that people on the older one upgrade. You need `gh`, signed in as someone who manages the repository's
security advisories, and for step 3 a Linux machine of your own with Docker, Go
and a C compiler.

**Work in a clone of its own,** from the first commit to the push in step 4. In
your usual checkout, any `git push origin main`, or a push with `--tags`, would
give the problem away.

```sh
git clone https://github.com/TheSphynxoid/SheerGlass.git sg-fix && cd sg-fix
git switch release/v0.18 && git switch main
```

1. **Make the draft.** Write the entry ("The security notice", above), without
   `advisory`, then:

   ```sh
   sh scripts/advisory.sh draft SG-2026-002
   ```

   It shows the text, asks, makes a draft that only maintainers see, and prints
   its id. Put that in the entry: `"advisory": "GHSA-…"`. Run `draft` again
   whenever the entry changes.

   If the problem was reported on GitHub, the report is the advisory. First save
   the reporter's text somewhere private, because `draft` replaces it. Then
   accept the report as a draft on GitHub, put its id in the entry, and run
   `draft`. Before it asks, it shows the title and the start of the text it
   replaces: check that they are about this problem.
2. **Review the fix without publishing it.** Commit it and the entry in this
   clone, on `main` and on `release/v0.18` ("Patches for an older minor",
   below). No push, no pull request, and no commit message or branch name that
   tells what the problem is.
3. **Tag, and run the whole build here first.** A build that fails on GitHub
   fails when the fix is already public. A second clone, made from this one,
   sees your branches as if they were pushed, so every rule can run:

   ```sh
   git tag -a v0.19.1 -m "v0.19.1" main &&
   git tag -a v0.18.5 -m "v0.18.5" release/v0.18 &&
   git clone . ../sg-fix-check && cd ../sg-fix-check &&
   for t in v0.18.5 v0.19.1; do
     git checkout -q $t && go vet ./... && go test ./... &&
       sh scripts/test-shards.sh -race -timeout 25m ./internal/api 4 &&
       sh scripts/test-shards.sh -race -timeout 25m others ./internal/api &&
       go test -tags docker -timeout 15m ./internal/runtime/docker/ ./internal/ingress/ &&
       sh scripts/release.sh build $t && sh scripts/compat-release.sh --dist dist &&
       echo "$t: ready" || { echo "$t: STOP"; break; }
   done
   cd ../sg-fix
   ```

   These are the commands of the jobs before `publish` in
   `.github/workflows/release.yml`; if the tag's own file has others, run those.
   Only the job `cli` is missing: it needs Windows and macOS. If the fix touches
   the CLI, run its two commands on such a computer too. Go on only when every tag
   says `ready`, and read the warnings of `notice-rule`. After a `STOP`, delete
   both tags (`git tag -d`) and `../sg-fix-check`, correct it, and repeat this
   step.
4. **Push everything at once:**

   ```sh
   git push --atomic origin main release/v0.18 v0.18.5 v0.19.1
   ```

   If it is refused because somebody pushed meanwhile, nothing was pushed. Delete
   both tags (`git tag -d`) and `../sg-fix-check`, take their commits in, and
   repeat step 3: the old tags don't hold their commits.

   **Approve nothing until every job before `publish` is green, for every tag.**
   GitHub asks for the approval of a tag only then. Wait until it asks for all of
   them, and also until the `test` run of both branches is green: it has checks
   that the release doesn't repeat, such as the one for known vulnerabilities. A
   red one there is for you to judge. Then approve all of them, the older minor
   first. A release on its own would name a problem that the other version still
   has.

   If a job fails after all, the fix is public without a release, so be quick. "When a release is bad, or a job fails", above,
   says whether "Re-run failed jobs" is enough. If the commit must change, delete
   that tag on GitHub and in the clone, and `../sg-fix-check`, correct it, and
   repeat steps 3 and 4 for it. Never delete a release that is published. Leave
   the advisory a draft until every release is out.
5. **Publish the advisory** as soon as both releases are there, then compare:

   ```sh
   sh scripts/advisory.sh publish SG-2026-002
   sh scripts/advisory.sh check SG-2026-002
   ```

   `publish` refuses while a version in `fixed` isn't published, shows the text
   and asks. If the newest version has no fix yet, it says so before it asks.
   `check` compares the advisory, and the notes and the notice of each version in
   `fixed`, with the entry, and sends nothing. Then delete both clones.

**If step 5 fails,** nobody is left uninformed: the notice and the release notes
already say everything. Read the reason and repeat the command. `publish` sends
nothing if GitHub has it all, so running it twice does no harm. What `check` can
find:

- the advisory differs: run `publish` again, which corrects it;
- a release's notes differ: somebody changed them. Correct them on GitHub
  (`releasesign notice-notes --tag <tag>` prints the section);
- a release's notice differs: your checkout isn't the released one. Update it;
- no published release has the entry as it is here in the newest list: your
  checkout is ahead of the releases, or the entry went back to an older text.
  See below;
- "has an older list" is no failure: that release came before the entry's last
  change and can't know of it.

**To correct an entry later,** change it, raise `serial`, and release that as any
other release. A signed notice is never changed. Once the new release is
published, run `publish` and `check` again: they accept the entry from the newest
release of either supported minor.

**An advisory for a problem without a fix,** because it is already being used or
because the fix takes longer, is published by hand: make the draft as in step 1,
then publish it on GitHub's page. `advisory.sh publish` refuses until a version is
in `fixed`; from then on it brings the advisory up to date.

### When the fix needs a migration

A patch carries no migration, so such a fix can only come in a new minor, which no
server installs by itself. A patch that limits the problem goes first. The steps
are those of "The order of a security fix", twice. Here v0.18 and v0.19 are
supported, as two minors are from v1.0 on (before it, leave out the older one),
and the fix comes in v0.20.0.

**First the limit,** v0.18.6 and v0.19.2:

1. Make the smallest change without a migration that closes the way in, or most of
   it: refuse the request, switch the feature off. On `main` first, then on
   `release/v0.18`. If a minor can't get one, leave it out of `limited` and tell
   its people in `do` what to do instead.
2. In the entry: ranges up to v0.18.6 and v0.19.2, both included (one range, if
   everything before has the flaw); `"fixed": []`; `"fixed_from": ""`;
   `"limited": ["v0.18.6", "v0.19.2"]`. `do` says to install them, what is still
   possible afterwards, and that the fix follows in a new minor.
3. Steps 1 to 4 of the order. The release notes say "limits this problem and is
   still affected", and servers go on warning after the update. That is right.
4. Instead of step 5, publish the draft by hand on GitHub's page, as soon as both
   releases are there.

**Then the fix,** v0.20.0 from `main`, with the migration:

1. In the entry: `"fixed": ["v0.20.0"]`, `"fixed_from": "v0.20.0"`. The ranges and
   `limited` stay. If v0.19 had another patch meanwhile, it belongs in both. `do`
   says to upgrade to v0.20.0 by hand, also on v0.19.
2. Steps 2 to 5 of the order, with one tag. `advisory.sh publish` works now.
3. The same day, make `release/v0.19` ("Patches for an older minor").

If the limit fails somewhere on the way, nothing is lost but time. Don't hold it
back until the fix is ready.

### Patches for an older minor

From v1.0 on, a serious security fix also goes to the minor before the newest,
for 30 days. Before v1.0 a security fix, however serious, goes to the newest
minor alone, and `branch-rule` warns of a patch of an older one.

1. **Make the branch on the day the next minor is released,** not on the day of
   the first fix: then there is no time for it. From the newest tag of that minor:

   ```sh
   git clone https://github.com/TheSphynxoid/SheerGlass.git sg-branch && cd sg-branch
   git switch -c release/v0.19 v0.19.3
   git push origin release/v0.19
   ```

   `release/v0.18` alone needs a first commit as well: see "The branch for v0.18".
2. Fix on `main` first, then `git cherry-pick -x` onto the branch. A fix that
   differs there gets its own review.
3. Commit the same `release/security.json`, byte for byte, and
   `release/security-origins.txt` on both branches, and the release's row in
   the table above, in version order. On `main` add the older minor's row too.
4. Push both branches and both tags together, as in "The order of a security
   fix". Approve the older minor first. It doesn't become GitHub's "Latest"
   release, also if it is published last.
5. After 30 days the branch takes no more fixes. It stays.

#### The branch for v0.18

The v0.18 releases are from before the security notice, so their branch needs the
notice and today's release tools first. They change nothing that a server does. Do
this on the day v0.19.0 is released, when its tag is there, on a Linux machine with
Go and a C compiler. Run all the blocks in the same shell. The first one begins at
the newest v0.18 tag, whichever that is:

```sh
git clone https://github.com/TheSphynxoid/SheerGlass.git sg-branch && cd sg-branch &&
old=$(git tag -l 'v0.18.*' --sort=-v:refname | head -n 1) &&
next=v0.18.$((${old##*.} + 1)) &&
git switch -c release/v0.18 "$old" &&
git checkout v0.19.0 -- \
  .github/workflows/release.yml .github/workflows/test.yml \
  scripts/release.sh scripts/compat-release.sh scripts/advisory.sh \
  scripts/test-shards.sh internal/store/storetest/storetest.go \
  tools/releasesign tools/testshards docs.go \
  release/security.json release/security-origins.txt \
  internal/release/notice.go internal/release/notice_test.go \
  internal/release/testdata/notice_format1.json internal/release/sign.go &&
for f in release.yml test.yml; do
  sed -i -e '/^  # The CLI runs on people/,/^$/d' \
    -e '/^    needs:/s/, cli\]/]/' .github/workflows/$f
done &&
git add .github/workflows &&
echo "from $old, for $next" &&
git diff --cached --name-only -- '*.go' ':!tools' ':!*_test.go'
```

After the line with the two versions, it must print these four names and no other:

```
docs.go
internal/release/notice.go
internal/release/sign.go
internal/store/storetest/storetest.go
```

- `docs.go` builds the list in, `notice.go` reads it, and no program of v0.18 uses
  either. `sign.go` differs only in its comment. `storetest.go` is for tests alone:
  they no longer wait for the disk, and the workflows' time limits count on that.
- **Never take all of `internal/release`.** Its `fetch.go` is the code that
  downloads an upgrade as root, and v0.19's is another one. If `fetch.go` or any
  other name is printed, start again in a new clone.
- The `sed` takes out the job `cli`, for `sheerglass self-update`, which v0.18
  doesn't have. `publish` then no longer waits for it.
- `docs/releasing.md` stays v0.18's own and gets only rows. The guide to follow is
  the one on `main`.

Then check, commit, and try the rules as if the next v0.18 release were made now.
The tag is only for the trial and is never pushed:

```sh
go vet ./... && GOOS=linux go vet ./cmd/... ./internal/upgrade/ &&
  go test ./tools/... ./internal/release/ ./internal/docs/ &&
  sh scripts/test-shards.sh -race ./internal/names 2 &&
  sh scripts/compat-release.sh &&
  git commit -s -m "release: the security notice and today's release tools" &&
  git tag "$next" && git clone . ../sg-branch-check && cd ../sg-branch-check &&
  go run ./tools/releasesign patch-rule --tag "$next" &&
  go run ./tools/releasesign branch-rule --tag "$next" &&
  go run ./tools/releasesign notice-rule --tag "$next" && echo ready
```

`TestWorkflowsNameWhatIsThere` in it checks that every script and package the
workflows run has come along. If it names one, v0.19.0's workflows have grown since
this list was written: start again with that file in the list.

If it says `ready`, run the whole build once, while there is no hurry: the loop of
step 3 in "The order of a security fix", with `for t in "$next"`, in
`sg-branch-check`. It needs Docker as well. Then go back,
delete the trial and push the branch, by its name alone:

```sh
cd ../sg-branch && git tag -d "$next" && rm -rf ../sg-branch-check &&
  git push origin release/v0.18
```

If it doesn't, nothing has left your machine: read the error, delete both clones,
and start again.

A maintenance branch is no easier way to a signed release. Its tags start the
same workflow, with the same rules and tests, and the signing key is in the
same `release` environment, which needs the owner's approval for every tag. But
a tag runs the workflow and the rules as they are in the tagged commit, so the
rules catch mistakes, not someone who can push a commit and a tag. Against
that stand the approval and GitHub's own rules: `release/v*` is protected like
`main`, and the owner checks, before approving, that the commit is on that
branch and that its workflow is the expected one.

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
the old line. `scripts/compat-release.sh` signs with keys of its own, so it
does not notice when older servers no longer trust the real ones. After any
change to the root keys or the bundle, check by hand that a root key built into
each release that should still upgrade has signed `release/signing-keys.pub`.
A box that pins `root_keys` in `release.yaml` needs that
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
go run ./tools/releasesign verify --dir "$d" --version v0.5.0 --allow-no-notice
s=$(mktemp -d)                                   # the two binaries, under the names the upgrade copies
cp "$d/sheerglassd-linux-<arch>" "$s/sheerglassd"
cp "$d/sheerglass-agent-linux-<arch>" "$s/sheerglass-agent"
sheerglass upgrade --ssh <user>@<box> --from "$s"
ssh <user>@<box> sheerglassd version              # must print exactly v0.5.0
```

`verify` checks the whole signature chain and that every file in the
directory is listed in `SHA256SUMS` with the right digest, which is why the
renamed copies go into a second directory rather than beside the originals.
`--allow-no-notice` is for releases from before the security notice.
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
