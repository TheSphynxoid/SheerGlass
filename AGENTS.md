# AGENTS.md

Instructions for coding agents working in this repository. To **operate**
SheerGlass (deploy, import, back up, upgrade a box), read
[docs/agents.md](docs/agents.md) instead; it needs no code reading.

## What this is

SheerGlass is a self-hosted platform written in Go. It has three binaries:

- `cmd/sheerglassd`: the control plane (API, web UI, SQLite, vault, audit log).
- `cmd/sheerglass-agent`: runs on each machine and drives Docker.
- `cmd/sheerglass`: the owner's CLI.

See [README.md](README.md) for the layout.

## Build and test

```sh
sh build.sh                      # all binaries into bin/<os>-<arch>/ (templ and Tailwind generation included)
go vet ./... && GOOS=linux go vet ./cmd/... ./internal/upgrade/
go test ./...
```

Run all three before saying a change is done. Some tests guard more than
code:

- `internal/settings` regenerates the settings reference in `docs/install.md`.
  After changing a setting, run
  `go test ./internal/settings/ -run TestInstallDoc -update` and commit the
  doc.
- `internal/ui`'s `TestGetHandlersOnlyRead` needs every exported
  `*api.Service` method listed as a read or a write. A method that returns a
  credential should not be exported to the UI at all.
- `internal/ui`'s `TestRoutePermCoversReachedMethods` checks the kind fit
  too: a route admitted at app scope (or on any app) reaches no
  organisation read. A page an app-scoped member may open reads the
  organisation's state (or one app named in its query) only through a gate
  in `internal/ui/gates.go`, whose reach `TestGatedReadsStayInTheirGate`
  checks against what its constructor admits; `TestGatesOnlyFromTheirConstructors`
  keeps a gate from being made, kept or changed outside its constructor, and
  `TestServiceOnlyInUISvc` keeps `*api.Service` in `UI.svc` alone, which the
  route checks rely on.
- `internal/cli` and `cmd/sheerglassd` check that every command is named in
  `docs/agents.md`. Document a new command there.
- The docs ship inside the binaries (`docs.go` at the root embeds them;
  `internal/docs` serves them at `/llms.txt` and prints them for
  `sheerglass docs`). `internal/docs` checks that every relative link in
  them names a shipped file. A new doc that `llms.txt` or a shipped doc
  links to must be added to the `//go:embed` list in `docs.go`.
- `internal/api` guards who may do what. `TestRoutePermCoversReachedMethods`
  (in `internal/api`, and its counterpart in `internal/ui`) keeps every
  route's permission at least what the service methods it reaches need
  (`MethodPerms`); a new method needs an entry there.
  `TestScopesNeverExceedRole` keeps a token from holding more than its
  creator's role allows. `TestOperatorNonMemberCannotReadContent` keeps an
  operator who is not a member of an organisation away from its env,
  logs, secrets, settings and audit log. `TestSignInNeverLogsSecrets` keeps
  passwords, authenticator codes and tokens out of logs, errors and audit
  entries on the sign-in path.
- `internal/api` guards agent access. A new exported `*Service` method needs
  a risk rule in `RiskRules` (`TestEveryMethodHasARiskRule`), and a new perm
  route a `routeMethod` entry (`TestAgentRoutesAllRuled`). `TestNeverForAgents`
  keeps minting tokens, invites, authenticator rotation, consent and
  approving holds out of an agent's hands whatever it asks.
  `TestTicketRefusesChangedRequest` and `TestTicketRechecksRoleAndGrant`
  keep an approval single-use, bound to the exact request (a secret's value
  included), and void once the person's role or the grant changes.
  `TestAgentNeverReachesPlatform` keeps an agent token off every platform
  and operator route. `TestOAuthPathsNeverLogSecrets` keeps tokens, codes,
  refresh tokens, verifiers and secret values (held, piped or typed) out of
  the log and the audit entries.
- `internal/api` guards the rings (what only an operator may change).
  `TestSystemSettingsNeedOperator` and `TestSelfTargetEntryNeedsOperator`
  keep the system settings (every server setting, the default
  organisation's backup schedule and control plane target, its Cloudflare
  settings, and the control plane target's entry in its backup targets)
  behind an operator. `TestBoxSecretNeedsOperator` does the same for the
  box's own platform secrets (the tunnel token, the off-box control plane
  target's password). `TestSettingsVaultNamesOnlyThroughSettings` keeps
  the vault names a setting owns (the Cloudflare and DNS challenge tokens,
  the registry pull token) off the secrets routes, so they are set only
  through settings and its system-setting rule. A service method that needs
  an operator checks it itself, even when a non-operator route reaches it
  (as `SetSecret` reaches `SetPlatformSecret`): the route's permission does
  not cover it. `TestPlatformRoutesNeedOperator` keeps every
  `/v1/platform/` route operator-only and private, and every other
  operator route on a fixed list; a new one fails it.
  `TestNodeRoutesActOnlyOnOwnWork` keeps a node, of the same organisation
  or another, away from the runs, copies, log reads, imports and backup
  results of another node; a new `nodeOnly` route that takes an id besides
  the node's own must be added to its table.
- `internal/store` guards the migrations: `TestMigrationNumbering` (names
  `NNNN_name.sql`, contiguous from 0001), `TestMigrationsAreNotEdited`
  (every file's hash is in `internal/store/migrations.sum`) and
  `TestMigrationsApplyOverTheirPredecessor` (each migration applies over the
  one before it). Never edit a released migration; add a new one, then run
  `go test ./internal/store/ -run TestMigrationsAreNotEdited -update` to
  append it to `migrations.sum`, and commit both.
- `internal/store` keeps organisations and apps apart. Raw SQL lives only
  in `internal/store`: everything else reaches an organisation's rows
  through a handle (`store.For`, `ForNode`), and `TestStoreScopedOnly`
  fails on a new raw query, a new maker of handles outside its allowlist,
  or a store method on an owned table that is not the handle's (a box-wide
  one goes in `storeExceptions` with its reason). `TestScopedHandleNeverLeaks`
  calls every handle method against two organisations of two apps and two
  nodes each; a new handle method needs a fixture there, aimed at the
  other organisation, app and node.
- `internal/api` guards what SheerGlass may touch in Cloudflare.
  `TestDeployRefusesAHostInNoManagedZone` and
  `TestOverrideHostOutsideManagedZonesIsRefused` keep zones opt-in: a host in
  no managed zone is refused before anything is stored.
  `TestDeleteDNSFailsClosedWhenAnAppCannotBeEvaluated` keeps the DNS delete
  fail-closed: a record is not deleted when an app's use of it cannot be
  told. `TestSetDomainRefusesATargetWithAnUntaggedRecord` and
  `TestSetDomainRefusesWhenTheTargetCannotBeChecked` refuse a domain move
  onto a host with a record SheerGlass does not manage, or whose records
  cannot be checked.

## Rules

- **Secrets never reach output.** Errors, logs, audit entries and reports
  must not carry secret values or the contents of credential files. Tests
  assert this; keep them.
- **SheerGlass touches only its own Docker objects**, the ones labelled
  `sheerglass.managed=true`.
- **Don't run the CLI or the server against a real box or the owner's
  config from tests or scripts.** Use a temporary server and `--server`.
- **Releases are signed; keep the guards.** The request path
  (`cmd/sheerglassd/update.go`) accepts only a plain `vMAJOR.MINOR.PATCH`
  from a small regular file, refuses downgrades and the running version, and
  installs nothing unsigned (root key, signing key, `SHA256SUMS`, every
  file's hash, `release.json` version). The release token
  (`/etc/sheerglass/release.token`) never reaches output (errors, logs,
  status files, audit) and is sent only to the API host. A patch release
  carries no migration (`tools/releasesign patch-rule`). Tests in
  `internal/release` and `cmd/sheerglassd` assert these; keep them.
- **Code that runs as root on a box** (`internal/upgrade`, `internal/agent`,
  `internal/runtime/docker`, `cmd/sheerglassd/update.go`,
  `cmd/sheerglassd/autoupdate.go`, `cmd/sheerglassd/claim.go` (`box-token`,
  `revoke-legacy-tokens`), `cmd/sheerglass-agent/selfupgrade.go`, and the
  agent's follow code in `internal/agent/follow.go`) gets a review before
  it merges.
- **Commits:** stage files by explicit path. No AI attribution trailers.
  Don't push, merge or tag without the owner's approval. Commit as the
  person you work for, with their `Signed-off-by` (`git commit -s`, see
  `CONTRIBUTING.md`), never under a tool's own name: in a fresh
  environment, check `git config user.name` and `user.email` before the
  first commit.
- **Docs:** user-facing behaviour changes update `docs/install.md` or
  `docs/agents.md`, and known gaps go in `docs/follow-ups.md`.
