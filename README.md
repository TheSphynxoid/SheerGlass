![SheerGlass](docs/brand/banner.svg)

# SheerGlass

A self-hosted platform for running my own projects on my own machines. It
deploys apps from a spec, manages their data, routes traffic to them, keeps
their environment variables and secrets in one visible place, collects their
logs and metrics, and records every change in a hash-chained audit log.

It is built rather than bought on purpose: every layer can be read,
overridden and eventually replaced. Coolify, Dokploy, Kamal or Dokku would
cover the features and miss the point.

**Status:** v0.20.1, pre-1.0, in daily use on one box. See
[releases](docs/releasing.md).

## How it fits together

```
 laptop                              box (on the tailnet)
┌─────────────┐   HTTPS over      ┌──────────────────────────────────┐
│ sheerglass  │──Tailscale──────▶ │ sheerglassd   control plane: API, │
│ (CLI)       │                   │               web UI, SQLite,     │
└─────────────┘                   │               audit log, vault    │
 browser ────────────────────────▶│      ▲ long-poll                  │
                                  │ sheerglass-agent  Docker, volumes,│
                                  │               Postgres, backups,  │
                                  │               ingress (Caddy)     │
                                  └──────────────────────────────────┘
```

- **`sheerglassd`** is the control plane: desired state, the secrets vault,
  the hash-chained audit log, the settings and the web UI. It runs as an
  unprivileged user, listens on a private address you choose (such as your
  Tailscale IP), and needs no Docker access. An optional public entry also
  serves sign-in and the tenant UI on a hostname of your own.
- **`sheerglass-agent`** runs on each machine as root. It polls the control
  plane for what should run, makes it so with Docker, and reports back.
- **`sheerglass`** is the CLI: deploy, inspect, set env and secrets, read logs
  and metrics, verify the audit log, back up, and upgrade a box.

## What it does today

- **Deploy from a spec.** A `sheerglass.yaml` in the app's repo names its
  services (an image or a build), sizes, env vars, secrets by reference,
  managed resources (PostgreSQL, volumes), health checks and the public
  domain. `sheerglass deploy` builds, pushes to the registry and rolls it out.
- **Deploys and upgrades without downtime.** A service with a health check is
  replaced start-first: the new container must pass its check before it takes
  the service's name and the old one stops (`update` and `stop_grace` in the
  spec). Upgrading SheerGlass restarts no app container, and an app coming or
  going no longer restarts the box's Caddy.
- **Env and secrets in one view.** Every value an app runs with is shown with
  where it came from. Secrets are encrypted at rest, masked, and revealing one
  is audited.
- **Routing.** One ingress Caddy per box, with Cloudflare tunnels and DNS.
- **Domains.** Cloudflare zones are listed from the token and opted into, and
  DNS is written by zone. An app's domain can be changed from the UI or
  `sheerglass domain set` without a commit, and `${expose.url}` follows it.
  A DNS and routes page (and `sheerglass dns list|delete`) shows what
  SheerGlass created and removes what nothing uses.
- **Backups.** restic for volumes and Postgres dumps, verified by
  `backup check` (a full check restores into a scratch database), plus
  backups of SheerGlass's own state. `sheerglass backup restore` puts a
  volume or a database back from its backups, and `sheerglassd restore`
  rebuilds a lost box's state from its off-box backup with the recovery key.
- **Logs and metrics** per app, in the CLI and the UI. `sheerglass logs -f`
  and the UI's live tail follow an app across every node that holds it.
- **Notifications.** Failed deploys, services down, failed or missed backups,
  failed jobs and silent nodes reach the right people by rules: in an inbox,
  by email, and through chat channels and signed webhooks. Operators hear of
  the box itself, such as a disk filling up.
- **Image cleanup.** Each node removes the images SheerGlass left behind when
  its Docker disk fills up, never one a rollback needs.
- **Accounts, organisations and roles.** People sign in with a password and
  an authenticator code (no shared owner token): each belongs to one or more
  organisations as owner, admin, deployer or viewer, and API tokens are
  scoped and never exceed their creator's role. A box's operator runs the
  platform without seeing an organisation's content. A box from before
  accounts moves over with `sheerglassd claim-owner`
  ([upgrading](docs/install.md#upgrading-a-box-that-has-an-owner-token)).
- **Public entry.** Off by default. `public.mode` puts sign-in, invites and
  the tenant UI and API on a hostname of your own, through the Cloudflare
  tunnel or directly on the box, for people who are not on the tailnet.
  Platform pages, settings, upgrades and node registration are never on it.
- **Agent access.** An AI agent signs in as you through OAuth
  (`sheerglass login --agent`, or another OAuth client on the public entry,
  which then calls the API; there is no MCP endpoint yet) after you
  consent with a fresh authenticator code, and acts with your permissions.
  Risky requests wait for your approval, and some things (tokens, invites,
  approving its own holds) are never open to it.
- **Audit log.** Every change, deploy, reveal and upgrade, hash-chained;
  `sheerglass audit --verify` finds an entry changed or removed through
  SheerGlass. The chain is not anchored off the box, so someone who can
  write the database can rewrite it unseen.
- **Web UI.** Server-rendered, over the same API as the CLI, with each app's
  sections (overview, deployments, domains, env, resources, backups, logs,
  settings, audit, runs) under a sidebar.
- **Runs and scheduled jobs.** `sheerglass run` starts a command in a
  throwaway container of one of an app's services, and `jobs:` in the spec
  run commands on a cron schedule; the CLI and the UI's Runs section follow
  their output, stop them and run a job now.
- **Copy out of a volume.** `sheerglass cp app:volume/path ./` copies a file
  or directory out of an app's volume, read only and audited.
- **Imports.** It takes over existing apps' Postgres databases and volumes.
- **Renaming and moving apps.** `sheerglass apps rename` renames an app in
  its organisation, and `sheerglass apps move` moves it into another one
  after showing its plan; neither restarts a container, and the app's data
  keeps the name it was made under.
- **Signed, box-side upgrades.** `sheerglass upgrade` (or the UI) asks the
  box to install a release built and signed by GitHub Actions; the box
  downloads it, verifies it and upgrades in place (`--ssh` copies a build
  over SSH as a recovery path):
  - the server first, behind a systemd socket, so requests wait instead of
    failing;
  - then the agent;
  - no app container restarts;
  - each part is health-checked and rolled back on its own if it fails,
    database included;
  - every release is kept in its own directory, so a failed upgrade never
    touches the one before it;
  - `sheerglass rollback --ssh user@box` (or `sudo sheerglassd rollback`
    on the box) goes back on demand.

An app spec, abridged from the first app SheerGlass hosts:

```yaml
name: galerie
services:
  api:
    build: { context: ., dockerfile: api/Dockerfile }
    size: small
    env:
      DATABASE_URL: ${resources.db.url}
    secrets: [SESSION_SECRET]
    mounts: { /data: media }
  web:
    build: { context: ./web }
    expose: { port: 3000, domain: galerie.example.net }
resources:
  db: { postgres: "17" }
  media: { volume: {} }
```

## Getting started

Requirements: Go (see `go.mod`), and on the box Linux with systemd, Docker
and Tailscale.

```sh
sh build.sh          # binaries in bin/<os>-<arch>/, stamped with the version
go test ./...        # or: make test
```

To set up a box, follow [docs/install.md](docs/install.md):
- it starts with a reviewed plan for the data volume;
- then it creates the users and configs, installs the units, runs `init`
  and joins the agent.

Upgrades after that are `sheerglass upgrade`: the box downloads the release
that GitHub Actions built and signed, verifies it, and installs it; nothing is
copied from your laptop. See [releasing](docs/releasing.md).

The CLI for Linux, macOS and Windows is an asset of each
[GitHub Release](https://github.com/TheSphynxoid/SheerGlass/releases/latest):
`sheerglass-<os>-<arch>` (`.exe` on Windows). Download it, check it against the
release's `SHA256SUMS`, `chmod +x` it and put it on your `PATH`. For example:
`gh release download --repo TheSphynxoid/SheerGlass --pattern 'sheerglass-linux-amd64'`.

## Repository

| Path | What |
|------|------|
| `cmd/` | The three binaries |
| `internal/api` | The API, its service layer and client |
| `internal/agent`, `internal/runtime` | The agent and its Docker runtime |
| `internal/ui` | The web UI (templ, htmx, Tailwind) |
| `internal/spec`, `internal/resolve` | App specs and how they resolve |
| `internal/audit`, `internal/secrets`, `internal/store` | Audit log, vault, SQLite |
| `internal/backup`, `internal/ingress`, `internal/telemetry` | Backups, routing, logs and metrics |
| `internal/upgrade`, `internal/units` | Box upgrades and the systemd units |
| `deploy/` | Example configs and the host-setup plan |
| `docs/` | Install guide, operating guide, releasing, runbooks |

## Docs

- [Operating guide for agents](docs/agents.md) (also: [llms.txt](llms.txt),
  [AGENTS.md](AGENTS.md) for coding agents)
- [Installing on a box](docs/install.md), which also covers upgrading,
  rolling back and every setting.
- [Releasing](docs/releasing.md)
- [Galerie takeover runbook](docs/runbooks/galerie-takeover.md)
- [Follow-ups](docs/follow-ups.md)

## Licence

SheerGlass is licensed under the [Apache License, Version 2.0](LICENSE).
Copyright 2026 Hamza J. Saied (The Sphynx). If you redistribute it, modified
or not, keep the [NOTICE](NOTICE) file with it, as the licence requires.
