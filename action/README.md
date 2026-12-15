# The SheerGlass Action

A composite GitHub Action that deploys images your workflow built to a
SheerGlass app, by digest. The job proves who it is with its own GitHub
OIDC token, which SheerGlass checks against one of the organisation's CI
trust rules (`/v1/ci/rules`). The rule names the repository, the
branch or tag, the workflow file, the environment and the apps it may
deploy.

## Why there are no secrets

Nothing long-lived is stored in GitHub. The job asks GitHub for an OIDC
token (`permissions: id-token: write`), and the token lives for minutes and
deploys once. The registry login in the template uses the run's own
`GITHUB_TOKEN`. There is no SheerGlass token to leak, rotate or revoke: to
stop a repository deploying, disable or delete its rule.

## How it trusts the CLI

The Action downloads the SheerGlass CLI of a pinned version from the
release and runs it only once the release's signature chain verifies, as
`sheerglassd update` checks it (`verify.sh`):

1. a root key in `rootkeys.txt` signs `signing-keys.pub`;
2. a key in `signing-keys.pub` signs `SHA256SUMS`;
3. `signing-keys.pub`, `signing-keys.pub.sig` and `release.json` each have
   their line in `SHA256SUMS`, with matching hashes;
4. `release.json` names the version asked for, so another release's
   signed files served under that version's path are refused;
5. the binary's hash is its line in `SHA256SUMS`;
6. and, if you give `cli-sha256`, the binary's hash is that too.

It needs OpenSSL 3.0 or later (`openssl pkeyutl -verify -rawin` with
ed25519), as GitHub's Ubuntu runners have, and checks that first.

Any failure stops the job with `sheerglass action: <check> failed` and
leaves no binary behind. The version pinned is `SHEERGLASS_VERSION` in
`action.yml`, the release the Action came with.

## Pin it by commit SHA

A tag can be moved; a commit cannot. Name the Action by the commit of a
release's tag, which each release's notes give
(`Action: TheSphynxoid/SheerGlass/action@<sha>`), with the version in a
comment. Pin GitHub's and Docker's actions by commit SHA too.

## Inputs

| Input | Required | Default | What |
| --- | --- | --- | --- |
| `server` | yes | | The server's public address, `https://<public.hostname>`. |
| `org` | yes | | The organisation's id. |
| `app` | yes | | The app to deploy. |
| `images` | no | | One `service=ref` per line, each ref pinned by digest (`<ref>@sha256:<64 hex>`). |
| `spec` | no | | The path of a `sheerglass.yaml` to deploy, for a rule of mode `spec`. |
| `timeout` | no | `10m` | How long to wait for the deploy to finish. |
| `version` | no | the pinned version | The CLI version to download, `vMAJOR.MINOR.PATCH`. |
| `cli-sha256` | no | | The CLI binary's SHA-256, to pin it beyond its signatures. |

The Action runs
`sheerglass deploy --oidc --server … --org … --app … --image … [--spec …] --timeout …`.

## Example

`GET /v1/ci/rules/{id}/workflow` writes this workflow for a rule, with your
server, organisation, registry and build services filled in.

```yaml
name: Deploy shop to SheerGlass
on:
  push:
    branches:
      - main
permissions:
  contents: read
  packages: write
  id-token: write
concurrency:
  group: sheerglass-shop
  cancel-in-progress: false
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@v4 # pin by commit SHA
      - uses: docker/login-action@v3 # pin by commit SHA
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - id: build-web
        uses: docker/build-push-action@v6 # pin by commit SHA
        with:
          context: .
          file: Dockerfile
          push: true
          tags: ghcr.io/acme/shop-web:${{ github.sha }}
      - uses: TheSphynxoid/SheerGlass/action@<40-hex commit of the release tag> # vX.Y.Z
        with:
          server: https://sg.example.net
          org: default
          app: shop
          images: |
            web=ghcr.io/acme/shop-web@${{ steps.build-web.outputs.digest }}
```

## Runners

Linux runners only (`ubuntu-latest`, x64 or ARM64). Windows and macOS
runners are refused with the runner's name. The Action never runs in
Docker.
