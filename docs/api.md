# The SheerGlass API

The control plane serves a JSON API under `/v1/` on its private listener,
and its public routes on the public entry. The CLI, the agents and the web
UI's own calls all use it. This page is its contract: what a client may rely
on across releases. [docs/openapi.json](openapi.json) describes every
route (OpenAPI 3.1), and [docs/agents.md](agents.md) says what each command
does.

## Requests and answers

- Bodies are JSON; field names are `snake_case`. A server refuses a request
  body with a field it does not know (`400`, code `invalid`), so a client
  sends only the fields of the server's version (check `GET /v1/info`).
- A token goes in `Authorization: Bearer <token>`.
- A success is `200` with a JSON body, or `204` with none.
- Every answer under `/v1/` has `Cache-Control: no-store`.
- A success for a token that an organisation, account or operator route
  admits carries the server's version in `Sheerglass-Server-Version`, on both
  listeners. A refusal never does, so nobody learns the version without a
  valid token.
- `GET /llms.txt` and the documents it links need no token. This page,
  `llms.txt` and the guide begin with one line that names their release and a
  fingerprint of the documents' text. On the public entry a caller without a
  valid token or a browser that is signed in gets only the fingerprint, and `/docs/changes.md` (what changed
  in each release) answers `401`.

## Errors

Every error answer is JSON:

```json
{"error": "app \"blog\" not found", "code": "not_found"}
```

`error` is for people: it may be reworded in any release, so never match on
it. `code` is the stable part: branch on it. Each code has one HTTP status.
A 500 also carries `error_id`, a random id that the server logs with the
error (`sheerglassd: api: error 3f9a1c2b7e40: ...` in its journal), so a
report of the failure can name the line; the CLI prints it after the
message.

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid` | 400 | The request is malformed, or refused as it stands. |
| `unauthenticated` | 401 | No valid token. |
| `forbidden` | 403 | The token may not do this. |
| `not_found` | 404 | What the request names does not exist, or is outside the caller's reach (the two answer alike). With `renamed_to` in the body, the name is an app's former one and nothing was done: `renamed_to` is the app's name now, or empty when the name was several apps' or the app was moved to another organisation (`error` says which); see [An app's former name](agents.md#an-apps-former-name). Only who may read the app is told. |
| `conflict` | 409 | The current state refuses the request. |
| `gone` | 410 | The other side of a transfer stopped reading. |
| `too_large` | 413 | The body is over its limit. |
| `rate_limited` | 429 | Too many requests are waiting. |
| `internal` | 500 | The server failed; the details are in its journal, never in the answer. The body's `error_id` names the journal line. |
| `unavailable` | 502 | A service the request needs (Cloudflare, a node) failed. |
| `unknown_route` | 404 | This listener serves no such route. The server may be older than the client, or the route is not on this listener. |
| `approval_required` | 403 | An agent's request is held for a person's approval. The body also carries `approval_id` and `approval_url`; see [Approvals](agents.md#approvals-secret-pipes-and-fill-in-requests). |
| `approval_refused` | 403 | The approval sent does not cover this request (unapproved, used, expired, or the request changed). |
| `retry` | 409 | The state moved while the request ran. Send the same request again. |
| `plan_changed` | 409 | The app changed since a redeploy or a move was planned. Plan again before sending it. |
| `key_proof_required` | 400 | A new node key needs a proof of possession of the current key. |
| `agent_too_old` | 409 | The node's agent lacks a capability this needs. Upgrade the agent. |
| `join_token_expired` | 401 | The join token is past its lifetime. |

The first eleven are general: an error with no specific meaning carries its
status's general code. New codes may be added in any release, so a client
treats a code it does not know as its status's general code. A server of
v0.16.x or older sends no `code`; a client then has only the status.

## What the server supports

`GET /v1/info` (any token that may read an app) answers:

```json
{
  "registry": "ghcr.io/you",
  "domain": "example.com",
  "version": "…",
  "api": 1,
  "capabilities": ["error_codes"],
  "routes": ["GET /v1/info", "POST /v1/apps/{app}/deploy", "..."]
}
```

- `api` is the API's major version. A server of v0.16.x or older sends no
  `api`, `capabilities` or `routes`.
- `capabilities` names features beyond the routes. `error_codes`: every
  error answer carries a `code`.
- `routes` lists every route the listener that answered serves, as
  `METHOD /pattern`. Before using a route newer than the oldest server it
  talks to, a client checks it is listed. A listener answers a route it does
  not serve with `404` and code `unknown_route`; the CLI then asks
  `GET /v1/info` and says which of the two is older.
  [changes.md](changes.md) says what each release changed.

## The reference

[docs/openapi.json](openapi.json) lists every route the server has, with its
path and query parameters, its request and answer types (with their fields'
meaning), its success status, and who it admits:

- `x-sheerglass-class` is the listener that serves it: `public` (both),
  `private` (the private listener only) or `node` (the agents' protocol,
  served where `node` routes are).
- `x-sheerglass-check` is what the token is checked for: `org`
  (`x-sheerglass-permissions` at organisation scope), `app` (on the app
  the path names), `filter` (somewhere in the organisation; the answer
  holds only what the token may see), `member`, `operator`, `account`
  (the account's own sign-in token), `node` (the node the path names) or
  `none` (the route checks its own credential).
- Every route may also answer an error (`ErrorBody`, above), and a
  request an agent makes may be held for a person's approval.

It is generated from the server's route table and wire types, and a test
checks it against each handler's source, so it changes with the code. It
ships in the binaries (`sheerglass docs openapi`, or `/docs/openapi.json`
on the box).

## Stability

- Within `api` 1, a release only adds: routes, optional request fields,
  answer fields, codes and capabilities. It never removes or renames a
  route, an answer field, a code or a capability, and never changes what
  one means. A client ignores answer fields it does not know.
- A change an existing client cannot read raises `api`, and is listed in
  the release notes ([docs/install.md](install.md)) one release before it
  ships.
- The rule for mixed versions is unchanged: upgrade the server first, then
  its agents and CLIs. A newer CLI against an older server checks
  `routes` (or meets `unknown_route`) instead of failing obscurely.
