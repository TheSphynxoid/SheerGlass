package api

import (
	"net/http"
	"slices"
)

// APIVersion is the API's major version, in GET /v1/info. It changes only
// with a change an existing client cannot read (docs/api.md); additions
// (a route, a field, a code, a capability) keep it.
const APIVersion = 1

// Capabilities are the features a server names in GET /v1/info beyond its
// routes: a client that needs one checks for it, and treats a server that
// names none as older than every one. A capability, once released, keeps
// its meaning.
var Capabilities = []string{
	// error_codes: every error answer carries a code (ErrorBody, Codes).
	"error_codes",
	// ci_deploy: POST /v1/ci/deploy takes a GitHub Actions workflow's
	// deploy, proved by its OIDC token against the organisation's trust
	// rules.
	"ci_deploy",
}

// capabilities is Capabilities, sorted, in a copy the caller may keep.
func capabilities() []string {
	out := slices.Clone(Capabilities)
	slices.Sort(out)
	return out
}

// Error codes: the stable "code" of every error answer (ErrorBody). A code
// names what happened, so a caller branches on it rather than on the
// message, which is for people and may be reworded. Each code has one HTTP
// status. The general codes follow the status; a specific code refines one
// of them where a caller acts on the difference. A code, once released, is
// never renamed or reused for something else (docs/api.md); a new one may
// be added, so a caller treats a code it does not know as its status's
// general code.
const (
	// General codes, one per status.
	CodeInvalid         = "invalid"         // 400: the request is malformed or refused as it stands
	CodeUnauthenticated = "unauthenticated" // 401: no valid token
	CodeForbidden       = "forbidden"       // 403: the token may not do this
	CodeNotFound        = "not_found"       // 404: the thing named does not exist (or is outside the caller's reach)
	CodeConflict        = "conflict"        // 409: the current state refuses the request
	CodeGone            = "gone"            // 410: the other side stopped reading
	CodeTooLarge        = "too_large"       // 413: the body is over its limit
	CodeRateLimited     = "rate_limited"    // 429: too many waiting requests
	CodeInternal        = "internal"        // 500: the server failed; the details are in its log
	CodeUnavailable     = "unavailable"     // 502: a service the request needs failed (Cloudflare, a node)
	CodeUnknownRoute    = "unknown_route"   // 404: this server serves no such route (it may be older than the client)

	// Specific codes.
	CodeApprovalRequired = "approval_required"  // 403: an agent's request is held for a person's approval (approval_id, approval_url)
	CodeApprovalRefused  = "approval_refused"   // 403: the approval sent does not cover this request
	CodeRetry            = "retry"              // 409: the state moved while the request ran; send it again
	CodePlanChanged      = "plan_changed"       // 409: the app changed since a redeploy or a move was planned; plan again
	CodeKeyProofRequired = "key_proof_required" // 400: a new node key needs a proof of possession of the current one
	CodeAgentTooOld      = "agent_too_old"      // 409: the node's agent lacks a capability this needs; upgrade the agent
	CodeJoinTokenExpired = "join_token_expired" // 401: the join token is past its lifetime
	CodeCIRefused        = "ci_refused"         // 403: no trust rule allows this CI deploy (one text, whatever failed)
)

// Codes lists every error code with its status, for the API description
// (docs/openapi.json) and its test.
var Codes = []struct {
	Code   string
	Status int
}{
	{CodeInvalid, http.StatusBadRequest},
	{CodeUnauthenticated, http.StatusUnauthorized},
	{CodeForbidden, http.StatusForbidden},
	{CodeNotFound, http.StatusNotFound},
	{CodeConflict, http.StatusConflict},
	{CodeGone, http.StatusGone},
	{CodeTooLarge, http.StatusRequestEntityTooLarge},
	{CodeRateLimited, http.StatusTooManyRequests},
	{CodeInternal, http.StatusInternalServerError},
	{CodeUnavailable, http.StatusBadGateway},
	{CodeUnknownRoute, http.StatusNotFound},
	{CodeApprovalRequired, http.StatusForbidden},
	{CodeApprovalRefused, http.StatusForbidden},
	{CodeRetry, http.StatusConflict},
	{CodePlanChanged, http.StatusConflict},
	{CodeKeyProofRequired, http.StatusBadRequest},
	{CodeAgentTooOld, http.StatusConflict},
	{CodeJoinTokenExpired, http.StatusUnauthorized},
	{CodeCIRefused, http.StatusForbidden},
}

// statusCode is the general code of an HTTP status: what an error answer
// that names no specific code carries.
func statusCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return CodeInvalid
	case http.StatusUnauthorized:
		return CodeUnauthenticated
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusGone:
		return CodeGone
	case http.StatusRequestEntityTooLarge:
		return CodeTooLarge
	case http.StatusTooManyRequests:
		return CodeRateLimited
	case http.StatusBadGateway:
		return CodeUnavailable
	}
	return CodeInternal
}
