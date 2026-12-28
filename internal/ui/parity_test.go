package ui

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/cli"
)

// parityRow ties one state-changing UI route to the one service method it
// calls, the API route that calls the same method, and the CLI command
// that does too: whatever the UI can change, the API and the CLI can.
type parityRow struct {
	UIRoute       string // "POST /apps/{app}/deploy"
	UIHandler     string // method of *UI
	ServiceMethod string // method of *api.Service
	APIRoute      string // "POST /v1/apps/{app}/deploy", in api.Routes()
	APIHandler    string // method of *api.Server
	CLI           string // a command in the CLI usage text, e.g. "backup run"
}

// parity lists the state-changing UI routes with a service method. A task
// that adds one adds its row; TestParity fails without it.
var parity = []parityRow{
	{UIRoute: "POST /checklist/{item}/dismiss", UIHandler: "dismissChecklist", ServiceMethod: "SaveSettings",
		APIRoute: "PUT /v1/settings", APIHandler: "handlePutSettings", CLI: "settings set"},
	{UIRoute: "POST /checklist/{item}/restore", UIHandler: "restoreChecklist", ServiceMethod: "SaveSettings",
		APIRoute: "PUT /v1/settings", APIHandler: "handlePutSettings", CLI: "settings set"},
	{UIRoute: "POST /settings/{group}/preview", UIHandler: "settingsPreview", ServiceMethod: "SaveSettings",
		APIRoute: "PUT /v1/settings", APIHandler: "handlePutSettings", CLI: "settings set"},
	{UIRoute: "POST /settings/{group}", UIHandler: "settingsSave", ServiceMethod: "SaveSettings",
		APIRoute: "PUT /v1/settings", APIHandler: "handlePutSettings", CLI: "settings set"},
	{UIRoute: "POST /settings/updates", UIHandler: "updatesUpgrade", ServiceMethod: "RequestUpdate",
		APIRoute: "POST /v1/update", APIHandler: "handleRequestUpdate", CLI: "upgrade"},
	{UIRoute: "POST /settings/updates/check", UIHandler: "updatesAskCheck", ServiceMethod: "RequestUpdateCheck",
		APIRoute: "POST /v1/update/check", APIHandler: "handleRequestUpdateCheck", CLI: "upgrade"},
	{UIRoute: "POST /recovery-key/confirm", UIHandler: "confirmRecoveryKey", ServiceMethod: "ConfirmRecoveryKey",
		APIRoute: "POST /v1/recovery-key/confirm", APIHandler: "handleConfirmRecoveryKey", CLI: "recovery-key confirm"},
	{UIRoute: "POST /apps/{app}/env", UIHandler: "setEnv", ServiceMethod: "SetEnv",
		APIRoute: "PUT /v1/apps/{app}/env/{name}", APIHandler: "handleSetEnv", CLI: "env set"},
	{UIRoute: "POST /apps/{app}/env/reset", UIHandler: "resetEnv", ServiceMethod: "ResetEnv",
		APIRoute: "DELETE /v1/apps/{app}/env/{name}", APIHandler: "handleResetEnv", CLI: "env reset"},
	{UIRoute: "POST /apps/{app}/env/confirm", UIHandler: "confirmEnv", ServiceMethod: "ConfirmEnv",
		APIRoute: "POST /v1/apps/{app}/env/confirm", APIHandler: "handleConfirmEnv", CLI: "env confirm"},
	{UIRoute: "POST /apps/{app}/secrets", UIHandler: "setSecret", ServiceMethod: "SetSecret",
		APIRoute: "PUT /v1/apps/{app}/secrets/{name}", APIHandler: "handleSetSecret", CLI: "secret set"},
	{UIRoute: "POST /secrets/{app}", UIHandler: "setSecretPage", ServiceMethod: "SetSecret",
		APIRoute: "PUT /v1/apps/{app}/secrets/{name}", APIHandler: "handleSetSecret", CLI: "secret set"},
	{UIRoute: "POST /apps/{app}/secrets/{name}/delete", UIHandler: "deleteSecret", ServiceMethod: "DeleteSecret",
		APIRoute: "DELETE /v1/apps/{app}/secrets/{name}", APIHandler: "handleDeleteSecret", CLI: "secret delete"},
	{UIRoute: "POST /secrets/{name}/delete", UIHandler: "deleteOwnSecret", ServiceMethod: "DeleteBackupSecret",
		APIRoute: "DELETE /v1/backups/secrets/{name}", APIHandler: "handleDeleteBackupSecret", CLI: "backup secret delete"},
	{UIRoute: "POST /secrets/box/{name}/delete", UIHandler: "deleteBoxSecret", ServiceMethod: "DeletePlatformSecret",
		APIRoute: "DELETE /v1/platform/secrets/{name}", APIHandler: "handleDeletePlatformSecret", CLI: "platform secret delete"},
	{UIRoute: "POST /nodes/join-token", UIHandler: "mintJoinToken", ServiceMethod: "MintJoinToken",
		APIRoute: "POST /v1/join-tokens", APIHandler: "handleJoinToken", CLI: "join-token"},
	{UIRoute: "POST /nodes/{node}/approve-key", UIHandler: "approveNodeKey", ServiceMethod: "ApproveNodeKey",
		APIRoute: "POST /v1/org/nodes/{node}/approve-key", APIHandler: "handleApproveNodeKey", CLI: "nodes approve-key"},
	{UIRoute: "POST /apps/{app}/backups/run", UIHandler: "backupRun", ServiceMethod: "RunBackup",
		APIRoute: "POST /v1/backups/run", APIHandler: "handleBackupRun", CLI: "backup run"},
	{UIRoute: "POST /apps/{app}/backups/check", UIHandler: "backupCheck", ServiceMethod: "CheckBackup",
		APIRoute: "POST /v1/backups/check", APIHandler: "handleBackupCheck", CLI: "backup check"},
	{UIRoute: "POST /backups/run", UIHandler: "backupsRun", ServiceMethod: "RunBackup",
		APIRoute: "POST /v1/backups/run", APIHandler: "handleBackupRun", CLI: "backup run"},
	{UIRoute: "POST /backups/check", UIHandler: "backupsCheck", ServiceMethod: "CheckBackup",
		APIRoute: "POST /v1/backups/check", APIHandler: "handleBackupCheck", CLI: "backup check"},
	{UIRoute: "POST /apps/{app}/redeploy/preview", UIHandler: "redeployPreview", ServiceMethod: "PlanRedeploy",
		APIRoute: "POST /v1/apps/{app}/redeploy", APIHandler: "handleRedeploy", CLI: "redeploy"},
	{UIRoute: "POST /apps/{app}/redeploy", UIHandler: "redeploy", ServiceMethod: "Redeploy",
		APIRoute: "POST /v1/apps/{app}/redeploy", APIHandler: "handleRedeploy", CLI: "redeploy"},
	{UIRoute: "POST /backups/secrets", UIHandler: "backupsSetSecret", ServiceMethod: "SetBackupSecret",
		APIRoute: "PUT /v1/backups/secrets/{name}", APIHandler: "handleSetBackupSecret", CLI: "backup secret set"},
	{UIRoute: "POST /apps/{app}/deploy", UIHandler: "deployApp", ServiceMethod: "Deploy",
		APIRoute: "POST /v1/apps/{app}/deploy", APIHandler: "handleDeploy", CLI: "deploy"},
	{UIRoute: "POST /deploy", UIHandler: "deployNew", ServiceMethod: "Deploy",
		APIRoute: "POST /v1/apps/{app}/deploy", APIHandler: "handleDeploy", CLI: "deploy"},
	{UIRoute: "POST /apps/{app}/runs", UIHandler: "startRun", ServiceMethod: "StartRun",
		APIRoute: "POST /v1/apps/{app}/runs", APIHandler: "handleStartRun", CLI: "run"},
	{UIRoute: "POST /apps/{app}/secrets/{name}/show", UIHandler: "showSecret", ServiceMethod: "RevealSecret",
		APIRoute: "POST /v1/apps/{app}/secrets/{name}/reveal", APIHandler: "handleReveal", CLI: "secret reveal"},
	{UIRoute: "POST /apps/{app}/secrets/export", UIHandler: "exportSecrets", ServiceMethod: "ExportSecrets",
		APIRoute: "POST /v1/apps/{app}/secrets/export", APIHandler: "handleExportSecrets", CLI: "secret export"},
	{UIRoute: "POST /apps/{app}/resources/{resource}/query", UIHandler: "queryDatabase", ServiceMethod: "DBQuery",
		APIRoute: "POST /v1/apps/{app}/db/query", APIHandler: "handleDBQuery", CLI: "db query"},
	{UIRoute: "POST /apps/{app}/resources/{resource}/import", UIHandler: "importResource", ServiceMethod: "Import",
		APIRoute: "POST /v1/apps/{app}/resources/{resource}/import", APIHandler: "handleImport", CLI: "resource import"},
	{UIRoute: "POST /apps/{app}/volumes/{volume}/copy", UIHandler: "copyOut", ServiceMethod: "CopyOut",
		APIRoute: "GET /v1/apps/{app}/volumes/{volume}/files", APIHandler: "handleCopyOut", CLI: "cp"},
	{UIRoute: "POST /dns/delete", UIHandler: "dnsDelete", ServiceMethod: "DeleteDNS",
		APIRoute: "DELETE /v1/dns/{zone}/{id}", APIHandler: "handleDeleteDNS", CLI: "dns delete"},
	{UIRoute: "POST /apps/{app}/domains/preview", UIHandler: "domainPreview", ServiceMethod: "PlanDomainChange",
		APIRoute: "PUT /v1/apps/{app}/domains/{service}", APIHandler: "handleDomain", CLI: "domain set"},
	{UIRoute: "POST /apps/{app}/domains", UIHandler: "setDomain", ServiceMethod: "SetDomain",
		APIRoute: "PUT /v1/apps/{app}/domains/{service}", APIHandler: "handleDomain", CLI: "domain set"},
	{UIRoute: "POST /apps/{app}/domains/reset", UIHandler: "resetDomain", ServiceMethod: "ResetDomain",
		APIRoute: "DELETE /v1/apps/{app}/domains/{service}", APIHandler: "handleDomain", CLI: "domain reset"},
	// Who may reach a service: the API's PUT and DELETE (answerAccess, the
	// two handlers' body) plan with dry_run, as the preview does.
	{UIRoute: "POST /apps/{app}/access/preview", UIHandler: "accessPreview", ServiceMethod: "PlanAccessChange",
		APIRoute: "PUT /v1/apps/{app}/access/{service}", APIHandler: "answerAccess", CLI: "access set"},
	{UIRoute: "POST /apps/{app}/access", UIHandler: "setAccess", ServiceMethod: "SetAccess",
		APIRoute: "PUT /v1/apps/{app}/access/{service}", APIHandler: "answerAccess", CLI: "access set"},
	{UIRoute: "POST /apps/{app}/access/clear", UIHandler: "clearAccess", ServiceMethod: "ClearAccess",
		APIRoute: "DELETE /v1/apps/{app}/access/{service}", APIHandler: "answerAccess", CLI: "access clear"},
	{UIRoute: "POST /apps/{app}/jobs/{job}/run", UIHandler: "runJob", ServiceMethod: "RunJob",
		APIRoute: "POST /v1/apps/{app}/jobs/{job}/run", APIHandler: "handleRunJob", CLI: "run"},
	{UIRoute: "POST /apps/{app}/runs/{id}/stop", UIHandler: "stopRun", ServiceMethod: "StopRun",
		APIRoute: "POST /v1/runs/{id}/stop", APIHandler: "handleStopRun", CLI: "runs stop"},
	{UIRoute: "POST /members/{account}/access", UIHandler: "setMemberAccess", ServiceMethod: "SetMemberAccess",
		APIRoute: "PUT /v1/org/members/{account}", APIHandler: "handleSetMember", CLI: "members set"},
	{UIRoute: "POST /members/{account}/access/remove", UIHandler: "removeMemberAccess", ServiceMethod: "RemoveMemberAccess",
		APIRoute: "DELETE /v1/org/members/{account}/access", APIHandler: "handleRemoveAccess", CLI: "members unset"},
	{UIRoute: "POST /members/{account}/remove", UIHandler: "removeMember", ServiceMethod: "RemoveMember",
		APIRoute: "DELETE /v1/org/members/{account}", APIHandler: "handleRemoveMember", CLI: "members remove"},
	{UIRoute: "POST /members/invite", UIHandler: "makeInvite", ServiceMethod: "CreateInvite",
		APIRoute: "POST /v1/org/invites", APIHandler: "handleInvite", CLI: "invite"},
	{UIRoute: "POST /members/invites/{id}/revoke", UIHandler: "revokeMemberInvite", ServiceMethod: "RevokeInvite",
		APIRoute: "DELETE /v1/org/invites/{id}", APIHandler: "handleRevokeInvite", CLI: "invites revoke"},
	{UIRoute: "POST /org/leave", UIHandler: "leaveOrg", ServiceMethod: "LeaveOrg",
		APIRoute: "POST /v1/org/leave", APIHandler: "handleLeave", CLI: "members leave"},
	{UIRoute: "POST /tokens", UIHandler: "createToken", ServiceMethod: "CreateToken",
		APIRoute: "POST /v1/tokens", APIHandler: "handleCreateToken", CLI: "tokens create"},
	{UIRoute: "POST /tokens/{id}/revoke", UIHandler: "revokeToken", ServiceMethod: "RevokeToken",
		APIRoute: "DELETE /v1/tokens/{id}", APIHandler: "handleRevokeToken", CLI: "tokens revoke"},
	{UIRoute: "POST /grants/{id}/revoke", UIHandler: "revokeGrant", ServiceMethod: "RevokeGrant",
		APIRoute: "DELETE /v1/grants/{id}", APIHandler: "handleRevokeGrant", CLI: "grants revoke"},
	{UIRoute: "POST /platform/invites", UIHandler: "platformInvite", ServiceMethod: "CreatePlatformInvite",
		APIRoute: "POST /v1/platform/invites", APIHandler: "handlePlatformInvite", CLI: "invite"},
	{UIRoute: "POST /platform/invites/{id}/revoke", UIHandler: "platformRevokeInvite", ServiceMethod: "RevokePlatformInvite",
		APIRoute: "DELETE /v1/platform/invites/{id}", APIHandler: "handleRevokePlatformInvite", CLI: "invites revoke"},
	{UIRoute: "POST /platform/accounts/{account}/operator", UIHandler: "platformOperator", ServiceMethod: "SetOperator",
		APIRoute: "PUT /v1/platform/accounts/{account}/operator", APIHandler: "handleSetOperator", CLI: "platform accounts operator"},
	{UIRoute: "POST /platform/accounts/{account}/unlock", UIHandler: "platformUnlock", ServiceMethod: "UnlockAccount",
		APIRoute: "POST /v1/platform/accounts/{account}/unlock", APIHandler: "handleUnlockAccount", CLI: "platform accounts unlock"},
	{UIRoute: "POST /platform/accounts/{account}/reset-totp", UIHandler: "platformResetTOTP", ServiceMethod: "ResetTOTP",
		APIRoute: "POST /v1/platform/accounts/{account}/reset-totp", APIHandler: "handleResetTOTP", CLI: "platform accounts reset-totp"},
	{UIRoute: "POST /platform/audit/accept", UIHandler: "platformAcceptAudit", ServiceMethod: "AcceptAuditBreak",
		APIRoute: "POST /v1/platform/audit/accept", APIHandler: "handleAcceptAuditBreak", CLI: "platform audit accept"},
	{UIRoute: "POST /platform/nodes/{node}/grant", UIHandler: "platformGrantNode", ServiceMethod: "GrantNode",
		APIRoute: "PUT /v1/platform/nodes/{node}/grants/{org}", APIHandler: "handleGrantNode", CLI: "platform nodes grant"},
	{UIRoute: "POST /platform/nodes/{node}/revoke", UIHandler: "platformRevokeNode", ServiceMethod: "RevokeNodeGrant",
		APIRoute: "DELETE /v1/platform/nodes/{node}/grants/{org}", APIHandler: "handleRevokeNodeGrant", CLI: "platform nodes revoke"},
	{UIRoute: "POST /platform/hosts", UIHandler: "platformAssignHost", ServiceMethod: "AssignHost",
		APIRoute: "PUT /v1/platform/hosts/{host}", APIHandler: "handleAssignHost", CLI: "platform hosts assign"},
	{UIRoute: "POST /platform/hosts/{host}/unassign", UIHandler: "platformUnassignHost", ServiceMethod: "UnassignHost",
		APIRoute: "DELETE /v1/platform/hosts/{host}", APIHandler: "handleUnassignHost", CLI: "platform hosts unassign"},
	{UIRoute: "POST /platform/secrets", UIHandler: "platformSetSecret", ServiceMethod: "SetPlatformSecret",
		APIRoute: "PUT /v1/platform/secrets/{name}", APIHandler: "handleSetPlatformSecret", CLI: "platform secret set"},
	// The box's channels. In this order for the no-secrets sweep, whose
	// sample path names the seeded box webhook ops: it is changed, tested
	// and given a new secret, then removed.
	{UIRoute: "POST /platform/notify/channels", UIHandler: "platformCreateChannel", ServiceMethod: "CreateBoxChannel",
		APIRoute: "POST /v1/platform/notify/channels", APIHandler: "handleCreateBoxChannel", CLI: "platform notify channels add"},
	{UIRoute: "POST /platform/notify/channels/{name}", UIHandler: "platformUpdateChannel", ServiceMethod: "UpdateBoxChannel",
		APIRoute: "PATCH /v1/platform/notify/channels/{name}", APIHandler: "handleUpdateBoxChannel", CLI: "platform notify channels set"},
	{UIRoute: "POST /platform/notify/channels/{name}/test", UIHandler: "platformTestChannel", ServiceMethod: "TestBoxChannel",
		APIRoute: "POST /v1/platform/notify/channels/{name}/test", APIHandler: "handleTestBoxChannel", CLI: "platform notify channels test"},
	{UIRoute: "POST /platform/notify/channels/{name}/secret", UIHandler: "platformRotateWebhookSecret", ServiceMethod: "RotateBoxWebhookSecret",
		APIRoute: "POST /v1/platform/notify/channels/{name}/secret", APIHandler: "handleRotateBoxWebhookSecret", CLI: "platform notify channels rotate-secret"},
	{UIRoute: "POST /platform/notify/channels/{name}/delete", UIHandler: "platformDeleteChannel", ServiceMethod: "DeleteBoxChannel",
		APIRoute: "DELETE /v1/platform/notify/channels/{name}", APIHandler: "handleDeleteBoxChannel", CLI: "platform notify channels remove"},
	{UIRoute: "POST /platform/cleanup/{node}", UIHandler: "platformRequestCleanup", ServiceMethod: "RequestCleanup",
		APIRoute: "POST /v1/platform/cleanup/{node}", APIHandler: "handleRequestCleanup", CLI: "platform cleanup run"},
	{UIRoute: "POST /platform/nodes/{node}/verifier-key", UIHandler: "platformReplaceVerifierKey", ServiceMethod: "ReplaceVerifierKey",
		APIRoute: "POST /v1/platform/nodes/{node}/verifier-key", APIHandler: "handleReplaceVerifierKey", CLI: "platform verifier-key replace"},
	{UIRoute: "POST /account/totp/rotate", UIHandler: "rotateTOTP", ServiceMethod: "RotateTOTP",
		APIRoute: "POST /v1/account/totp/rotate", APIHandler: "handleRotateTOTP", CLI: "account rotate-totp"},
	{UIRoute: "POST /account/totp/rotate/confirm", UIHandler: "confirmRotateTOTP", ServiceMethod: "ConfirmRotateTOTP",
		APIRoute: "POST /v1/account/totp/rotate/confirm", APIHandler: "handleConfirmRotateTOTP", CLI: "account rotate-totp"},
	{UIRoute: "POST /account/password", UIHandler: "changePassword", ServiceMethod: "ChangePassword",
		APIRoute: "POST /v1/account/password", APIHandler: "handleChangePassword", CLI: "account password"},
	{UIRoute: "POST /invite", UIHandler: "acceptInvite", ServiceMethod: "AcceptInvite",
		APIRoute: "POST /v1/invites/accept", APIHandler: "handleAcceptInvite", CLI: "accept-invite"},
	{UIRoute: "POST /invite/join", UIHandler: "joinOrg", ServiceMethod: "JoinOrg",
		APIRoute: "POST /v1/account/join", APIHandler: "handleJoinOrg", CLI: "accept-invite"},
	{UIRoute: "POST /orgs", UIHandler: "createOrg", ServiceMethod: "CreateOrg",
		APIRoute: "POST /v1/orgs", APIHandler: "handleCreateOrg", CLI: "orgs create"},
	{UIRoute: "POST /org/rename", UIHandler: "renameOrg", ServiceMethod: "RenameOrg",
		APIRoute: "PATCH /v1/org", APIHandler: "handleRenameOrg", CLI: "orgs rename"},
	{UIRoute: "POST /org/delete", UIHandler: "deleteOrg", ServiceMethod: "DeleteOrg",
		APIRoute: "DELETE /v1/org", APIHandler: "handleDeleteOrg", CLI: "orgs delete"},
	// Last: a valid rename or move in the no-secrets sweep takes galerie
	// away from the rows after it.
	{UIRoute: "POST /apps/{app}/remove", UIHandler: "removeApp", ServiceMethod: "RemoveApp",
		APIRoute: "POST /v1/apps/{app}/remove", APIHandler: "handleRemoveApp", CLI: "apps remove"},
	{UIRoute: "POST /apps/{app}/rename", UIHandler: "renameApp", ServiceMethod: "RenameApp",
		APIRoute: "POST /v1/apps/{app}/rename", APIHandler: "handleRenameApp", CLI: "apps rename"},
	{UIRoute: "POST /apps/{app}/move", UIHandler: "moveApp", ServiceMethod: "MoveApp",
		APIRoute: "POST /v1/apps/{app}/move", APIHandler: "handleMoveApp", CLI: "apps move"},
	// Notifications. In this order for the no-secrets sweep, whose sample
	// path names the seeded webhook channel ops: it is changed,
	// tested and given a new secret before it is removed.
	{UIRoute: "POST /notify/channels", UIHandler: "createChannel", ServiceMethod: "CreateChannel",
		APIRoute: "POST /v1/notify/channels", APIHandler: "handleCreateChannel", CLI: "notify channels add"},
	{UIRoute: "POST /notify/channels/{name}", UIHandler: "updateChannel", ServiceMethod: "UpdateChannel",
		APIRoute: "PATCH /v1/notify/channels/{name}", APIHandler: "handleUpdateChannel", CLI: "notify channels set"},
	{UIRoute: "POST /notify/channels/{name}/test", UIHandler: "testChannel", ServiceMethod: "TestChannel",
		APIRoute: "POST /v1/notify/channels/{name}/test", APIHandler: "handleTestChannel", CLI: "notify channels test"},
	{UIRoute: "POST /notify/channels/{name}/secret", UIHandler: "rotateWebhookSecret", ServiceMethod: "RotateWebhookSecret",
		APIRoute: "POST /v1/notify/channels/{name}/secret", APIHandler: "handleRotateWebhookSecret", CLI: "notify channels rotate-secret"},
	{UIRoute: "POST /notify/rules", UIHandler: "createRule", ServiceMethod: "SaveRule",
		APIRoute: "PUT /v1/notify/rules/{name}", APIHandler: "handleSaveRule", CLI: "notify rules set"},
	{UIRoute: "POST /notify/rules/{name}", UIHandler: "saveRule", ServiceMethod: "SaveRule",
		APIRoute: "PUT /v1/notify/rules/{name}", APIHandler: "handleSaveRule", CLI: "notify rules set"},
	{UIRoute: "POST /notify/rules/{name}/delete", UIHandler: "deleteRule", ServiceMethod: "DeleteRule",
		APIRoute: "DELETE /v1/notify/rules/{name}", APIHandler: "handleDeleteRule", CLI: "notify rules remove"},
	{UIRoute: "POST /account/email", UIHandler: "setAccountEmail", ServiceMethod: "SetAccountEmail",
		APIRoute: "PUT /v1/account/email", APIHandler: "handleSetAccountEmail", CLI: "account email set"},
	{UIRoute: "POST /account/email/verify", UIHandler: "verifyAccountEmail", ServiceMethod: "VerifyAccountEmail",
		APIRoute: "POST /v1/account/email/verify", APIHandler: "handleVerifyAccountEmail", CLI: "account email verify"},
	{UIRoute: "POST /notifications/read", UIHandler: "markRead", ServiceMethod: "MarkRead",
		APIRoute: "POST /v1/notifications/read", APIHandler: "handleMarkRead", CLI: "notifications read"},
	{UIRoute: "POST /notifications/mutes", UIHandler: "setMute", ServiceMethod: "SetMute",
		APIRoute: "POST /v1/notify/mutes", APIHandler: "handleSetMute", CLI: "notify mute"},
	{UIRoute: "POST /notifications/mutes/{id}/delete", UIHandler: "deleteMute", ServiceMethod: "DeleteMute",
		APIRoute: "DELETE /v1/notify/mutes/{id}", APIHandler: "handleDeleteMute", CLI: "notify unmute"},
	{UIRoute: "POST /notify/channels/{name}/delete", UIHandler: "deleteChannel", ServiceMethod: "DeleteChannel",
		APIRoute: "DELETE /v1/notify/channels/{name}", APIHandler: "handleDeleteChannel", CLI: "notify channels remove"},
}

// parityExempt are the state-changing UI routes that are not service
// operations, each with the reason: they manage the browser's own session.
var parityExempt = map[string]string{
	"POST /sign-in":                      "starts a browser session from an account, password and code; the API and CLI sign in to get a token (`sheerglass login`)",
	"POST /sign-out":                     "ends this browser's session; the API and CLI have no session",
	"POST /sign-out-everywhere":          "ends every browser session of the account; the API and CLI have no session",
	"POST /enrol":                        "the first sign-in of an account whose authenticator is not confirmed (or was reset); the API and CLI do it with `sheerglass login --confirm` (POST /v1/account/totp)",
	"POST /org/switch":                   "moves this browser's session to another of the account's organisations; the API's and CLI's token is bound to one (`sheerglass org use`)",
	"POST /device":                       "a person's consent to an agent's device code: given in the browser only, on purpose (a token, an agent's above all, never grants consent); `sheerglass login --agent` sends the person here",
	"POST /apps/{app}/secrets/prove":     "a person re-proves their authenticator in this browser session (showing a secret's value needs a sign-in or a code from the last 15 minutes); a token is not asked, and an agent's reveal is held for the person",
	"POST /approvals/reauth":             "a person re-proves their authenticator in this browser session (approving needs a code from the last 5 minutes); the API and CLI have no session, and an agent never approves (neverForAgents)",
	"POST /approvals/{id}/approve":       "a person's approval of their agent's held request: given in the browser only, on purpose (a token, an agent's above all, never approves); the CLI waits for it (`sheerglass approvals wait`)",
	"POST /approvals/{id}/fill":          "a person types the value an agent asked for (a fill-in request): in the browser only, on purpose, so the value never passes through the agent; the agent's own call is POST /v1/apps/{app}/secrets/{name}/fill and the CLI's `sheerglass secret fill`",
	"POST /approvals/{id}/deny":          "a person's denial of their agent's held request: given in the browser only, like approving",
	"POST /oauth/authorize":              "a person's consent to a browser or MCP client: the OAuth authorization endpoint, browser only by its nature (a token never grants consent)",
	"POST /account/email/prompt/dismiss": "a UI card's own state",
	"POST /theme":                        "this browser's preference: a cookie, nothing stored",
}

// parityForm is the valid input of a parity route for the no-secrets
// sweep (UI route to form fields); a route without an entry posts nothing.
var parityForm = map[string]url.Values{
	"POST /settings/{group}/preview": {"v.domain": {"example.org"}},
	"POST /settings/{group}":         {"v.domain": {"example.org"}, "v.cloudflare.api_token": {"x"}},
	"POST /nodes/join-token":         {"replace": {""}},
	"POST /nodes/{node}/approve-key": {"key_id": {"k"}},
	"POST /settings/updates":         {"version": {"v9.9.9"}},
	"POST /apps/{app}/env":           {"service": {"web"}, "name": {"NOTE"}, "value": {"hello"}},
	"POST /apps/{app}/env/reset":     {"name": {"web.NOTE"}},
	"POST /apps/{app}/env/confirm":   {"name": {"web.NOTE"}, "sha256": {"00"}},
	// The app secret the no-secrets sweep knows: the answer must not echo it.
	"POST /apps/{app}/secrets":     {"name": {"SESSION_SECRET"}, "value": {"app-s3cret-v4lue-0001"}},
	"POST /secrets/{app}":          {"name": {"SESSION_SECRET"}, "value": {"app-s3cret-v4lue-0001"}},
	"POST /apps/{app}/backups/run": {"resource": {"db"}},
	// Refused: the sample path names no secret that is there.
	"POST /apps/{app}/secrets/{name}/delete": {"plan": {"sha256:x"}, "confirm": {"yes"}},
	// Refused: galerie was deployed.
	"POST /apps/{app}/remove":         {"plan": {"sha256:x"}, "confirm": {"yes"}},
	"POST /secrets/{name}/delete":     {"plan": {"sha256:x"}, "confirm": {"yes"}},
	"POST /secrets/box/{name}/delete": {"plan": {"sha256:x"}, "confirm": {"yes"}},
	"POST /apps/{app}/backups/check":  {"resource": {"db"}},
	"POST /backups/run":               {"app": {"galerie"}, "resource": {"db"}},
	"POST /backups/check":             {"app": {"galerie"}, "resource": {"db"}, "full": {"true"}},
	// A box secret's name in the default organisation: refused (an
	// operator sets it), and the value is not echoed.
	"POST /backups/secrets":            {"name": {"TUNNEL_TOKEN"}, "value": {"backup-v4lue-0001"}},
	"POST /dns/delete":                 {"zone": {"no-such-zone"}, "id": {"x"}, "confirm": {"yes"}},
	"POST /apps/{app}/domains/preview": {"service": {"caddy"}, "name": {"live"}, "zone": {"example.com"}},
	"POST /apps/{app}/domains":         {"service": {"caddy"}, "host": {"live.example.com"}, "confirm": {"yes"}},
	"POST /apps/{app}/domains/reset":   {"service": {"caddy"}, "confirm": {"yes"}},
	"POST /apps/{app}/jobs/{job}/run":  {"confirm": {"yes"}},
	// The preview changes nothing; a change without the from of a list the
	// page showed is refused.
	"POST /apps/{app}/access/preview": {"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}},
	"POST /apps/{app}/access":         {"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}, "confirm": {"yes"}},
	"POST /apps/{app}/access/clear":   {"service": {"caddy"}, "confirm": {"yes"}},
	"POST /apps/{app}/runs/{id}/stop": {"confirm": {"yes"}},
	// Previews: nothing is deployed without the preview's digest.
	"POST /apps/{app}/deploy": {"spec": {"name: galerie\nservices:\n  web:\n    image: nginx:1.27\n"}},
	"POST /deploy":            {"spec": {"name: shop\nservices:\n  site:\n    image: nginx:1.27\n"}},
	"POST /apps/{app}/runs":   {"service": {"web"}, "command": {"echo\nhello"}},
	// The sample path names no resource or volume of galerie: refused
	// before any node is asked.
	"POST /apps/{app}/resources/{resource}/import": {"source": {"backup"}, "from_backup": {"local"}, "confirm": {"yes"}},
	"POST /apps/{app}/volumes/{volume}/copy":       {"path": {"x"}},
	"POST /apps/{app}/resources/{resource}/query":  {"sql": {"select 1"}},
	"POST /apps/{app}/rename":                      {"name": {"perline"}},
	// The fixture has no second organisation: the move is refused, and its
	// answer still must not carry a secret.
	"POST /apps/{app}/move": {"to": {"acme"}, "name": {"perline"}, "plan": {"sha256:x"}, "understand": {"yes"}},
	// An unknown member: the page answers with its refusal, and no member
	// changes.
	"POST /members/{account}/access":        {"role": {"viewer"}},
	"POST /members/{account}/access/remove": {"confirm": {"yes"}, "app": {"galerie"}},
	"POST /members/{account}/remove":        {"confirm": {"yes"}},
	"POST /members/invite":                  {"role": {"viewer"}},
	"POST /members/invites/{id}/revoke":     {},
	"POST /org/leave":                       {},
	"POST /tokens":                          {"name": {"ci"}, "scope": {"read"}, "expires": {"2592000"}},
	"POST /tokens/{id}/revoke":              {"confirm": {"yes"}},
	"POST /grants/{id}/revoke":              {"confirm": {"yes"}},
	// The valid variant of rotate is built per post (parityDynamic): a
	// current code is good once. Confirm gets a wrong code: the new seed
	// is shown once, so the sweep cannot know it.
	"POST /account/totp/rotate/confirm": {"code": {"000000"}},
	// A change gets a wrong code: a real one would end the sweep's other
	// sign-ins.
	"POST /account/password": {"password": {uiPassword}, "code": {"000000"}, "new_password": {"a long enough new password"}, "new_password_again": {"a long enough new password"}},
	"POST /invite":           {"code": {"no-such-invite"}, "name": {"newbie"}, "password": {"a long enough password"}},
	// Like POST /invite, an unknown code: a join, like a new organisation,
	// answers with a redirect alone and moves the session, which the
	// sweep after the parity posts still reads; a taken slug answers with
	// the Account page and its refusal.
	"POST /invite/join": {"code": {"no-such-invite"}},
	"POST /orgs":        {"slug": {"default"}, "name": {"Taken"}},
	// The name alone: the slug stays. The default organisation cannot be
	// deleted: the answer is the Account page with the refusal.
	"POST /org/rename": {"name": {"Default"}},
	"POST /org/delete": {"confirm": {"default"}},
	// An unknown account: the answer is the page with its refusal.
	"POST /platform/invites":                       {"reason": {"a second operator for the rota"}, "confirm": {"yes"}},
	"POST /platform/invites/{id}/revoke":           {},
	"POST /platform/accounts/{account}/operator":   {"reason": {"covering the rota"}, "on": {"true"}, "confirm": {"yes"}},
	"POST /platform/accounts/{account}/unlock":     {"reason": {"locked out"}, "confirm": {"yes"}},
	"POST /platform/accounts/{account}/reset-totp": {"reason": {"lost phone"}, "confirm": {"yes"}},
	// Nothing is wrong with the logs: refused.
	"POST /platform/audit/accept": {"log_id": {"x"}, "problems_id": {"x"}, "reason": {"restored a backup"}},
	// The fixture's node and host: the grant exists already; the revoke is
	// refused while the organisation uses the node; the host lies in no
	// managed zone. Each answer is the page with its note or refusal.
	"POST /platform/nodes/{node}/grant":    {"org": {"default"}},
	"POST /platform/nodes/{node}/revoke":   {"org": {"default"}, "confirm": {"yes"}},
	"POST /platform/hosts":                 {"host": {"shop.example.com"}, "org": {"default"}},
	"POST /platform/hosts/{host}/unassign": {"confirm": {"yes"}},
	// Not a box secret: refused, and the value is not echoed.
	"POST /platform/secrets": {"name": {"NOT_A_BOX_SECRET"}, "value": {"platform-v4lue-0001"}},
	// A new box channel whose URL carries a token the sweep knows (the
	// htmx post is refused: the name is taken); the seeded box webhook ops
	// turned on, tested, given a new secret (shown once), then removed.
	"POST /platform/notify/channels":               {"service": {"generic"}, "name": {"pager"}, "url": {"generic://hooks.example.net/typed-b0x-t0ken-0008"}},
	"POST /platform/notify/channels/{name}":        {"enabled": {"on"}},
	"POST /platform/notify/channels/{name}/secret": {"confirm": {"yes"}},
	"POST /platform/notify/channels/{name}/delete": {"confirm": {"yes"}},
	// A new channel whose URL carries a token the sweep knows (the htmx
	// post is refused: the name is taken); the seeded webhook ops
	// turned on, tested, given a new secret (shown once), then removed
	// once the rule that sends to it is.
	"POST /notify/channels":               {"service": {"generic"}, "name": {"pager"}, "url": {"generic://hooks.example.net/typed-ch4nnel-t0ken-0006"}},
	"POST /notify/channels/{name}":        {"enabled": {"on"}},
	"POST /notify/channels/{name}/secret": {"confirm": {"yes"}},
	"POST /notify/channels/{name}/delete": {"confirm": {"yes"}},
	"POST /notify/rules":                  {"name": {"crit"}, "severity": {"critical"}, "role": {"owner"}, "channel": {"pager"}, "enabled": {"yes"}},
	"POST /notify/rules/{name}":           {"severity": {"critical"}, "role": {"owner"}, "channel": {"ops"}, "email": {"yes"}, "enabled": {"yes"}},
	"POST /notify/rules/{name}/delete":    {"confirm": {"yes"}},
	"POST /notifications/read":            {"all": {"yes"}},
	"POST /account/email":                 {"email": {"ada@example.net"}, "code": {"123456"}},
	"POST /account/email/verify":          {"code": {"123456"}},
	"POST /theme":                         {"theme": {"light"}, "back": {"/apps"}},
	"POST /notifications/mutes":           {"kind": {"service.down"}, "for": {"2h"}},
}

// samplePath fills a route pattern's wildcards with sample values.
func samplePath(pattern string) string {
	pattern = strings.ReplaceAll(pattern, "{$}", "")
	return regexp.MustCompile(`\{[^}]+\}`).ReplaceAllStringFunc(pattern, func(w string) string {
		switch w {
		case "{item}": // a checklist item
			return "telemetry"
		case "{group}": // a settings group
			return "general"
		case "{name}": // a notification channel or rule
			return "ops"
		}
		return "galerie"
	})
}

func routeKey(r Route) string { return r.Method + " " + r.Pattern }

func isMutation(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// parsePackage parses the non-test files of dir.
func parsePackage(t *testing.T, dir string) []*ast.File {
	t.Helper()
	files, err := astcheck.ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// callsMethod reports whether the method recv.name declared in files has
// a call to .callee( in its body; found is false if there is no such
// method. That is all it checks: a call exists, not that it is reached or
// what it is given.
func callsMethod(files []*ast.File, recv, name, callee string) (calls, found bool) {
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || fd.Name.Name != name || len(fd.Recv.List) != 1 || fd.Body == nil {
				continue
			}
			star, ok := fd.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if id, ok := star.X.(*ast.Ident); !ok || id.Name != recv {
				continue
			}
			found = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == callee {
						calls = true
					}
				}
				return !calls
			})
			return calls, found
		}
	}
	return false, false
}

func TestCallsMethod(t *testing.T) {
	src := "package p\ntype S struct{}\nfunc (s *S) a() { s.svc.Do(1) }\nfunc (s *S) b() { s.svc.Other() }\nfunc (s S) c() { s.Do() }\n"
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := []*ast.File{f}
	for _, c := range []struct {
		name         string
		calls, found bool
	}{{"a", true, true}, {"b", false, true}, {"c", false, false}, {"d", false, false}} {
		if calls, found := callsMethod(files, "S", c.name, "Do"); calls != c.calls || found != c.found {
			t.Errorf("%s: calls %v found %v, want %v %v", c.name, calls, found, c.calls, c.found)
		}
	}
}

// cliUsage is the CLI's usage text.
func cliUsage(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	c := cli.New()
	c.Stdout, c.Stderr = &out, &out
	if code := c.Run(context.Background(), []string{"help"}); code != 0 {
		t.Fatalf("sheerglass help: exit %d", code)
	}
	return out.String()
}

// inUsage reports whether command is one of the commands usage lists.
func inUsage(usage, command string) bool {
	if command == "" {
		return false
	}
	for _, line := range strings.Split(usage, "\n") {
		line = strings.TrimPrefix(line, "  ")
		if line == command || strings.HasPrefix(line, command+" ") {
			return true
		}
	}
	return false
}

func TestParity(t *testing.T) {
	f := newUIFixture(t)
	uiRoutes := f.ui.Routes()
	apiRoutes := api.Routes()
	uiFiles := parsePackage(t, ".")
	apiFiles := parsePackage(t, filepath.Join("..", "api"))
	usage := cliUsage(t)

	have := map[string]bool{}
	for _, r := range uiRoutes {
		have[routeKey(r)] = true
	}
	inParity := map[string]bool{}
	for _, row := range parity {
		if inParity[row.UIRoute] {
			t.Errorf("parity: %s has two rows", row.UIRoute)
		}
		inParity[row.UIRoute] = true
		if !have[row.UIRoute] {
			t.Errorf("parity row %s: not a UI route", row.UIRoute)
		}
		if _, ok := parityExempt[row.UIRoute]; ok {
			t.Errorf("parity: %s is both a row and exempt", row.UIRoute)
		}
	}
	for e := range parityExempt {
		if !have[e] {
			t.Errorf("parityExempt %s: not a UI route", e)
		}
	}

	// Every state-changing UI route has a row or is exempt.
	for _, r := range uiRoutes {
		if !isMutation(r.Method) {
			continue
		}
		if _, exempt := parityExempt[routeKey(r)]; !inParity[routeKey(r)] && !exempt {
			k := routeKey(r)
			t.Errorf("%s changes state but has no parity row and is not in parityExempt", k)
		}
	}

	for _, row := range parity {
		if !slices.Contains(apiRoutes, row.APIRoute) {
			t.Errorf("%s: API route %q is not in api.Routes()", row.UIRoute, row.APIRoute)
		}
		if calls, found := callsMethod(uiFiles, "UI", row.UIHandler, row.ServiceMethod); !found {
			t.Errorf("%s: no method (*UI).%s", row.UIRoute, row.UIHandler)
		} else if !calls {
			t.Errorf("%s: (*UI).%s does not call .%s(", row.UIRoute, row.UIHandler, row.ServiceMethod)
		}
		if calls, found := callsMethod(apiFiles, "Server", row.APIHandler, row.ServiceMethod); !found {
			t.Errorf("%s: no method (*api.Server).%s", row.UIRoute, row.APIHandler)
		} else if !calls {
			t.Errorf("%s: (*api.Server).%s does not call .%s(", row.UIRoute, row.APIHandler, row.ServiceMethod)
		}
		if !inUsage(usage, row.CLI) {
			t.Errorf("%s: CLI command %q is not in the CLI usage text", row.UIRoute, row.CLI)
		}
	}
}

// mutationRoutes are the parity and exempt routes, as Routes.
func mutationRoutes(t *testing.T, u *UI) []Route {
	t.Helper()
	var out []Route
	for _, r := range u.Routes() {
		if isMutation(r.Method) {
			out = append(out, r)
		}
	}
	return out
}

// auditCount is how many audit entries the org has.
func (f *uiFixture) auditCount(t *testing.T) int {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

// Without the CSRF token every state-changing route refuses with 403 and
// changes nothing, whatever its Origin; a null, empty or missing Origin is
// refused even with the token. The routes without a session (sign-in,
// invite, authenticator) have no token, so only their Origin is checked.
func TestCSRFSweep(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	token := f.csrf()
	before := f.auditCount(t)

	for _, r := range mutationRoutes(t, f.ui) {
		key := routeKey(r)
		if publicOnly[r.Pattern] { // not on this private UI: TestConsentCSRF
			continue
		}
		path := samplePath(r.Pattern)
		var form url.Values
		if v, ok := parityForm[key]; ok {
			form = v
		}
		withToken := url.Values{"csrf": {token}}
		for k, v := range form {
			withToken[k] = v
		}
		if !publicRoutes[key] {
			noToken := url.Values{}
			for k, v := range form {
				noToken[k] = v
			}
			if res := f.postForm(t, c, path, f.origin(), noToken, nil); res.StatusCode != http.StatusForbidden {
				t.Errorf("%s without a CSRF token: status %d, want 403", key, res.StatusCode)
			}
			if res := f.postForm(t, c, path, f.origin(), noToken, map[string]string{"X-CSRF-Token": "wrong"}); res.StatusCode != http.StatusForbidden {
				t.Errorf("%s with a wrong CSRF token: status %d, want 403", key, res.StatusCode)
			}
		}
		for _, origin := range []string{"null", "", "http://elsewhere.example"} {
			if res := f.postForm(t, c, path, origin, withToken, nil); res.StatusCode != http.StatusForbidden {
				t.Errorf("%s with Origin %q: status %d, want 403", key, origin, res.StatusCode)
			}
		}
	}

	if !f.signedIn(t, c) {
		t.Error("the sweep ended the session")
	}
	if got := f.auditCount(t); got != before {
		t.Errorf("the sweep wrote %d audit entries, want none", got-before)
	}
}

// A failed sign-in leaves the browser's existing valid session intact.
func TestFailedSignInKeepsSession(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	cookie := f.cookie
	res := f.postForm(t, c, "/sign-in", f.origin(), url.Values{"account": {"dana"}, "password": {"wrong-" + strings.Repeat("q", 37)}, "code": {"000000"}}, nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", res.StatusCode)
	}
	if sc := sessionCookie(res); sc != nil && sc.MaxAge < 0 {
		t.Error("the failed sign-in cleared the session cookie")
	}
	if !f.signedIn(t, c) {
		t.Error("the failed sign-in ended the existing session")
	}
	if _, err := f.sessions.Lookup(context.Background(), cookie); err != nil {
		t.Errorf("the existing session is gone: %v", err)
	}
}

// The row checks work against the real tree, not only a snippet.
func TestRowChecksAgainstRealTree(t *testing.T) {
	apiFiles := parsePackage(t, filepath.Join("..", "api"))
	if calls, found := callsMethod(apiFiles, "Server", "handleBackupRun", "RunBackup"); !found || !calls {
		t.Errorf("handleBackupRun calling RunBackup: found %v, calls %v", found, calls)
	}
	if calls, _ := callsMethod(apiFiles, "Server", "handleBackupRun", "Deploy"); calls {
		t.Error("handleBackupRun reported calling Deploy")
	}
	usage := cliUsage(t)
	if !inUsage(usage, "settings set") {
		t.Error(`"settings set" is not in the usage text`)
	}
	if inUsage(usage, "set") {
		t.Error(`"set" alone matched the usage text`)
	}
}
