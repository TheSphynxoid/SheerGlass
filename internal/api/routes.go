package api

import (
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// route is one API route, declared once: everything the server, the guard
// tests, the agent gate and the API reference know of a route is here.
type route struct {
	// pattern is "METHOD /path", as http.ServeMux takes it.
	pattern string
	// access is who may call it (TestRoutePermCoversReachedMethods keeps it
	// at least what the service methods its handler reaches need).
	access access
	// class is the listeners that serve it (class.go).
	class Class
	// method is, for a perm route, the *Service method whose risk rule
	// judges an agent's request to it (RiskRules). The handler reaches it
	// (TestRouteMethodMatchesReach); a route that names a method with no
	// risk reaches only such methods. Other routes name none.
	method string
	// h is the handler.
	h func(*Server, http.ResponseWriter, *http.Request, principal)
	// doc is what the API reference says of it (openapi.go): checked
	// against the handler's source (TestRouteDocsMatchHandlers).
	doc routeDoc
}

// routeTable is every API route. NewServer registers it and Routes lists it,
// so the two cannot drift apart. PUT and DELETE on a domain name SetDomain
// and ResetDomain.
var routeTable = []route{
	{pattern: "GET /v1/info", access: needsAny(authz.AppRead), class: ClassPublic, method: "Info", h: (*Server).handleInfo,
		doc: routeDoc{Summary: "The server's registry, domain, version, API version, capabilities and routes.", Out: []any{Info{}}}},
	// Apps and deploys.
	{pattern: "POST /v1/apps/{app}/deploy", access: needsApp(authz.Deploy), class: ClassPublic, method: "Deploy", h: (*Server).handleDeploy,
		doc: routeDoc{Summary: "Deploy an app from its spec and built images.", In: DeployRequest{}, Out: []any{DeployResponse{}}}},
	{pattern: "POST /v1/apps/{app}/redeploy", access: needsApp(authz.Deploy), class: ClassPublic, method: "Redeploy", h: (*Server).handleRedeploy,
		doc: routeDoc{Summary: "Redeploy an app: its current deployment again, or an earlier one (a rollback).",
			In: RedeployRequest{}, Out: []any{RedeployResponse{}}, Query: []queryParam{qDryRun},
			Note: "With dry_run the answer carries only the plan."}},
	{pattern: "GET /v1/deployments/{id}", access: needsAny(authz.AppRead), class: ClassPublic, method: "Deployment", h: (*Server).handleDeployment,
		doc: routeDoc{Summary: "One deployment's state.", Out: []any{DeploymentStatus{}}}},
	{pattern: "GET /v1/apps", access: needsAny(authz.AppRead), class: ClassPublic, method: "Apps", h: (*Server).handleApps,
		doc: routeDoc{Summary: "The apps the caller reaches.", Out: []any{[]AppSummary{}}}},
	{pattern: "GET /v1/ps", access: needsAny(authz.AppRead), class: ClassPublic, method: "PS", h: (*Server).handlePS,
		doc: routeDoc{Summary: "The organisation's containers across its nodes.", Out: []any{[]PSRow{}}, Query: []queryParam{qPSApp, qPSNode}}},
	{pattern: "GET /v1/apps/{app}", access: needsApp(authz.AppRead), class: ClassPublic, method: "App", h: (*Server).handleApp,
		doc: routeDoc{Summary: "One app: its services, containers, recent deployments and warnings.", Out: []any{AppDetail{}}}},
	{pattern: "GET /v1/apps/{app}/deployments", access: needsApp(authz.AppRead), class: ClassPublic, method: "Deployments", h: (*Server).handleDeployments,
		doc: routeDoc{Summary: "An app's deployments, newest first.", Out: []any{[]Deployment{}}, Query: []queryParam{q("limit", "integer", "At most this many deployments (0: all).")}}},
	{pattern: "GET /v1/apps/{app}/secrets", access: needsApp(authz.AppRead), class: ClassPublic, method: "ListSecrets", h: (*Server).handleSecrets,
		doc: routeDoc{Summary: "An app's secrets: names and state, never values.", Out: []any{[]SecretInfo{}}}},
	{pattern: "GET /v1/apps/{app}/env", access: needsApp(authz.EnvRead), class: ClassPublic, method: "Env", h: (*Server).handleEnv,
		doc: routeDoc{Summary: "An app's environment, per service.", Out: []any{EnvResponse{}}}},
	{pattern: "PUT /v1/apps/{app}/env/{name}", access: needsApp(authz.EnvWrite), class: ClassPublic, method: "SetEnv", h: (*Server).handleSetEnv,
		doc: routeDoc{Summary: "Set an environment variable for the app's next deploy.", In: ValueRequest{}}},
	{pattern: "DELETE /v1/apps/{app}/env/{name}", access: needsApp(authz.EnvWrite), class: ClassPublic, method: "ResetEnv", h: (*Server).handleResetEnv,
		doc: routeDoc{Summary: "Reset an environment variable to the spec's value."}},
	{pattern: "PUT /v1/apps/{app}/domains/{service}", access: needsApp(authz.DomainWrite, authz.AppRead), class: ClassPublic, method: "SetDomain", h: (*Server).handleDomain,
		doc: routeDoc{Summary: "Serve a service at another host.", In: ValueRequest{},
			Out:   []any{DomainChangeResponse{}, DomainPlan{}},
			Query: []queryParam{qDryRun, q("delete_old", "boolean", "true: delete the old host's DNS record.")},
			Note:  "With dry_run the answer is the plan (DomainPlan)."}},
	{pattern: "DELETE /v1/apps/{app}/domains/{service}", access: needsApp(authz.DomainWrite, authz.AppRead), class: ClassPublic, method: "ResetDomain", h: (*Server).handleDomain,
		doc: routeDoc{Summary: "Serve a service at its spec's host again.", In: ValueRequest{},
			Out:   []any{DomainChangeResponse{}, DomainPlan{}},
			Query: []queryParam{qDryRun, q("delete_old", "boolean", "true: delete the old host's DNS record.")},
			Note:  "The body is optional. With dry_run the answer is the plan (DomainPlan)."}},
	{pattern: "PUT /v1/apps/{app}/secrets/{name}", access: needsApp(authz.SecretsWrite), class: ClassPublic, method: "SetSecret", h: (*Server).handleSetSecret,
		doc: routeDoc{Summary: "Set a secret, from a value or piped from another app's secret.", In: SecretValueRequest{},
			Note: "Setting a platform secret answers a Sheerglass-Notice header."}},
	{pattern: "POST /v1/apps/{app}/secrets/{name}/reveal", access: needsApp(authz.SecretsRead), class: ClassPublic, method: "RevealSecret", h: (*Server).handleReveal,
		doc: routeDoc{Summary: "Reveal a secret's value.", Out: []any{RevealResponse{}}}},
	{pattern: "POST /v1/apps/{app}/secrets/{name}/fill", access: needsApp(authz.SecretsWrite), class: ClassPublic, method: "RequestSecretFill", h: (*Server).handleSecretFill,
		doc: routeDoc{Summary: "Ask a person to type a secret's value (an agent's request; held for the person)."}},
	{pattern: "GET /v1/apps/{app}/logs", access: needsApp(authz.LogsRead), class: ClassPublic, method: "Logs", h: (*Server).handleLogs,
		doc: routeDoc{Summary: "An app's logs, as text.", RawOut: "text/plain",
			Query: []queryParam{q("service", "string", "Only this service (or resource)."),
				q("since", "string", "How far back, as a duration (1h, 15m); 1h by default."),
				q("follow", "boolean", "true: keep the stream open for new lines.")}}},
	{pattern: "GET /v1/apps/{app}/metrics", access: needsApp(authz.AppRead), class: ClassPublic, method: "Metrics", h: (*Server).handleMetrics,
		doc: routeDoc{Summary: "An app's metrics: the latest values, or a series over a range.",
			Out: []any{MetricsSummary{}, Series{}}, Query: []queryParam{q("range", "string", "A duration (1h, 24h): answer the series over it.")},
			Note: "With range the answer is a Series."}},
	{pattern: "GET /v1/status", access: needsAny(authz.AppRead), class: ClassPublic, method: "Status", h: (*Server).handleStatus,
		doc: routeDoc{Summary: "The organisation's apps, backups, nodes and warnings at a glance.", Out: []any{Status{}}}},
	// The audit log.
	{pattern: "GET /v1/audit", access: needsAny(authz.AuditRead), class: ClassPublic, method: "Audit", h: (*Server).handleAudit,
		doc: routeDoc{Summary: "The organisation's audit log.", Out: []any{AuditResponse{}},
			Query: []queryParam{qAction, qTarget, qActor, qSource, q("app", "string", "Only entries on this app."), qOrder,
				q("before", "integer", "Only entries before this sequence number (a page)."), qLimit,
				q("verify", "boolean", "true: also verify the hash chain.")}}},
	{pattern: "GET /v1/audit/verify", access: needsOrg(authz.AuditRead), class: ClassPublic, method: "VerifyAudit", h: (*Server).handleAuditVerify,
		doc: routeDoc{Summary: "Verify the audit log's hash chain.", Out: []any{AuditVerifyResponse{}}}},
	// The box.
	{pattern: "POST /v1/recovery-key/confirm", access: needsOrg(authz.OrgWrite), class: ClassPrivate, method: "ConfirmRecoveryKey", h: (*Server).handleConfirmRecoveryKey,
		doc: routeDoc{Summary: "Confirm the recovery key is stored offline."}},
	{pattern: "POST /v1/upgrades", access: orgOperator, class: ClassPrivate, method: "RecordUpgrade", h: (*Server).handleRecordUpgrade,
		doc: routeDoc{Summary: "Record an upgrade of the box (the upgrader's call).", In: UpgradeRecord{}}},
	{pattern: "GET /v1/update", access: needsOrg(authz.OrgRead), class: ClassPrivate, method: "UpdateInfo", h: (*Server).handleUpdateInfo,
		doc: routeDoc{Summary: "The running version and the newest release.", Out: []any{UpdateInfo{}}}},
	{pattern: "POST /v1/update", access: orgOperator, class: ClassPrivate, method: "RequestUpdate", h: (*Server).handleRequestUpdate,
		doc: routeDoc{Summary: "Ask the box to install a release.", In: UpdateRequest{}, Status: http.StatusAccepted}},
	{pattern: "POST /v1/join-tokens", access: orgOperator, class: ClassPrivate, method: "MintJoinToken", h: (*Server).handleJoinToken,
		doc: routeDoc{Summary: "Mint a token a new node joins with.", In: JoinTokenRequest{}, Out: []any{JoinTokenResponse{}}}},
	// The node protocol (agents only).
	{pattern: "POST /v1/nodes/register", access: anyone, class: ClassPrivate, method: "", h: (*Server).handleRegister,
		doc: routeDoc{Summary: "Register a node with a join token.", In: RegisterRequest{}, Out: []any{RegisterResponse{}}}},
	{pattern: "GET /v1/nodes/{id}/assignment", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleAssignment,
		doc: routeDoc{Summary: "Long-poll the node's assignment.", Out: []any{model.Assignment{}}, Also: []int{http.StatusNoContent},
			Query: []queryParam{q("after", "integer", "The generation the node has: answer only a newer one."),
				qCapRoll, qCapRename, qCapSeal, q("version", "string", "The agent's version.")},
			Note: "204: nothing newer before the poll timed out. A Sheerglass-Report-Request header asks the node to report now."}},
	{pattern: "GET /v1/nodes/{id}/registry-login", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleRegistryLogin,
		doc: routeDoc{Summary: "The node's pull login for an image.", Out: []any{model.RegistryAuth{}}, Also: []int{http.StatusNoContent},
			Query: []queryParam{q("image", "string", "The image to pull."), q("org", "string", "The organisation whose app pulls the image; its own registry login is used."), qCapSeal}, Note: "204: the image needs no login."}},
	{pattern: "POST /v1/nodes/{id}/report", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleReport,
		doc: routeDoc{Summary: "Report the node's actual state and volume usage.", In: Report{}}},
	// Backups and imports.
	{pattern: "GET /v1/backups", access: needsAny(authz.AppRead), class: ClassPublic, method: "Backups", h: (*Server).handleBackups,
		doc: routeDoc{Summary: "Each backed-up resource's latest runs.", Out: []any{[]BackupStatus{}}}},
	{pattern: "POST /v1/backups/run", access: needsAny(authz.Deploy), class: ClassPublic, method: "RunBackup", h: (*Server).handleBackupRun,
		doc: routeDoc{Summary: "Queue a backup of a resource now.", In: BackupRunRequest{}, Out: []any{BackupRunResponse{}}}},
	{pattern: "POST /v1/backups/check", access: needsAny(authz.Deploy), class: ClassPublic, method: "CheckBackup", h: (*Server).handleBackupCheck,
		doc: routeDoc{Summary: "Queue a check of a resource's backups (full: a full check).", In: BackupRunRequest{}, Out: []any{BackupRunResponse{}}}},
	{pattern: "GET /v1/nodes/{id}/backup-requests", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleBackupRequests,
		doc: routeDoc{Summary: "The node's pending on-demand backup runs.", Out: []any{BackupRequestsResponse{}}}},
	{pattern: "POST /v1/nodes/{id}/backups", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleBackupResult,
		doc: routeDoc{Summary: "Report a backup run's outcome.", In: BackupResult{}}},
	{pattern: "POST /v1/apps/{app}/resources/{resource}/import", access: needsApp(authz.DataImport), class: ClassPublic, method: "Import", h: (*Server).handleImport,
		doc: routeDoc{Summary: "Import data into a resource.", In: ImportRequest{}, Out: []any{ImportResponse{}}}},
	{pattern: "GET /v1/imports/{id}", access: needsAny(authz.AppRead), class: ClassPublic, method: "ImportStatus", h: (*Server).handleImportStatus,
		doc: routeDoc{Summary: "One import's state.", Out: []any{ImportStatus{}}}},
	{pattern: "POST /v1/nodes/{id}/imports", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleImportResult,
		doc: routeDoc{Summary: "Report an import's outcome.", In: ImportResult{}}},
	// Runs.
	{pattern: "POST /v1/apps/{app}/runs", access: needsApp(authz.Deploy), class: ClassPublic, method: "StartRun", h: (*Server).handleStartRun,
		doc: routeDoc{Summary: "Run a one-off command in an app's service.", In: RunRequest{}, Out: []any{RunInfo{}}}},
	{pattern: "POST /v1/apps/{app}/jobs/{job}/run", access: needsApp(authz.Deploy), class: ClassPublic, method: "RunJob", h: (*Server).handleRunJob,
		doc: routeDoc{Summary: "Run an app's job now.", Out: []any{RunInfo{}}}},
	{pattern: "GET /v1/apps/{app}/runs", access: needsApp(authz.AppRead), class: ClassPublic, method: "Runs", h: (*Server).handleRuns,
		doc: routeDoc{Summary: "An app's runs.", Out: []any{RunsResponse{}}, Query: []queryParam{q("job", "string", "Only this job's runs.")}}},
	{pattern: "GET /v1/runs/{id}", access: needsAny(authz.AppRead), class: ClassPublic, method: "RunInfo", h: (*Server).handleRunInfo,
		doc: routeDoc{Summary: "One run's state.", Out: []any{RunInfo{}}}},
	{pattern: "GET /v1/runs/{id}/output", access: needsAny(authz.LogsRead), class: ClassPublic, method: "RunOutput", h: (*Server).handleRunOutput,
		doc: routeDoc{Summary: "A run's output from an offset, waiting for more if asked.", Out: []any{RunOutput{}},
			Query: []queryParam{q("from", "integer", "The byte offset to read from."), q("wait", "string", "Wait up to this duration (25s) for new output.")}}},
	{pattern: "POST /v1/runs/{id}/stop", access: needsAny(authz.Deploy), class: ClassPublic, method: "StopRun", h: (*Server).handleStopRun,
		doc: routeDoc{Summary: "Stop a run."}},
	{pattern: "GET /v1/nodes/{id}/runs", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleNodeRuns,
		doc: routeDoc{Summary: "The node's runs to start or stop.", Out: []any{NodeRuns{}}, Query: []queryParam{q("max", "integer", "At most this many runs to claim."), qCapSeal}}},
	{pattern: "POST /v1/nodes/{id}/runs/{run}/started", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleRunStarted,
		doc: routeDoc{Summary: "Report that a run started."}},
	{pattern: "POST /v1/nodes/{id}/runs/{run}/output", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleRunOutputChunk,
		doc: routeDoc{Summary: "Append a chunk of a run's output.", RawIn: "application/octet-stream", Out: []any{RunChunkResult{}},
			Query: []queryParam{q("offset", "integer", "The byte offset of the chunk.")}, Note: "A chunk is at most 1 MiB."}},
	{pattern: "POST /v1/nodes/{id}/runs/{run}/finish", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleRunFinish,
		doc: routeDoc{Summary: "Report a run's end.", In: RunFinish{}}},
	// Volumes.
	{pattern: "GET /v1/apps/{app}/volumes/{volume}/files", access: needsApp(authz.SecretsRead), class: ClassPublic, method: "CopyOut", h: (*Server).handleCopyOut,
		doc: routeDoc{Summary: "Copy a file or directory out of a volume.", RawOut: "application/octet-stream",
			Query: []queryParam{q("path", "string", "The path inside the volume."), q("max", "integer", "The largest body to send, in bytes.")},
			Note:  "X-SheerGlass-Kind says whether the body is a file or a tar."}},
	{pattern: "POST /v1/nodes/{id}/copies/{copy}", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleCopyAnswer,
		doc: routeDoc{Summary: "Upload the file or tar a copy-out asked for.", RawIn: "application/octet-stream",
			Note: "X-SheerGlass-Kind (file or tar) says what the body is; X-SheerGlass-Error refuses the copy instead."}},
	{pattern: "POST /v1/nodes/{id}/logs/{req}", access: nodeOnly, class: ClassNode, method: "", h: (*Server).handleLogsAnswer,
		doc: routeDoc{Summary: "Upload the logs a log read asked for.", RawIn: "text/plain",
			Note: "X-SheerGlass-Error refuses the read instead."}},
	// Settings and DNS.
	{pattern: "GET /v1/settings", access: needsOrg(authz.SettingsRead), class: ClassPrivate, method: "Settings", h: (*Server).handleSettings,
		doc: routeDoc{Summary: "Every setting and its value.", Out: []any{SettingsResponse{}}}},
	{pattern: "GET /v1/settings/{key}", access: needsOrg(authz.SettingsRead), class: ClassPrivate, method: "Setting", h: (*Server).handleSetting,
		doc: routeDoc{Summary: "One setting.", Out: []any{SettingView{}}}},
	{pattern: "PUT /v1/settings", access: needsOrg(authz.SettingsWrite), class: ClassPrivate, method: "SaveSettings", h: (*Server).handlePutSettings,
		doc: routeDoc{Summary: "Change settings.", In: SettingsRequest{}, Out: []any{SettingsResult{}}, Query: []queryParam{qDryRun}}},
	{pattern: "GET /v1/zones", access: needsOrg(authz.OrgRead), class: ClassPrivate, method: "Zones", h: (*Server).handleZones,
		doc: routeDoc{Summary: "The Cloudflare zones the token reaches and which are managed.", Out: []any{ZonesView{}}}},
	{pattern: "GET /v1/dns", access: needsOrg(authz.OrgRead), class: ClassPrivate, method: "DNS", h: (*Server).handleDNS,
		doc: routeDoc{Summary: "The DNS records in the managed zones.", Out: []any{DNSView{}}}},
	{pattern: "DELETE /v1/dns/{zone}/{id}", access: needsOrg(authz.DNSWrite), class: ClassPrivate, method: "DeleteDNS", h: (*Server).handleDeleteDNS,
		doc: routeDoc{Summary: "Delete a DNS record SheerGlass manages and no app uses."}},
	// Organisations and access.
	{pattern: "POST /v1/orgs", access: needsOrg(authz.OrgWrite), class: ClassPublic, method: "CreateOrg", h: (*Server).handleCreateOrg,
		doc: routeDoc{Summary: "Create an organisation.", In: CreateOrgRequest{}, Out: []any{OrgView{}}, Status: http.StatusCreated}},
	{pattern: "PATCH /v1/org", access: needsOrg(authz.OrgWrite), class: ClassPublic, method: "RenameOrg", h: (*Server).handleRenameOrg,
		doc: routeDoc{Summary: "Rename the organisation.", In: RenameOrgRequest{}}},
	{pattern: "DELETE /v1/org", access: needsOrg(authz.OrgDelete), class: ClassPublic, method: "DeleteOrg", h: (*Server).handleDeleteOrg,
		doc: routeDoc{Summary: "Delete the organisation (refused while it has apps or nodes)."}},
	{pattern: "GET /v1/org/members", access: member, class: ClassPublic, method: "Members", h: (*Server).handleMembers,
		doc: routeDoc{Summary: "The organisation's members and their roles.", Out: []any{[]BindingView{}}}},
	{pattern: "PUT /v1/org/members/{account}", access: needsOrg(authz.MembersManage), class: ClassPublic, method: "SetMemberAccess", h: (*Server).handleSetMember,
		doc: routeDoc{Summary: "Give a member a role, on the organisation or one app.", In: AccessRequest{}, Out: []any{MemberChange{}}}},
	{pattern: "DELETE /v1/org/members/{account}", access: needsOrg(authz.MembersManage), class: ClassPublic, method: "RemoveMember", h: (*Server).handleRemoveMember,
		doc: routeDoc{Summary: "Remove a member.", Out: []any{MemberChange{}}}},
	{pattern: "DELETE /v1/org/members/{account}/access", access: needsOrg(authz.MembersManage), class: ClassPublic, method: "RemoveMemberAccess", h: (*Server).handleRemoveAccess,
		doc: routeDoc{Summary: "Remove a member's role on one app.", Out: []any{MemberChange{}},
			Query: []queryParam{q("app", "string", "The app.")}}},
	{pattern: "GET /v1/roles", access: member, class: ClassPublic, method: "Roles", h: (*Server).handleRoles,
		doc: routeDoc{Summary: "The roles and their permissions.", Out: []any{[]RoleView{}}}},
	{pattern: "POST /v1/org/leave", access: member, class: ClassPublic, method: "LeaveOrg", h: (*Server).handleLeave,
		doc: routeDoc{Summary: "Leave the organisation.", Out: []any{MemberChange{}}}},
	{pattern: "POST /v1/org/invites", access: needsOrg(authz.MembersInvite), class: ClassPublic, method: "CreateInvite", h: (*Server).handleInvite,
		doc: routeDoc{Summary: "Invite someone to the organisation.", In: InviteRequest{}, Out: []any{InviteResponse{}}}},
	// The platform (operators only).
	{pattern: "POST /v1/platform/invites", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformInvite,
		doc: routeDoc{Summary: "Invite someone to the box (no organisation).", In: AccountReasonRequest{}, Out: []any{InviteResponse{}}}},
	{pattern: "GET /v1/platform/orgs", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformOrgs,
		doc: routeDoc{Summary: "Every organisation.", Out: []any{[]PlatformOrg{}}}},
	{pattern: "GET /v1/platform/accounts", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformAccounts,
		doc: routeDoc{Summary: "Every account.", Out: []any{[]AccountView{}}}},
	{pattern: "PUT /v1/platform/accounts/{account}/operator", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleSetOperator,
		doc: routeDoc{Summary: "Make an account an operator, or not.", In: OperatorRequest{}}},
	{pattern: "POST /v1/platform/accounts/{account}/unlock", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleUnlockAccount,
		doc: routeDoc{Summary: "Unlock an account locked by failed sign-ins.", In: AccountReasonRequest{}}},
	{pattern: "POST /v1/platform/accounts/{account}/reset-totp", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleResetTOTP,
		doc: routeDoc{Summary: "Reset an account's authenticator.", In: AccountReasonRequest{}}},
	{pattern: "GET /v1/platform/audit", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformAudit,
		doc: routeDoc{Summary: "The platform's audit log.", Out: []any{AuditResponse{}},
			Query: []queryParam{qAction, qTarget, qActor, qSource, qOrder, qLimit}}},
	{pattern: "PUT /v1/platform/secrets/{name}", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleSetPlatformSecret,
		doc: routeDoc{Summary: "Set one of the box's platform secrets.", In: ValueRequest{}}},
	{pattern: "GET /v1/platform/nodes", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformNodes,
		doc: routeDoc{Summary: "Every node and the organisations it is granted to.", Out: []any{[]PlatformNode{}}}},
	{pattern: "PUT /v1/platform/nodes/{node}/grants/{org}", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleGrantNode,
		doc: routeDoc{Summary: "Grant a node to an organisation."}},
	{pattern: "DELETE /v1/platform/nodes/{node}/grants/{org}", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleRevokeNodeGrant,
		doc: routeDoc{Summary: "Revoke a node's grant to an organisation."}},
	{pattern: "GET /v1/platform/hosts", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformHosts,
		doc: routeDoc{Summary: "The hosts assigned to organisations.", Out: []any{[]PlatformHost{}}}},
	{pattern: "GET /v1/platform/ps", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handlePlatformPS,
		doc: routeDoc{Summary: "Every organisation's containers.", Out: []any{[]PSRow{}}, Query: []queryParam{qPSApp, qPSNode}}},
	{pattern: "PUT /v1/platform/hosts/{host}", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleAssignHost,
		doc: routeDoc{Summary: "Assign a host to an organisation.", In: HostAssignRequest{}, Out: []any{PlatformHost{}}}},
	{pattern: "DELETE /v1/platform/hosts/{host}", access: operatorOnly, class: ClassPrivate, method: "", h: (*Server).handleUnassignHost,
		doc: routeDoc{Summary: "Unassign a host."}},
	{pattern: "PUT /v1/backups/secrets/{name}", access: needsOrg(authz.SecretsWrite), class: ClassPublic, method: "SetBackupSecret", h: (*Server).handleSetBackupSecret,
		doc: routeDoc{Summary: "Set a backup target's secret.", In: SecretValueRequest{}}},
	{pattern: "GET /v1/tokens", access: member, class: ClassPublic, method: "Tokens", h: (*Server).handleTokens,
		doc: routeDoc{Summary: "The organisation's API tokens (never their values).", Out: []any{[]TokenView{}}}},
	{pattern: "POST /v1/tokens", access: member, class: ClassPublic, method: "CreateToken", h: (*Server).handleCreateToken,
		doc: routeDoc{Summary: "Create an API token.", In: TokenRequest{}, Out: []any{TokenResponse{}}}},
	{pattern: "DELETE /v1/tokens/{id}", access: member, class: ClassPublic, method: "RevokeToken", h: (*Server).handleRevokeToken,
		doc: routeDoc{Summary: "Revoke an API token."}},
	{pattern: "GET /v1/approvals/{id}", access: member, class: ClassPublic, method: "ApprovalState", h: (*Server).handleApprovalState,
		doc: routeDoc{Summary: "The state of a request held for a person's approval.", Out: []any{ApprovalStateView{}}}},
	{pattern: "GET /v1/grants", access: member, class: ClassPublic, method: "Grants", h: (*Server).handleGrants,
		doc: routeDoc{Summary: "The caller's agent grants (every grant, with tokens.manage).", Out: []any{[]GrantView{}}}},
	{pattern: "DELETE /v1/grants/{id}", access: member, class: ClassPublic, method: "RevokeGrant", h: (*Server).handleRevokeGrant,
		doc: routeDoc{Summary: "Revoke an agent's grant."}},
	// Accounts (the tokenless routes check their own credential).
	{pattern: "POST /v1/signin", access: anyone, class: ClassPublic, method: "", h: (*Server).handleSignIn,
		doc: routeDoc{Summary: "Sign in with a password and an authenticator code.", In: SignInBody{}, Out: []any{SignInResponse{}}}},
	{pattern: "POST /v1/invites/accept", access: anyone, class: ClassPublic, method: "", h: (*Server).handleAcceptInvite,
		doc: routeDoc{Summary: "Accept an invite: create the account.", In: AcceptInviteBody{}, Out: []any{AcceptInviteResponse{}}}},
	{pattern: "POST /v1/account/totp", access: anyone, class: ClassPublic, method: "", h: (*Server).handleConfirmTOTP,
		doc: routeDoc{Summary: "Confirm a new account's authenticator and sign in.", In: SignInBody{}, Out: []any{SignInResponse{}}}},
	{pattern: "POST /v1/account/totp/rotate", access: signedIn, class: ClassPublic, method: "", h: (*Server).handleRotateTOTP,
		doc: routeDoc{Summary: "Start rotating the account's authenticator.", In: RotateTOTPBody{}, Out: []any{RotateTOTPResponse{}}}},
	{pattern: "POST /v1/account/join", access: signedIn, class: ClassPublic, method: "", h: (*Server).handleJoinOrg,
		doc: routeDoc{Summary: "Join an organisation with an invite code.", In: JoinOrgBody{}, Out: []any{OrgView{}}}},
	{pattern: "POST /v1/account/totp/rotate/confirm", access: signedIn, class: ClassPublic, method: "", h: (*Server).handleConfirmRotateTOTP,
		doc: routeDoc{Summary: "Confirm the new authenticator.", In: ConfirmRotateBody{}, Out: []any{ConfirmRotateResponse{}}}},
}

// Routes lists every API route as "METHOD /pattern".
func Routes() []string {
	out := make([]string, len(routeTable))
	for i, rt := range routeTable {
		out[i] = rt.pattern
	}
	return out
}
