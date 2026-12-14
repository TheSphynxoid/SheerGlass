package api

import (
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// routeDoc is what the API reference (docs/openapi.json, generated from
// routeDocs by TestOpenAPIDoc) says of a route. The guard test reads each
// handler's source and refuses a doc whose request type, query parameters,
// answer types or statuses differ from what the handler does.
type routeDoc struct {
	// Summary is one line on what the route does.
	Summary string
	// In is the JSON request body (a zero value of its type); nil when the
	// route reads none.
	In any
	// Out are the JSON answers (zero values of their types). More than one
	// is an answer that depends on the query (Note says which).
	Out []any
	// Status is the success status; 0 is 200 with an answer, 204 without.
	// Also are further success statuses (204 for a poll with nothing new).
	Status int
	Also   []int
	// Query are the query parameters the handler reads.
	Query []queryParam
	// RawIn and RawOut are the content type of a body that is not JSON: a
	// node's upload, or a stream (logs, files).
	RawIn, RawOut string
	// Note adds what the summary leaves out.
	Note string
}

// queryParam is one query parameter: its name, its JSON Schema type
// (string, integer or boolean) and what it does.
type queryParam struct {
	Name, Type, Doc string
}

func q(name, typ, doc string) queryParam { return queryParam{Name: name, Type: typ, Doc: doc} }

var (
	qDryRun    = q("dry_run", "boolean", "true: answer the plan and change nothing.")
	qPSApp     = q("app", "string", "Only this app's containers.")
	qPSNode    = q("node", "string", "Only this node's containers.")
	qAction    = q("action", "string", "Only entries of this action.")
	qTarget    = q("target", "string", "Only entries on this target.")
	qActor     = q("actor", "string", "Only entries by this actor.")
	qSource    = q("source", "string", "Only entries from this source (cli, ui, agent...).")
	qOrder     = q("order", "string", "asc (oldest first, the default) or desc (newest first).")
	qLimit     = q("limit", "integer", "At most this many entries.")
	qCapRoll   = q(rollingCapability, "string", "1: the agent can roll a service (start the new container before stopping the old).")
	qCapRename = q(renameCapability, "string", "1: the agent can rename a running container.")
	qCapSeal   = q(sealCapability, "string", "1: the agent opens answers sealed to its key.")
)

// routeDocs documents every route of routeTable (TestEveryRouteDocumented).
var routeDocs = map[string]routeDoc{
	"GET /v1/info": {Summary: "The server's registry, domain, version, API version, capabilities and routes.", Out: []any{Info{}}},

	// Apps and deploys.
	"POST /v1/apps/{app}/deploy": {Summary: "Deploy an app from its spec and built images.", In: DeployRequest{}, Out: []any{DeployResponse{}}},
	"POST /v1/apps/{app}/redeploy": {Summary: "Redeploy an app: its current deployment again, or an earlier one (a rollback).",
		In: RedeployRequest{}, Out: []any{RedeployResponse{}}, Query: []queryParam{qDryRun},
		Note: "With dry_run the answer carries only the plan."},
	"GET /v1/deployments/{id}":         {Summary: "One deployment's state.", Out: []any{DeploymentStatus{}}},
	"GET /v1/apps":                     {Summary: "The apps the caller reaches.", Out: []any{[]AppSummary{}}},
	"GET /v1/ps":                       {Summary: "The organisation's containers across its nodes.", Out: []any{[]PSRow{}}, Query: []queryParam{qPSApp, qPSNode}},
	"GET /v1/apps/{app}":               {Summary: "One app: its services, containers, recent deployments and warnings.", Out: []any{AppDetail{}}},
	"GET /v1/apps/{app}/deployments":   {Summary: "An app's deployments, newest first.", Out: []any{[]Deployment{}}, Query: []queryParam{q("limit", "integer", "At most this many deployments (0: all).")}},
	"GET /v1/apps/{app}/secrets":       {Summary: "An app's secrets: names and state, never values.", Out: []any{[]SecretInfo{}}},
	"GET /v1/apps/{app}/env":           {Summary: "An app's environment, per service.", Out: []any{EnvResponse{}}},
	"PUT /v1/apps/{app}/env/{name}":    {Summary: "Set an environment variable for the app's next deploy.", In: ValueRequest{}},
	"DELETE /v1/apps/{app}/env/{name}": {Summary: "Reset an environment variable to the spec's value."},
	"PUT /v1/apps/{app}/domains/{service}": {Summary: "Serve a service at another host.", In: ValueRequest{},
		Out:   []any{DomainChangeResponse{}, DomainPlan{}},
		Query: []queryParam{qDryRun, q("delete_old", "boolean", "true: delete the old host's DNS record.")},
		Note:  "With dry_run the answer is the plan (DomainPlan)."},
	"DELETE /v1/apps/{app}/domains/{service}": {Summary: "Serve a service at its spec's host again.", In: ValueRequest{},
		Out:   []any{DomainChangeResponse{}, DomainPlan{}},
		Query: []queryParam{qDryRun, q("delete_old", "boolean", "true: delete the old host's DNS record.")},
		Note:  "The body is optional. With dry_run the answer is the plan (DomainPlan)."},
	"PUT /v1/apps/{app}/secrets/{name}": {Summary: "Set a secret, from a value or piped from another app's secret.", In: SecretValueRequest{},
		Note: "Setting a platform secret answers a Sheerglass-Notice header."},
	"POST /v1/apps/{app}/secrets/{name}/reveal": {Summary: "Reveal a secret's value.", Out: []any{RevealResponse{}}},
	"POST /v1/apps/{app}/secrets/{name}/fill":   {Summary: "Ask a person to type a secret's value (an agent's request; held for the person)."},
	"GET /v1/apps/{app}/logs": {Summary: "An app's logs, as text.", RawOut: "text/plain",
		Query: []queryParam{q("service", "string", "Only this service (or resource)."),
			q("since", "string", "How far back, as a duration (1h, 15m); 1h by default."),
			q("follow", "boolean", "true: keep the stream open for new lines.")}},
	"GET /v1/apps/{app}/metrics": {Summary: "An app's metrics: the latest values, or a series over a range.",
		Out: []any{MetricsSummary{}, Series{}}, Query: []queryParam{q("range", "string", "A duration (1h, 24h): answer the series over it.")},
		Note: "With range the answer is a Series."},
	"GET /v1/status": {Summary: "The organisation's apps, backups, nodes and warnings at a glance.", Out: []any{Status{}}},

	// The audit log.
	"GET /v1/audit": {Summary: "The organisation's audit log.", Out: []any{AuditResponse{}},
		Query: []queryParam{qAction, qTarget, qActor, qSource, q("app", "string", "Only entries on this app."), qOrder,
			q("before", "integer", "Only entries before this sequence number (a page)."), qLimit,
			q("verify", "boolean", "true: also verify the hash chain.")}},
	"GET /v1/audit/verify": {Summary: "Verify the audit log's hash chain.", Out: []any{AuditVerifyResponse{}}},

	// The box.
	"POST /v1/recovery-key/confirm": {Summary: "Confirm the recovery key is stored offline."},
	"POST /v1/upgrades":             {Summary: "Record an upgrade of the box (the upgrader's call).", In: UpgradeRecord{}},
	"GET /v1/update":                {Summary: "The running version and the newest release.", Out: []any{UpdateInfo{}}},
	"POST /v1/update":               {Summary: "Ask the box to install a release.", In: UpdateRequest{}, Status: http.StatusAccepted},
	"POST /v1/join-tokens":          {Summary: "Mint a token a new node joins with.", In: JoinTokenRequest{}, Out: []any{JoinTokenResponse{}}},

	// The node protocol (agents only).
	"POST /v1/nodes/register": {Summary: "Register a node with a join token.", In: RegisterRequest{}, Out: []any{RegisterResponse{}}},
	"GET /v1/nodes/{id}/assignment": {Summary: "Long-poll the node's assignment.", Out: []any{model.Assignment{}}, Also: []int{http.StatusNoContent},
		Query: []queryParam{q("after", "integer", "The generation the node has: answer only a newer one."),
			qCapRoll, qCapRename, qCapSeal, q("version", "string", "The agent's version.")},
		Note: "204: nothing newer before the poll timed out. A Sheerglass-Report-Request header asks the node to report now."},
	"GET /v1/nodes/{id}/registry-login": {Summary: "The node's pull login for an image.", Out: []any{model.RegistryAuth{}}, Also: []int{http.StatusNoContent},
		Query: []queryParam{q("image", "string", "The image to pull."), q("org", "string", "The organisation whose app pulls the image; its own registry login is used."), qCapSeal}, Note: "204: the image needs no login."},
	"POST /v1/nodes/{id}/report":             {Summary: "Report the node's actual state and volume usage.", In: Report{}},
	"GET /v1/nodes/{id}/backup-requests":     {Summary: "The node's pending on-demand backup runs.", Out: []any{BackupRequestsResponse{}}},
	"POST /v1/nodes/{id}/backups":            {Summary: "Report a backup run's outcome.", In: BackupResult{}},
	"POST /v1/nodes/{id}/imports":            {Summary: "Report an import's outcome.", In: ImportResult{}},
	"GET /v1/nodes/{id}/runs":                {Summary: "The node's runs to start or stop.", Out: []any{NodeRuns{}}, Query: []queryParam{q("max", "integer", "At most this many runs to claim."), qCapSeal}},
	"POST /v1/nodes/{id}/runs/{run}/started": {Summary: "Report that a run started."},
	"POST /v1/nodes/{id}/runs/{run}/output": {Summary: "Append a chunk of a run's output.", RawIn: "application/octet-stream", Out: []any{RunChunkResult{}},
		Query: []queryParam{q("offset", "integer", "The byte offset of the chunk.")}, Note: "A chunk is at most 1 MiB."},
	"POST /v1/nodes/{id}/runs/{run}/finish": {Summary: "Report a run's end.", In: RunFinish{}},
	"POST /v1/nodes/{id}/copies/{copy}": {Summary: "Upload the file or tar a copy-out asked for.", RawIn: "application/octet-stream",
		Note: "X-SheerGlass-Kind (file or tar) says what the body is; X-SheerGlass-Error refuses the copy instead."},
	"POST /v1/nodes/{id}/logs/{req}": {Summary: "Upload the logs a log read asked for.", RawIn: "text/plain",
		Note: "X-SheerGlass-Error refuses the read instead."},

	// Backups and imports.
	"GET /v1/backups":                                 {Summary: "Each backed-up resource's latest runs.", Out: []any{[]BackupStatus{}}},
	"POST /v1/backups/run":                            {Summary: "Queue a backup of a resource now.", In: BackupRunRequest{}, Out: []any{BackupRunResponse{}}},
	"POST /v1/backups/check":                          {Summary: "Queue a check of a resource's backups (full: a full check).", In: BackupRunRequest{}, Out: []any{BackupRunResponse{}}},
	"PUT /v1/backups/secrets/{name}":                  {Summary: "Set a backup target's secret.", In: SecretValueRequest{}},
	"POST /v1/apps/{app}/resources/{resource}/import": {Summary: "Import data into a resource.", In: ImportRequest{}, Out: []any{ImportResponse{}}},
	"GET /v1/imports/{id}":                            {Summary: "One import's state.", Out: []any{ImportStatus{}}},

	// Runs.
	"POST /v1/apps/{app}/runs":           {Summary: "Run a one-off command in an app's service.", In: RunRequest{}, Out: []any{RunInfo{}}},
	"POST /v1/apps/{app}/jobs/{job}/run": {Summary: "Run an app's job now.", Out: []any{RunInfo{}}},
	"GET /v1/apps/{app}/runs":            {Summary: "An app's runs.", Out: []any{RunsResponse{}}, Query: []queryParam{q("job", "string", "Only this job's runs.")}},
	"GET /v1/runs/{id}":                  {Summary: "One run's state.", Out: []any{RunInfo{}}},
	"GET /v1/runs/{id}/output": {Summary: "A run's output from an offset, waiting for more if asked.", Out: []any{RunOutput{}},
		Query: []queryParam{q("from", "integer", "The byte offset to read from."), q("wait", "string", "Wait up to this duration (25s) for new output.")}},
	"POST /v1/runs/{id}/stop": {Summary: "Stop a run."},

	// Volumes.
	"GET /v1/apps/{app}/volumes/{volume}/files": {Summary: "Copy a file or directory out of a volume.", RawOut: "application/octet-stream",
		Query: []queryParam{q("path", "string", "The path inside the volume."), q("max", "integer", "The largest body to send, in bytes.")},
		Note:  "X-SheerGlass-Kind says whether the body is a file or a tar."},

	// Settings and DNS.
	"GET /v1/settings":           {Summary: "Every setting and its value.", Out: []any{SettingsResponse{}}},
	"GET /v1/settings/{key}":     {Summary: "One setting.", Out: []any{SettingView{}}},
	"PUT /v1/settings":           {Summary: "Change settings.", In: SettingsRequest{}, Out: []any{SettingsResult{}}, Query: []queryParam{qDryRun}},
	"GET /v1/zones":              {Summary: "The Cloudflare zones the token reaches and which are managed.", Out: []any{ZonesView{}}},
	"GET /v1/dns":                {Summary: "The DNS records in the managed zones.", Out: []any{DNSView{}}},
	"DELETE /v1/dns/{zone}/{id}": {Summary: "Delete a DNS record SheerGlass manages and no app uses."},

	// Organisations and access.
	"POST /v1/orgs":                    {Summary: "Create an organisation.", In: CreateOrgRequest{}, Out: []any{OrgView{}}, Status: http.StatusCreated},
	"PATCH /v1/org":                    {Summary: "Rename the organisation.", In: RenameOrgRequest{}},
	"DELETE /v1/org":                   {Summary: "Delete the organisation (refused while it has apps or nodes)."},
	"GET /v1/org/members":              {Summary: "The organisation's members and their roles.", Out: []any{[]BindingView{}}},
	"PUT /v1/org/members/{account}":    {Summary: "Give a member a role, on the organisation or one app.", In: AccessRequest{}, Out: []any{MemberChange{}}},
	"DELETE /v1/org/members/{account}": {Summary: "Remove a member.", Out: []any{MemberChange{}}},
	"DELETE /v1/org/members/{account}/access": {Summary: "Remove a member's role on one app.", Out: []any{MemberChange{}},
		Query: []queryParam{q("app", "string", "The app.")}},
	"GET /v1/roles":          {Summary: "The roles and their permissions.", Out: []any{[]RoleView{}}},
	"POST /v1/org/leave":     {Summary: "Leave the organisation.", Out: []any{MemberChange{}}},
	"POST /v1/org/invites":   {Summary: "Invite someone to the organisation.", In: InviteRequest{}, Out: []any{InviteResponse{}}},
	"GET /v1/tokens":         {Summary: "The organisation's API tokens (never their values).", Out: []any{[]TokenView{}}},
	"POST /v1/tokens":        {Summary: "Create an API token.", In: TokenRequest{}, Out: []any{TokenResponse{}}},
	"DELETE /v1/tokens/{id}": {Summary: "Revoke an API token."},
	"GET /v1/approvals/{id}": {Summary: "The state of a request held for a person's approval.", Out: []any{ApprovalStateView{}}},
	"GET /v1/grants":         {Summary: "The caller's agent grants (every grant, with tokens.manage).", Out: []any{[]GrantView{}}},
	"DELETE /v1/grants/{id}": {Summary: "Revoke an agent's grant."},

	// Accounts (the tokenless routes check their own credential).
	"POST /v1/signin":                      {Summary: "Sign in with a password and an authenticator code.", In: SignInBody{}, Out: []any{SignInResponse{}}},
	"POST /v1/invites/accept":              {Summary: "Accept an invite: create the account.", In: AcceptInviteBody{}, Out: []any{AcceptInviteResponse{}}},
	"POST /v1/account/totp":                {Summary: "Confirm a new account's authenticator and sign in.", In: SignInBody{}, Out: []any{SignInResponse{}}},
	"POST /v1/account/totp/rotate":         {Summary: "Start rotating the account's authenticator.", In: RotateTOTPBody{}, Out: []any{RotateTOTPResponse{}}},
	"POST /v1/account/totp/rotate/confirm": {Summary: "Confirm the new authenticator.", In: ConfirmRotateBody{}, Out: []any{ConfirmRotateResponse{}}},
	"POST /v1/account/join":                {Summary: "Join an organisation with an invite code.", In: JoinOrgBody{}, Out: []any{OrgView{}}},

	// The platform (operators only).
	"POST /v1/platform/invites":                       {Summary: "Invite someone to the box (no organisation).", In: AccountReasonRequest{}, Out: []any{InviteResponse{}}},
	"GET /v1/platform/orgs":                           {Summary: "Every organisation.", Out: []any{[]PlatformOrg{}}},
	"GET /v1/platform/accounts":                       {Summary: "Every account.", Out: []any{[]AccountView{}}},
	"PUT /v1/platform/accounts/{account}/operator":    {Summary: "Make an account an operator, or not.", In: OperatorRequest{}},
	"POST /v1/platform/accounts/{account}/unlock":     {Summary: "Unlock an account locked by failed sign-ins.", In: AccountReasonRequest{}},
	"POST /v1/platform/accounts/{account}/reset-totp": {Summary: "Reset an account's authenticator.", In: AccountReasonRequest{}},
	"GET /v1/platform/audit": {Summary: "The platform's audit log.", Out: []any{AuditResponse{}},
		Query: []queryParam{qAction, qTarget, qActor, qSource, qOrder, qLimit}},
	"PUT /v1/platform/secrets/{name}":               {Summary: "Set one of the box's platform secrets.", In: ValueRequest{}},
	"GET /v1/platform/nodes":                        {Summary: "Every node and the organisations it is granted to.", Out: []any{[]PlatformNode{}}},
	"PUT /v1/platform/nodes/{node}/grants/{org}":    {Summary: "Grant a node to an organisation."},
	"DELETE /v1/platform/nodes/{node}/grants/{org}": {Summary: "Revoke a node's grant to an organisation."},
	"GET /v1/platform/hosts":                        {Summary: "The hosts assigned to organisations.", Out: []any{[]PlatformHost{}}},
	"GET /v1/platform/ps":                           {Summary: "Every organisation's containers.", Out: []any{[]PSRow{}}, Query: []queryParam{qPSApp, qPSNode}},
	"PUT /v1/platform/hosts/{host}":                 {Summary: "Assign a host to an organisation.", In: HostAssignRequest{}, Out: []any{PlatformHost{}}},
	"DELETE /v1/platform/hosts/{host}":              {Summary: "Unassign a host."},
}
