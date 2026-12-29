package api

import "github.com/TheSphynxoid/sheerglass/internal/api/authz"

// methodDecl is one exported *Service method, declared once in
// methodTable: what a caller needs, whether an agent's call to it waits for
// a person, whether it changes anything, and the limits on who may call it.
// Every exported method has an entry (TestEveryMethodHasAPermission,
// TestEveryMethodHasARiskRule); the tables the guards read (MethodPerms,
// RiskRules, MethodReads, memberOnly, neverForAgents) are built from it.
type methodDecl struct {
	// check is what the caller needs, row by row the design's table. A
	// route (API or UI) must cover the check of every method its handler
	// reaches; TestRoutePermCoversReachedMethods (here and in internal/ui)
	// checks it from the source. Methods no route reaches (the scheduler,
	// the box's own upgrade and self backup, the auto-updater) need the
	// operator: only SheerGlass itself and the operator act through them.
	check Check

	// risk judges an agent's request to the method (risk.go). An
	// organisation adds methods to the risky ones with
	// agents.extra_risky (assessRisk); it cannot take one away.
	//
	//   - notRisky: reads, and what only the box's own scheduler and
	//     upgrade reach. And writes an agent may do on its own, because
	//     they are bounded (a run of a command the person has run, a backup
	//     now) or only start what the spec already says: CheckBackup,
	//     ConfirmRecoveryKey, RenameOrg, RunBackup, RunJob, StopRun. And
	//     the sign-in and OAuth protocol, whose caller has no principal
	//     yet, so an agent cannot be the caller.
	//   - always: held whatever the request. The methods refused to agents
	//     (notForAgents) are held too, so a loosened refusal would not let
	//     them through, as are the operator's own account and box
	//     controls, which an agent's grant never carries.
	//   - a rule of its own (deployRule, envRule...): held when the
	//     request makes it so.
	risk RiskRule

	// reads marks a method that changes nothing: no row, no audit entry,
	// no vault write. A GET handler of the UI may call only these
	// (internal/ui's TestGetHandlersOnlyRead). Two kinds count as reads:
	// Runs, RunInfo and RunOutput mark lost runs failed (no audit entry),
	// raising job.failed for a lost scheduled run, before they read, like
	// ImportStatus's lazy expiry; and the operator's reads (PlatformOrgs, Accounts, PlatformAudit) write only
	// the audit entries that record them in the platform log. Every other
	// method changes state or writes an audit entry: RevealSecret audits
	// the reveal, PlanRedeploy a refused plan, CopyOut volume.read;
	// JobTick queues and records scheduled runs; signing in and the OAuth
	// protocol count failures or store a client, code or token;
	// PendingCode counts wrong codes; Reauthenticate counts failures and
	// records the session's time.
	reads bool

	// member marks a method that needs membership of the org, not only
	// the perm: an operator who is not a member is refused it (each calls
	// requireMember; TestOperatorNonMemberCannotReadContent), as is an
	// actor of no org. What they return may carry an app's secrets or its
	// users' data.
	member bool

	// notForAgents is, for a method an agent may not call whatever its
	// grant's scopes and even with an approval, what it does, for the
	// refusal ("agents cannot <notForAgents>; ask the person to do it"):
	// minting credentials or invitations, replacing an authenticator,
	// accepting an invite (for a new account or an existing one, JoinOrg),
	// deciding holds and granting consent. Each such method that takes an
	// Actor calls refuseAgent first; TestNeverForAgents calls each as an
	// agent. AcceptInvite takes no Actor, so no agent can reach it as a
	// principal.
	notForAgents string
}

// methodTable declares every exported *Service method.
var methodTable = map[string]methodDecl{
	"Authenticate": {check: noCheck(), risk: notRisky, reads: true},
	"AuditRefusal": {check: noCheck(), risk: notRisky},              // records a refusal of the caller itself
	"Admit":        {check: noCheck(), risk: notRisky, reads: true}, // answers whether the caller passes a route's check
	// Signing in and accepting an invite: the caller has no token yet.
	// Each checks its own credential (password and code, invite code).
	"AcceptInvite":  {check: noCheck(), risk: always("accept an invitation"), notForAgents: "accept an invitation"},
	"ConfirmSignIn": {check: noCheck(), risk: notRisky},
	"SignIn":        {check: noCheck(), risk: notRisky},
	// An existing account takes an organisation invite: it checks its own
	// credential (the account's own sign-in, never an agent's) and the
	// invite code.
	"JoinOrg": {check: noCheck(), risk: always("accept an invitation"), notForAgents: "accept an invitation"},
	// A sign-in moved to another organisation: a credential, the person's own.
	"SwitchOrg": {check: noCheck(), risk: always("switch organisation"), notForAgents: "switch organisation"},
	// What the web UI needs of its sessions: the session's actor (its
	// membership is the check), the account's organisations, and whether
	// the box has an account yet.
	"AccountOrgs":  {check: noCheck(), risk: notRisky, reads: true},
	"HasAccounts":  {check: noCheck(), risk: notRisky, reads: true},
	"SessionActor": {check: noCheck(), risk: notRisky, reads: true},
	// The OAuth protocol (oauth.go): the caller is a client with no
	// principal yet. Each checks its own credential (a code and its PKCE
	// verifier, a device code, a refresh token) or is limited per address
	// (registration). Consent is the person's, through the UI.
	"RegisterClient":   {check: noCheck(), risk: notRisky},
	"StartDevice":      {check: noCheck(), risk: notRisky},
	"ExchangeCode":     {check: noCheck(), risk: notRisky},
	"PollDevice":       {check: noCheck(), risk: notRisky},
	"RefreshGrant":     {check: noCheck(), risk: notRisky},
	"RevokeOAuthToken": {check: noCheck(), risk: notRisky},
	// The account's own authenticator, proved by password and code, by the
	// account's own sign-in: no organisation or permission (an operator of
	// no organisation may use them).
	"RotateTOTP":        {check: noCheck(), risk: always("replace the account's authenticator"), notForAgents: "replace an authenticator"},
	"ConfirmRotateTOTP": {check: noCheck(), risk: always("replace the account's authenticator"), notForAgents: "replace an authenticator"},
	// The account's own password, proved by the current one and a code, by
	// the account's own sign-in: no organisation or permission.
	"ChangePassword": {check: noCheck(), risk: always("change the account's password"), notForAgents: "change a password"},
	// The account's own email address: read and changed by the account's
	// own sign-in only (a change proved by an authenticator code), never by
	// an agent; the prompt to add one is the UI card's own state.
	"AccountEmail":       {check: noCheck(), risk: notRisky, reads: true},
	"SetAccountEmail":    {check: noCheck(), risk: always("change an account's email"), notForAgents: "change an account's email"},
	"VerifyAccountEmail": {check: noCheck(), risk: always("verify an email address"), notForAgents: "verify an email address"},
	"DismissEmailPrompt": {check: noCheck(), risk: notRisky},

	// What a person does to their own credentials and agents. Consent
	// (consent.go): a person signed in to the web UI, on the public entry;
	// each checks the person's membership of the organisation it grants
	// in; an agent may never call them. Approvals (holds.go): a person in
	// a web session decides their own agents' held requests. Any member
	// may list, create and revoke its own tokens and grants and leave (not
	// the last owner); others' tokens and grants, and integration tokens,
	// need tokens.manage, which the methods check themselves.
	"PendingCode":      {check: memberCheck(), risk: always("look up a consent request"), notForAgents: "look up a consent request"},
	"PendingAuthorize": {check: memberCheck(), risk: always("look up a consent request"), reads: true, notForAgents: "look up a consent request"},
	"ConsentDevice":    {check: memberCheck(), risk: always("grant an agent access"), notForAgents: "grant consent"},
	"ConsentCode":      {check: memberCheck(), risk: always("grant an agent access"), notForAgents: "grant consent"},
	"Approvals":        {check: memberCheck(), risk: always("list the requests waiting for approval"), reads: true, notForAgents: "list requests waiting for approval"},
	"Reauthenticate":   {check: memberCheck(), risk: always("confirm a person with their authenticator"), notForAgents: "confirm a person with their authenticator"},
	"ApproveHold":      {check: memberCheck(), risk: always("approve a held request"), notForAgents: "approve requests"},
	"DenyHold":         {check: memberCheck(), risk: always("deny a held request"), notForAgents: "deny requests"},
	"ApprovalState":    {check: memberCheck(), risk: notRisky, reads: true}, // a hold: for its own grant or its person
	"LeaveOrg":         {check: memberCheck(), risk: asks(leaveOrgAsk)},
	"Members":          {check: memberCheck(), risk: notRisky, reads: true}, // the whole list with org.read at organisation scope; else the caller's own bindings
	"Roles":            {check: memberCheck(), risk: notRisky, reads: true},
	"CreateToken":      {check: memberCheck(), risk: always("create an access token"), notForAgents: "create tokens"},
	"Tokens":           {check: memberCheck(), risk: notRisky, reads: true},
	"TokenChoices":     {check: memberCheck(), risk: notRisky, reads: true},
	"RevokeToken":      {check: memberCheck(), risk: revokeTokenRule},
	"Grants":           {check: memberCheck(), risk: notRisky, reads: true},
	"RevokeGrant":      {check: memberCheck(), risk: always("revoke an agent's access"), notForAgents: "revoke grants"},

	// An app and what it runs.
	"App":                {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"Deployments":        {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"Metrics":            {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"MetricsSeries":      {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"Runs":               {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"PlanDomainChange":   {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"AppAccess":          {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"PlanAccessChange":   {check: appCheck(authz.AppRead), risk: notRisky, reads: true},
	"ListSecrets":        {check: appCheck(authz.AppRead), risk: notRisky, reads: true, member: true}, // names and masked values only
	"Apps":               {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"Status":             {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"UndeployedApps":     {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"ReportedContainers": {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"PS":                 {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"DataVolumes":        {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"Backups":            {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	// Per-app maps and counts: only the apps the principal may read are
	// keys, or count.
	"AppContainerStates": {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"AppDomains":         {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"BackupNights":       {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"Checklist":          {check: filterCheck(authz.AppRead), risk: notRisky, reads: true}, // the first deployment, of the principal's apps
	"TelemetryOn":        {check: filterCheck(authz.AppRead), risk: notRisky, reads: true}, // on or off for the organisation: it names no app
	"Deployment":         {check: recordCheck(authz.AppRead), risk: notRisky, reads: true},
	"RunInfo":            {check: recordCheck(authz.AppRead), risk: notRisky, reads: true},
	"ImportStatus":       {check: recordCheck(authz.AppRead), risk: notRisky, reads: true},
	"Env":                {check: appCheck(authz.EnvRead), risk: notRisky, reads: true, member: true},
	"Logs":               {check: appCheck(authz.LogsRead), risk: notRisky, reads: true, member: true},
	"RunOutput":          {check: recordCheck(authz.AppRead), risk: notRisky, reads: true, member: true}, // and logs.read on the run's app (db.read for a query run as the read-only role), secrets.read when the run was given secrets
	"Audit":              {check: filterCheck(authz.AuditRead), risk: notRisky, reads: true, member: true},
	"VerifyAudit":        {check: orgCheck(authz.AuditRead), risk: notRisky, reads: true}, // walks the whole chain

	// The organisation's own reads.
	"Info":            {check: filterCheck(authz.AppRead), risk: notRisky, reads: true},
	"Nodes":           {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"Zones":           {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"DNS":             {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"UpdateAvailable": {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"PatchAvailable":  {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"Security":        {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"UpdateInfo":      {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"UpdatesOrg":      {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"IgnoredKeys":     {check: orgCheck(authz.OrgRead), risk: notRisky, reads: true},
	"Settings":        {check: orgCheck(authz.SettingsRead), risk: notRisky, reads: true, member: true},
	"Setting":         {check: orgCheck(authz.SettingsRead), risk: notRisky, reads: true, member: true},

	// Deploying and running an app. RunBackup and CheckBackup name their
	// app in the body, not the path: their route admits deploy anywhere,
	// and the method checks it on the app (at organisation scope when the
	// request names none), as a record's method checks the record's.
	"Deploy":       {check: appCheck(authz.Deploy), risk: deployRule},
	"Redeploy":     {check: appCheck(authz.Deploy), risk: redeployRule},
	"PlanRedeploy": {check: appCheck(authz.Deploy), risk: notRisky},
	"StartRun":     {check: appCheck(authz.Deploy), risk: startRunRule},
	"RunJob":       {check: appCheck(authz.Deploy), risk: notRisky},
	"RunBackup":    {check: recordCheck(authz.Deploy), risk: notRisky},
	"CheckBackup":  {check: recordCheck(authz.Deploy), risk: notRisky},
	"StopRun":      {check: recordCheck(authz.Deploy), risk: notRisky},
	"SetEnv":       {check: appCheck(authz.EnvWrite), risk: envRule("set")},
	"ResetEnv":     {check: appCheck(authz.EnvWrite), risk: envRule("reset")},
	"ConfirmEnv":   {check: appCheck(authz.EnvWrite), risk: always("confirm env variables an agent set"), notForAgents: "confirm env variables an agent set"},
	"SetDomain":    {check: appCheck(authz.DomainWrite), risk: domainRule},
	"ResetDomain":  {check: appCheck(authz.DomainWrite), risk: domainRule},
	// Who may reach a service: whoever may deploy the app may change it,
	// in the file or as an override; an agent's change is always held.
	"SetAccess":   {check: appCheck(authz.Deploy), risk: accessRule},
	"ClearAccess": {check: appCheck(authz.Deploy), risk: accessRule},

	// Secret values, and what may hold them. A person types the value an
	// agent asked for (FillSecret), as setting one does; RequestSecretFill
	// is the agent's route, which only ever holds.
	"RevealSecret":  {check: appCheck(authz.SecretsRead), risk: revealRule, member: true},
	"ExportSecrets": {check: appCheck(authz.SecretsRead), risk: exportRule, member: true},
	"DBQuery":       {check: appCheck(authz.DBRead), risk: dbQueryRule, member: true},           // and secrets.read and deploy for one that may write
	"CopyOut":       {check: appCheck(authz.SecretsRead), risk: asks(copyOutAsk), member: true}, // a volume may hold keys and credentials
	"SetSecret":     {check: appCheck(authz.SecretsWrite), risk: setSecretRule},
	// What a secret's deletion does, and the deletion, which names that plan.
	"PlanDeleteSecret":       {check: appCheck(authz.SecretsWrite), risk: notRisky, reads: true, member: true},
	"DeleteSecret":           {check: appCheck(authz.SecretsWrite), risk: deleteSecretRule},
	"PlanDeleteBackupSecret": {check: orgCheck(authz.SecretsWrite), risk: notRisky, reads: true, member: true},
	"DeleteBackupSecret":     {check: orgCheck(authz.SecretsWrite), risk: deleteBackupSecretRule},

	"MakeApp":           {check: appCheck(authz.SecretsWrite), risk: setSecretRule},
	"FillSecret":        {check: appCheck(authz.SecretsWrite), risk: always("type the value of a requested secret"), notForAgents: "type the value of a requested secret"},
	"RequestSecretFill": {check: appCheck(authz.SecretsWrite), risk: fillRule},
	// An organisation's own backup passwords; the box's own are the
	// operator's (SetPlatformSecret, below).
	"SetBackupSecret": {check: orgCheck(authz.SecretsWrite), risk: setBackupSecretRule},

	// The organisation's data, settings and infrastructure.
	"Import":             {check: appCheck(authz.DataImport), risk: importRule},
	"DeleteDNS":          {check: orgCheck(authz.DNSWrite), risk: asks(deleteDNSAsk)},
	"ConfirmRecoveryKey": {check: orgCheck(authz.OrgWrite), risk: notRisky},
	// A new organisation; its creator becomes owner.
	"CreateOrg": {check: orgCheck(authz.OrgWrite), risk: asks(createOrgAsk)},
	"RenameOrg": {check: orgCheck(authz.OrgWrite), risk: notRisky},
	// A rename frees one name and takes another in the whole organisation.
	"RenameApp": {check: orgCheck(authz.AppManage), risk: asks(renameAppAsk)},
	// Removing an app that was never deployed: what goes with it, and the
	// removal, which names that plan. Both need secrets.write too, and check
	// it themselves.
	"PlanRemoveApp": {check: orgCheck(authz.AppManage), risk: notRisky, reads: true, member: true},
	"RemoveApp":     {check: orgCheck(authz.AppManage), risk: removeAppRule},
	// A move's plan reads both organisations' state for the app (the
	// method also needs the operator flag and app.move in the target). The
	// plan writes nothing (its transaction is rolled back).
	"PlanMove": {check: orgCheck(authz.AppMove), risk: notRisky, reads: true, notForAgents: "move apps between organisations"},
	"MoveApp":  {check: orgCheck(authz.AppMove), risk: always("move an app to another organisation"), notForAgents: "move apps between organisations"},
	// An invite is at most the inviter's own access.
	"CreateInvite": {check: orgCheck(authz.MembersInvite), risk: always("invite someone to the organisation"), notForAgents: "create invitations"},
	// Who may invite lists and revokes the open invites.
	"Invites":      {check: orgCheck(authz.MembersInvite), risk: notRisky, reads: true, notForAgents: "list invitations"},
	"RevokeInvite": {check: orgCheck(authz.MembersInvite), risk: always("revoke an invitation"), notForAgents: "revoke invitations"},
	// Settings can repoint backup targets, which would send the org's data
	// elsewhere: settings.write comes only with write and secrets together.
	"SaveSettings": {check: orgCheck(authz.SettingsWrite), risk: saveSettingsRule},
	// Notifications: the organisation's channels and rules. Channels are
	// the organisation's (a channel's URL is a secret, masked in a held
	// request); a rule limited to apps needs notify.manage on each of them
	// (SaveRule and DeleteRule check it on the rule's apps). A webhook's
	// secret is never minted for an agent: CreateChannel refuses an
	// agent's webhook itself.
	"NotifyChannels":      {check: filterCheck(authz.NotifyRead), risk: notRisky, reads: true},
	"NotifyRules":         {check: filterCheck(authz.NotifyRead), risk: notRisky, reads: true}, // a rule naming an app outside reach is left out
	"CreateChannel":       {check: orgCheck(authz.NotifyManage), risk: channelRule("add a notification channel")},
	"UpdateChannel":       {check: orgCheck(authz.NotifyManage), risk: channelRule("change a notification channel")},
	"DeleteChannel":       {check: orgCheck(authz.NotifyManage), risk: asks(deleteChannelAsk)},
	"RotateWebhookSecret": {check: orgCheck(authz.NotifyManage), risk: always("replace a webhook secret"), notForAgents: "mint a webhook secret"},
	"TestChannel":         {check: orgCheck(authz.NotifyManage), risk: notRisky},
	"SaveRule":            {check: filterCheck(authz.NotifyManage), risk: asks(saveRuleAsk)},
	"DeleteRule":          {check: filterCheck(authz.NotifyManage), risk: asks(deleteRuleAsk)},
	// A person's own inbox and mutes. The inbox spans the person's
	// organisations, each read through their access there now (an
	// agent's: its grant's organisation alone), so it checks no one
	// permission; a mute is a member's own, in their organisation.
	"Inbox":       {check: noCheck(), risk: notRisky, reads: true},
	"UnreadCount": {check: noCheck(), risk: notRisky, reads: true},
	"MarkRead":    {check: noCheck(), risk: notRisky},
	"Mutes":       {check: memberCheck(), risk: notRisky, reads: true},
	"SetMute":     {check: memberCheck(), risk: asks(setMuteAsk)},
	"DeleteMute":  {check: memberCheck(), risk: asks(deleteMuteAsk)},
	// Membership and the organisation itself: owners only.
	"SetMemberAccess":    {check: orgCheck(authz.MembersManage), risk: asks(setMemberAccessAsk)},
	"RemoveMemberAccess": {check: orgCheck(authz.MembersManage), risk: asks(removeMemberAccessAsk)},
	"RemoveMember":       {check: orgCheck(authz.MembersManage), risk: asks(removeMemberAsk)},
	// Consent to sealing the organisation's secrets to a node's new key: the
	// person's, never an agent's.
	"ApproveNodeKey": {check: orgCheck(authz.MembersManage), risk: always("approve a node's new key"), member: true, notForAgents: "approve a node's key"},
	"DeleteOrg":      {check: orgCheck(authz.OrgDelete), risk: asks(deleteOrgAsk)},

	// The platform: upgrades and what SheerGlass does on its own.
	"AutoUpdate": {check: operatorCheck(), risk: notRisky},
	// Operators see organisations' names, not their content, and manage
	// accounts; each account write needs a reason.
	"BoxSecurity":   {check: operatorCheck(), risk: notRisky, reads: true},
	"Accounts":      {check: operatorCheck(), risk: notRisky, reads: true},
	"PlatformAudit": {check: operatorCheck(), risk: notRisky, reads: true},
	// The audit logs' check and their proofs: numbers, hashes and fixed
	// sentences; the proof of an organisation's log has its entries.
	"AuditProof":          {check: orgCheck(authz.AuditRead), risk: notRisky, reads: true, member: true},
	"PlatformAuditProof":  {check: operatorCheck(), risk: notRisky, reads: true},
	"PlatformAuditVerify": {check: operatorCheck(), risk: notRisky, reads: true},
	"LastPlatformAudit":   {check: operatorCheck(), risk: notRisky, reads: true},
	"AcceptAuditBreak":    {check: operatorCheck(), risk: always("accept a break in the audit log"), notForAgents: "accept a break in the audit log"},
	"CheckAudit":          {check: operatorCheck(), risk: notRisky}, // sheerglassd's loop: checks and raises
	"PlatformOrgs":        {check: operatorCheck(), risk: notRisky, reads: true},
	"PendingInvites":      {check: operatorCheck(), risk: notRisky, reads: true},
	"ResetTOTP":           {check: operatorCheck(), risk: always("reset an account's authenticator")},
	"SetOperator":         {check: operatorCheck(), risk: always("change who operates the box")},
	"UnlockAccount":       {check: operatorCheck(), risk: always("unlock an account")},
	// The box's nodes: which organisations use each.
	"PlatformNodes":   {check: operatorCheck(), risk: notRisky, reads: true},
	"GrantNode":       {check: operatorCheck(), risk: always("let an organisation use a node"), notForAgents: "grant nodes"},
	"RevokeNodeGrant": {check: operatorCheck(), risk: always("take a node away from an organisation"), notForAgents: "revoke node grants"},
	// The operator's overview: the box's figures, no organisation's content.
	"PlatformOverview":   {check: operatorCheck(), risk: notRisky, reads: true},
	"PlatformNodeDetail": {check: operatorCheck(), risk: notRisky, reads: true},
	// The box's hosts: which organisation each assigned host is for.
	"PlatformHosts": {check: operatorCheck(), risk: notRisky, reads: true},
	"AssignHost":    {check: operatorCheck(), risk: always("assign a hostname to an organisation"), notForAgents: "assign hostnames"},
	"UnassignHost":  {check: operatorCheck(), risk: always("take a hostname from an organisation"), notForAgents: "unassign hostnames"},
	// The box's containers of every organisation.
	"PlatformPS": {check: operatorCheck(), risk: notRisky, reads: true},
	// Encryption at rest: its state, the operators'.
	"Encryption": {check: operatorCheck(), risk: notRisky, reads: true},

	// Image cleanup on the nodes: the operators'.
	"CleanupStatus":      {check: operatorCheck(), risk: notRisky, reads: true},
	"RequestCleanup":     {check: operatorCheck(), risk: always("clean up a node's images"), notForAgents: "clean up nodes"},
	"ReplaceVerifierKey": {check: operatorCheck(), risk: always("replace a node's verifier key"), notForAgents: "replace verifier keys"},
	// The box's notification channels, the operators' (the default
	// organisation's box channels). A channel write's body may carry its
	// URL, masked in any hold as an organisation's is; a webhook secret is
	// never minted for an agent.
	"BoxChannels":            {check: operatorCheck(), risk: notRisky, reads: true},
	"CreateBoxChannel":       {check: operatorCheck(), risk: channelRule("add a box notification channel")},
	"UpdateBoxChannel":       {check: operatorCheck(), risk: channelRule("change a box notification channel")},
	"DeleteBoxChannel":       {check: operatorCheck(), risk: always("remove a box notification channel")},
	"RotateBoxWebhookSecret": {check: operatorCheck(), risk: always("replace a box webhook secret"), notForAgents: "mint a webhook secret"},
	"TestBoxChannel":         {check: operatorCheck(), risk: notRisky},
	// The box's own platform secrets: the tunnel token and the self-backup
	// target's password.
	"SetPlatformSecret":        {check: operatorCheck(), risk: setPlatformSecretRule},
	"PlanDeletePlatformSecret": {check: operatorCheck(), risk: notRisky, reads: true},
	"DeletePlatformSecret":     {check: operatorCheck(), risk: always("delete a platform secret")},
	// An operator invite makes an operator account.
	"CreatePlatformInvite": {check: operatorCheck(), risk: always("invite someone to the box"), notForAgents: "create platform invitations"},
	// An operator's code on the platform pages, which need no membership:
	// it proves the person (needProof), as Reauthenticate does a member's.
	"ProveOperator":        {check: operatorCheck(), risk: always("confirm a person with their authenticator"), notForAgents: "confirm a person with their authenticator"},
	"PlatformInvites":      {check: operatorCheck(), risk: notRisky, reads: true, notForAgents: "list platform invitations"},
	"RevokePlatformInvite": {check: operatorCheck(), risk: always("revoke a platform invitation"), notForAgents: "revoke platform invitations"},
	"JobTick":              {check: operatorCheck(), risk: notRisky},
	// The box's one-time prefix rename pass (sheerglassd's loop).
	"RenamePrefixes": {check: operatorCheck(), risk: notRisky},
	// The settling of apps left renaming or moving (sheerglassd's loop).
	"SettleApps": {check: operatorCheck(), risk: notRisky},
	// The notification worker (sheerglassd's loop): routes the outbox and
	// delivers, as the box itself.
	"NotifyDeliver": {check: operatorCheck(), risk: notRisky},
	// The notification watcher (sheerglassd's loop): raises what no job
	// raises (nodes, missed backups, tokens, the certificate, releases).
	"NotifyWatch": {check: operatorCheck(), risk: notRisky},
	// The hourly clean-up of agent access (the scheduler's).
	"SweepOAuth": {check: operatorCheck(), risk: notRisky},
	// A join token (with replace, for a registered name) can take over a
	// node, which then receives the registry, tunnel and backup secrets.
	"MintJoinToken": {check: operatorCheck(), risk: always("let a machine join the box")},
	// Whether the public hostname may be turned on (milestone D).
	"PublicHostnameReady": {check: operatorCheck(), risk: notRisky, reads: true},
	"RecomposeStale":      {check: operatorCheck(), risk: notRisky},
	"ResealAll":           {check: operatorCheck(), risk: notRisky},
	"RecordSelfBackup":    {check: operatorCheck(), risk: notRisky},
	"RecordUpgrade":       {check: operatorCheck(), risk: notRisky},
	"RequestUpdate":       {check: operatorCheck(), risk: always("update the box")},
	// Installs nothing; an agent is refused it like every operator method.
	"RequestUpdateCheck": {check: operatorCheck(), risk: always("make the box look for releases")},
	"SelfBackupTarget":   {check: operatorCheck(), risk: notRisky, reads: true},
}

// methodsWhere is f of each method of methodTable for which f says so.
func methodsWhere[T any](f func(methodDecl) (T, bool)) map[string]T {
	out := map[string]T{}
	for name, m := range methodTable {
		if v, ok := f(m); ok {
			out[name] = v
		}
	}
	return out
}

// MethodPerms is the check each exported *Service method needs.
var MethodPerms = methodsWhere(func(m methodDecl) (Check, bool) { return m.check, true })

// RiskRules is the risk rule of each exported *Service method.
var RiskRules = methodsWhere(func(m methodDecl) (RiskRule, bool) { return m.risk, true })

// MethodReads are the exported *Service methods that change nothing
// (methodDecl.reads).
var MethodReads = methodsWhere(func(m methodDecl) (bool, bool) { return true, m.reads })

// memberOnly are the methods that need membership of the org
// (methodDecl.member).
var memberOnly = methodsWhere(func(m methodDecl) (bool, bool) { return true, m.member })

// neverForAgents are the methods an agent may not call
// (methodDecl.notForAgents), and neverForAgentsWhat what each does.
var (
	neverForAgents     = methodsWhere(func(m methodDecl) (bool, bool) { return true, m.notForAgents != "" })
	neverForAgentsWhat = methodsWhere(func(m methodDecl) (string, bool) { return m.notForAgents, m.notForAgents != "" })
)
