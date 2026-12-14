package api

import "github.com/TheSphynxoid/sheerglass/internal/api/authz"

// CheckKind is where a method's check applies.
type CheckKind int

const (
	// CheckNone needs nothing of a principal: the method checks its own
	// credential, or establishes the principal (Authenticate).
	CheckNone CheckKind = iota + 1
	// CheckMember needs membership of the organisation: what a person does
	// to their own credentials and agents. Others' tokens and grants need
	// tokens.manage, which the method checks itself.
	CheckMember
	// CheckOrg needs the permission at organisation scope.
	CheckOrg
	// CheckApp needs the permission on the app the call names.
	CheckApp
	// CheckFilter admits the permission at any scope; the method returns
	// only what the principal may see per app.
	CheckFilter
	// CheckRecord admits the permission at any scope; the method loads a
	// record by id and checks the record's app, answering not-found.
	CheckRecord
	// CheckOperator needs the operator flag (an account flag, never a
	// permission).
	CheckOperator
)

// Valid reports whether k is one of the kinds.
func (k CheckKind) Valid() bool { return k >= CheckNone && k <= CheckOperator }

// String names k.
func (k CheckKind) String() string {
	switch k {
	case CheckNone:
		return "none"
	case CheckMember:
		return "member"
	case CheckOrg:
		return "org"
	case CheckApp:
		return "app"
	case CheckFilter:
		return "filter"
	case CheckRecord:
		return "record"
	case CheckOperator:
		return "operator"
	}
	return "invalid"
}

// Check is what a method (or a UI route) needs: a permission and where it
// applies. Perm is "" for CheckNone, CheckMember and CheckOperator.
type Check struct {
	Perm authz.Permission
	Kind CheckKind
}

func noCheck() Check                       { return Check{Kind: CheckNone} }
func memberCheck() Check                   { return Check{Kind: CheckMember} }
func operatorCheck() Check                 { return Check{Kind: CheckOperator} }
func orgCheck(p authz.Permission) Check    { return Check{Perm: p, Kind: CheckOrg} }
func appCheck(p authz.Permission) Check    { return Check{Perm: p, Kind: CheckApp} }
func filterCheck(p authz.Permission) Check { return Check{Perm: p, Kind: CheckFilter} }
func recordCheck(p authz.Permission) Check { return Check{Perm: p, Kind: CheckRecord} }

// MethodPerms is the check each exported *Service method needs, row by row
// the design's table. A route (API or UI) must cover the check of every
// method its handler reaches; TestRoutePermCoversReachedMethods (here and
// in internal/ui) checks it from the source.
//
// Methods no route reaches (the scheduler, the box's own upgrade and self
// backup, the auto-updater) need the operator: only SheerGlass itself and
// the operator act through them.
var MethodPerms = map[string]Check{
	"Authenticate": noCheck(),
	"AuditRefusal": noCheck(), // records a refusal of the caller itself
	"Admit":        noCheck(), // answers whether the caller passes a route's check
	// Signing in and accepting an invite: the caller has no token yet.
	// Each checks its own credential (password and code, invite code).
	"AcceptInvite":  noCheck(),
	"ConfirmSignIn": noCheck(),
	"SignIn":        noCheck(),
	// An existing account takes an organisation invite: it checks its own
	// credential (the account's own sign-in, never an agent's) and the
	// invite code.
	"JoinOrg": noCheck(),
	// What the web UI needs of its sessions: the session's actor (its
	// membership is the check), the account's organisations, and whether
	// the box has an account yet.
	"AccountOrgs":  noCheck(),
	"HasAccounts":  noCheck(),
	"SessionActor": noCheck(),
	// The OAuth protocol (oauth.go): the caller is a client with no
	// principal yet. Each checks its own credential (a code and its PKCE
	// verifier, a device code, a refresh token) or is limited per address
	// (registration). Consent is the person's, through the UI.
	"RegisterClient":   noCheck(),
	"StartDevice":      noCheck(),
	"ExchangeCode":     noCheck(),
	"PollDevice":       noCheck(),
	"RefreshGrant":     noCheck(),
	"RevokeOAuthToken": noCheck(),
	// The account's own authenticator, proved by password and code, by the
	// account's own sign-in: no organisation or permission (an operator of
	// no organisation may use them).
	"RotateTOTP":        noCheck(),
	"ConfirmRotateTOTP": noCheck(),

	// What a person does to their own credentials and agents. Consent
	// (consent.go): a person signed in to the web UI, on the public entry;
	// each checks the person's membership of the organisation it grants
	// in; an agent may never call them. Approvals (holds.go): a person in
	// a web session decides their own agents' held requests. Any member
	// may list, create and revoke its own tokens and grants and leave (not
	// the last owner); others' tokens and grants, and integration tokens,
	// need tokens.manage, which the methods check themselves.
	"PendingCode":      memberCheck(),
	"PendingAuthorize": memberCheck(),
	"ConsentDevice":    memberCheck(),
	"ConsentCode":      memberCheck(),
	"Approvals":        memberCheck(),
	"Reauthenticate":   memberCheck(),
	"ApproveHold":      memberCheck(),
	"DenyHold":         memberCheck(),
	"ApprovalState":    memberCheck(), // a hold: for its own grant or its person
	"LeaveOrg":         memberCheck(),
	"Members":          memberCheck(), // the whole list with org.read at organisation scope; else the caller's own bindings
	"Roles":            memberCheck(),
	"CreateToken":      memberCheck(),
	"Tokens":           memberCheck(),
	"TokenChoices":     memberCheck(),
	"RevokeToken":      memberCheck(),
	"Grants":           memberCheck(),
	"RevokeGrant":      memberCheck(),

	// An app and what it runs.
	"App":                appCheck(authz.AppRead),
	"Deployments":        appCheck(authz.AppRead),
	"Metrics":            appCheck(authz.AppRead),
	"MetricsSeries":      appCheck(authz.AppRead),
	"Runs":               appCheck(authz.AppRead),
	"PlanDomainChange":   appCheck(authz.AppRead),
	"ListSecrets":        appCheck(authz.AppRead), // names and masked values only
	"Apps":               filterCheck(authz.AppRead),
	"Status":             filterCheck(authz.AppRead),
	"SecretApps":         filterCheck(authz.AppRead),
	"ReportedContainers": filterCheck(authz.AppRead),
	"PS":                 filterCheck(authz.AppRead),
	"DataVolumes":        filterCheck(authz.AppRead),
	"Backups":            filterCheck(authz.AppRead),
	// Per-app maps and counts: only the apps the principal may read are
	// keys, or count.
	"AppContainerStates": filterCheck(authz.AppRead),
	"AppDomains":         filterCheck(authz.AppRead),
	"BackupNights":       filterCheck(authz.AppRead),
	"Checklist":          filterCheck(authz.AppRead), // the first deployment, of the principal's apps
	"TelemetryOn":        filterCheck(authz.AppRead), // on or off for the organisation: it names no app
	"Deployment":         recordCheck(authz.AppRead),
	"RunInfo":            recordCheck(authz.AppRead),
	"ImportStatus":       recordCheck(authz.AppRead),
	"Env":                appCheck(authz.EnvRead),
	"Logs":               appCheck(authz.LogsRead),
	"RunOutput":          recordCheck(authz.LogsRead), // and secrets.read when the run was given secrets
	"Audit":              filterCheck(authz.AuditRead),
	"VerifyAudit":        orgCheck(authz.AuditRead), // walks the whole chain

	// The organisation's own reads.
	"Info":            filterCheck(authz.AppRead),
	"Nodes":           orgCheck(authz.OrgRead),
	"Zones":           orgCheck(authz.OrgRead),
	"DNS":             orgCheck(authz.OrgRead),
	"UpdateAvailable": orgCheck(authz.OrgRead),
	"UpdateInfo":      orgCheck(authz.OrgRead),
	"UpdatesOrg":      orgCheck(authz.OrgRead),
	"IgnoredKeys":     orgCheck(authz.OrgRead),
	"Settings":        orgCheck(authz.SettingsRead),
	"Setting":         orgCheck(authz.SettingsRead),

	// Deploying and running an app. RunBackup and CheckBackup name their
	// app in the body, not the path: their route admits deploy anywhere,
	// and the method checks it on the app (at organisation scope when the
	// request names none), as a record's method checks the record's.
	"Deploy":       appCheck(authz.Deploy),
	"Redeploy":     appCheck(authz.Deploy),
	"PlanRedeploy": appCheck(authz.Deploy),
	"StartRun":     appCheck(authz.Deploy),
	"RunJob":       appCheck(authz.Deploy),
	"RunBackup":    recordCheck(authz.Deploy),
	"CheckBackup":  recordCheck(authz.Deploy),
	"StopRun":      recordCheck(authz.Deploy),
	"SetEnv":       appCheck(authz.EnvWrite),
	"ResetEnv":     appCheck(authz.EnvWrite),
	"SetDomain":    appCheck(authz.DomainWrite),
	"ResetDomain":  appCheck(authz.DomainWrite),

	// Secret values, and what may hold them. A person types the value an
	// agent asked for (FillSecret), as setting one does; RequestSecretFill
	// is the agent's route, which only ever holds.
	"RevealSecret":      appCheck(authz.SecretsRead),
	"CopyOut":           appCheck(authz.SecretsRead), // a volume may hold keys and credentials
	"SetSecret":         appCheck(authz.SecretsWrite),
	"FillSecret":        appCheck(authz.SecretsWrite),
	"RequestSecretFill": appCheck(authz.SecretsWrite),
	// An organisation's own backup passwords; the box's own are the
	// operator's (SetPlatformSecret, below).
	"SetBackupSecret": orgCheck(authz.SecretsWrite),

	// The organisation's data, settings and infrastructure.
	"Import":             appCheck(authz.DataImport),
	"DeleteDNS":          orgCheck(authz.DNSWrite),
	"ConfirmRecoveryKey": orgCheck(authz.OrgWrite),
	// A new organisation; its creator becomes owner.
	"CreateOrg": orgCheck(authz.OrgWrite),
	"RenameOrg": orgCheck(authz.OrgWrite),
	// A rename frees one name and takes another in the whole organisation.
	"RenameApp": orgCheck(authz.AppManage),
	// A move's plan reads both organisations' state for the app (the
	// method also needs the operator flag and app.move in the target).
	"PlanMove": orgCheck(authz.AppMove),
	"MoveApp":  orgCheck(authz.AppMove),
	// An invite is at most the inviter's own access.
	"CreateInvite": orgCheck(authz.MembersInvite),
	// Settings can repoint backup targets, which would send the org's data
	// elsewhere: settings.write comes only with write and secrets together.
	"SaveSettings": orgCheck(authz.SettingsWrite),
	// Membership and the organisation itself: owners only.
	"SetMemberAccess":    orgCheck(authz.MembersManage),
	"RemoveMemberAccess": orgCheck(authz.MembersManage),
	"RemoveMember":       orgCheck(authz.MembersManage),
	"DeleteOrg":          orgCheck(authz.OrgDelete),

	// The platform: upgrades and what SheerGlass does on its own.
	"AutoUpdate": operatorCheck(),
	// Operators see organisations' names, not their content, and manage
	// accounts; each account write needs a reason.
	"Accounts":       operatorCheck(),
	"PlatformAudit":  operatorCheck(),
	"PlatformOrgs":   operatorCheck(),
	"PendingInvites": operatorCheck(),
	"ResetTOTP":      operatorCheck(),
	"SetOperator":    operatorCheck(),
	"UnlockAccount":  operatorCheck(),
	// The box's nodes: which organisations use each.
	"PlatformNodes":   operatorCheck(),
	"GrantNode":       operatorCheck(),
	"RevokeNodeGrant": operatorCheck(),
	// The box's hosts: which organisation each assigned host is for.
	"PlatformHosts": operatorCheck(),
	"AssignHost":    operatorCheck(),
	"UnassignHost":  operatorCheck(),
	// The box's containers of every organisation.
	"PlatformPS": operatorCheck(),
	// The box's own platform secrets: the tunnel token and the self-backup
	// target's password.
	"SetPlatformSecret": operatorCheck(),
	// An operator invite makes an operator account.
	"CreatePlatformInvite": operatorCheck(),
	"JobTick":              operatorCheck(),
	// The box's one-time prefix rename pass (sheerglassd's loop).
	"RenamePrefixes": operatorCheck(),
	// The settling of apps left renaming or moving (sheerglassd's loop).
	"SettleApps": operatorCheck(),
	// The hourly clean-up of agent access (the scheduler's).
	"SweepOAuth": operatorCheck(),
	// A join token (with replace, for a registered name) can take over a
	// node, which then receives the registry, tunnel and backup secrets.
	"MintJoinToken": operatorCheck(),
	// Whether the public hostname may be turned on (milestone D).
	"PublicHostnameReady": operatorCheck(),
	"RecomposeStale":      operatorCheck(),
	"ResealAll":           operatorCheck(),
	"RecordSelfBackup":    operatorCheck(),
	"RecordUpgrade":       operatorCheck(),
	"RequestUpdate":       operatorCheck(),
	"SelfBackupTarget":    operatorCheck(),
}

// memberOnly are the methods that need membership of the org, not only
// the perm: an operator who is not a member is refused them (each calls
// requireMember; TestOperatorNonMemberCannotReadContent), as is an actor of
// no org. What they return may carry an app's secrets or its users' data.
var memberOnly = map[string]bool{
	"Audit":        true,
	"CopyOut":      true,
	"Env":          true,
	"ListSecrets":  true,
	"Logs":         true,
	"RevealSecret": true,
	"RunOutput":    true,
	"Setting":      true,
	"Settings":     true,
}

// neverForAgents are the methods an agent may not call, whatever its
// grant's scopes and even with an approval: minting credentials or
// invitations, replacing an authenticator, accepting an invite (for a
// new account or an existing one, JoinOrg), and (as
// they are added) deciding holds and granting consent. Each method that
// takes an Actor calls refuseAgent first; TestNeverForAgents calls each as
// an agent and fails if a name here is not an exported *Service method.
// AcceptInvite takes no Actor, so no agent can reach it as a principal.
var neverForAgents = map[string]bool{
	"CreateToken":          true,
	"CreateInvite":         true,
	"CreatePlatformInvite": true,
	"RotateTOTP":           true,
	"ConfirmRotateTOTP":    true,
	"AcceptInvite":         true,
	"JoinOrg":              true,
	"PendingCode":          true,
	"PendingAuthorize":     true,
	"ConsentDevice":        true,
	"ConsentCode":          true,
	"RevokeGrant":          true,
	"Approvals":            true,
	"Reauthenticate":       true,
	"ApproveHold":          true,
	"DenyHold":             true,
	"FillSecret":           true,
	"GrantNode":            true,
	"RevokeNodeGrant":      true,
	"AssignHost":           true,
	"UnassignHost":         true,
	"PlanMove":             true,
	"MoveApp":              true,
}

// neverForAgentsWhat is what each method does, for the refusal: "agents
// cannot <what>; ask the person to do it".
var neverForAgentsWhat = map[string]string{
	"CreateToken":          "create tokens",
	"CreateInvite":         "create invitations",
	"CreatePlatformInvite": "create platform invitations",
	"RotateTOTP":           "replace an authenticator",
	"ConfirmRotateTOTP":    "replace an authenticator",
	"AcceptInvite":         "accept an invitation",
	"JoinOrg":              "accept an invitation",
	"PendingCode":          "look up a consent request",
	"PendingAuthorize":     "look up a consent request",
	"ConsentDevice":        "grant consent",
	"ConsentCode":          "grant consent",
	"RevokeGrant":          "revoke grants",
	"Approvals":            "list requests waiting for approval",
	"Reauthenticate":       "confirm a person with their authenticator",
	"ApproveHold":          "approve requests",
	"DenyHold":             "deny requests",
	"FillSecret":           "type the value of a requested secret",
	"GrantNode":            "grant nodes",
	"RevokeNodeGrant":      "revoke node grants",
	"AssignHost":           "assign hostnames",
	"UnassignHost":         "unassign hostnames",
	"PlanMove":             "move apps between organisations",
	"MoveApp":              "move apps between organisations",
}

// refuseAgent is the KindForbidden refusal when a is an agent calling
// method, one of neverForAgents; nil for anyone else.
func refuseAgent(a Actor, method string) error {
	if !a.IsAgent() {
		return nil
	}
	return serviceErr(KindForbidden, "forbidden: agents cannot %s; ask the person to do it", neverForAgentsWhat[method])
}
