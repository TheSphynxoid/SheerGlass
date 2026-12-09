package api

// MethodPerms is the permission each exported *Service method needs. A
// route (API or UI) must need at least the perms of every method its
// handler reaches; TestRoutePermCoversReachedMethods (here and in
// internal/ui) checks it from the source. Zero means the method needs no
// perm (Authenticate, which establishes them).
//
// Methods no route reaches (the scheduler, the box's own upgrade and self
// backup, the auto-updater) need PermOperator: only SheerGlass itself and
// the operator act through them.
var MethodPerms = map[string]Perm{
	"Authenticate": 0,
	"AuditRefusal": 0, // records a refusal of the caller itself
	// Signing in and accepting an invite: the caller has no token yet.
	// Each checks its own credential (password and code, invite code).
	"AcceptInvite":  0,
	"ConfirmSignIn": 0,
	"SignIn":        0,
	// What the web UI needs of its sessions: the session's actor (its
	// membership is the check), the account's organisations, and whether
	// the box has an account yet.
	"AccountOrgs":  0,
	"HasAccounts":  0,
	"SessionActor": 0,
	// The OAuth protocol (oauth.go): the caller is a client with no
	// principal yet. Each checks its own credential (a code and its PKCE
	// verifier, a device code, a refresh token) or is limited per address
	// (registration). Consent is the person's, through the UI.
	"RegisterClient":   0,
	"StartDevice":      0,
	"ExchangeCode":     0,
	"PollDevice":       0,
	"RefreshGrant":     0,
	"RevokeOAuthToken": 0,
	// Consent (consent.go): a person signed in to the web UI, on the
	// public entry. Each checks the person's membership of the
	// organisation it grants in; an agent may never call them.
	"PendingCode":      PermRead,
	"PendingAuthorize": PermRead,
	"ConsentDevice":    PermRead,
	"ConsentCode":      PermRead,
	// Approvals (holds.go): a person in a web session decides their own
	// agents' held requests; an agent may never call them.
	"Approvals":      PermRead,
	"Reauthenticate": PermRead,
	"ApproveHold":    PermRead,
	"DenyHold":       PermRead,
	// A person types the value an agent asked for (FillSecret): it needs
	// secrets too, as setting one does. RequestSecretFill is the agent's
	// route, which only ever holds.
	"FillSecret":        PermSecrets,
	"RequestSecretFill": PermSecrets,

	// Reads.
	"App":                PermRead,
	"AppContainerStates": PermRead,
	"AppDomains":         PermRead,
	"Apps":               PermRead,
	"Audit":              PermRead,
	"BackupNights":       PermRead,
	"Backups":            PermRead,
	"Checklist":          PermRead,
	"DataVolumes":        PermRead,
	"Deployment":         PermRead,
	"Deployments":        PermRead,
	"DNS":                PermRead,
	"Env":                PermRead,
	"IgnoredKeys":        PermRead,
	"ImportStatus":       PermRead,
	"Info":               PermRead,
	"ListSecrets":        PermRead, // names and masked values only
	"Logs":               PermRead,
	"Members":            PermRead,
	"Metrics":            PermRead,
	"MetricsSeries":      PermRead,
	"Nodes":              PermRead,
	"PlanDomainChange":   PermRead,
	"ReportedContainers": PermRead,
	"RunInfo":            PermRead,
	"RunOutput":          PermRead,
	"Runs":               PermRead,
	"SecretApps":         PermRead,
	"Setting":            PermRead,
	"Settings":           PermRead,
	"Status":             PermRead,
	"Tokens":             PermRead, // the caller's own, and integration tokens for owners and admins
	"ApprovalState":      PermRead, // a hold: for its own grant or its person
	"Grants":             PermRead, // the caller's own agent grants; the organisation's for owners and admins
	"TelemetryOn":        PermRead,
	"UpdateAvailable":    PermRead,
	"UpdateInfo":         PermRead,
	"UpdatesOrg":         PermRead,
	"VerifyAudit":        PermRead,
	"Zones":              PermRead,

	// Any member may revoke its own tokens and leave (not the last owner);
	// RevokeToken refuses others' tokens to all but owners and admins.
	"LeaveOrg":    PermRead,
	"RevokeToken": PermRead,
	// Likewise for grants: RevokeGrant checks own-or-manager itself.
	"RevokeGrant": PermRead,
	// Any member may create its own tokens: CreateToken bounds each scope
	// by the caller's role and the calling token's perms.
	"CreateToken": PermRead,

	// Deploying and running an org's apps.
	"CheckBackup":  PermDeploy,
	"Deploy":       PermDeploy,
	"PlanRedeploy": PermDeploy,
	"Redeploy":     PermDeploy,
	"ResetDomain":  PermDeploy,
	"ResetEnv":     PermDeploy,
	"RunBackup":    PermDeploy,
	"RunJob":       PermDeploy,
	"SetDomain":    PermDeploy,
	"SetEnv":       PermDeploy,
	"StartRun":     PermDeploy,
	"StopRun":      PermDeploy,

	// Changing the org's settings, data and infrastructure.
	"ConfirmRecoveryKey": PermWrite,
	"DeleteDNS":          PermWrite,
	"Import":             PermWrite,
	// Owners and admins; an invite is at most the inviter's role.
	"CreateInvite": PermWrite,
	// A new organisation; its creator becomes owner.
	"CreateOrg": PermWrite,
	"RenameOrg": PermWrite,
	// Settings can repoint backup targets, which would send the org's data
	// elsewhere: they need secrets too.
	"SaveSettings": PermWrite | PermSecrets,

	// Secret values, and what may hold them.
	"CopyOut":      PermSecrets, // a volume may hold keys and credentials
	"RevealSecret": PermSecrets,
	"SetSecret":    PermSecrets,
	// An organisation's own backup passwords; the box's own are the
	// operator's (SetPlatformSecret, below).
	"SetBackupSecret": PermSecrets,

	// Membership and the organisation itself: owners only.
	"DeleteOrg":     PermDeleteOrg,
	"RemoveMember":  PermMembers,
	"SetMemberRole": PermMembers,

	// The platform: upgrades and what SheerGlass does on its own.
	"AutoUpdate": PermOperator,
	// Operators see organisations' names, not their content, and manage
	// accounts; each account write needs a reason.
	"Accounts":       PermOperator,
	"PlatformAudit":  PermOperator,
	"PlatformOrgs":   PermOperator,
	"PendingInvites": PermOperator,
	"ResetTOTP":      PermOperator,
	// The account's own authenticator, proved by password and code, by the
	// account's own sign-in: no organisation or perm (an operator of no
	// organisation may use them).
	"RotateTOTP":        0,
	"ConfirmRotateTOTP": 0,
	"SetOperator":       PermOperator,
	// The box's own platform secrets: the tunnel token and the self-backup
	// target's password.
	"SetPlatformSecret": PermOperator,
	"UnlockAccount":     PermOperator,
	// An operator invite makes an operator account.
	"CreatePlatformInvite": PermOperator,
	"JobTick":              PermOperator,
	// The hourly clean-up of agent access (the scheduler's).
	"SweepOAuth": PermOperator,
	// A join token (with replace, for a registered name) can take over a
	// node, which then receives the registry, tunnel and backup secrets.
	"MintJoinToken": PermOperator,
	// Whether the public hostname may be turned on (milestone D).
	"PublicHostnameReady": PermOperator,
	"RecomposeStale":      PermOperator,
	"ResealAll":           PermOperator,
	"RecordSelfBackup":    PermOperator,
	"RecordUpgrade":       PermOperator,
	"RequestUpdate":       PermOperator,
	"SelfBackupTarget":    PermOperator,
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
// invitations, replacing an authenticator, accepting an invite, and (as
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
}

// refuseAgent is the KindForbidden refusal when a is an agent calling
// method, one of neverForAgents; nil for anyone else.
func refuseAgent(a Actor, method string) error {
	if !a.IsAgent() {
		return nil
	}
	return serviceErr(KindForbidden, "forbidden: agents cannot %s; ask the person to do it", neverForAgentsWhat[method])
}
