package api

// The access check before A2a (v0.14.0), kept verbatim as the oracle of
// TestBuiltinRolesMatchLegacy: internal/api/perm.go and MethodPerms as they
// were, renamed (Perm is legacyPerm, MethodPerms legacyMethodPerms, and so
// on; Scope and ParseScopes moved to access.go unchanged). Test-only;
// deleted in v0.16.0.

import (
	"fmt"
	"strings"
)

// legacyPerm is a set of permission bits.
type legacyPerm uint32

const (
	legacyPermRead legacyPerm = 1 << iota
	legacyPermDeploy
	legacyPermWrite
	legacyPermSecrets
	legacyPermMembers
	legacyPermDeleteOrg
	// legacyPermOperator is never granted by a role or a scope; it comes only
	// from an account flag.
	legacyPermOperator
)

// legacyAllPerms is every perm: the legacy owner's, which is also the operator.
const legacyAllPerms = legacyOwnerPerms | legacyPermOperator

// Has reports whether p includes every bit of q.
func (p legacyPerm) Has(q legacyPerm) bool { return p&q == q }

// legacyPermNames name the perm bits, in bit order.
var legacyPermNames = []string{"read", "deploy", "write", "secrets", "members", "deleteorg", "operator"}

// String names p's bits joined by "+" ("none" for zero), e.g. read+deploy.
func (p legacyPerm) String() string {
	var out []string
	for i, n := range legacyPermNames {
		if p&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if rest := p &^ (1<<len(legacyPermNames) - 1); rest != 0 {
		out = append(out, fmt.Sprintf("%#x", uint32(rest)))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, "+")
}

// legacyRole is a member's role in an organisation.
type legacyRole string

const (
	legacyRoleOwner    legacyRole = "owner"
	legacyRoleAdmin    legacyRole = "admin"
	legacyRoleDeployer legacyRole = "deployer"
	legacyRoleViewer   legacyRole = "viewer"
)

const (
	legacyOwnerPerms = legacyPermRead | legacyPermDeploy | legacyPermWrite | legacyPermSecrets | legacyPermMembers | legacyPermDeleteOrg
	legacyAdminPerms = legacyOwnerPerms &^ (legacyPermMembers | legacyPermDeleteOrg)
)

// Perms returns the permissions of the role; an unknown role has none.
func (r legacyRole) Perms() legacyPerm {
	switch r {
	case legacyRoleOwner:
		return legacyOwnerPerms
	case legacyRoleAdmin:
		return legacyAdminPerms
	case legacyRoleDeployer:
		return legacyPermRead | legacyPermDeploy
	case legacyRoleViewer:
		return legacyPermRead
	}
	return 0
}

// legacyScopePerms is the union of the permissions the scopes name.
func legacyScopePerms(sc []Scope) legacyPerm {
	var p legacyPerm
	for _, s := range sc {
		switch s {
		// deploy, write and secrets each imply read: every route reads
		// the org it acts in.
		case ScopeRead:
			p |= legacyPermRead
		case ScopeDeploy:
			p |= legacyPermRead | legacyPermDeploy
		case ScopeWrite:
			p |= legacyPermRead | legacyPermWrite
		case ScopeSecrets:
			p |= legacyPermRead | legacyPermSecrets
		case ScopeAdmin:
			// An owner's perms; the creator's role clamps them (legacyClamp),
			// so an admin's admin-scoped token still lacks members.
			p |= legacyOwnerPerms
		}
	}
	return p
}

// legacyClamp is what a token with scopes sc may do when its creator holds role r:
// never more than the creator's role.
func legacyClamp(r legacyRole, sc []Scope) legacyPerm { return legacyScopePerms(sc) & r.Perms() }

// legacyMethodPerms is the permission each exported *Service method needs. A
// route (API or UI) must need at least the perms of every method its
// handler reaches; TestRoutePermCoversReachedMethods (here and in
// internal/ui) checks it from the source. Zero means the method needs no
// perm (Authenticate, which establishes them).
//
// Methods no route reaches (the scheduler, the box's own upgrade and self
// backup, the auto-updater) need legacyPermOperator: only SheerGlass itself and
// the operator act through them.
var legacyMethodPerms = map[string]legacyPerm{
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
	"PendingCode":      legacyPermRead,
	"PendingAuthorize": legacyPermRead,
	"ConsentDevice":    legacyPermRead,
	"ConsentCode":      legacyPermRead,
	// Approvals (holds.go): a person in a web session decides their own
	// agents' held requests; an agent may never call them.
	"Approvals":      legacyPermRead,
	"Reauthenticate": legacyPermRead,
	"ApproveHold":    legacyPermRead,
	"DenyHold":       legacyPermRead,
	// A person types the value an agent asked for (FillSecret): it needs
	// secrets too, as setting one does. RequestSecretFill is the agent's
	// route, which only ever holds.
	"FillSecret":        legacyPermSecrets,
	"RequestSecretFill": legacyPermSecrets,

	// Reads.
	"App":                legacyPermRead,
	"AppContainerStates": legacyPermRead,
	"AppDomains":         legacyPermRead,
	"Apps":               legacyPermRead,
	"Audit":              legacyPermRead,
	"BackupNights":       legacyPermRead,
	"Backups":            legacyPermRead,
	"Checklist":          legacyPermRead,
	"DataVolumes":        legacyPermRead,
	"Deployment":         legacyPermRead,
	"Deployments":        legacyPermRead,
	"DNS":                legacyPermRead,
	"Env":                legacyPermRead,
	"IgnoredKeys":        legacyPermRead,
	"ImportStatus":       legacyPermRead,
	"Info":               legacyPermRead,
	"ListSecrets":        legacyPermRead, // names and masked values only
	"Logs":               legacyPermRead,
	"Members":            legacyPermRead,
	"Metrics":            legacyPermRead,
	"MetricsSeries":      legacyPermRead,
	"Nodes":              legacyPermRead,
	"PlanDomainChange":   legacyPermRead,
	"ReportedContainers": legacyPermRead,
	"RunInfo":            legacyPermRead,
	"RunOutput":          legacyPermRead,
	"Runs":               legacyPermRead,
	"SecretApps":         legacyPermRead,
	"Setting":            legacyPermRead,
	"Settings":           legacyPermRead,
	"Status":             legacyPermRead,
	"Tokens":             legacyPermRead, // the caller's own, and integration tokens for owners and admins
	"ApprovalState":      legacyPermRead, // a hold: for its own grant or its person
	"Grants":             legacyPermRead, // the caller's own agent grants; the organisation's for owners and admins
	"TelemetryOn":        legacyPermRead,
	"UpdateAvailable":    legacyPermRead,
	"UpdateInfo":         legacyPermRead,
	"UpdatesOrg":         legacyPermRead,
	"VerifyAudit":        legacyPermRead,
	"Zones":              legacyPermRead,

	// Any member may revoke its own tokens and leave (not the last owner);
	// RevokeToken refuses others' tokens to all but owners and admins.
	"LeaveOrg":    legacyPermRead,
	"RevokeToken": legacyPermRead,
	// Likewise for grants: RevokeGrant checks own-or-manager itself.
	"RevokeGrant": legacyPermRead,
	// Any member may create its own tokens: CreateToken bounds each scope
	// by the caller's role and the calling token's perms.
	"CreateToken": legacyPermRead,

	// Deploying and running an org's apps.
	"CheckBackup":  legacyPermDeploy,
	"Deploy":       legacyPermDeploy,
	"PlanRedeploy": legacyPermDeploy,
	"Redeploy":     legacyPermDeploy,
	"ResetDomain":  legacyPermDeploy,
	"ResetEnv":     legacyPermDeploy,
	"RunBackup":    legacyPermDeploy,
	"RunJob":       legacyPermDeploy,
	"SetDomain":    legacyPermDeploy,
	"SetEnv":       legacyPermDeploy,
	"StartRun":     legacyPermDeploy,
	"StopRun":      legacyPermDeploy,

	// Changing the org's settings, data and infrastructure.
	"ConfirmRecoveryKey": legacyPermWrite,
	"DeleteDNS":          legacyPermWrite,
	"Import":             legacyPermWrite,
	// Owners and admins; an invite is at most the inviter's role.
	"CreateInvite": legacyPermWrite,
	// A new organisation; its creator becomes owner.
	"CreateOrg": legacyPermWrite,
	"RenameOrg": legacyPermWrite,
	// Settings can repoint backup targets, which would send the org's data
	// elsewhere: they need secrets too.
	"SaveSettings": legacyPermWrite | legacyPermSecrets,

	// Secret values, and what may hold them.
	"CopyOut":      legacyPermSecrets, // a volume may hold keys and credentials
	"RevealSecret": legacyPermSecrets,
	"SetSecret":    legacyPermSecrets,
	// An organisation's own backup passwords; the box's own are the
	// operator's (SetPlatformSecret, below).
	"SetBackupSecret": legacyPermSecrets,

	// Membership and the organisation itself: owners only.
	"DeleteOrg":     legacyPermDeleteOrg,
	"RemoveMember":  legacyPermMembers,
	"SetMemberRole": legacyPermMembers,

	// The platform: upgrades and what SheerGlass does on its own.
	"AutoUpdate": legacyPermOperator,
	// Operators see organisations' names, not their content, and manage
	// accounts; each account write needs a reason.
	"Accounts":       legacyPermOperator,
	"PlatformAudit":  legacyPermOperator,
	"PlatformOrgs":   legacyPermOperator,
	"PendingInvites": legacyPermOperator,
	"ResetTOTP":      legacyPermOperator,
	// The account's own authenticator, proved by password and code, by the
	// account's own sign-in: no organisation or perm (an operator of no
	// organisation may use them).
	"RotateTOTP":        0,
	"ConfirmRotateTOTP": 0,
	"SetOperator":       legacyPermOperator,
	// The box's own platform secrets: the tunnel token and the self-backup
	// target's password.
	"SetPlatformSecret": legacyPermOperator,
	"UnlockAccount":     legacyPermOperator,
	// An operator invite makes an operator account.
	"CreatePlatformInvite": legacyPermOperator,
	"JobTick":              legacyPermOperator,
	// The hourly clean-up of agent access (the scheduler's).
	"SweepOAuth": legacyPermOperator,
	// A join token (with replace, for a registered name) can take over a
	// node, which then receives the registry, tunnel and backup secrets.
	"MintJoinToken": legacyPermOperator,
	// Whether the public hostname may be turned on (milestone D).
	"PublicHostnameReady": legacyPermOperator,
	"RecomposeStale":      legacyPermOperator,
	"ResealAll":           legacyPermOperator,
	"RecordSelfBackup":    legacyPermOperator,
	"RecordUpgrade":       legacyPermOperator,
	"RequestUpdate":       legacyPermOperator,
	"SelfBackupTarget":    legacyPermOperator,
}

// The in-method checks of v0.14.0 (orgs.go and grants.go at 1a9e018), frozen
// as predicates over what the actor was then: the checks the method bodies
// made beyond MethodPerms (needPerm, callerRole, isManager, refuseAgent and
// the account checks). TestInMethodChecksMatchLegacy compares today's
// methods with them.

// legacyActor is an actor as v0.14.0 saw it.
type legacyActor struct {
	org, account, name string
	perms              legacyPerm
	agent              bool
	role               legacyRole // the account's membership role, "" for none
}

// legacyNeedPerm is v0.14.0's needPerm.
func legacyNeedPerm(a legacyActor, need legacyPerm) bool {
	if a.org == "" && need != legacyPermOperator {
		return false
	}
	return a.perms.Has(need)
}

// legacyCallerRole is v0.14.0's callerRole: the account's membership, or
// owner for the account-less legacy owner token; none for an integration
// token (or the box).
func legacyCallerRole(a legacyActor) (legacyRole, bool) {
	if a.account == "" {
		if a.name == ActorOwner && a.perms.Has(legacyOwnerPerms) {
			return legacyRoleOwner, true
		}
		return "", false
	}
	return a.role, a.role != ""
}

// legacyIsManager is v0.14.0's isManager.
func legacyIsManager(a legacyActor) bool {
	cr, ok := legacyCallerRole(a)
	return ok && (cr == legacyRoleOwner || cr == legacyRoleAdmin)
}

// legacyScopeNeeds is v0.14.0's scopeNeeds.
func legacyScopeNeeds(sc Scope) legacyPerm {
	if sc == ScopeAdmin {
		return legacyAdminPerms
	}
	return legacyScopePerms([]Scope{sc})
}

// legacyCreateInvite is whether v0.14.0's CreateInvite let a invite as r.
func legacyCreateInvite(a legacyActor, r legacyRole) bool {
	if a.agent || !legacyNeedPerm(a, legacyPermWrite) || r.Perms() == 0 {
		return false
	}
	cr, ok := legacyCallerRole(a)
	if !ok || cr != legacyRoleOwner && cr != legacyRoleAdmin {
		return false
	}
	return (cr.Perms() & a.perms).Has(r.Perms())
}

// legacySetMemberRole is whether v0.14.0's SetMemberRole let a give r.
func legacySetMemberRole(a legacyActor, r legacyRole) bool {
	if !legacyNeedPerm(a, legacyPermMembers) || r.Perms() == 0 {
		return false
	}
	cr, ok := legacyCallerRole(a)
	return ok && (cr.Perms() & a.perms).Has(r.Perms())
}

// legacyRemoveMember is whether v0.14.0's RemoveMember let a remove a
// member (the last-owner rule aside).
func legacyRemoveMember(a legacyActor) bool { return legacyNeedPerm(a, legacyPermMembers) }

// legacyCreateToken is whether v0.14.0's CreateToken let a create a token
// scoped sc, an integration token when integration.
func legacyCreateToken(a legacyActor, sc Scope, integration bool) bool {
	if a.agent || !legacyNeedPerm(a, legacyPermRead) {
		return false
	}
	if !integration && a.account == "" {
		return false
	}
	cr, ok := legacyCallerRole(a)
	if !ok || integration && cr != legacyRoleOwner && cr != legacyRoleAdmin {
		return false
	}
	return (cr.Perms() & a.perms).Has(legacyScopeNeeds(sc))
}

// legacySeesOthersTokens is whether v0.14.0's Tokens listed others' tokens
// to a; legacyRevokesOthersToken whether RevokeToken let a revoke one.
func legacySeesOthersTokens(a legacyActor) bool {
	return legacyNeedPerm(a, legacyPermRead) && legacyIsManager(a)
}

func legacyRevokesOthersToken(a legacyActor) bool {
	return legacyNeedPerm(a, legacyPermRead) && legacyIsManager(a)
}

// legacySeesOthersGrants is whether v0.14.0's Grants listed others' grants
// to a; legacyRevokesOthersGrant whether RevokeGrant let a revoke one.
func legacySeesOthersGrants(a legacyActor) bool {
	return legacyNeedPerm(a, legacyPermRead) && legacyIsManager(a)
}

func legacyRevokesOthersGrant(a legacyActor) bool {
	return !a.agent && legacyNeedPerm(a, legacyPermRead) && legacyIsManager(a)
}
