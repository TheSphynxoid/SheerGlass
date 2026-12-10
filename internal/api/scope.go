package api

import (
	"context"
	"errors"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The store reaches an organisation's rows only through a handle bound to
// the organisation and a set of its apps (store.Scoped). A route-reached
// method takes its handle from the principal's access with scope; what
// SheerGlass does for itself takes systemScope, each caller listed in
// systemScopeCallers with the reason (TestSystemScopeCallersListed).

// scope is the handle for a's work that needs perm: a's organisation, and
// the apps where a may do perm there (every app for a principal holding it
// at organisation scope). A principal that may do perm on no app is
// refused, as can refuses it.
func (s *Service) scope(ctx context.Context, a Actor, perm authz.Permission) (*store.Scoped, error) {
	if a.Org == "" {
		return nil, errNoOrg
	}
	if a.Access.Org != a.Org {
		return nil, serviceErr(KindForbidden, "forbidden: this needs the %s permission", perm)
	}
	sc, err := authz.StoreScope(ctx, authorizer, a.Access, perm)
	if errors.Is(err, authz.ErrNoAccess) {
		return nil, serviceErr(KindForbidden, "forbidden: this needs the %s permission", perm)
	}
	if err != nil {
		return nil, err
	}
	return s.st.For(sc), nil
}

// memberScope is the handle for what a member does to their own
// credentials and agents (CheckMember): where they may read, the
// organisation (org.read) or else their apps (app.read), as needMember
// admits them.
func (s *Service) memberScope(ctx context.Context, a Actor) (*store.Scoped, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	if a.Holds(authz.OrgRead) {
		return s.scope(ctx, a, authz.OrgRead)
	}
	return s.scope(ctx, a, authz.AppRead)
}

// systemScope is a handle on every app of org, for what SheerGlass does
// for itself (the scheduler, composition, the check's own records) and for
// the methods whose route checked the caller but that take an organisation
// rather than the caller (until they take the caller). Every function that
// calls it is a key of systemScopeCallers.
func (s *Service) systemScope(org string) *store.Scoped {
	return s.st.For(store.NewScope(org, store.AppSet{All: true}))
}

// systemScopeCallers are the functions that call systemScope, each with
// why it acts on every app of the organisation.
var systemScopeCallers = map[string]string{
	// Membership itself: who is a member is read or written before any
	// access exists to scope it.
	"Service.CreateOrg":     "the new organisation's first owner is written before anyone holds access in it",
	"Service.AcceptInvite":  "the invitee joins the organisation: no access of theirs exists there yet",
	"Service.signInToken":   "sign-in reads the account's membership to build its access",
	"Service.requireMember": "reads whether the caller is a member, the check that admits them",
	"Service.PlatformOrgs":  "the operator's list of every organisation and its members (an operator route)",

	// OAuth: the token or code is the credential; no actor exists yet.
	"Service.grantFromCode":    "an authorization code becomes tokens for the grant it names, before any actor exists",
	"Service.RevokeOAuthToken": "revocation by the token itself (RFC 7009): the token names its organisation",

	// Composition: a node's assignment, the ingress routes and the hosts
	// in use span every app of the organisation.
	"Service.deploy":            "composition and the domain clash check read every app placed on the nodes; the app's own writes use the caller's scope",
	"Service.recomposeWith":     "a node's assignment carries every app placed on it",
	"Service.publish":           "the tunnel's routes are every app's exposed hosts",
	"Service.hostAppsStrict":    "which app uses a host must see every app, or a DNS delete fails open",
	"Service.planDomain":        "a domain move must not clash with any app's host on the ingress node",
	"Service.appContainerNames": "names every app's containers, to tell SheerGlass's own containers on a node",

	// The scheduler and the node ring act for the spec's author.
	"Service.JobTick":     "the scheduler fires every app's jobs",
	"Service.jobWarnings": "the status warnings cover every app's jobs",
	"Service.startRun":    "a scheduled run acts for the spec's author (TriggerSchedule); a person's run uses their scope",
	"Service.nodeRun":     "a node reads its own run by id; the node check follows the read",
	"Service.startedRun":  "a node reports its own run started",
	"Service.prepareRun":  "a node's run is prepared from its app's spec, whoever queued it",
	"Server.track":        "a node's report settles the deployments of every app placed on it",

	// The legacy backfill seals fragments of every app.
	"Service.readLegacyApp": "the legacy backfill reads every app's overrides",
	"Service.legacySpec":    "the legacy backfill reads the spec each fragment ran",

	// Risk rules judge a held request from the stored state it would
	// change; the method itself checks the actor when it runs.
	"Service.deployRisk":      "judges a deploy against the stored app; the deploy checks the actor",
	"Service.appHoldsSecrets": "judges whether an app holds secrets; the method held checks the actor",
	"Service.holdImages":      "shows an approver the images a held deploy would run",
	"redeployRule":            "judges a redeploy against the stored app; the redeploy checks the actor",
	"startRunRule":            "judges whether the person has run the command before; the run checks the actor",
	"revokeTokenRule":         "judges whose token a revocation names; RevokeToken checks the actor",

	// The platform's own secrets: the vault's pseudo-apps (_platform,
	// _accounts) are not apps, and only an all-apps handle reaches them.
	"Service.backupTargets":     "the backup jobs' target passwords are the organisation's _platform secrets, read for SheerGlass's own jobs",
	"Service.SelfBackupTarget":  "the control plane's off-box target password is a _platform secret, read for SheerGlass's own backup",
	"Service.directEntry":       "the DNS challenge token is a _platform secret, read for the box's own ingress",
	"Service.prepareTunnel":     "the tunnel token is a _platform secret, read and stored for the box's own ingress",
	"Service.tunnelToken":       "the tunnel token is a _platform secret, read for the box's own ingress",
	"Service.registryLogin":     "the registry pull token is a _platform secret, handed to a node for SheerGlass's own pulls",
	"Service.settingViews":      "reads the stored settings and says which secret settings are set (names only, never a value): they are _platform secrets, and a server setting is the default organisation's, which the caller may not belong to",
	"Service.SetPlatformSecret": "the box's own secret, in the default organisation's _platform; the method checks the operator itself (TestBoxSecretNeedsOperator)",
	"Service.seeds":             "accounts' TOTP seeds live in the platform organisation's _accounts, read and written for the account itself, outside any organisation's access",

	// Exported methods that take an organisation, not the caller.
	"Service.Apps":            "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.App":             "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.Deployment":      "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.Deployments":     "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.Runs":            "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.RunInfo":         "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.Status":          "takes an organisation, not the caller; its route checked the caller (until it takes the caller); its audit read is the organisation's node.key_rotate entries, which carry no app id",
	"Service.PlanRedeploy":    "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.AppDomains":      "takes an organisation, not the caller; its route checked the caller (until it takes the caller)",
	"Service.lastWriter":      "the DNS listing names the app that last wrote a record, from the organisation's dns.change entries, which carry no app id",
	"Service.recordUnchecked": "the legacy backfill's own marker entries, read so each is written once",
	"Service.legacyWarnings":  "Status's legacy-sealing warnings, from the backfill's own entries (every app)",
	"Service.PlatformAudit":   "the operator reads the platform organisation's log (an operator route; the method checks the operator)",
	"Service.SecretApps":      "takes an organisation, not the caller; its route checked the caller (until it takes the caller); the platform's own is dropped from its answer",
}
