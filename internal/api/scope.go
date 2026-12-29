package api

import (
	"context"
	"database/sql"
	"errors"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/atrest"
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
// for itself (the scheduler, composition, the check's own records). Every
// function that calls it is a key of systemScopeCallers.
func (s *Service) systemScope(org string) *store.Scoped {
	return s.st.For(store.NewScope(org, store.AppSet{All: true}))
}

// nodeScope is the handle on the node principal p's own work: its node,
// which authenticate took from its node token, in every organisation the
// node is granted to. Any other principal gets a handle that refuses
// everything.
func (s *Service) nodeScope(p principal) *store.NodeScoped {
	if p.kind != kindNode || p.nodeID == "" {
		return s.st.ForNode("")
	}
	return s.st.ForNode(p.nodeID)
}

// systemScopeCallers are the functions that call systemScope, each with
// why it acts on every app of the organisation.
var systemScopeCallers = map[string]string{
	"Service.directHosted":       "direct mode looks up every app domain the ingress node serves, of every organisation granted it, as the tunnel's route list does",
	"Service.stopsOfSave":        "an agent's save that turns direct mode off is held naming every app domain the box serves itself, which the save proposes over every setting of the organisation",
	"Service.directWarnings":     "the cap on the app domains the box serves itself counts every app of the organisation; only the apps the caller reads are named",
	"Service.boxRoutePorts":      "the routes to the ingress host are the box's organisation's: a gateway reported anew recomposes the node for them, and an operator's save is refused naming the route whose port it takes",
	"Service.PlatformAuditProof": "an operator reads what continues the platform's log, which has no apps and no members",
	// A node keeps the heads of the logs of the organisations it is granted:
	// numbers and hashes of whole logs, never an entry.
	"Service.auditWitness": "a node reads what continues each log of the organisations it is granted (and the platform's), which covers the whole log",
	"Service.witnessAlert": "the alert of what a node claims goes to the organisation whose log it is, or to the operators",
	// Membership itself: who is a member is read or written before any
	// access exists to scope it.
	"Service.CreateOrg":            "the new organisation's first owner is written before anyone holds access in it",
	"Service.AcceptInvite":         "the invitee joins the organisation: no access of theirs exists there yet",
	"Service.JoinOrg":              "an existing account joins the invite's organisation: no access of theirs exists there yet",
	"Service.signInToken":          "sign-in reads the account's membership to build its access",
	"Service.SwitchOrg":            "a switch writes the new sign-in in an organisation of the account's and revokes the old one in its own",
	"Service.signInTokenIDs":       "a switch, a password change or an authenticator rotation reads a token's own organisation's log (or the platform log) for the sign-ins that made tokens",
	"Service.requireMember":        "reads whether the caller is a member, the check that admits them",
	"Service.PlatformOrgs":         "the operator's list of every organisation and its members (an operator route)",
	"Service.platformNode":         "the operator's reads of the nodes count the apps of each organisation a node is granted to (operator routes)",
	"Service.PlatformOverview":     "the operator's overview says how the control plane's own backup is doing: its target's name and its runs, the default organisation's _platform (an operator route)",
	"Service.PlatformNodeDetail":   "the operator's page of a node adds up what each organisation's volumes use there, naming no volume (an operator route)",
	"Service.nameClash":            "an operator's grant of a node is refused while the organisation's names clash with another organisation's on the node: both are read, neither is shown (an operator route)",
	"Service.RevokeNodeGrant":      "an operator's revoke is refused while any app of the organisation holds anything on the node (an operator route)",
	"Service.PlatformHosts":        "the operator's list of assigned hosts says whether any app of the holding organisation serves each (an operator route; it reads only hosts)",
	"Service.PlatformPS":           "the operator's ps lists the containers of every organisation, each read with its own organisation's filter (an operator route)",
	"Service.AssignHost":           "an operator's assignment is refused while any app of the default organisation serves the host (an operator route; it reads only hosts)",
	"Service.UnassignHost":         "an operator's unassign is refused while any app of the holding organisation serves the host (an operator route; it reads only hosts)",
	"Service.orgServes":            "whether any app of the holding organisation serves an assigned host, for the operator's view of it (it reads only hosts)",
	"Service.platformNodeSettings": "an operator's revoke of the default organisation's grant reads its stored settings (the platform nodes) in the revoke's transaction; the settings and their secret names are the organisation's, not an app's",
	"Service.PublicHostnameReady":  "the box's check that every owner and admin, at any scope, has an authenticator reads each account's bindings in every organisation",

	// OAuth: the token or code is the credential; no actor exists yet.
	"Service.grantFromCode":    "an authorization code becomes tokens for the grant it names, before any actor exists",
	"Service.RevokeOAuthToken": "revocation by the token itself (RFC 7009): the token names its organisation",
	"Service.endGrant":         "a reused code or refresh token, or revocation by the token, ends the grant it names, before any actor exists",
	"Service.issueTokens":      "an agent's access token is stored for the grant a code or refresh token names, before any actor exists",
	"Server.holdGate":          "an agent's risky request is held in its own grant's organisation (the principal's), before the request is run; holds are the organisation's, not an app's",

	// Composition: a node's assignment, the ingress routes and the hosts
	// in use span every app of the organisation.
	"Service.deploy":               "composition and the domain clash check read every app placed on the nodes; the app's own writes use the caller's scope",
	"Service.dropRefusedApp":       "a refused first deploy takes back the app it made, which its caller may deploy but not remove",
	"Service.renameGate":           "the prefix rename waits for the default organisation's upgrade.completed record, an organisation-level audit entry",
	"Service.RenamePrefixes":       "the box's prefix rename pass renames every legacy app's containers, of every organisation, and composes their nodes",
	"Service.SettleApps":           "the settling pass finds the apps of every organisation left renaming or moving (a crash after the change's commit) and settles each",
	"Service.settleApp":            "an app's rename or move is settled by composing its nodes and the ingress node again, which carry every app placed on them, and clearing its state",
	"Service.renamedIn":            "an app that moved here was renamed before under another organisation, whose log has those names: only the entries of that app's id are read, for a caller who may read the app (a move's plan: an operator who owns both organisations)",
	"Service.moveTx":               "a move reads and writes one app's rows in both organisations, for an operator who owns both",
	"Service.noteRenameReport":     "a node's report records the renames it made, of every app placed on it, in each organisation it is granted to",
	"Service.compose":              "a node's assignment carries every app placed on it, of every organisation the node is granted to",
	"Service.verifierKey":          "the ingress node's verifier key is the box's: made once in the default organisation's _platform, whichever organisation's deploy needs it first",
	"Service.ReplaceVerifierKey":   "an operator's new verifier key for a node is the box's, in the default organisation's _platform, and each app's entries on the node are rewritten in its own organisation",
	"Service.regateNode":           "the token entries of every app on the node, of every organisation it serves, are made again from their tokens under the node's new verifier key",
	"Service.regate":               "a gate token's entries are hashed under the ingress node's verifier key, the box's, read in the set's or deletion's transaction from the default organisation's _platform",
	"Service.gateKeyChanged":       "a deploy checks in its transaction that the ingress node's verifier key, the box's, is still the one its hashes are under",
	"Service.verifierKeyState":     "the ingress node's verifier key is the box's: read from the default organisation's _platform for the node's composition and its status",
	"Service.checkedBehind":        "a node's stored assignment is checked, before it is served, against every fragment on the node (every app placed on it)",
	"Service.tunnelHosts":          "the box tunnel's routes are the exposed hosts of every app, of every organisation granted the ingress node, that the box publishes (its own, and hosts an operator assigned); each PutTunnelIngress replaces the whole list (it reads only hosts)",
	"Service.hostAppsStrict":       "which app uses a host must see every app, or a DNS delete fails open",
	"Service.fragmentNodes":        "a backup settings change recomposes every node holding any app's fragment",
	"Service.planDomain":           "a domain move must not clash with any app's host on the ingress node",
	"Service.hostInUse":            "a domain change, and the revert of one, must not give the app a host any app serves on the ingress node (it reads only hosts)",
	"Service.checkBoundaries":      "a pinned subnet must not overlap a network of any app of another organisation granted the same node (it reads only network subnets)",
	"Service.shareBoundary":        "an organisation's part of a shared node is what all its apps there take, whoever deploys one (it reads only their fragments' sizes, and its backup targets' lengths)",
	"Service.hostBoundary":         "a host must not be served by any app of another organisation on the ingress node, and outside the default organisation must be assigned to the deploying one (it reads only hosts)",
	"Service.tailnetEntry":         "the box's tailnet key (and the DNS challenge token the tailnet edge proves its names with) is the box's: read from the default organisation's _platform for the ingress node's composition and its status",
	"Service.tailnetKeyAt":         "whether sg-tailnet gets the box's tailnet key is told by when the key was set: its record in the default organisation's _platform, read without its value",
	"Service.tailnetKeyReadable":   "status tells whether the box's tailnet key opens, from the default organisation's _platform, once for each key and ten minutes; the value is dropped at once, never kept or shown",
	"Service.ensureTailnetRecords": "the ingress node's report of its tailnet address writes the public records of every default-organisation app on it that asks for them (tailnet_dns: public; it reads only routes)",

	// The scheduler and the node ring act for the spec's author.
	"Service.JobTick":             "the scheduler fires every app's jobs",
	"Service.startRun":            "a scheduled run acts for the spec's author (TriggerSchedule), and SheerGlass's own run that ends a read-only role's sessions (endReaderSessions) for nobody; a person's run uses their scope",
	"Service.startReaderEnd":      "the run that ends a read-only role's sessions after its query's run was stopped or timed out is SheerGlass's, for no caller: it reads the app's spec and data identity",
	"Service.serviceHoldsSecrets": "reads one app's spec and overrides, by name only, to guard a run's output; its caller already holds logs.read on that app",
	"Service.nodeRuns":            "a node's fetch first finishes every app's lost runs (the sweep is SheerGlass's, not the node's)",
	"Service.readerPassword":      "a database's read-only role's password is kept in the vault's pseudo-app _dbread, which only an all-apps handle reaches; DBQuery checks the caller on the app first",
	"Service.prepareRun":          "a node's run is prepared from its app's spec, whoever queued it",
	"Server.track":                "a node's report settles the deployments of every app placed on it, in every organisation the node is granted to",
	"Service.keyRotations":        "a node's key is the box's: its rotations are in the platform log, read for the organisation's own nodes' warning",

	// The legacy backfill seals fragments of every app.
	"Service.ResealAll":     "at start, SheerGlass backfills every app's legacy fragments and reseals each node's assignment against every fragment on it",
	"Service.sealedRight":   "a node's stored assignment is checked against every fragment on it, of every organisation the node is granted to",
	"Service.readLegacyApp": "the legacy backfill reads every app's overrides",
	"Service.legacySpec":    "the legacy backfill reads the spec each fragment ran",

	// The platform's own secrets: the vault's pseudo-apps (_platform,
	// _accounts) are not apps, and only an all-apps handle reaches them.
	"Service.backupTargets":       "the backup jobs' target passwords are the organisation's _platform secrets, read for SheerGlass's own jobs",
	"Service.readNodeInputs":      "a node is composed with the backup targets of every organisation it serves, by the server",
	"Service.SelfBackupTarget":    "the control plane's off-box target password is a _platform secret, read for SheerGlass's own backup",
	"Service.RecordSelfBackup":    "the control plane's own backup run is recorded under the _platform pseudo-app, next in a sequence that counts every app's runs",
	"Service.directEntry":         "the DNS challenge token is a _platform secret, read for the box's own ingress",
	"Service.prepareTunnel":       "the tunnel token is a _platform secret, read and stored for the box's own ingress",
	"Service.tunnelToken":         "the tunnel token is a _platform secret, read for the box's own ingress",
	"Service.registryLogin":       "the registry pull token is a _platform secret, handed to a node for SheerGlass's own pulls",
	"Service.settingViews":        "reads the stored settings and says which secret settings are set (names only, never a value): they are _platform secrets, and a server setting is the default organisation's, which the caller may not belong to",
	"Service.SetPlatformSecret":   "the box's own secret, in the default organisation's _platform; the method checks the operator itself (TestBoxSecretNeedsOperator)",
	"Service.platformSecretScope": "the box's own secret, in the default organisation's _platform, for its deletion; it checks the operator itself",
	"Service.seeds":               "accounts' TOTP seeds live in the platform organisation's _accounts, read and written for the account itself, outside any organisation's access",

	// Notification channels: their URLs and webhook secrets are in the
	// vault's _notify pseudo-app, which only an all-apps handle reaches.
	"Service.CreateChannel":       "channel secrets are the organisation's, not an app's",
	"Service.UpdateChannel":       "channel secrets are the organisation's, not an app's",
	"Service.RotateWebhookSecret": "channel secrets are the organisation's, not an app's",
	"Service.TestChannel":         "channel secrets are the organisation's, not an app's",
	"Service.boxChannels":         "the box's channels are the operators', kept in the default organisation; it refuses an actor without the operator flag before making the handle",
	"Service.inboxSources":        "an operator's box notifications, kept in the default organisation: read only for an actor with the operator flag, and only the box's rows (BoxOnly)",

	// The notification worker: the box itself raises, routes and delivers.
	"Service.eventScope":   "a job's event names its app by id, and the error text of a tool on a node is redacted of the secret values of the app it is about and of _platform, read by the box itself",
	"Service.raise":        "notifications are routed across the organisation's apps by the box itself: an event is written to its organisation's outbox, whichever app it is about",
	"Service.routeAll":     "notifications are routed across the organisation's apps by the box itself",
	"Service.pruneRetries": "notifications are routed across the organisation's apps by the box itself: the worker reads whether an event it waits to route again is still pending, whichever app it is about",
	"Service.routeSafely":  "notifications are routed across the organisation's apps by the box itself",
	"Service.deliverAll":   "notifications are routed across the organisation's apps by the box itself: a delivery is sent whichever app its event is about",
	"Service.watchScope":   "the notification watcher raises what no job raises, as the box itself: a node's silence to every organisation granted it, a missed backup of any app on a node (its runs, its first-seen state), any token of the organisation about to expire, the box's own certificate and releases, and the running version's known security problems; it reads the throttle's states of those events, and since when the first security check is missing",
	"Service.sweepNotify":  "notifications are routed across the organisation's apps by the box itself: old events, inbox rows and deliveries go, of every app",
	"Service.mailServer":   "the mail server's password is the organisation's _platform secret (SMTP_PASSWORD), read for the box's own notification mail",

	// The organisation's own audit entries, which carry no app id.
	"Service.lastWriter":      "the DNS listing names the app that last wrote a record, from the organisation's dns.change entries, which carry no app id",
	"Service.recordUnchecked": "the legacy backfill's own marker entries, read so each is written once",
	"Service.PlatformAudit":   "the operator reads the platform organisation's log (an operator route; the method checks the operator)",
}

// inScope reports whether app is one of sc's apps (every app, for an
// all-apps handle). A read filtered by scope keeps only these.
func inScope(sc *store.Scoped, app string) bool {
	return sc.CheckApp(app) == nil
}

// specApps lists sc's apps that have a spec, by name.
func specApps(ctx context.Context, sc *store.Scoped) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT DISTINCT app FROM specs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) ORDER BY app`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

// fragmentRow is one stored fragment: an app's part on a node.
type fragmentRow struct {
	app, node, fragment string
	generation          int64
	// damaged is why the fragment can't be opened: fragment is then "", and
	// only the lists that say so return such a row.
	damaged error
	carried bool // fragment is from the node's stored assignment (damaged.go)
	// verifyClosed: a gate token of the app was set or deleted while this
	// fragment could not be read, so the verifier entries carried for it
	// from the node's stored table are dropped (regate) until its next
	// deploy writes the fragment again.
	verifyClosed bool
}

// fragmentRows lists sc's apps' stored fragments, damaged ones too, by app
// then node.
func fragmentRows(ctx context.Context, sc *store.Scoped) ([]fragmentRow, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, node_id, generation, fragment_enc, verify_closed FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) ORDER BY app, node_id`)
	return scanFragments(ctx, sc, rows, err)
}

// undamaged is rows, or the error of the first damaged one.
func undamaged(rows []fragmentRow, err error) ([]fragmentRow, error) {
	for _, r := range rows {
		if r.damaged != nil {
			return nil, r.damaged
		}
	}
	return rows, err
}

// sealFragment encrypts fragment for app's row on nodeID, through sc (a
// handle in a transaction).
func sealFragment(ctx context.Context, sc *store.Scoped, app, nodeID string, fragment []byte) (atrest.Sealed, error) {
	row, err := store.RowKey(app, nodeID)
	if err != nil {
		return atrest.Sealed{}, err
	}
	return sc.Seal(ctx, "app_fragments", "fragment_enc", row, fragment)
}

// openFragment reverses sealFragment.
func openFragment(ctx context.Context, sc *store.Scoped, app, nodeID string, v atrest.Sealed) (string, error) {
	row, err := store.RowKey(app, nodeID)
	if err != nil {
		return "", err
	}
	b, err := sc.Unseal(ctx, "app_fragments", "fragment_enc", row, v)
	return string(b), err
}

// openFragmentCell is openFragment for a cell as it is stored: damaged says
// that it can't be opened, as against a database that can't be read now.
func openFragmentCell(ctx context.Context, sc *store.Scoped, app, nodeID string, cell []byte) (raw string, damaged bool, err error) {
	var v atrest.Sealed
	if err := v.Scan(cell); err != nil {
		return "", true, err
	}
	raw, err = openFragment(ctx, sc, app, nodeID, v)
	return raw, unreadable(err), err
}

// appFragments is appFragmentRows, refusing a damaged one.
func appFragments(ctx context.Context, sc *store.Scoped, app string) ([]fragmentRow, error) {
	return undamaged(appFragmentRows(ctx, sc, app))
}

// appFragmentRows lists app's stored fragments through sc, damaged ones too,
// by node: none for an app outside sc's apps.
func appFragmentRows(ctx context.Context, sc *store.Scoped, app string) ([]fragmentRow, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, node_id, generation, fragment_enc, verify_closed FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		ORDER BY node_id`, sql.Named("app", app))
	return scanFragments(ctx, sc, rows, err)
}

// nodeFragments is nodeFragmentRows, refusing a damaged one.
func nodeFragments(ctx context.Context, sc *store.Scoped, nodeID string) ([]fragmentRow, error) {
	return undamaged(nodeFragmentRows(ctx, sc, nodeID))
}

// nodeFragmentRows lists the stored fragments of sc's apps on nodeID, damaged
// ones too, by app. Composition reads them through a handle on every app (a
// node's assignment carries every app placed on it).
func nodeFragmentRows(ctx context.Context, sc *store.Scoped, nodeID string) ([]fragmentRow, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, node_id, generation, fragment_enc, verify_closed FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND node_id=@node
		ORDER BY app`, sql.Named("node", nodeID))
	return scanFragments(ctx, sc, rows, err)
}

func scanFragments(ctx context.Context, sc *store.Scoped, rows *sql.Rows, err error) ([]fragmentRow, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []fragmentRow
	for rows.Next() {
		var f fragmentRow
		var cell []byte
		if err := rows.Scan(&f.app, &f.node, &f.generation, &cell, &f.verifyClosed); err != nil {
			return nil, err
		}
		var damaged bool
		if f.fragment, damaged, err = openFragmentCell(ctx, sc, f.app, f.node, cell); damaged {
			f.fragment, f.damaged = "", err
		} else if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
