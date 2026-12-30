package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Names that reach paths, container names and crypto AAD (as in spec).
var (
	appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	secretRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// Deployment states.
const (
	DeployRunning = "running"
	DeployDone    = "done"
	DeployFailed  = "failed"
)

func newDeploymentID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("d-%s-%s", time.Now().UTC().Format("20060102t150405"), hex.EncodeToString(b)), nil
}

// checkApp checks an app name, which reaches paths, container names and
// crypto AAD.
func checkApp(app string) error {
	if !appNameRe.MatchString(app) {
		return serviceErr(KindInvalid, "app name %q must match %s", app, appNameRe)
	}
	return nil
}

// checkSecretName checks a secret's name.
func checkSecretName(name string) error {
	if !secretRe.MatchString(name) {
		return serviceErr(KindInvalid, "secret name %q must match %s", name, secretRe)
	}
	return nil
}

// MaxSecretValue is the longest value a secret may be set to. A secret
// becomes a variable of a container's environment, which takes at most
// spec.MaxEnvEntry of one, and is sealed to the node, which opens a value
// of at most about three times this: a node that can't open one value of
// its assignment applies none of it, for every organisation on it.
const MaxSecretValue = 64 << 10

// MaxPlatformSecretValue is the longest value a secret of an
// organisation's _platform (a backup target's password, the tunnel's token)
// may be set to. Every backup job of a node carries its targets' passwords,
// one job a resource, in the node's assignment, which the organisations
// granted the node share: the server counts each at this length at least
// (shareBoundary).
const MaxPlatformSecretValue = 4 << 10

// checkPlatformSecretValue is checkSecretValue of a _platform secret's
// value, which is also at most MaxPlatformSecretValue.
func checkPlatformSecretValue(value string) error {
	if err := checkSecretValue(value); err != nil {
		return err
	}
	if len(value) > MaxPlatformSecretValue {
		return serviceErr(KindInvalid, "the secret's value is %d bytes: a secret of %s may be at most %d (4 KiB)", len(value), backup.PlatformApp, MaxPlatformSecretValue)
	}
	return nil
}

// checkSecretValue refuses a secret's value that no node could take: one
// holding a NUL byte (no container's environment carries one), or longer
// than MaxSecretValue. It never quotes the value.
func checkSecretValue(value string) error {
	switch {
	case strings.IndexByte(value, 0) >= 0:
		return serviceErr(KindInvalid, "the secret's value holds a NUL byte, which no container's environment can carry: set it without one")
	case len(value) > MaxSecretValue:
		return serviceErr(KindInvalid, "the secret's value is %d bytes: it may be at most %d (64 KiB)", len(value), MaxSecretValue)
	}
	return nil
}

// appName reads and checks {app}; it writes a 400 and returns false if bad.
func appName(w http.ResponseWriter, r *http.Request) (string, bool) {
	app := r.PathValue("app")
	if err := checkApp(app); err != nil {
		serviceError(w, err)
		return "", false
	}
	return app, true
}

// sizeNames lists snap's size names.
func sizeNames(snap *settings.Snapshot) []string { return slices.Sorted(maps.Keys(snap.Sizes)) }

// deploySpec is the spec of req, a deploy of app in the organisation called
// slug, or why it is refused for what is in it. An agent's is refused by it
// before anybody is asked (deployRule).
func deploySpec(snap *settings.Snapshot, slug, app string, req DeployRequest) (*spec.App, string) {
	switch {
	case !validCommit(req.Commit):
		return nil, "commit must be 40 or 64 lowercase hex characters, optionally followed by -dirty"
	case snap.Domain == "":
		return nil, unsetSetting("domain", slug)
	case snap.Registry == "":
		return nil, unsetSetting("registry", slug)
	}
	sp, err := spec.Parse([]byte(req.Spec))
	if err != nil {
		return nil, err.Error()
	}
	if sp.Name != app {
		return nil, fmt.Sprintf("spec name %q does not match app %q", sp.Name, app)
	}
	if err := sp.Validate(sizeNames(snap)); err != nil {
		return nil, err.Error()
	}
	return sp, ""
}

// envName splits the name of an env override, "<service>.<NAME>".
func envName(name string) (service, env string, err error) {
	service, env, found := strings.Cut(name, ".")
	if !found || !appNameRe.MatchString(service) || !spec.EnvNameRe.MatchString(env) {
		return "", "", serviceErr(KindInvalid, "%q must be <service>.<NAME>", name)
	}
	return service, env, nil
}

// checkEnvValue refuses value as the override of name ("<service>.<NAME>")
// when no node takes it, which would stop its node's whole assignment: one
// holding a NUL byte, or longer than a process's environment takes. The
// file's own values are refused so by spec.Validate. It never quotes value.
func checkEnvValue(name, value string) error {
	_, env, _ := strings.Cut(name, ".")
	switch {
	case strings.IndexByte(value, 0) >= 0:
		return serviceErr(KindInvalid, "the value of %s holds a NUL byte, which no container's environment can carry: set it without one", name)
	case spec.EnvTooLong(env, value):
		return serviceErr(KindInvalid, "the value of %s is longer than one variable of a process's environment may be (%d bytes with its name)", name, spec.MaxEnvEntry)
	}
	return nil
}

// unsetSetting is the refusal of a deploy while a required setting is unset
// in the organisation called slug: who belongs to several knows where.
func unsetSetting(key, slug string) string {
	return fmt.Sprintf("setting %s is not set in organisation %s: sheerglass settings set %s=<%s>, or Settings › General", key, slug, key, key)
}

// orgSlug is the slug of org, for a text.
func (s *Service) orgSlug(ctx context.Context, org string) (string, error) {
	o, err := s.st.Org(ctx, org)
	return o.Slug, err
}

// errDeployRetry refuses a deploy whose settings moved the ingress or
// telemetry node, or changed the backup targets, between its checks and
// its transaction.
type errDeployRetry struct {
	msg  string
	code string // CodeRetry when ""
}

func (e errDeployRetry) Error() string { return e.msg }

// errDeployConflict is a deploy refused inside its transaction for what
// another organisation holds (checkBoundaries).
type errDeployConflict struct{ msg string }

func (e errDeployConflict) Error() string { return e.msg }

// errDeployInvalid is a deploy refused inside its transaction for its
// spec (audited as deploy.failed once the transaction is rolled back).
type errDeployInvalid struct{ msg string }

func (e errDeployInvalid) Error() string { return e.msg }

// errDeployForbidden is a deploy refused inside its transaction for what
// its actor may not do (audited as deploy.failed once the transaction is
// rolled back).
type errDeployForbidden struct{ msg string }

func (e errDeployForbidden) Error() string { return e.msg }

// secretRefRe matches a ${secrets.NAME} reference in an env value.
var secretRefRe = regexp.MustCompile(`\$\{secrets\.([^.}]+)\}`)

// secretRefs is the set of secret names sp (nil for none) uses: those it
// hands to its containers (every service's and job's secrets: entry and
// every ${secrets.NAME} in a service's or job's env), and the gate tokens
// its lists name (expose.allow), whose hashes its deploy makes.
func secretRefs(sp *spec.App) map[string]bool { return secretRefsBut(sp, true) }

// secretRefsBut is secretRefs, with the gate tokens' names only when tokens.
func secretRefsBut(sp *spec.App, tokens bool) map[string]bool {
	refs := map[string]bool{}
	if sp == nil {
		return refs
	}
	env := func(m map[string]string) {
		for _, v := range m {
			for _, m := range secretRefRe.FindAllStringSubmatch(v, -1) {
				refs[m[1]] = true
			}
		}
	}
	for _, svc := range sp.Services {
		for _, n := range svc.Secrets {
			refs[n] = true
		}
		env(svc.Env)
	}
	for _, j := range sp.Jobs {
		for _, n := range j.Secrets {
			refs[n] = true
		}
		env(j.Env)
	}
	if tokens {
		for _, t := range gateTokens(sp) {
			refs[t.name] = true
		}
	}
	return refs
}

// addedSecretsRefusal refuses a deploy of next, by a deployer that may not
// read the app's secrets (mayReadSecrets: secrets.read on the app), that
// hands a secret to the app's containers which prev (the stored spec, nil
// for none) did not: a deployer could otherwise give a secret to code they
// control. Unchanged references are allowed. The refusal names the
// secrets, never their values; "" when the deploy may go on.
func addedSecretsRefusal(mayReadSecrets bool, prev, next *spec.App) string {
	if mayReadSecrets {
		return ""
	}
	had := secretRefs(prev)
	// A secret named only as a gate token is said by its entry's place,
	// never by what was written there: it may be a value pasted for a name.
	named := secretRefsBut(next, false)
	var added []string
	for n := range named {
		if !had[n] {
			added = append(added, n)
		}
	}
	slices.Sort(added)
	for _, t := range gateTokens(next) {
		if !had[t.name] && !named[t.name] {
			added = append(added, t.entryText(t.entry))
		}
	}
	if len(added) == 0 {
		return ""
	}
	return fmt.Sprintf("forbidden: this spec gives the app secret(s) %s, which its stored spec does not; "+
		"adding a secret reference needs the %s permission (ask an owner or admin to deploy it)",
		strings.Join(added, ", "), authz.SecretsRead)
}

// handleDeploy answers POST /v1/apps/{app}/deploy (Service.Deploy).
func (s *Server) handleDeploy(w http.ResponseWriter, r *http.Request, p principal) {
	var req DeployRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.Deploy(r.Context(), p.as(r.Context()), r.PathValue("app"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// Deploy validates and resolves the spec, then in one transaction stores
// it, replaces the app's fragments, recomposes the affected nodes'
// assignments (the ingress node's with the platform containers), records
// the deployment and audits; then wakes those nodes. Validation errors, a
// full capped volume, resolve errors, unroutable domains and an unset
// domain or registry setting are KindInvalid, audited as deploy.failed,
// and change nothing else.
//
// The settings are read once before the transaction, for validation,
// sizes, backup targets and the tunnel, and again inside it for the
// platform containers compose adds (so a save that recomposed the nodes
// meanwhile is not undone). If the ingress or telemetry node moved in
// between, the deploy is refused (KindConflict) and may be retried. With
// Cloudflare on, the tunnel is ensured before the transaction and its
// routes and DNS records are set after it; failures there are returned as
// warnings and never undo the deploy. Cloudflare is never called inside
// the transaction.
func (s *Service) Deploy(ctx context.Context, a Actor, app string, req DeployRequest) (DeployResponse, error) {
	res, err := s.deploy(ctx, a, app, req, redeploy{})
	// Renamed while it was being deployed: say so, not only that it is gone.
	return res, s.orOldName(ctx, a, app, err)
}

// deployData is app's data identity, read through sc; an app with no apps
// row yet is made first (store.Scoped.EnsureApp), which records its
// identity: a new app's data name may take its id (when another app of the
// organisation holds its name as a data name), so it cannot be told
// before the row exists.
func deployData(ctx context.Context, sc *store.Scoped, app string) (store.DataIdentity, error) {
	id, err := sc.AppData(ctx, app)
	if !errors.Is(err, store.ErrNotFound) {
		return id, err
	}
	a, err := sc.EnsureApp(ctx, app)
	if err != nil {
		return store.DataIdentity{}, err
	}
	return store.DataIdentity{Org: a.DataOrg, Name: a.DataName}, nil
}

// redeploy is what a redeploy adds to a deploy: of is the deployment whose
// images it reuses (recorded in deploy.start), specVersion the spec version
// it was planned against.
type redeploy struct {
	of          string
	specVersion int
	// domainChange: the redeploy applies a domain change, so the tunnel's
	// routes are rewritten whatever the domains before and after.
	domainChange bool
	// made, when not nil, is given the id of the deployment the deploy
	// makes as soon as it has one, whether it is stored or not.
	made *string
	// access, when not nil, is an access change: the deploy checks and
	// composes the app with it, and stores it in its transaction.
	access *accessWrite
}

// deployPerm is the permission a deploy's handle is scoped with: a domain
// change's redeploy runs under SetDomain or ResetDomain's (domain.write),
// any other deploy under Deploy's.
func deployPerm(domainChange bool) authz.Permission {
	if domainChange {
		return authz.DomainWrite
	}
	return authz.Deploy
}

// deploy is Deploy and Redeploy's shared path.
func (s *Service) deploy(ctx context.Context, a Actor, app string, req DeployRequest, rd redeploy) (_ DeployResponse, err error) {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return DeployResponse{}, err
	}
	// Who may not read the app's secrets may not hand it new ones either.
	mayReadSecrets := s.can(ctx, a, authz.SecretsRead, app) == nil
	sc, err := s.scope(ctx, a, deployPerm(rd.domainChange))
	if err != nil {
		return DeployResponse{}, err
	}
	// The app's id first. An app being renamed or moved is refused before
	// anything is made for it (its tunnel, a password), and again in the
	// transaction. A new app (no id yet) is made below (deployData), and
	// its id read then.
	made := "" // the id of the app, when this deploy made it
	s.deploying.begin(a.Org, app)
	defer func() { s.endDeploy(context.WithoutCancel(ctx), a.Org, app, made, err != nil) }()
	early, err := readAppID(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	if early != "" {
		if err := s.refuseDeploying(ctx, sc, app, early); err != nil {
			return DeployResponse{}, err
		}
	}
	// A former name of another app makes no new one by accident. Asked after
	// the id is read: a rename committed since is seen by refuseChanging.
	fresh, err := s.checkNewApp(ctx, s.st, a, app, req.NewApp)
	if err != nil {
		return DeployResponse{}, err
	}
	s.heldHook(heldRead, app)
	depID, err := newDeploymentID()
	if err != nil {
		return DeployResponse{}, err
	}
	if rd.made != nil {
		*rd.made = depID
	}
	// The app a new_app deploy is to make has its row: only a refusal from
	// then on marks the row as made on purpose.
	claimed := false
	failCode := func(kind Kind, code, msg string) (DeployResponse, error) {
		err := s.auditDeployFailed(ctx, a, app, depID, msg, claimed)
		if err != nil {
			return DeployResponse{}, err
		}
		return DeployResponse{}, &ServiceError{Kind: kind, Code: code, Message: msg}
	}
	failKind := func(kind Kind, msg string) (DeployResponse, error) { return failCode(kind, "", msg) }
	fail := func(msg string) (DeployResponse, error) { return failKind(KindInvalid, msg) }
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return DeployResponse{}, err
	}
	slug, err := s.orgSlug(ctx, a.Org)
	if err != nil {
		return DeployResponse{}, err
	}
	sp, msg := deploySpec(snap, slug, app, req)
	if msg != "" {
		return fail(msg)
	}
	// The dashboard's domain overrides apply on top of the file: from here
	// on, sp is the effective app. A file whose domain moved under an
	// override is flagged.
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return DeployResponse{}, err
	}
	ovrBefore := ovr // what was served, before an access change this redeploy makes
	if rd.access != nil {
		var msg string
		if ovr, msg = rd.access.apply(ovr); msg != "" {
			return failCode(KindConflict, CodePlanChanged, msg)
		}
	}
	// A stored spec that can't be read is replaced. Nothing is taken as
	// unchanged since it: each comparison below is with no spec at all, which
	// gives nothing away (a secret added needs the permission, an image's @ is
	// refused, the tunnel's routes are written again), and the answer warns.
	prev, unread, err := replacedSpec(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	if msg := addedSecretsRefusal(mayReadSecrets, prev, sp); msg != "" {
		return failKind(KindForbidden, msg)
	}
	if rd == (redeploy{}) { // a redeploy's images are all stored ones
		if msg, err := newImagesRefusal(ctx, sc, app, prev, sp, req.Images); err != nil {
			return DeployResponse{}, err
		} else if msg != "" {
			return fail(msg)
		}
	}
	overrideWarnings := append(domainOverrideWarnings(prev, sp, ovr), accessOverrideWarnings(prev, sp, ovr)...)
	// A pinned range that changes, or is taken away, on a network the app
	// has makes the network again on the node: its containers stop and
	// start once. A new network's pin restarts nothing.
	for _, ch := range subnetChanges(prev, sp) {
		if strings.HasSuffix(ch, remakesNetwork) {
			overrideWarnings = append(overrideWarnings, ch)
		}
	}
	if unread {
		overrideWarnings = append(overrideWarnings, fmt.Sprintf("the stored spec of app %s can't be read, so what this deploy changed or removed was not compared with it; it is replaced now", app))
	}
	// The file as it was sent, for the secrets it adds: the overrides'
	// tokens are a person's, checked when they were set (serviceaccess.go).
	file := sp
	if sp, err = effectiveApp(sp, ovr); err != nil {
		return fail(err.Error())
	}
	// Who may reach the app, as this deploy changes it: said to whoever
	// deploys as an agent's approval says it, and kept in deploy.start.
	served, known := prev, !unread
	if prev != nil {
		var unservable error
		if served, unservable = effectiveApp(prev, ovrBefore); unservable != nil {
			served, known = nil, false
		}
	}
	access, routes := deployAccess(served, sp, known)
	overrideWarnings = append(overrideWarnings, accessWarnings(app, access, routes)...)
	auditedAccess, auditedRoutes := auditAccess(access, routes)
	// Routes reach a port of the box's own host: an operator's, in the
	// default organisation alone, never to a port of SheerGlass's or
	// Docker's, and only once the ingress node reported sg-edge's gateway
	// (hostroutes.go). Checked again in the transaction.
	routesWere, err := readRoutesBefore(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	if msg, err := s.checkRoutes(ctx, a, a.Org, routesWere, sp, snap); err != nil {
		var forbidden errDeployForbidden
		var conflict errDeployConflict
		switch {
		case errors.As(err, &forbidden):
			return failKind(KindForbidden, forbidden.msg)
		case errors.As(err, &conflict):
			return failKind(KindConflict, conflict.msg)
		}
		return DeployResponse{}, err
	} else if msg != "" {
		return fail(msg)
	}
	// The app is placed on the nodes granted to its organisation.
	nodes, err := s.st.Nodes(ctx, a.Org)
	if err != nil {
		return DeployResponse{}, err
	}
	if len(nodes) == 0 {
		o, err := s.st.Org(ctx, a.Org)
		if err != nil {
			return DeployResponse{}, err
		}
		return failKind(KindConflict, fmt.Sprintf("no node is granted to organisation %s; an operator grants one with sheerglass platform nodes grant <node> %s", o.Slug, o.Slug))
	}
	nodeNames := map[string]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	// The app stays on the node it runs on now unless its placement no
	// longer admits it: a node that joins later takes no running app.
	current, err := appNodeIDs(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	// Where it runs: not the ingress node for the fragment its routes keep
	// there alone, which would draw its services onto that node.
	placed, err := placedNodeIDs(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	// The app's data identity, which its volume paths, postgres role and
	// database and backup tags keep for good. A new app's is recorded now,
	// with its apps row, since it may depend on the row's id.
	// An app that existed when the deploy began is never made again here:
	// gone since (renamed or moved), its name is not this deploy's to take.
	var dataID store.DataIdentity
	if early == "" {
		if req.NewApp {
			// Somebody else's app, made since, is not the new one.
			if id, err := readAppID(ctx, sc, app); err != nil {
				return DeployResponse{}, err
			} else if id != "" {
				return DeployResponse{}, appExists(app)
			}
		}
		dataID, err = deployData(ctx, sc, app)
	} else if dataID, err = sc.AppData(ctx, app); errors.Is(err, store.ErrNotFound) {
		err = appGone(app)
	}
	if err != nil {
		return DeployResponse{}, err
	}
	// An app that existed when the deploy began must still be the same
	// one: a rename or move since freed its name.
	if early != "" {
		if err := s.sameApp(ctx, sc, app, early); err != nil {
			return DeployResponse{}, err
		}
	}
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	if early == "" {
		made = appID
	}
	claimed = req.NewApp
	// The app's names: recorded ones kept, new ones recorded below, in the
	// deploy's transaction, which reads them again (namesRead): a rename
	// sent or confirmed meanwhile must not be undone by this deploy. Read
	// once the app has its row: a new object is named after its data
	// name, which a new app has only then.
	nm, namesRead, err := s.appNamesRead(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	full, err := s.fullVolumes(ctx, sc, sp, nm)
	if err != nil {
		return DeployResponse{}, err
	}
	if full != "" {
		return fail(full)
	}
	before, err := s.vault.List(ctx, sc, app)
	if err != nil {
		return DeployResponse{}, err
	}
	frags, _, err := resolve.Resolve(ctx, resolve.Input{
		Org: a.Org, Deployment: depID, App: sp, Images: req.Images, Overrides: ovr,
		Nodes: nodes, Current: placed, Names: nm, Sizes: snap.Sizes, Vault: s.vault.Source(sc), DataDriver: s.data,
		Data: dataID, PlatformEnv: platformEnv(snap, a.Org, app),
	})
	if held := new(resolve.KeyHeldError); errors.As(err, &held) {
		// A node's state, as for every other organisation on it
		// (store.ErrKeyHeld): a conflict, not a bad request.
		return failKind(KindConflict, err.Error())
	}
	if err != nil {
		return fail(err.Error())
	}
	// What the app pins and serves stays within its organisation: a host
	// of another's (or, outside the default organisation, one no operator
	// assigned to it), a subnet overlapping another's network on a shared
	// node or the box's edge network. Checked again in the transaction.
	if msg, err := s.checkBoundaries(ctx, s.st, a.Org, app, sp, frags); err != nil {
		return DeployResponse{}, err
	} else if msg != "" {
		return failKind(KindConflict, msg)
	}
	// A pin its node reported in conflict stays refused until it changes.
	if msg, err := s.checkPinConflicts(ctx, frags); err != nil {
		return DeployResponse{}, err
	} else if msg != "" {
		return failKind(KindConflict, msg)
	}
	// Composition, and the routes a new domain must not clash with, span
	// every app of the organisation.
	all := s.systemScope(a.Org)
	plat, err := s.platformNodes(ctx, s.st, nodes)
	if err != nil {
		return DeployResponse{}, err
	}
	ingID := ingressNodeID(snap, plat)
	// Its routes to the ingress host have their fragment there, with no
	// container when the app runs none there.
	routesFragment(sp, ingID, frags)
	msg, err = s.checkExposed(ctx, s.st, a, all, snap, sp, frags, nodes, ingID)
	if err != nil {
		return DeployResponse{}, err
	}
	if msg != "" {
		return fail(msg)
	}
	// A list with a token is checked by the ingress node's verifier: the
	// node must run one, and the app's fragment there keeps the tokens'
	// hashes, made now from its vault (verify.go). Checked again in the
	// transaction.
	if msg, err := s.allowRefusal(ctx, s.st, sc, sp, ingID); err != nil {
		return DeployResponse{}, err
	} else if msg != "" {
		return fail(msg)
	}
	var invalidGate errDeployInvalid
	gateKeySum, err := s.putGateEntries(ctx, sc, app, sp, ingID, frags)
	if errors.As(err, &invalidGate) {
		return fail(invalidGate.msg)
	} else if err != nil {
		return DeployResponse{}, err
	}
	targets, err := s.backupTargets(ctx, a.Org, snap, true)
	if err != nil {
		return DeployResponse{}, err
	}
	if msg := checkOffbox(snap, sp, targets); msg != "" {
		return fail(msg)
	}
	// A service served on the tailnet alone has no tunnel route, CNAME or
	// direct route (tailnet.go).
	newDomains := publicDomains(sp)
	had := hadDomains(prev, ovr) || rd.domainChange || unread
	cf := s.cloudflare(a.Org, snap)
	// Outside the default organisation every host is one an operator
	// assigned to it (checkBoundaries): it is published with the box's
	// Cloudflare (the default organisation's client, zones and tunnel),
	// which this organisation never reads.
	pubOrg, pubSnap, assigned := a.Org, snap, false
	if def := s.settings.DefaultOrg(); a.Org != def && (len(newDomains) > 0 || had) {
		dsnap, bcf, err := s.boxCloudflare(ctx)
		if err != nil {
			return DeployResponse{}, err
		}
		if bcf != nil {
			cf, pubOrg, pubSnap, assigned = bcf, def, dsnap, true
		}
	}
	// In direct mode sg-caddypublic serves the names that point at the
	// box: this deploy's are looked up before it composes. One it serves
	// is not the tunnel's, whatever its zone (directroutes.go).
	var direct []string
	if bs := s.boxSnapshot(ctx, a.Org, snap); s.directMode(bs) {
		_, ingID, err := s.boxIngress(ctx, s.st)
		if err != nil {
			return DeployResponse{}, err
		}
		stored, err := s.storedDirectOf(ctx, ingID)
		if err != nil {
			return DeployResponse{}, err
		}
		s.lookDirect(ctx, bs, newDomains, stored, s.now())
		for _, d := range newDomains {
			if l, ok := s.direct.get(hostname.Canonical(d)); ok && l.serve {
				direct = append(direct, d)
			}
		}
	}
	if cf != nil {
		outside := hostsOutsideZones(pubSnap.Cloudflare.Zones, newDomains)
		// Served by the box, it needs no record: it deploys, and gets none.
		outside = slices.DeleteFunc(outside, func(d string) bool { return slices.Contains(direct, d) })
		if out := outside; len(out) > 0 {
			if assigned {
				// The box's zones are not this organisation's to list.
				return fail(fmt.Sprintf("%s is in no zone the box manages, so it cannot be published; an operator assigns hosts only in those",
					strings.Join(out, ", ")))
			}
			return fail(fmt.Sprintf("%s is in no managed Cloudflare zone; SheerGlass writes DNS only in %s "+
				"(add the zone to cloudflare.zones, or use a host under one of them)",
				strings.Join(out, ", "), strings.Join(snap.Cloudflare.ZoneNames(), ", ")))
		}
	}
	// The tunnel is ensured before the transaction, so cloudflared gets
	// its token in this deploy's assignment.
	var tun *tunnel
	warnings := append(overrideWarnings, literalSecretWarnings(sp)...)
	if ingID != "" {
		tun, _, err = s.prepareTunnel(ctx, pubOrg, pubSnap, cf, len(newDomains) > 0 || had)
		if err != nil {
			return DeployResponse{}, err
		}
	}
	// The public entry is routed only to sg-edge's reported gateway
	// (publiclocal.go); decided (in nodeInputs) before the transaction,
	// which the stored assignment is read outside of. A gateway that moves
	// meanwhile (its report's recompose may commit before this deploy)
	// voids the decision: see gwEpoch below.
	gwEpoch := s.edgeGW.epoch()
	// What composing the nodes the app holds or will hold needs, read
	// before the transaction (vault reads cannot run inside it): the box's
	// platform, and each organisation granted one of them; this
	// organisation's targets are the ones just read, with local's password
	// made on first use.
	affected := slices.Concat(slices.Sorted(maps.Keys(frags)), current)
	in, err := s.nodeInputs(ctx, affected, map[string]*settings.Snapshot{a.Org: snap})
	if err != nil {
		return DeployResponse{}, err
	}
	own := in.orgs[a.Org]
	own.targets = targets
	in.orgs[a.Org] = own
	// The tailnet pair as the ingress node has it now: what this deploy
	// changes of it is said (pairChangeNotes).
	pairBefore := s.pairHash(ctx, in.box.nodeID)
	if h := s.beforeDeployTx.Load(); h != nil {
		(*h)()
	}
	s.heldHook(heldTx, app)

	sum := sha256.Sum256([]byte(req.Spec))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	var gens map[string]int64
	var unseen, unseenShown []string // what the deploy carries into secrets unseen, and with its values
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		if err := s.refuseDeploying(ctx, txs, app, appID); err != nil {
			return err
		}
		// The settings as they are now: a save between the checks above
		// and this transaction recomposed the nodes, and this deploy's
		// compose must not undo it.
		cur, err := s.snapshot(ctx, a.Org)
		if err != nil {
			return err
		}
		if cur.Ingress.Node != snap.Ingress.Node {
			return errDeployRetry{msg: fmt.Sprintf("the ingress node changed from %q to %q while app %s was deploying; deploy again",
				snap.Ingress.Node, cur.Ingress.Node, app)}
		}
		if cur.Public.Mode != snap.Public.Mode || cur.Public.Hostname != snap.Public.Hostname || cur.Public.DNS01 != snap.Public.DNS01 {
			return errDeployRetry{msg: fmt.Sprintf("the public entry changed while app %s was deploying; deploy again", app)}
		}
		if cur.Telemetry.Node != snap.Telemetry.Node {
			return errDeployRetry{msg: fmt.Sprintf("the telemetry node changed from %q to %q while app %s was deploying; deploy again",
				snap.Telemetry.Node, cur.Telemetry.Node, app)}
		}
		// targets were resolved from snap before the transaction (vault
		// reads cannot run inside it): composing with them after a Backups
		// save would undo the save's recompose on every node this deploy
		// touches.
		if !reflect.DeepEqual(cur.Backup.Targets, snap.Backup.Targets) {
			return errDeployRetry{msg: fmt.Sprintf("the backup targets changed while app %s was deploying; deploy again", app)}
		}
		// Likewise for every other organisation whose apps the composed
		// nodes carry: its targets were read before the transaction too,
		// and composing with them after its Backups save would undo the
		// save's recompose. The refusal names no organisation, nor says
		// that another shares the node: one text with errGrantsMoved's.
		for _, o := range slices.Sorted(maps.Keys(in.orgs)) {
			if o == a.Org {
				continue
			}
			was := in.orgs[o].snap
			now, err := s.snapshot(ctx, o)
			if unreadable(err) && was == nil {
				continue // still as when its jobs were carried over
			}
			if err != nil && !unreadable(err) {
				return err
			}
			if err != nil || was == nil || !reflect.DeepEqual(now.Backup.Targets, was.Backup.Targets) || now.Backup.OffboxDefault != was.Backup.OffboxDefault {
				return errDeployRetry{msg: fmt.Sprintf("the composition of a node of app %s changed while it was deploying; deploy again", app)}
			}
		}
		// Each node the app is placed on is still granted to this
		// organisation: a grant revoked since the placement is no node to
		// compose the app onto.
		for _, nodeID := range slices.Sorted(maps.Keys(frags)) {
			gs, err := tx.NodeGrants(ctx, nodeID)
			if err != nil {
				return err
			}
			if !slices.Contains(gs, a.Org) {
				return errDeployRetry{msg: fmt.Sprintf("node %s is no longer granted to this organisation; deploy again", nodeNames[nodeID])}
			}
			// Nor does it await this organisation's approval of its key,
			// as a grant made again since may (grantHold).
			holds, err := tx.NodeKeyHolds(ctx, nodeID)
			if err != nil {
				return err
			}
			if h, ok := holds[a.Org]; ok {
				return errDeployRetry{msg: fmt.Sprintf("node %s awaits this organisation's approval of its key %s: nothing of this organisation's is placed on it "+
					"until an owner approves it with `sheerglass nodes approve-key %s %s`", nodeNames[nodeID], h, nodeNames[nodeID], h)}
			}
		}
		// Another organisation's deploy committed since the check above may
		// have taken a host or a subnet.
		if msg, err := s.checkBoundaries(ctx, tx, a.Org, app, sp, frags); err != nil {
			return err
		} else if msg != "" {
			return errDeployConflict{msg}
		}
		plat, err := s.platformNodes(ctx, tx, nodes)
		if err != nil {
			return err
		}
		if ingressNodeID(cur, plat) != ingID {
			return errDeployRetry{msg: fmt.Sprintf("the ingress node changed while app %s was deploying; deploy again", app)}
		}
		msg, err := s.checkExposed(ctx, tx, a, all.In(tx), cur, sp, frags, nodes, ingID)
		if err != nil {
			return err
		}
		if msg != "" {
			return errDeployInvalid{msg}
		}
		if msg, err := s.allowRefusal(ctx, tx, txs, sp, ingID); err != nil {
			return err
		} else if msg != "" {
			return errDeployInvalid{msg}
		}
		// An operator's flag taken away, a deploy of the routes since, or a
		// setting saved that takes a route's port, since the check above.
		routesWere, err := readRoutesBefore(ctx, txs, app)
		if err != nil {
			return err
		}
		if msg, err := s.checkRoutesIn(ctx, tx, a, a.Org, routesWere, sp, cur); err != nil {
			return err
		} else if msg != "" {
			return errDeployInvalid{msg}
		}
		if !mayReadSecrets {
			// Again against the spec stored now: a deploy since the check
			// above may have dropped a reference this spec keeps.
			cur, _, err := replacedSpec(ctx, txs, app)
			if err != nil {
				return err
			}
			if msg := addedSecretsRefusal(mayReadSecrets, cur, file); msg != "" {
				return errDeployForbidden{msg}
			}
		}
		// An access change planned on a list replaced since is refused
		// with the list as it is now, before the redeploy that replaced
		// it is seen as a change of the app.
		if rd.access != nil {
			if msg, err := rd.access.changedIn(ctx, txs); err != nil {
				return err
			} else if msg != "" {
				return errDeployRetry{msg: msg, code: CodePlanChanged}
			}
		}
		if rd.of != "" {
			_, latest, err := txs.LatestSpec(ctx, app)
			if err != nil {
				return err
			}
			if latest != rd.specVersion {
				return errDeployRetry{msg: "the app changed since the redeploy was planned; try again", code: CodePlanChanged}
			}
		}
		// A secret deleted since it was read is not deployed: whoever
		// deleted it was told that nothing used it, or what did.
		if gone, err := s.deletedSince(ctx, txs, app, sp, before); err != nil {
			return err
		} else if gone != "" {
			return errDeployRetry{msg: fmt.Sprintf("the secret %s of app %s was deleted while it was deploying; set it again, then deploy", gone, app)}
		}
		// Nor a gate token's hash of a value set again since: the set
		// rewrote the hashes stored before, and this deploy's are older.
		if set, err := s.gateTokenSetSince(ctx, txs, app, sp, before); err != nil {
			return err
		} else if set != "" {
			return errDeployRetry{msg: fmt.Sprintf("the secret %s of app %s was set while it was deploying; deploy again", set, app)}
		}
		// Nor hashes under a verifier key replaced since they were made.
		if gateKeySum != nil {
			if changed, err := s.gateKeyChanged(ctx, tx, ingID, gateKeySum); err != nil {
				return err
			} else if changed {
				return errDeployRetry{msg: fmt.Sprintf("the verifier key of the ingress node changed while app %s was deploying; deploy again", app)}
			}
		}
		// The fragments name the data identity read before the
		// transaction; it never changes, but an app made again since under
		// the same name would have its own.
		if now, err := txs.AppData(ctx, app); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		} else if now != dataID {
			return errDeployRetry{msg: fmt.Sprintf("app %s changed while it was deploying; deploy again", app)}
		}
		// The box's platform under the settings as they are now (the
		// server-scoped groups are the default organisation's in every
		// snapshot), as decided before the transaction.
		box := *in.box
		defNodes, err := tx.Nodes(ctx, s.settings.DefaultOrg())
		if err != nil {
			return err
		}
		defNodes = platformGranted(defNodes)
		box.conf, box.deployment, box.telemetry = cur.Ingress, depID, telemetryNode(cur, defNodes)
		if a.Org != s.settings.DefaultOrg() {
			// Another organisation's deploy is no deployment of the box's
			// platform: it keeps the label it has.
			box.deployment, box.keepDeployment = "", true
		}
		if s.edgeGW.epoch() != gwEpoch {
			box.public, box.direct = nil, nil // not routed on a stale decision; recomposed after the commit
		}
		in := &nodeInputs{box: &box, orgs: in.orgs}
		// The names as they are now: the rename pass may have sent (or a
		// report confirmed) a rename of the app's containers since they
		// were read, and fragments built from the old names would name a
		// renamed container back, which the agent would create again.
		namesNow, _, err := recordedNames(ctx, tx, txs, app)
		if err != nil {
			return err
		}
		if !sameRecorded(namesRead, namesNow) {
			return errDeployRetry{msg: fmt.Sprintf("the names of app %s changed while it was deploying (its containers are being renamed); deploy again", app)}
		}
		// The env a person has not seen, as this deploy leaves it
		// (deployEnvSeen), against the spec stored until now. One that
		// can't be opened is compared as none: every value of the file is
		// then new, which holds an agent's deploy, never passes it.
		storedBefore, _, err := replacedSpec(ctx, txs, app)
		if err != nil {
			return err
		}
		seen, err := s.deployEnvSeen(ctx, a, txs, app, storedBefore, sp)
		if err != nil {
			return err
		}
		version, err := txs.PutSpec(ctx, app, []byte(req.Spec))
		if err != nil {
			return err
		}
		// An access change is stored with the deployment that serves it,
		// before the nodes are composed in this transaction.
		if rd.access != nil {
			if err := s.storeAccess(ctx, tx, txs, a, rd.access); err != nil {
				return err
			}
		}
		if unseen, unseenShown, err = s.unseenMeetsSecrets(ctx, txs, app, sp, seen); err != nil {
			return err
		}
		if err := recordMade(ctx, txs, app, nm); err != nil {
			return err
		}
		if err := s.supersede(ctx, tx, txs, a, app, depID); err != nil {
			return err
		}
		var dup errDuplicateName
		if gens, err = s.replaceFragments(ctx, txs, tx, app, depID, frags, in); errors.Is(err, errGrantsMoved) {
			return errDeployRetry{msg: fmt.Sprintf("the composition of a node of app %s changed while it was deploying; deploy again", app)}
		} else if errors.As(err, &dup) {
			// The name is this app's own; the other holder is never named.
			node := nodeNames[dup.node]
			if node == "" {
				node = dup.node
			}
			return errDeployConflict{fmt.Sprintf("the Docker %s name %s of app %s is already used on node %s; nothing was deployed (rename the app, or ask an operator)",
				dup.kind, dup.name, app, node)}
		} else if err != nil {
			return err
		}
		now := time.Now()
		d := store.Deployment{ID: depID, OrgID: a.Org, App: app, SpecVersion: version, Images: req.Images, Commit: req.Commit,
			State: DeployRunning, Actor: a.Name, StartedAt: now}
		if len(frags) == 0 { // nothing to run: complete at once
			d.State, d.FinishedAt = DeployDone, now
		}
		if err := txs.PutDeployment(ctx, d); err != nil {
			return err
		}
		// The deploy's entries are about app: written through its handle.
		log := s.log.In(tx).With(txs)
		if _, err := log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "spec.put", Target: app, App: app,
			Data: map[string]any{"version": version, "digest": digest}}); err != nil {
			return err
		}
		start := map[string]any{"deployment": depID, "spec_version": version, "images": shownImages(req.Images),
			"nodes": slices.Sorted(maps.Keys(frags))}
		if req.Commit != "" {
			start["commit"] = req.Commit
		}
		if rd.of != "" {
			start["redeploy_of"] = rd.of
		}
		if auditedAccess != nil {
			start["access"] = auditedAccess
		}
		if auditedRoutes != nil {
			start["routes"] = auditedRoutes
		}
		seen.put(start)
		if _, err = log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "deploy.start", Target: app, App: app, Data: start}); err != nil {
			return err
		}
		if d.State == DeployDone { // created done: nothing to run
			s.raiseDeploy(ctx, tx, txs, d)
		}
		return nil
	})
	var retry errDeployRetry
	var conflict errDeployConflict
	var invalid errDeployInvalid
	var forbidden errDeployForbidden
	switch {
	case errors.As(err, &retry):
		code := retry.code
		if code == "" {
			code = CodeRetry
		}
		return failCode(KindConflict, code, retry.msg)
	case errors.As(err, &conflict):
		return failKind(KindConflict, conflict.msg)
	case errors.As(err, &forbidden):
		return failKind(KindForbidden, forbidden.msg)
	case errors.As(err, &invalid):
		return fail(invalid.msg)
	case err != nil:
		return DeployResponse{}, err
	}
	if h := s.afterDeployCommit.Load(); h != nil {
		(*h)()
	}
	for _, nodeID := range slices.Sorted(maps.Keys(gens)) {
		s.wakeNode(nodeID)
	}
	if boxIng := in.box.nodeID; boxIng != "" && s.edgeGW.epoch() != gwEpoch {
		// A gateway moved during the deploy: decide the route again from
		// it, over what this deploy stored. A move after this check is
		// recomposed by its report, after this commit.
		if _, err := s.recompose(ctx, []string{boxIng}, nil, false); err != nil {
			log.Printf("sheerglassd: api: recompose %s after its sg-edge gateway moved during deploy %s: %v", boxIng, depID, err)
		}
	}
	if w := s.gateWarning(app, sp, ingID, snap.Ingress.Node); w != "" {
		warnings = append(warnings, w)
	}
	if a.Org == s.settings.DefaultOrg() {
		facts := s.tailnetFacts(ctx, ingID)
		var prevEff *spec.App
		if prev != nil {
			prevEff, _ = listsAside(effectiveApp(prev, ovr))
		}
		warnings = append(warnings, tailnetWarnings(sp, snap, facts)...)
		if sp.UsesTailnet() {
			if _, closed, err := s.tailnetParts(ctx, snap, ingID); err == nil && closed {
				warnings = append(warnings, fmt.Sprintf("app %s: its services on the tailnet answer 403 until the box's tailnet device has joined the new control server (%s)", app, TailnetServerChanged))
			}
		}
		warnings = append(warnings, tailnetDNSLines(sp, prevEff, facts)...)
		join, err := s.tailnetJoinOf(ctx, in.box.nodeID)
		if err != nil {
			log.Printf("sheerglassd: api: the tailnet join of %s: %v", in.box.nodeID, err)
		}
		warnings = append(warnings, pairChangeNotes(pairBefore, s.pairHash(ctx, in.box.nodeID), err == nil && join.withKey(), snap)...)
		warnings = append(warnings, s.publishTailnet(ctx, app, depID, ingID, sp, prevEff)...)
	}
	switch {
	case len(newDomains) > 0 && cf == nil:
		if bs := s.boxSnapshot(ctx, a.Org, snap); s.directMode(bs) {
			// sg-caddypublic serves those that point at the box.
			warnings = append(warnings, s.directDeployWarnings(ctx, a.Org, app, newDomains, bs)...)
		} else {
			warnings = append(warnings, unconfiguredWarning(app, newDomains, a.Org == s.settings.DefaultOrg()))
		}
	case assigned:
		// The box's tunnel warnings (tun.warnings) are the default
		// organisation's: publishAssigned says what failed without them.
		if tun != nil {
			warnings = append(warnings, s.publishAssigned(ctx, a.Org, app, depID, newDomains, tun)...)
		}
	case tun != nil:
		warnings = append(warnings, tun.warnings...)
		if tun.id != "" {
			// A host in no managed zone the box serves gets no record.
			published := slices.DeleteFunc(slices.Clone(newDomains), func(d string) bool {
				_, ok := zoneFor(snap.Cloudflare.Zones, d)
				return !ok && slices.Contains(direct, d)
			})
			warnings = append(warnings, s.publish(ingress.WithAudit(ctx, map[string]any{"app": app, "deployment": depID}), cf, a.Org, snap.Cloudflare.Zones, ingID, tun, published)...)
		}
	}
	// The deploy is done: failing to keep its warnings must not answer
	// it as failed.
	if deployWarningsHook != nil {
		deployWarningsHook(depID)
	}
	if len(warnings) > 0 {
		// Added to: a node may have reported its images meanwhile.
		if err := sc.AddDeploymentWarnings(ctx, depID, warnings); err != nil {
			log.Printf("sheerglassd: api: keep warnings of %s: %v", depID, err)
		}
	}
	if len(unseen) > 0 {
		warnings = append(warnings, unseenWarning(app, unseen, unseenShown))
	}
	return DeployResponse{DeploymentID: depID, Warnings: warnings, NewApp: fresh}, nil
}

// deployWarningsHook, when set (tests), runs right before a deploy keeps its
// warnings: after it committed and woke the nodes, whose reports may come
// first.
var deployWarningsHook func(depID string)

// deploys are the deploys under way, by organisation and app. endDeploy
// opens a store transaction while it has mu, so mu is never taken inside
// one: the two would wait for each other.
type deploys struct {
	mu    sync.Mutex
	under map[string]*deployed
}

// deployed is how many deploys of an app are under way, and the id of the
// app if one of them made it and was refused ("" else).
type deployed struct {
	n    int
	made string
}

func deployKey(org, app string) string { return org + "\x00" + app }

// begin counts a deploy of org's app; Service.endDeploy ends it.
func (d *deploys) begin(org, app string) {
	key := deployKey(org, app)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.under[key] == nil {
		if d.under == nil {
			d.under = map[string]*deployed{}
		}
		d.under[key] = &deployed{}
	}
	d.under[key].n++
}

// underWay reports whether a deploy of org's app is. It is asked before a
// store transaction, never inside one (see deploys).
func (d *deploys) underWay(org, app string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.under[deployKey(org, app)] != nil
}

// endDeploy ends a deploy of org's app app. If it was refused and made the
// app (made is its id, "" if it was there), or one beside it did, it removes
// the app (dropRefusedApp): a refusal leaves nothing behind but its entry in
// the audit log. While another deploy of the app is under way that is left
// to the last, which is told and counted under one lock, so that one of them
// is. A deploy that begins meanwhile waits until this is done.
func (s *Service) endDeploy(ctx context.Context, org, app, made string, refused bool) {
	s.deploying.mu.Lock()
	defer s.deploying.mu.Unlock()
	key := deployKey(org, app)
	d := s.deploying.under[key]
	if refused && made != "" {
		d.made = made
	}
	if d.n--; d.n > 0 {
		return
	}
	delete(s.deploying.under, key)
	if refused && d.made != "" {
		s.dropRefusedApp(ctx, org, app, d.made)
	}
}

// dropRefusedApp removes org's app app, if it is still the one with id,
// which a refused deploy made. The app stays if it holds anything but the
// passwords SheerGlass made for its deploys. It is listed then, and can be
// removed by hand, so a failure is only logged.
func (s *Service) dropRefusedApp(ctx context.Context, org, app, id string) {
	err := s.systemScope(org).Tx(ctx, func(own *store.Scoped) error {
		recs, err := own.AppRecords(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if recs.ID != id || len(recs.Deployed)+len(recs.Overrides)+len(recs.RulesRemoved)+len(recs.RulesNarrowed)+recs.Mutes > 0 {
			return nil
		}
		d, err := own.AppAccess(ctx, id)
		if err != nil {
			return err
		}
		if len(d.Bindings)+len(d.Tokens)+len(d.Grants)+len(d.Invites)+d.Holds > 0 {
			return nil
		}
		ms, err := s.vault.List(ctx, own, app)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(ms, func(m secrets.Masked) bool { return m.Source != secrets.SourceGenerated }) {
			return nil
		}
		for _, m := range ms {
			if _, err := s.vault.Delete(ctx, own, app, m.Name, auditSystemActor); err != nil {
				return err
			}
		}
		_, err = own.RemoveApp(ctx, app)
		return err
	})
	if err != nil {
		log.Printf("sheerglassd: api: app %s stays after its refused first deploy: %v", app, err)
	}
}

// deletedSince is a secret that a deploy of sp has read and that app no
// longer has ("" for none), read through tx, the deploy's transaction: a
// service's, or a job's or a managed database's password that was there
// before the deploy read any (before). A job may name a secret that isn't
// set yet, and a password the deploy makes itself can't be deleted.
func (s *Service) deletedSince(ctx context.Context, tx *store.Scoped, app string, sp *spec.App, before []secrets.Masked) (string, error) {
	ms, err := s.vault.List(ctx, tx, app)
	if err != nil {
		return "", err
	}
	has := func(ms []secrets.Masked, name string) bool {
		return slices.ContainsFunc(ms, func(m secrets.Masked) bool { return m.Name == name })
	}
	for _, sn := range slices.Sorted(maps.Keys(sp.Services)) {
		for _, n := range sp.Services[sn].Secrets {
			if !has(ms, n) {
				return n, nil
			}
		}
	}
	for _, jn := range slices.Sorted(maps.Keys(sp.Jobs)) {
		for _, n := range sp.Jobs[jn].Secrets {
			if has(before, n) && !has(ms, n) {
				return n, nil
			}
		}
	}
	for _, rn := range slices.Sorted(maps.Keys(sp.Resources)) {
		if n := postgres.PasswordSecret(rn); sp.Resources[rn].Postgres != "" && has(before, n) && !has(ms, n) {
			return n, nil
		}
	}
	// A gate token's hash was made from the value read before the
	// transaction.
	for _, t := range gateTokens(sp) {
		if !has(ms, t.name) {
			return t.name, nil
		}
	}
	return "", nil
}

// gateTokenSetSince is a gate token of sp whose value was set since the
// deploy read its secrets (before), as tx sees them now; "" for none. The
// deploy made its hashes after before was read, so a set it missed is one
// later than before's.
func (s *Service) gateTokenSetSince(ctx context.Context, tx *store.Scoped, app string, sp *spec.App, before []secrets.Masked) (string, error) {
	ts := gateTokens(sp)
	if len(ts) == 0 {
		return "", nil
	}
	ms, err := s.vault.List(ctx, tx, app)
	if err != nil {
		return "", err
	}
	for _, t := range ts {
		i := slices.IndexFunc(ms, func(m secrets.Masked) bool { return m.Name == t.name })
		j := slices.IndexFunc(before, func(m secrets.Masked) bool { return m.Name == t.name })
		if i >= 0 && (j < 0 || !ms[i].SetAt.Equal(before[j].SetAt)) {
			return t.name, nil
		}
	}
	return "", nil
}

// handleDeployment answers GET /v1/deployments/{id} (Service.Deployment).
func (s *Server) handleDeployment(w http.ResponseWriter, r *http.Request, p principal) {
	d, err := s.Deployment(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// Deployment returns one deployment's state, error and warnings. A
// deployment of an app a may not read (app.read) is KindNotFound, as an
// unknown one is.
func (s *Service) Deployment(ctx context.Context, a Actor, id string) (DeploymentStatus, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return DeploymentStatus{}, err
	}
	d, err := sc.Deployment(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return DeploymentStatus{}, serviceErr(KindNotFound, "no such deployment")
	}
	if err != nil {
		return DeploymentStatus{}, err
	}
	return DeploymentStatus{ID: d.ID, App: d.App, State: d.State, Error: d.Error, Warnings: d.Warnings}, nil
}

// supersede fails every running deployment of app other than depID: the new
// deployment replaces their fragments, so they could never settle. sc is
// the deploy's handle, bound to tx.
func (s *Service) supersede(ctx context.Context, tx *store.Store, sc *store.Scoped, a Actor, app, depID string) error {
	ds, err := sc.Deployments(ctx, app)
	if err != nil {
		return err
	}
	for _, d := range ds {
		if d.State != DeployRunning || d.ID == depID {
			continue
		}
		msg := "superseded by " + depID
		d.State, d.Error, d.FinishedAt = DeployFailed, msg, time.Now()
		if err := sc.PutDeployment(ctx, d); err != nil {
			return err
		}
		if _, err := s.log.In(tx).With(sc).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "deploy.failed",
			Target: app, App: app, Data: map[string]any{"deployment": d.ID, "error": msg, "superseded_by": depID}}); err != nil {
			return err
		}
	}
	return nil
}

// handleEnv answers GET /v1/apps/{app}/env (Service.Env).
func (s *Server) handleEnv(w http.ResponseWriter, r *http.Request, p principal) {
	view, err := s.Env(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, EnvResponse{Services: view})
}

// Env resolves the latest spec with the current overrides, secrets and the
// latest deployment's images, and returns the masked env view by service.
// It is member-only (requireMember): an operator who is not a member of
// who's org is refused.
func (s *Service) Env(ctx context.Context, who Actor, app string) (map[string][]EnvVar, error) {
	ctx = who.with(ctx)
	if err := s.requireMember(ctx, who, "Env"); err != nil {
		return nil, err
	}
	org := who.Org
	if err := checkApp(app); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, who, authz.EnvRead)
	if err != nil {
		return nil, err
	}
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, s.noSpec(ctx, sc, app)
	}
	if err != nil {
		return nil, err
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return nil, err
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return nil, err
	}
	if a, err = listsAside(effectiveApp(a, ovr)); err != nil {
		return nil, &ServiceError{Kind: KindConflict, Message: err.Error()}
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	deps, err := sc.Deployments(ctx, app)
	if err != nil {
		return nil, err
	}
	var images map[string]string
	if len(deps) > 0 {
		images = deps[0].Images
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	current, err := placedNodeIDs(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	nm, err := s.appNames(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	dataID, err := sc.AppData(ctx, app)
	if err != nil {
		return nil, err
	}
	view, err := resolve.EnvView(ctx, resolve.Input{
		Org: org, App: a, Images: images, Overrides: ovr, Nodes: nodes, Current: current, Names: nm,
		Sizes: snap.Sizes, Vault: s.vault.Source(sc), DataDriver: s.data, Data: dataID, PlatformEnv: platformEnv(snap, org, app),
	})
	if err != nil {
		return nil, &ServiceError{Kind: KindConflict, Message: err.Error()}
	}
	// What an agent set that no person has seen is marked, until a person
	// sets or confirms it (ConfirmEnv).
	seen, err := s.readEnvSeen(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	vals := envValues(a, ovr)
	for _, n := range seen.now(a, ovr) {
		sn, k, _ := strings.Cut(n, ".")
		for i := range view[sn] {
			if view[sn][i].Name == k {
				view[sn][i].Unseen = true
				view[sn][i].UnseenSHA256 = valueSHA256(vals[n])
				if seen.unknown {
					view[sn][i].UnseenWhy = unseenUnknownWhy
				}
			}
		}
	}
	return view, nil
}

// handleSetEnv answers PUT /v1/apps/{app}/env/{name} (Service.SetEnv).
func (s *Server) handleSetEnv(w http.ResponseWriter, r *http.Request, p principal) {
	var req ValueRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetEnv(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name"), req.Value); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetEnv stores a dashboard override. name is "<service>.<NAME>"; it takes
// effect at the next deploy. The value is not audited.
func (s *Service) SetEnv(ctx context.Context, a Actor, app, name, value string) error {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return err
	}
	svc, env, err := envName(name)
	if err != nil {
		return err
	}
	if err := checkEnvValue(name, value); err != nil {
		return err
	}
	sc, err := s.scope(ctx, a, authz.EnvWrite)
	if err != nil {
		return err
	}
	id, err := s.idToWrite(ctx, a, sc, app)
	if err != nil {
		return err
	}
	raw, _, err := sc.LatestSpec(ctx, app)
	switch {
	case err == nil:
		sp, err := spec.Parse(raw)
		if err != nil {
			return err
		}
		sv, ok := sp.Services[svc]
		if !ok {
			return serviceErr(KindInvalid, "app %q has no service %q", app, svc)
		}
		if slices.Contains(sv.Secrets, env) {
			return serviceErr(KindInvalid, "%s is a secret; set it with `sheerglass secret set`", env)
		}
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	s.heldHook(heldTx, app)
	return s.st.Tx(ctx, func(tx *store.Store) error {
		if id != "" { // never made again
			if err := s.sameApp(ctx, sc.In(tx), app, id); err != nil {
				return err
			}
		}
		unheld, err := s.envJudgedAgain(ctx, a, sc.In(tx), app, value)
		if err != nil {
			return err
		}
		if err := sc.In(tx).PutOverride(ctx, app, svc+".env."+env, value, a.Name); err != nil {
			return err
		}
		seen, err := s.readEnvSeen(ctx, sc.In(tx), app)
		if err != nil {
			return err
		}
		if unheld {
			seen.ov[name] = true
		} else {
			delete(seen.ov, name) // a person's, or approved: the approval named it
		}
		data := map[string]any{"app": app, "service": svc, "name": env}
		seen.put(data)
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "env.set",
			Target: app + "/" + name, App: app, Data: data})
		return err
	})
}

// envJudgedAgain judges an agent's env change of app (to value, "" for a
// reset) again in tx, the transaction that writes it, as envRule judged it
// at the gate: a secret that came meanwhile (set, copied, made with a new
// app, or waiting in a held request) refuses it, and the agent's request,
// sent again, is held. An approved request, and anyone else's, is not
// judged. unheld reports an agent's change that runs unapproved.
func (s *Service) envJudgedAgain(ctx context.Context, a Actor, tx *store.Scoped, app, value string) (unheld bool, err error) {
	if !a.IsAgent() || approved(ctx) {
		return false, nil
	}
	held, err := s.envNeedsHold(ctx, tx, app, value)
	if err != nil {
		return false, err
	}
	if held {
		return false, serviceErrCode(KindConflict, CodeRetry,
			"app %q holds secrets now, or will once a request that waits for approval runs: send the request again, and it waits for approval", app)
	}
	return true, nil
}

// handleResetEnv answers DELETE /v1/apps/{app}/env/{name} (Service.ResetEnv).
func (s *Server) handleResetEnv(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.ResetEnv(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ResetEnv removes a dashboard override; name is "<service>.<NAME>". The
// variable returns to the spec file's value at the next deploy. KindNotFound
// if there is no such override. The value is not audited.
func (s *Service) ResetEnv(ctx context.Context, a Actor, app, name string) error {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return err
	}
	svc, env, err := envName(name)
	if err != nil {
		return err
	}
	sc, err := s.scope(ctx, a, authz.EnvWrite)
	if err != nil {
		return err
	}
	s.heldHook(heldTx, app)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if _, err := s.envJudgedAgain(ctx, a, sc.In(tx), app, ""); err != nil {
			return err
		}
		if err := sc.In(tx).DeleteOverride(ctx, app, svc+".env."+env); err != nil {
			return err
		}
		seen, err := s.readEnvSeen(ctx, sc.In(tx), app)
		if err != nil {
			return err
		}
		delete(seen.ov, name) // the override is gone; the file's entry keeps its own mark
		if summary, ok := approvalSummary(ctx); ok && seen.file[name] {
			// unless the approval showed it whole, and said it was unseen
			if sp, err := storedApp(ctx, sc.In(tx), app); err != nil {
				return err
			} else if v, has := fileValue(sp, name); has && approvalShows(summary, unseenMention(name, v), v) {
				delete(seen.file, name)
			}
		}
		data := map[string]any{"app": app, "service": svc, "name": env}
		seen.put(data)
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "env.reset",
			Target: app + "/" + name, App: app, Data: data})
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return serviceErr(KindNotFound, "%s of app %q has no override", name, app)
	}
	return err
}

// handleSetSecret answers PUT /v1/apps/{app}/secrets/{name}
// (Service.SetSecret).
func (s *Server) handleSetSecret(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, value, newApp, ok := readSecretBody(w, r)
	if !ok {
		return
	}
	app, name := r.PathValue("app"), r.PathValue("name")
	var notice string
	var err error
	if newApp {
		err = s.MakeApp(ctx, p.as(ctx), app, name, value)
	} else {
		notice, err = s.SetSecret(ctx, p.as(ctx), app, name, value)
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	if app == backup.PlatformApp {
		moved := s.platformSecretNotice(r.Context(), p.org, name)
		if notice != "" {
			moved = notice + " " + moved
		}
		w.Header().Set(noticeHeader, moved)
	} else if notice != "" {
		w.Header().Set(noticeHeader, notice)
	}
	w.WriteHeader(http.StatusNoContent)
}

// MakeApp makes the app called app with its first secret, as SetSecret does
// for a name nobody has (another app's former name too, which SetSecret
// refuses), and never replaces anything: if there is an app of that name, or
// a secret under it, it is refused (KindConflict). The check
// and the write are one transaction, so of two requests at the same moment
// one makes the app.
func (s *Service) MakeApp(ctx context.Context, a Actor, app, name, value string) error {
	if err := checkApp(app); err != nil {
		return err
	}
	_, err := s.setSecret(ctx, a, app, name, value, true)
	return err
}

// SetSecret stores or rotates a secret; the vault audits secret.set. app
// may also be the platform's own (tunnel token, backup target passwords),
// so the owner can set them, but not a name a setting owns (KindInvalid);
// revealing them is refused (RevealSecret). notice, when not empty, is for the
// answer.
func (s *Service) SetSecret(ctx context.Context, a Actor, app, name, value string) (notice string, err error) {
	return s.setSecret(ctx, a, app, name, value, false)
}

// setSecret is SetSecret, and with newApp MakeApp.
func (s *Service) setSecret(ctx context.Context, a Actor, app, name, value string, newApp bool) (string, error) {
	ctx = a.with(ctx)
	if err := s.can(ctx, a, authz.SecretsWrite, app); err != nil {
		return "", err
	}
	if app != backup.PlatformApp {
		if err := checkApp(app); err != nil {
			return "", err
		}
	}
	if err := checkSecretName(name); err != nil {
		return "", err
	}
	if ref, piped := secretRefOf(ctx); piped {
		// A reference is resolved now, as the request runs (after any
		// approval), with the person's own rights.
		if value != "" {
			return "", serviceErr(KindInvalid, "give a value or a reference to another secret (from), not both")
		}
		v, err := s.resolveRef(ctx, a, ref)
		if err != nil {
			return "", err
		}
		value, ctx = v, withoutSecretRef(ctx)
	}
	if value == "" {
		return "", serviceErr(KindInvalid, "secret value is empty")
	}
	if err := checkSecretValue(value); err != nil {
		return "", err
	}
	if app == backup.PlatformApp {
		// A name a setting owns is set with settings (the system-setting
		// rule applies there). The rest have two owners: the box's (an
		// operator; SetPlatformSecret checks it) and the organisation's own
		// (its PermSecrets).
		if err := refuseSettingsManaged(name); err != nil {
			return "", err
		}
		if err := refuseVerifierKey(name); err != nil {
			return "", err
		}
		box, err := s.boxSecret(ctx, a.Org, name)
		if err != nil {
			return "", err
		}
		if box {
			return s.SetPlatformSecret(ctx, a, name, value)
		}
		return s.SetBackupSecret(ctx, a, name, value)
	}
	sc, err := s.scope(ctx, a, authz.SecretsWrite)
	if err != nil {
		return "", err
	}
	id, err := readAppID(ctx, sc, app)
	if err == nil && !newApp {
		err = s.oldName(ctx, s.st, a, app)
	}
	if err != nil {
		return "", err
	}
	// A gate token's hashes are made again from the new value, in the
	// set's transaction, and its ingress node recomposed right after.
	var gate gateOutcome
	s.heldHook(heldTx, app)
	// A secret set before the app's first deploy makes its apps row, in
	// the same transaction, so the app is in every scoped list. An app that
	// was there when this began is never made again: renamed or removed
	// since, its name is not this secret's to take.
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		switch {
		case newApp:
			// The row that a refused first deploy left under a former name
			// is no app, and the name is asked for here.
			if err := s.oldName(ctx, tx, a, app); IsOldName(err) {
				break
			} else if err != nil {
				return err
			}
			now, err := readAppID(ctx, txs, app)
			if err != nil {
				return err
			}
			held, err := s.vault.List(ctx, txs, app)
			if err != nil {
				return err
			}
			if now != "" || len(held) > 0 {
				return serviceErr(KindConflict, "there is an app called %s already; its secrets are set on the app itself", app)
			}
		case id != "":
			if err := s.sameApp(ctx, txs, app, id); err != nil {
				return err
			}
		}
		if _, err := txs.EnsureApp(ctx, app); err != nil {
			return err
		}
		if err := s.vault.Set(ctx, txs, app, name, value, a.Name); err != nil {
			return err
		}
		if gate, err = s.regate(ctx, tx, txs, app, name, &value); err != nil {
			return err
		}
		return gate.valueRefused(name, value)
	})
	if err != nil {
		return "", err
	}
	return joinNotices(gate.notice(app, name), s.regated(ctx, app, name, gate)), nil
}

// joinNotices is a and b in one notice, either of them "".
func joinNotices(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// handleReveal answers POST /v1/apps/{app}/secrets/{name}/reveal
// (Service.RevealSecret).
func (s *Server) handleReveal(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.RevealSecret(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, RevealResponse{Value: v})
}

// RevealSecret returns a secret's value; the vault audits secret.reveal.
// Platform secrets are never revealed. From a web session it needs a recent
// proof of its person (needProof).
func (s *Service) RevealSecret(ctx context.Context, a Actor, app, name string) (string, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "RevealSecret"); err != nil {
		return "", err
	}
	if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
		return "", err
	}
	if app == backup.PlatformApp {
		return "", s.refusePlatformReveal(ctx, a, name)
	}
	if err := checkApp(app); err != nil {
		return "", err
	}
	if err := checkSecretName(name); err != nil {
		return "", err
	}
	sc, err := s.scope(ctx, a, authz.SecretsRead)
	if err != nil {
		return "", err
	}
	if err := s.needProof(ctx, a); err != nil {
		return "", err
	}
	v, err := s.vault.Reveal(ctx, sc, app, name, a.Name)
	if errors.Is(err, store.ErrNotFound) {
		return "", serviceErr(KindNotFound, "secret %s/%s not found", app, name)
	}
	if err != nil {
		return "", outOfScope(err, app)
	}
	return v, nil
}

// refusePlatformReveal refuses to reveal a platform secret (tunnel token,
// backup target passwords): the owner may set them, never read them back.
// The refusal is audited. It always returns an error.
func (s *Service) refusePlatformReveal(ctx context.Context, a Actor, name string) error {
	if err := checkSecretName(name); err != nil {
		return err
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "secret.reveal_refused",
		Target: backup.PlatformApp + "/" + name, Data: map[string]any{"app": backup.PlatformApp, "name": name}}); err != nil {
		return err
	}
	return serviceErr(KindForbidden, "platform secrets (%s) can be set but not revealed", backup.PlatformApp)
}

// unreadPasswordNotice is what the answer to a new local restic password says
// when the one it replaces couldn't be read, so wasn't compared with it.
const unreadPasswordNotice = "The old " + backup.LocalPasswordSecret + " could not be read, so this one was not compared with it. " +
	"Backups made with the old password still need the old password. If this is a different one, keep the old one: " +
	"SheerGlass cannot open those local repositories with the new one."

// refuseLocalPasswordOverwrite refuses (KindConflict, audited
// secret.set_refused) to replace the local restic password once it exists:
// every node's local repository is encrypted with it, so a new value would
// make them unreadable. Setting it while absent (restoring a control plane)
// or while it can't be read is allowed; the latter with a notice for the
// answer. sc is the handle on a.Org's vault.
func (s *Service) refuseLocalPasswordOverwrite(ctx context.Context, sc *store.Scoped, a Actor) (notice string, err error) {
	_, err = s.vault.Resolve(ctx, sc, backup.PlatformApp, backup.LocalPasswordSecret)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if unreadable(err) {
		return unreadPasswordNotice, nil // it opens no repository: set again, it does
	}
	if err != nil {
		return "", err
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "secret.set_refused",
		Target: backup.PlatformApp + "/" + backup.LocalPasswordSecret,
		Data:   map[string]any{"app": backup.PlatformApp, "name": backup.LocalPasswordSecret}}); err != nil {
		return "", err
	}
	return "", serviceErr(KindConflict, "%s/%s already exists and cannot be replaced: "+
		"the nodes' local backup repositories are encrypted with it and would become unreadable",
		backup.PlatformApp, backup.LocalPasswordSecret)
}

// auditDeployFailed records a refused deploy or redeploy as deploy.failed;
// newApp: it was to make a new app, whose row it leaves (newAppKey).
func (s *Service) auditDeployFailed(ctx context.Context, a Actor, app, depID, msg string, newApp bool) error {
	data := map[string]any{"deployment": depID, "error": msg}
	if newApp {
		data[newAppKey] = true
	}
	_, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "deploy.failed", Target: app, App: app, Data: data})
	return err
}

// validCommit reports whether c is a deployment commit: empty, or 40 or 64
// lowercase hex characters optionally followed by "-dirty". It is only ever
// stored and shown, never used in a command or a path.
func validCommit(c string) bool {
	if c == "" {
		return true
	}
	c = strings.TrimSuffix(c, "-dirty")
	if len(c) != 40 && len(c) != 64 {
		return false
	}
	for _, r := range c {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
