package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Deleting a secret. It can't be undone, so it has two steps, as a move of
// an app has: the plan (PlanDeleteSecret) says what still uses the secret
// and what follows, and the deletion carries the digest of the plan that
// was shown. In its transaction it makes the plan again and deletes nothing
// if that is another one: a deploy that names the secret, a new value or a
// new app of the name since is never deleted over somebody's head.
//
// A secret that is used can be deleted all the same; the plan says so, and
// whoever shows it asks for more than a click. Only a secret that opens
// data nothing else opens is refused: the password of a managed database,
// of the nodes' own backups and of a backup target in use.
//
// A plan holds names, never a value, and nothing here decrypts one: a
// damaged secret can be deleted.

// Kinds of a SecretUse.
const (
	UseService  = "service"  // a service's env
	UseJob      = "job"      // a job's env
	UseRun      = "run"      // a run that waits to start
	UseApproval = "approval" // an agent's request that waits for approval
	UseTunnel   = "tunnel"   // the box's Cloudflare tunnel
	UseGate     = "gate"     // a service's expose.allow or a route's allow (Name routes.<name>), as a gate token
	UseUnknown  = "unknown"  // a stored spec can't be read
)

const (
	deleteNeedsPlan   = "deleting a secret needs the digest of its plan (plan): read what uses it first, then confirm that plan"
	deletePlanChanged = "the secret %s, or what uses it, changed since you looked, so nothing was deleted; look again"
)

// SecretUse is one thing that still uses a secret: a service or a job by
// name, with the variables that carry it; the tunnel, by its node; all the
// runs that wait, and all the agents' requests that wait for approval, each
// as one use with their Count, however many an agent made. Text says it in
// words, with the names between backticks.
type SecretUse struct {
	Kind  string   `json:"kind"`
	Name  string   `json:"name,omitempty"`
	Env   []string `json:"env,omitempty"`
	Count int      `json:"count,omitempty"`
	Text  string   `json:"text"`
}

// SecretDeletePlan is what deleting a secret does, the costliest first: what
// can't be brought back (Lost), what still uses it (none is an empty list)
// and what follows, in sentences; and the digest of it all, which the
// deletion carries. UpdatedAt is when the secret was last set. Never a value.
type SecretDeletePlan struct {
	App       string      `json:"app"`
	Name      string      `json:"name"`
	UpdatedAt time.Time   `json:"updated_at"`
	Lost      []string    `json:"lost"`
	Uses      []SecretUse `json:"uses"`
	After     []string    `json:"after"`
	Digest    string      `json:"digest"`
}

// secretUses is what a plan is made of: what is lost beside the value, what
// uses the secret, what follows, and the ids of the runs and the approvals
// among the uses, which the digest covers and the plan doesn't show.
type secretUses struct {
	lost  []string
	uses  []SecretUse
	after []string
	runs  []string
	holds []string
}

// valueLost is the first thing that every deletion's plan says.
const valueLost = "The value can't be brought back."

// digestOf is "sha256:" over v's JSON.
func digestOf(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// newDeletePlan is the plan of deleting m, a secret of app (its id appID),
// with its digest.
func newDeletePlan(app, appID string, m secrets.Masked, u secretUses) (SecretDeletePlan, error) {
	p := SecretDeletePlan{App: app, Name: m.Name, UpdatedAt: m.SetAt, Lost: append([]string{valueLost}, u.lost...), Uses: u.uses, After: nonNil(u.after)}
	if p.Uses == nil {
		p.Uses = []SecretUse{}
	}
	var err error
	p.Digest, err = digestOf(struct {
		Plan  SecretDeletePlan
		AppID string
		Runs  []string
		Holds []string
	}{p, appID, u.runs, u.holds})
	return p, err
}

// maskedOf is app's secret name as the vault lists it, without its value.
func (s *Service) maskedOf(ctx context.Context, sc *store.Scoped, app, name string) (secrets.Masked, error) {
	ms, err := s.vault.List(ctx, sc, app)
	if err != nil {
		return secrets.Masked{}, outOfScope(err, app)
	}
	i := slices.IndexFunc(ms, func(m secrets.Masked) bool { return m.Name == name })
	if i < 0 {
		return secrets.Masked{}, serviceErr(KindNotFound, "secret %s/%s not found", app, name)
	}
	return ms[i], nil
}

// planDeleteSecret is the plan of deleting app's secret name, read through
// sc (a handle where the actor may set it, in a transaction). deploying is
// whether a deploy of app is under way, asked before that transaction began
// (deploys.underWay says why).
func (s *Service) planDeleteSecret(ctx context.Context, sc *store.Scoped, app, name string, deploying bool) (SecretDeletePlan, error) {
	id, err := readAppID(ctx, sc, app)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	m, err := s.maskedOf(ctx, sc, app, name)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	u, err := s.appSecretUses(ctx, sc, app, m, deploying)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	return newDeletePlan(app, id, m, u)
}

// secretVars are the variables that carry the secret name, for an owner
// that lists the secrets listed and has the env values given (each a map):
// the secret's own name first.
func secretVars(name string, listed []string, envs ...map[string]string) []string {
	var out []string
	for _, env := range envs {
		for k, v := range env {
			for _, m := range secretRefRe.FindAllStringSubmatch(v, -1) {
				if m[1] == name && k != name {
					out = append(out, k)
				}
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if slices.Contains(listed, name) {
		out = append([]string{name}, out...)
	}
	return out
}

// finishedSpec is the spec of app's latest finished deployment when it is
// not the newest one (latest): what still runs when a newer deployment
// failed. nil otherwise.
func finishedSpec(ctx context.Context, sc *store.Scoped, app string, latest int) ([]byte, error) {
	ds, err := sc.Deployments(ctx, app)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ds, func(d store.Deployment) bool { return d.State == DeployDone })
	if i < 0 || ds[i].SpecVersion == latest {
		return nil, nil
	}
	raw, err := sc.Spec(ctx, app, ds[i].SpecVersion)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return raw, err
}

// appSecretUses is what uses app's secret m, and what follows its deletion.
// It refuses (KindConflict) a managed database's password.
func (s *Service) appSecretUses(ctx context.Context, sc *store.Scoped, app string, m secrets.Masked, deploying bool) (secretUses, error) {
	var u secretUses
	name := m.Name
	var cur, was spec.App
	raw, version, err := sc.LatestSpec(ctx, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return u, err
	}
	if err == nil {
		old, err := finishedSpec(ctx, sc, app, version)
		if err != nil {
			return u, err
		}
		unreadable := false
		for _, x := range []struct {
			raw []byte
			to  *spec.App
		}{{raw, &cur}, {old, &was}} {
			if x.raw == nil {
				continue
			}
			// The error may quote the spec: it is left out.
			if sp, err := spec.Parse(x.raw); err != nil {
				unreadable = true
			} else {
				*x.to = *sp
			}
		}
		if unreadable {
			u.uses = append(u.uses, SecretUse{Kind: UseUnknown, Text: "a stored spec of the app can't be read, so it may use the secret"})
		}
	}
	unsure, err := s.databasePassword(ctx, sc, app, m, version, deploying)
	if err != nil {
		return u, err
	}
	if unsure {
		u.uses = slices.Insert(u.uses, 0, SecretUse{Kind: UseUnknown, Text: "a database, perhaps: an older spec of the app can't be read, and if it had a database with this password, " +
			"its data can't be opened without it"})
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return u, err
	}
	services := map[string]bool{}
	for _, sn := range slices.Sorted(maps.Keys(cur.Services)) {
		svc, set := cur.Services[sn], map[string]string{}
		for _, o := range ovr {
			if k, ok := strings.CutPrefix(o.Path, sn+".env."); ok {
				set[k] = o.Value
			}
		}
		if vars := secretVars(name, svc.Secrets, svc.Env, set); len(vars) > 0 {
			services[sn] = true
			u.uses = append(u.uses, SecretUse{Kind: UseService, Name: sn, Env: vars, Text: "service " + code(sn) + ", as " + joinAnd(codes(vars))})
		}
	}
	// A gate token: its hashes go with the secret, so the gate refuses it
	// at once; the next deploy is refused without it.
	// The lists the app is served with: a person's access override in
	// place of the file's (serviceaccess.go). One that can't be read may
	// name it.
	gateApp := &cur
	if len(accessOverrides(ovr)) > 0 && cur.Services != nil {
		eff := cur
		eff.Services = maps.Clone(cur.Services)
		if err := applyAccess(&eff, ovr); err != nil {
			u.uses = append(u.uses, SecretUse{Kind: UseUnknown, Text: "who may reach a service of the app is overridden, and the override can't be read, so its gate may use the secret"})
		} else {
			gateApp = &eff
		}
	}
	gates := gateUses(gateApp, name)
	for _, g := range gates {
		// Which entries: "the token of entry 2", "the token of entries 2 and 4".
		var entries []string
		for _, t := range gateTokens(gateApp) {
			if t.gateOwner == g && t.name == name {
				entries = append(entries, strconv.Itoa(t.entry+1))
			}
		}
		of := "entry "
		if len(entries) > 1 {
			of = "entries "
		}
		as := "'s gate, as the token of " + of + joinAnd(entries) + " of " + code(g.path())
		if g.route != "" {
			u.uses = append(u.uses, SecretUse{Kind: UseGate, Name: "routes." + g.route, Text: "route " + code(g.route) + as})
			continue
		}
		u.uses = append(u.uses, SecretUse{Kind: UseGate, Name: g.service, Text: "service " + code(g.service) + as})
	}
	older := false
	for _, sn := range slices.Sorted(maps.Keys(was.Services)) {
		if vars := secretVars(name, was.Services[sn].Secrets, was.Services[sn].Env); len(vars) > 0 && !services[sn] {
			older = true
			u.uses = append(u.uses, SecretUse{Kind: UseService, Name: sn, Env: vars,
				Text: "service " + code(sn) + ", as " + joinAnd(codes(vars)) + ", in the deployment that last finished (the newest spec no longer names it)"})
		}
	}
	runs := len(services) > 0
	for _, jn := range slices.Sorted(maps.Keys(cur.Jobs)) {
		if vars := secretVars(name, cur.Jobs[jn].Secrets, cur.Jobs[jn].Env); len(vars) > 0 {
			runs = true
			u.uses = append(u.uses, SecretUse{Kind: UseJob, Name: jn, Env: vars, Text: "job " + code(jn) + ", as " + joinAnd(codes(vars))})
		}
	}
	rs, err := sc.Runs(ctx, app, "", 0)
	if err != nil {
		return u, err
	}
	in := "" // the service of the last run found
	for _, r := range rs {
		// A run takes its secrets when its node fetches it.
		if r.State == store.RunQueued && r.FetchedAt.IsZero() && (slices.Contains(r.SecretNames, name) || services[r.Service]) {
			runs = true
			u.runs, in = append(u.runs, r.ID), r.Service
		}
	}
	switch n := len(u.runs); n {
	case 0:
	case 1:
		u.uses = append(u.uses, SecretUse{Kind: UseRun, Name: u.runs[0], Count: 1, Text: "run " + code(u.runs[0]) + " in " + code(in) + ", which waits to start"})
	default:
		u.uses = append(u.uses, SecretUse{Kind: UseRun, Count: n, Text: plural(n, "run") + " that wait to start: " + fewNames(u.runs)})
	}
	if err := s.holdUses(ctx, sc, &u, app, name, services); err != nil {
		return u, err
	}
	if len(gates) > 0 {
		paths := make([]string, len(gates))
		for i, g := range gates {
			paths[i] = code(g.path())
		}
		u.after = append(u.after, "The gate of "+joinAnd(paths)+" refuses the token from the moment it is deleted; the other entries of its list stay. "+
			"The next deploy is refused until the token is set again or the entry is removed from the list.")
	}
	switch {
	case len(services) > 0:
		u.after = append(u.after, "What runs now keeps the value it has. The next deploy fails until the secret is set again or the spec no longer names it.")
	case older:
		u.after = append(u.after, "What runs now keeps the value it has. The next deploy doesn't need it.")
	}
	if runs {
		u.after = append(u.after, "Runs and scheduled jobs that need it fail from now on, until it is set again.")
	}
	return u, nil
}

// databasePassword refuses to delete the password SheerGlass keeps for a
// managed database of app: PostgreSQL takes a password once, when the
// database is made, so the next deploy would make another one and nothing
// could open the data. A database stays, as its volume does, when the spec
// drops it, so every spec that was ever deployed is looked at (latest is the
// newest's version, 0 for none), and the recorded volumes.
//
// unsure is whether one of those specs can't be read: then a password
// somebody set may be a database's. One that SheerGlass made is a
// database's, and is deleted only when it is sure that none was made: no
// spec was stored with it, and no deploy was under way that may be
// (deploying, asked before sc's transaction began).
func (s *Service) databasePassword(ctx context.Context, sc *store.Scoped, app string, m secrets.Masked, latest int, deploying bool) (unsure bool, err error) {
	if !strings.HasSuffix(m.Name, postgres.PasswordSecret("")) {
		return false, nil
	}
	refuse := func(resource string) error {
		return serviceErr(KindConflict, "%s is the password of %s's database %s: its data can't be opened without it, so it can't be deleted", m.Name, app, resource)
	}
	objs, err := sc.Objects(ctx, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	for _, o := range objs {
		if rn, ok := strings.CutSuffix(o.Ref, postgres.VolumeRef("")); ok && o.Kind == string(names.Volume) && postgres.PasswordSecret(rn) == m.Name {
			return false, refuse(rn)
		}
	}
	for v := latest; v > 0; v-- {
		raw, err := sc.Spec(ctx, app, v)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		sp, perr := spec.Parse(raw)
		if err != nil || perr != nil {
			unsure = true
			continue
		}
		for _, rn := range slices.Sorted(maps.Keys(sp.Resources)) {
			if sp.Resources[rn].Postgres != "" && postgres.PasswordSecret(rn) == m.Name {
				return false, refuse(rn)
			}
		}
	}
	if m.Source != secrets.SourceGenerated {
		return unsure, nil
	}
	if unsure {
		return false, serviceErr(KindConflict, "SheerGlass made %s for a database of %s, and not every spec of the app can be read: "+
			"it isn't known whether the database is there, so its password can't be deleted", m.Name, app)
	}
	if deploying {
		return false, serviceErr(KindConflict, "SheerGlass made %s for a database that a deploy of %s may be making right now: look again once the deploy is done", m.Name, app)
	}
	return false, nil
}

// holdUses adds the agents' requests that wait for approval, or are
// approved and not yet used, and name app's secret name or run in one of
// services, which have it: one use for them all, as an agent can make many,
// with a few of the things they do, what fails without the secret first. An
// app the actor doesn't reach is not named, nor that there is one.
func (s *Service) holdUses(ctx context.Context, sc *store.Scoped, u *secretUses, app, name string, services map[string]bool) error {
	hs, err := sc.Holds(ctx, "", "pending", "approved")
	if err != nil {
		return err
	}
	reached, err := appNames(ctx, sc)
	if err != nil {
		return err
	}
	var fail, others []string
	now := s.now()
	for _, h := range hs {
		if !holdWaits(h, now) {
			continue
		}
		what, needs := holdNames(h, app, name, services)
		if what == "" {
			continue
		}
		if in := reached[h.AppID]; h.Method == "SetSecret" && needs && in != "" {
			what += " into " + code(in)
		}
		u.holds = append(u.holds, h.ID)
		if needs {
			fail = append(fail, what+", and fails")
		} else {
			others = append(others, what)
		}
	}
	whats := slices.Concat(fail, others)
	switch n := len(whats); n {
	case 0:
	case 1:
		u.uses = append(u.uses, SecretUse{Kind: UseApproval, Count: 1, Text: "an agent's request that waits for approval: it " + whats[0]})
	default:
		if len(slices.Compact(slices.Sorted(slices.Values(whats)))) == 1 { // all alike
			u.uses = append(u.uses, SecretUse{Kind: UseApproval, Count: n, Text: fmt.Sprintf("%d agents' requests that wait for approval: each %s", n, whats[0])})
			return nil
		}
		var said []string
		for _, w := range whats {
			if w = "one that " + w; len(said) < fewMax && !slices.Contains(said, w) {
				said = append(said, w)
			}
		}
		if n > len(said) {
			said = append(said, fmt.Sprintf("and %d more", n-len(said)))
		}
		u.uses = append(u.uses, SecretUse{Kind: UseApproval, Count: n, Text: fmt.Sprintf("%d agents' requests that wait for approval: %s", n, strings.Join(said, "; "))})
	}
	return nil
}

// holdWaits reports whether h, pending or approved, can still run.
func holdWaits(h store.ApprovalHold, now time.Time) bool {
	if h.State == "approved" {
		return h.TicketUntil.After(now)
	}
	return h.ExpiresAt.After(now)
}

// holdNames says what the held request h does with app's secret name, ""
// when nothing, and whether it needs the secret to be there. A request to
// delete it, or to remove the app, is not a use.
func holdNames(h store.ApprovalHold, app, name string, services map[string]bool) (what string, needs bool) {
	var doc struct {
		Path map[string]string `json:"path"`
		Body json.RawMessage   `json:"body"`
	}
	if json.Unmarshal(h.MaskedRequest, &doc) != nil {
		return "", false
	}
	own := app == backup.PlatformApp
	here := !own && doc.Path["app"] == app
	named := doc.Path["name"] == name
	switch h.Method {
	case "SetSecret", "SetBackupSecret":
		var body SecretValueRequest
		_ = json.Unmarshal(doc.Body, &body)
		switch {
		case !own && body.From == app+"/"+name && h.Method == "SetBackupSecret":
			return "copies the secret into a backup password", true
		case !own && body.From == app+"/"+name:
			return "copies the secret", true
		case named && (here || own && h.Method == "SetBackupSecret"):
			return "sets a new value for the secret", false
		}
	case fillMethod:
		if here && named {
			return "asks for a value of the secret", false
		}
	case "RevealSecret":
		if here && named {
			return "shows the secret's value", true
		}
	case "StartRun":
		var body RunRequest
		if here && json.Unmarshal(doc.Body, &body) == nil && (slices.Contains(body.Secrets, name) || services[body.Service]) {
			return "runs a command with the secret", true
		}
	case "Deploy":
		var body DeployRequest
		if here && json.Unmarshal(doc.Body, &body) == nil {
			if sp, err := spec.Parse([]byte(body.Spec)); err == nil && secretRefs(sp)[name] {
				return "deploys a spec that names the secret", true
			}
		}
	}
	return "", false
}

// checkAppSecret checks the names of an app and its secret, and sends the
// platform's own to the methods (and routes) they have.
func checkAppSecret(app, name string) error {
	if app == backup.PlatformApp {
		return serviceErr(KindInvalid, "an organisation's own secrets are deleted with DELETE %s{name}, the box's with DELETE %s{name}", backupSecretRoute, platformSecretRoute)
	}
	if err := checkApp(app); err != nil {
		return err
	}
	return checkSecretName(name)
}

// PlanDeleteSecret says what deleting app's secret name does: what still
// uses it, what follows, and the digest DeleteSecret needs. It writes
// nothing. The platform's own secrets have methods of their own
// (PlanDeleteBackupSecret, PlanDeletePlatformSecret). It needs what setting
// the secret needs, and membership.
func (s *Service) PlanDeleteSecret(ctx context.Context, a Actor, app, name string) (SecretDeletePlan, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "PlanDeleteSecret"); err != nil {
		return SecretDeletePlan{}, err
	}
	if err := s.can(ctx, a, authz.SecretsWrite, app); err != nil {
		return SecretDeletePlan{}, err
	}
	if err := checkAppSecret(app, name); err != nil {
		return SecretDeletePlan{}, err
	}
	sc, err := s.scope(ctx, a, authz.SecretsWrite)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	var p SecretDeletePlan
	deploying := s.deploying.underWay(sc.Org(), app)
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		var err error
		p, err = s.planDeleteSecret(ctx, tx, app, name, deploying)
		return err
	})
	return p, err
}

// DeleteSecret deletes app's secret name for good, if plan is still the
// digest of what that does (PlanDeleteSecret); the vault audits
// secret.delete, names only. notice, when not "", says that the deletion
// stands and its ingress node is not told yet: the deleted value of a gate
// token is admitted until it is (gatePending).
func (s *Service) DeleteSecret(ctx context.Context, a Actor, app, name, plan string) (notice string, err error) {
	ctx = a.with(ctx)
	if err := s.can(ctx, a, authz.SecretsWrite, app); err != nil {
		return "", err
	}
	if err := checkAppSecret(app, name); err != nil {
		return "", err
	}
	sc, err := s.scope(ctx, a, authz.SecretsWrite)
	if err != nil {
		return "", err
	}
	// A gate token's entries go in the deletion's transaction, and the
	// verifier refuses the token once its node is recomposed, right after
	// (or at its next poll, when that fails).
	gate, err := s.deletePlanned(ctx, a, sc, app, name, plan, true, func(tx *store.Scoped, deploying bool) (SecretDeletePlan, error) {
		return s.planDeleteSecret(ctx, tx, app, name, deploying)
	})
	if err != nil {
		return "", err
	}
	if msg := s.regated(ctx, app, name, gate); msg != "" {
		return fmt.Sprintf("the secret %s of %s is deleted, and %s", name, app, msg), nil
	}
	return "", nil
}

// deletePlanned deletes app's secret name through sc, in the transaction
// that makes its plan again (replan, which is told whether a deploy of app
// was under way right before) and finds the digest plan. A deploy that
// begins later finds the secret there and is refused once it is gone
// (deletedSince); one that ended before has stored its spec. With gates
// (an app's own secret), the entries of a gate token go in the same
// transaction (regate); what it did is returned, to recompose its nodes
// once it committed.
func (s *Service) deletePlanned(ctx context.Context, a Actor, sc *store.Scoped, app, name, plan string, gates bool,
	replan func(tx *store.Scoped, deploying bool) (SecretDeletePlan, error)) (gateOutcome, error) {
	var gate gateOutcome
	if plan == "" {
		return gate, serviceErr(KindInvalid, deleteNeedsPlan)
	}
	deploying := s.deploying.underWay(sc.Org(), app)
	s.heldHook(heldTx, app)
	err := s.st.Tx(ctx, func(st *store.Store) error {
		tx := sc.In(st)
		p, err := replan(tx, deploying)
		if err != nil {
			return err
		}
		if p.Digest != plan {
			return serviceErrCode(KindConflict, CodePlanChanged, deletePlanChanged, name)
		}
		found, err := s.vault.Delete(ctx, tx, app, name, a.Name)
		if err != nil {
			return outOfScope(err, app)
		}
		if !found {
			return fmt.Errorf("api: delete secret %s/%s: it was listed and is not there", app, name)
		}
		if !gates {
			return nil
		}
		gate, err = s.regate(ctx, st, tx, app, name, nil)
		return err
	})
	return gate, err
}

// settingsIn is sc's organisation's settings as its transaction sees them:
// a save that committed is seen, whether or not the server serves it yet.
func (s *Service) settingsIn(ctx context.Context, sc *store.Scoped) (*settings.Snapshot, error) {
	if s.ss == nil {
		return s.snapshot(ctx, sc.Org())
	}
	return s.ss.Snapshot(ctx, sc)
}

// planDeleteOwn is the plan of deleting a secret that SheerGlass itself
// uses, the box's (box) or an organisation's own, through sc. It refuses
// what can't go: a name a setting owns, the password of the nodes' own
// backups, and that of a backup target in use.
func (s *Service) planDeleteOwn(ctx context.Context, sc *store.Scoped, name string, box bool) (SecretDeletePlan, error) {
	if err := refuseVerifierKey(name); err != nil {
		return SecretDeletePlan{}, err
	}
	if key := settingKeyOf(name); key != "" {
		return SecretDeletePlan{}, serviceErr(KindInvalid, "%s belongs to the setting %s, so it isn't deleted as a secret: it is changed in Settings (`sheerglass settings set %s`)", name, key, key)
	}
	if name == backup.LocalPasswordSecret {
		return SecretDeletePlan{}, serviceErr(KindConflict, "%s opens the backups kept on the nodes: they can't be read without it, so it can't be deleted", name)
	}
	m, err := s.maskedOf(ctx, sc, backup.PlatformApp, name)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	snap, err := s.settingsIn(ctx, sc)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	if i := slices.IndexFunc(snap.Backup.Targets, func(t config.TargetConf) bool { return t.PasswordSecret == name }); i >= 0 {
		return SecretDeletePlan{}, serviceErr(KindConflict,
			"%s is the password of the backup target %s: its backups can't be opened without it, so it can't be deleted while the target is in use", name, snap.Backup.Targets[i].Name)
	}
	var u secretUses
	switch {
	case !box:
		u.lost = append(u.lost, "If a backup target used it before, the backups there can't be opened without it.")
	case name == ingress.TunnelTokenSecret && snap.Ingress.Node != "":
		u.uses = append(u.uses, SecretUse{Kind: UseTunnel, Name: snap.Ingress.Node,
			Text: "the Cloudflare tunnel on " + code(snap.Ingress.Node) + ", through which the box's sites are reached"})
		u.after = append(u.after, tunnelAfter(snap)...)
	}
	if err := s.holdUses(ctx, sc, &u, backup.PlatformApp, name, nil); err != nil {
		return SecretDeletePlan{}, err
	}
	return newDeletePlan(backup.PlatformApp, "", m, u)
}

// tunnelAfter is what follows when the token of the box's tunnel is deleted,
// under the default organisation's settings snap: the node's next
// composition has no tunnel (Service.boxPlatform), but a deploy that
// publishes a domain gets the token from Cloudflare first (prepareTunnel).
func tunnelAfter(snap *settings.Snapshot) []string {
	sites := "its sites can't be reached"
	if snap.Public.Mode == settings.PublicTunnel {
		sites = "neither its sites nor SheerGlass's own public address, " + code(snap.Public.Hostname) + ", can be reached"
	}
	if snap.Cloudflare.Enabled {
		return []string{"The tunnel stops the next time something else changes on that node, such as a setting or a deploy without a domain. Then " + sites + ".",
			"The next deploy of an app with a domain gets the token from Cloudflare again, and the tunnel goes on."}
	}
	return []string{"The tunnel stops the next time something changes on that node, such as a deploy or a setting. Then " + sites + " until the token is set again."}
}

// planOwn is planDeleteOwn in a transaction of its own.
func (s *Service) planOwn(ctx context.Context, sc *store.Scoped, name string, box bool) (SecretDeletePlan, error) {
	var p SecretDeletePlan
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		var err error
		p, err = s.planDeleteOwn(ctx, tx, name, box)
		return err
	})
	return p, err
}

// backupSecretScope checks name, one of a's organisation's own secrets, for
// a deletion, and returns the handle to do it through. A box secret is
// refused, as SetBackupSecret refuses it.
func (s *Service) backupSecretScope(ctx context.Context, a Actor, name string) (*store.Scoped, error) {
	if err := checkSecretName(name); err != nil {
		return nil, err
	}
	if err := refuseVerifierKey(name); err != nil {
		return nil, err
	}
	box, err := s.boxSecret(ctx, a.Org, name)
	if err != nil {
		return nil, err
	}
	if box {
		return nil, serviceErr(KindForbidden, "forbidden: %s is a box secret; an operator deletes it with DELETE %s{name}", name, platformSecretRoute)
	}
	return s.scope(ctx, a, authz.SecretsWrite)
}

// PlanDeleteBackupSecret is PlanDeleteSecret for one of a's organisation's
// own secrets, such as a backup target's password. It needs secrets.write
// on the organisation, and membership.
func (s *Service) PlanDeleteBackupSecret(ctx context.Context, a Actor, name string) (SecretDeletePlan, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "PlanDeleteBackupSecret"); err != nil {
		return SecretDeletePlan{}, err
	}
	if err := needPerm(a, authz.SecretsWrite); err != nil {
		return SecretDeletePlan{}, err
	}
	sc, err := s.backupSecretScope(ctx, a, name)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	return s.planOwn(ctx, sc, name, false)
}

// DeleteBackupSecret deletes one of a's organisation's own secrets for
// good, if plan is still the digest of its plan (PlanDeleteBackupSecret).
func (s *Service) DeleteBackupSecret(ctx context.Context, a Actor, name, plan string) error {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.SecretsWrite); err != nil {
		return err
	}
	sc, err := s.backupSecretScope(ctx, a, name)
	if err != nil {
		return err
	}
	_, err = s.deletePlanned(ctx, a, sc, backup.PlatformApp, name, plan, false, func(tx *store.Scoped, _ bool) (SecretDeletePlan, error) {
		return s.planDeleteOwn(ctx, tx, name, false)
	})
	return err
}

// platformSecretScope checks that a may delete the box's own secret name,
// and returns the handle to do it through: the default organisation's,
// whatever a's is, as SetPlatformSecret has it.
func (s *Service) platformSecretScope(ctx context.Context, a Actor, name string) (*store.Scoped, error) {
	if !a.Operator || IsPublic(ctx) {
		return nil, serviceErr(KindForbidden, "forbidden: deleting a box secret needs an operator on the private listener")
	}
	if err := checkSecretName(name); err != nil {
		return nil, err
	}
	if err := refuseVerifierKey(name); err != nil {
		return nil, err
	}
	def := s.settings.DefaultOrg()
	box, err := s.boxSecret(ctx, def, name)
	if err != nil {
		return nil, err
	}
	if !box {
		return nil, serviceErr(KindInvalid, "%s is not a box secret: an organisation's own is deleted with DELETE %s{name} (sheerglass backup secret delete)",
			name, backupSecretRoute)
	}
	return s.systemScope(def), nil
}

// PlanDeletePlatformSecret is PlanDeleteSecret for one of the box's own
// secrets. It needs an operator.
func (s *Service) PlanDeletePlatformSecret(ctx context.Context, a Actor, name string) (SecretDeletePlan, error) {
	ctx = a.with(ctx)
	sc, err := s.platformSecretScope(ctx, a, name)
	if err != nil {
		return SecretDeletePlan{}, err
	}
	return s.planOwn(ctx, sc, name, true)
}

// DeletePlatformSecret deletes one of the box's own secrets for good, if
// plan is still the digest of its plan (PlanDeletePlatformSecret). It needs
// an operator, and checks that itself.
func (s *Service) DeletePlatformSecret(ctx context.Context, a Actor, name, plan string) error {
	ctx = a.with(ctx)
	sc, err := s.platformSecretScope(ctx, a, name)
	if err != nil {
		return err
	}
	_, err = s.deletePlanned(ctx, a, sc, backup.PlatformApp, name, plan, false, func(tx *store.Scoped, _ bool) (SecretDeletePlan, error) {
		return s.planDeleteOwn(ctx, tx, name, true)
	})
	return err
}

// deleteSecretRule holds every deletion of a secret. The summary says all
// that the plan says, as whoever approves it decides there, and the approval
// is bound to that (the plan's digest): it is void once something else uses
// the secret, or it has a new value. A request without a plan is refused by
// its method whatever is stored.
func deleteSecretRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	app, name := req.Path["app"], req.Path["name"]
	asked := req.Query.Get("plan")
	if asked == "" || checkAppSecret(app, name) != nil {
		return Risk{}, nil
	}
	p, err := s.PlanDeleteSecret(ctx, a, app, name)
	return secretDeletionRisk("delete the secret "+code(name)+" of "+code(app)+" for good", asked, p, err)
}

// deleteBackupSecretRule is deleteSecretRule for the organisation's own.
func deleteBackupSecretRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	name, asked := req.Path["name"], req.Query.Get("plan")
	if asked == "" || checkSecretName(name) != nil {
		return Risk{}, nil
	}
	p, err := s.PlanDeleteBackupSecret(ctx, a, name)
	return secretDeletionRisk("delete the organisation's own secret "+code(name)+" for good", asked, p, err)
}

// secretDeletionRisk is the verdict on a deletion with the digest asked,
// whose plan is now p, or that is refused now (err).
func secretDeletionRisk(summary, asked string, p SecretDeletePlan, err error) (Risk, error) {
	return plannedRisk(summary, p.lines(), asked, p.Digest, err)
}

// lines says p in sentences, all of it, the costliest first: what can't be
// brought back, what uses the secret, what stops working, and last the
// requests of agents.
func (p SecretDeletePlan) lines() []string {
	out := slices.Clone(p.Lost)
	var asked []string
	for _, x := range p.Uses {
		if l := "Still used by " + x.Text + "."; x.Kind == UseApproval {
			asked = append(asked, l)
		} else {
			out = append(out, l)
		}
	}
	return slices.Concat(out, p.After, asked)
}

// plannedRisk is the verdict on a request that carries the digest asked of
// its plan, whose lines the approval shows below what is asked, every one,
// whose digest is now now, or that is refused now (err). It alone sets
// Risk.Lines: a name in summary or lines stands between backticks (code).
// The request is held even when it would be refused as things are: by the time it ran they
// could be as it wants them again, and nobody would have been asked.
func plannedRisk(summary string, lines []string, asked, now string, err error) (Risk, error) {
	switch {
	case err != nil && !refusedAnyway(err):
		return Risk{}, err
	case err != nil:
		return Risk{Risky: true, Summary: summary + " (as things are, this is refused)", Lines: []string{}, TargetGen: "refused"}, nil
	case now != asked:
		summary += " (something changed since the agent looked, so this is refused)"
	}
	return Risk{Risky: true, Summary: summary, Lines: nonNil(lines), TargetGen: now}, nil
}

// handlePlanDeleteSecret answers GET /v1/apps/{app}/secrets/{name}/delete
// (Service.PlanDeleteSecret).
func (s *Server) handlePlanDeleteSecret(w http.ResponseWriter, r *http.Request, p principal) {
	plan, err := s.PlanDeleteSecret(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// handleDeleteSecret answers DELETE /v1/apps/{app}/secrets/{name}?plan=
// (Service.DeleteSecret).
func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request, p principal) {
	notice, err := s.DeleteSecret(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name"), r.URL.Query().Get("plan"))
	if err != nil {
		serviceError(w, err)
		return
	}
	if notice != "" {
		w.Header().Set(noticeHeader, notice)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePlanDeleteBackupSecret answers GET /v1/backups/secrets/{name}/delete
// (Service.PlanDeleteBackupSecret).
func (s *Server) handlePlanDeleteBackupSecret(w http.ResponseWriter, r *http.Request, p principal) {
	plan, err := s.PlanDeleteBackupSecret(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// handleDeleteBackupSecret answers DELETE /v1/backups/secrets/{name}?plan=
// (Service.DeleteBackupSecret).
func (s *Server) handleDeleteBackupSecret(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteBackupSecret(r.Context(), p.as(r.Context()), r.PathValue("name"), r.URL.Query().Get("plan")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePlanDeletePlatformSecret answers GET
// /v1/platform/secrets/{name}/delete (Service.PlanDeletePlatformSecret).
func (s *Server) handlePlanDeletePlatformSecret(w http.ResponseWriter, r *http.Request, p principal) {
	plan, err := s.PlanDeletePlatformSecret(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// handleDeletePlatformSecret answers DELETE
// /v1/platform/secrets/{name}?plan= (Service.DeletePlatformSecret).
func (s *Server) handleDeletePlatformSecret(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeletePlatformSecret(r.Context(), p.as(r.Context()), r.PathValue("name"), r.URL.Query().Get("plan")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
