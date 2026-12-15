package ui

import (
	"context"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// Gated reads: what a page shows beyond its route's own check. A page that
// any member may open (an app's page, the lists, the account) also shows,
// to whoever may see them, the organisation's own state (the node, the
// update notice, the managed zones, the backup schedule, the audit chain)
// or one app's reads named in its query. Its route cannot ask for them
// (an app-scoped member would be refused the page), so it reads them
// through a gate: a value made only by its constructor, which admits the
// actor for the gate's permissions first. A page without the value shows
// nothing of what it reads.
//
// TestRoutePermCoversReachedMethods does not follow a gate's methods from a
// route; TestGatedReadsStayInTheirGate checks every service method a
// gate's methods reach against the gate's own need;
// TestGatesOnlyFromTheirConstructors (type-checked) that only its
// constructor makes one and nothing keeps or changes one. The service
// methods check their callers too.

// orgReadNeeds are what an orgReader needs at organisation scope: the
// viewer's permissions, which every organisation role holds.
var orgReadNeeds, _ = authz.BuiltinRole(api.RoleViewer)

// The gate markers give each gate its own underlying type, so no gate
// converts into another (TestGatesOnlyFromTheirConstructors checks the rest).
type (
	orgGate    struct{}
	appGate    struct{}
	memberGate struct{}
	listGate   struct{}
)

// orgReader reads the organisation's own state for a page. It reads only
// the organisation of the actor it was admitted for.
type orgReader struct {
	gate orgGate
	u    *UI
	a    api.Actor
}

// orgReads is a's orgReader: for an actor holding orgReadNeeds at
// organisation scope, or an operator's session of no organisation (the
// platform's own views: the node and the update notice are the box's).
// ok is false for anyone else, an app-scoped member above all.
func (u *UI) orgReads(a api.Actor) (o orgReader, ok bool) {
	if !(a.HoldsAll(orgReadNeeds) || a.Org == "" && a.Operator) {
		return orgReader{}, false
	}
	return orgReader{u: u, a: a}, true
}

// nodeName is the node the breadcrumb names: the first node by ID, by its
// name when it has one; "" when none has joined or the lookup fails.
func (o orgReader) nodeName(ctx context.Context) string {
	nodes, err := o.u.svc.Nodes(ctx, o.org())
	if err != nil {
		log.Printf("sheerglassd: ui: nodes for the breadcrumb: %v", err)
		return ""
	}
	if len(nodes) == 0 {
		return ""
	}
	if nodes[0].Name != "" {
		return nodes[0].Name
	}
	return nodes[0].ID
}

// org is the organisation o reads: its actor's, or for an operator's
// session of no organisation the platform's own (api.PlatformSessionOrg).
func (o orgReader) org() string {
	if o.a.Org == "" {
		return api.PlatformSessionOrg
	}
	return o.a.Org
}

// updateNotice is the shell's notice of a newer release for o's
// organisation, "" for none.
func (o orgReader) updateNotice() string { return o.u.svc.UpdateAvailable(o.org()) }

// boxUpdateNotice is the box's own notice of a newer release, for the
// operator's platform overview: "" for anyone else.
func (o orgReader) boxUpdateNotice() string {
	if !o.a.Operator {
		return ""
	}
	return o.u.svc.UpdateAvailable("")
}

// isDefault reports whether o's organisation is the box's default one,
// which is never deleted.
func (o orgReader) isDefault() bool { return o.u.svc.UpdatesOrg(o.org()) }

// setting is the setting key as the actor reads it.
func (o orgReader) setting(ctx context.Context, key string) (api.SettingView, error) {
	return o.u.svc.Setting(ctx, o.a, key)
}

// verifyAudit is the first bad seq of the organisation's audit chain, 0
// when it verifies.
func (o orgReader) verifyAudit(ctx context.Context) (int64, error) {
	return o.u.svc.VerifyAudit(ctx, o.a)
}

// appReadNeeds are what an appReader needs on its app: the viewer's
// permissions that apply to an app, which every role on an app holds.
var appReadNeeds = authz.SetOf(authz.AppRead, authz.EnvRead, authz.LogsRead, authz.AuditRead)

// appReader reads one app for a page whose route names no app in its path
// (the logs page's ?app=, the lists' per-app reads).
type appReader struct {
	gate appGate
	u    *UI
	a    api.Actor
	app  string
}

// appReads is a's appReader of app, admitted for appReadNeeds on it. An
// app a does not reach is refused as an unknown one is (404).
func (u *UI) appReads(ctx context.Context, a api.Actor, app string) (appReader, error) {
	for _, p := range authz.All() {
		if !appReadNeeds.Has(p) {
			continue
		}
		if err := u.svc.Admit(ctx, a, api.Check{Kind: api.CheckApp, Perm: p}, app); err != nil {
			return appReader{}, err
		}
	}
	return appReader{u: u, a: a, app: app}, nil
}

// detail is the app's detail.
func (ar appReader) detail(ctx context.Context) (api.AppDetail, error) {
	return ar.u.svc.App(ctx, ar.a, ar.app)
}

// env is the app's environment.
func (ar appReader) env(ctx context.Context) (map[string][]api.EnvVar, error) {
	return ar.u.svc.Env(ctx, ar.a, ar.app)
}

// secrets are the app's secrets, names and masked values.
func (ar appReader) secrets(ctx context.Context) ([]api.SecretInfo, error) {
	return ar.u.svc.ListSecrets(ctx, ar.a, ar.app)
}

// series is the app's metrics over rng.
func (ar appReader) series(ctx context.Context, rng time.Duration) (api.Series, error) {
	return ar.u.svc.MetricsSeries(ctx, ar.a, ar.app, rng)
}

// gatedSeries is a seriesFunc reading through an appReader.
func (u *UI) gatedSeries(ctx context.Context, a api.Actor, app string, rng time.Duration) (api.Series, error) {
	ar, err := u.appReads(ctx, a, app)
	if err != nil {
		return api.Series{}, err
	}
	return ar.series(ctx, rng)
}

// memberReader reads what a member reads of their own (the requests their
// agents hold) for the shell, which platform routes render too: it exists
// only for a member of the session's organisation.
type memberReader struct {
	gate memberGate
	u    *UI
	a    api.Actor
}

// memberReads is a's memberReader, for a member of an organisation.
func (u *UI) memberReads(ctx context.Context, a api.Actor) (memberReader, bool) {
	if a.Org == "" || u.svc.Admit(ctx, a, api.Check{Kind: api.CheckMember}, "") != nil {
		return memberReader{}, false
	}
	return memberReader{u: u, a: a}, true
}

// pending counts the held requests waiting for this person's say.
func (m memberReader) pending(r *http.Request) int {
	hs, err := m.u.svc.Approvals(r.Context(), m.a)
	if err != nil {
		return 0
	}
	n := 0
	for _, h := range hs {
		if h.CanDecide {
			n++
		}
	}
	return n
}

// listReader reads the lists filtered to the apps an actor reaches (the
// proposals of their agents) for the shell, which every page renders: it
// exists only for an actor who may read some app of the session's
// organisation, app-scoped members included.
type listReader struct {
	gate listGate
	u    *UI
	a    api.Actor
}

// listReads is a's listReader, for an actor who holds app.read on some
// app of an organisation.
func (u *UI) listReads(ctx context.Context, a api.Actor) (listReader, bool) {
	if a.Org == "" || u.svc.Admit(ctx, a, api.Check{Kind: api.CheckFilter, Perm: authz.AppRead}, "") != nil {
		return listReader{}, false
	}
	return listReader{u: u, a: a}, true
}

// proposals is the number of open proposals this person's own agents made
// that wait for their decision.
func (l listReader) proposals(r *http.Request) int {
	vs, err := l.u.svc.Proposals(r.Context(), l.a, api.ProposalQuery{Open: true})
	if err != nil {
		return 0
	}
	n := 0
	for _, v := range vs {
		if v.CanDecide {
			n++
		}
	}
	return n
}

// deployments are the app's latest limit deployments (an app with no spec
// is not found).
func (ar appReader) deployments(ctx context.Context, limit int) ([]api.Deployment, error) {
	return ar.u.svc.Deployments(ctx, ar.a, ar.app, limit)
}

// logs is the app's log read (Service.Logs).
func (ar appReader) logs(ctx context.Context, service string, since time.Duration, follow bool) (io.ReadCloser, error) {
	return ar.u.svc.Logs(ctx, ar.a, ar.app, service, since, follow)
}

// appReadsOr is u.appReads for a handler: a refusal (an unknown app's 404
// for one a does not reach) is answered, and ok is false.
func (u *UI) appReadsOr(w http.ResponseWriter, r *http.Request, a api.Actor, app string) (appReader, bool) {
	ar, err := u.appReads(r.Context(), a, app)
	if err != nil {
		serviceRefusal(w, err)
		return ar, false
	}
	return ar, true
}

// platformSecrets are the platform's own secrets (backup.PlatformApp),
// names and masked values.
func (o orgReader) platformSecrets(ctx context.Context) ([]api.SecretInfo, error) {
	return o.u.svc.ListSecrets(ctx, o.a, backup.PlatformApp)
}

// peopleOn are the members whose roles reach app, one line per role: on
// the app itself ("dee (deployer)") or on the organisation ("ann (owner,
// organisation)").
func (o orgReader) peopleOn(ctx context.Context, app string) ([]string, error) {
	ms, err := o.u.svc.Members(ctx, o.a)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range ms {
		switch m.App {
		case app:
			out = append(out, m.Account+" ("+string(m.Role)+")")
		case "":
			out = append(out, m.Account+" ("+string(m.Role)+", organisation)")
		}
	}
	return out, nil
}

// appNames are the organisation's apps by name, those of SheerGlass's own
// ("_" first) left out: what a new token may be limited to.
func (o orgReader) appNames(ctx context.Context) ([]string, error) {
	as, err := o.u.svc.Apps(ctx, o.a)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, a := range as {
		if !strings.HasPrefix(a.Name, "_") {
			out = append(out, a.Name)
		}
	}
	return out, nil
}
