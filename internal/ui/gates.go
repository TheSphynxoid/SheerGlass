package ui

import (
	"context"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"golang.org/x/mod/semver"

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
	boxGate    struct{}
	logGate    struct{}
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
func (o orgReader) updateNotice() string { return o.releaseNotice(o.org()) }

// security is whether the running version has a known security problem, for
// a reader of the default organisation; nil for any other.
func (o orgReader) security(ctx context.Context) (*api.SecurityState, error) {
	return o.u.svc.Security(ctx, o.org())
}

// boxReader reads the box's own state for an operator, whatever
// organisation their session is in.
type boxReader struct {
	gate boxGate
	u    *UI
	a    api.Actor
}

// boxReads is a's boxReader, for an operator.
func (u *UI) boxReads(a api.Actor) (boxReader, bool) {
	if !a.Operator {
		return boxReader{}, false
	}
	return boxReader{u: u, a: a}, true
}

// security is whether the running version has a known security problem.
func (b boxReader) security(ctx context.Context) (*api.SecurityState, error) {
	return b.u.svc.BoxSecurity(ctx, b.a)
}

// releaseNotice names the newest release and, beside a newer minor, the
// newest patch of the running one.
func (o orgReader) releaseNotice(org string) string {
	v := o.u.svc.UpdateAvailable(org)
	if v == "" {
		return ""
	}
	text := "SheerGlass " + v + " is available"
	if p := o.u.svc.PatchAvailable(org); p != "" {
		text += ", and " + p + ", the newest patch of " + semver.MajorMinor(p)
	}
	return text
}

// isDefault reports whether o's organisation is the box's default one,
// which is never deleted.
func (o orgReader) isDefault() bool { return o.u.svc.UpdatesOrg(o.org()) }

// setting is the setting key as the actor reads it.
func (o orgReader) setting(ctx context.Context, key string) (api.SettingView, error) {
	return o.u.svc.Setting(ctx, o.a, key)
}

// auditHeadLine is the newest entry of the organisation's log as the line that
// a machine outside the server keeps; "" before the log is signed.
func (o orgReader) auditHeadLine(ctx context.Context) (string, error) {
	p, err := o.u.svc.AuditProof(ctx, o.a, 1<<62, false)
	if err != nil {
		return "", err
	}
	return p.HeadLine, nil
}

// verifyAudit is the state of the organisation's audit log, now.
func (o orgReader) verifyAudit(ctx context.Context) (logState, error) {
	res, err := o.u.svc.VerifyAudit(ctx, o.a)
	if err != nil {
		return logState{}, err
	}
	s := logState{state: string(res.State), firstBad: res.FirstBad, at: time.Now()}
	for _, b := range res.Breaks {
		s.breaks = append(s.breaks, api.AuditBreak{At: b.At, FirstBad: b.FirstBad})
	}
	return s, nil
}

// appReadNeeds are what an appReader needs on its app: the viewer's
// permissions that apply to an app, which every role on an app holds. Not
// logs.read: a viewer reads no app logs (a route that shows them asks for
// it itself).
var appReadNeeds = authz.SetOf(authz.AppRead, authz.EnvRead, authz.AuditRead, authz.NotifyRead)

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

// mutes are the person's mutes in force in the session's organisation.
func (m memberReader) mutes(ctx context.Context) ([]api.MuteView, error) {
	return m.u.svc.Mutes(ctx, m.a)
}

// deployments are the app's latest limit deployments (an app with no spec
// is not found).
func (ar appReader) deployments(ctx context.Context, limit int) ([]api.Deployment, error) {
	return ar.u.svc.Deployments(ctx, ar.a, ar.app, limit)
}

// appLogNeeds are what an appLogReader needs on its app: an appReader's,
// and logs.read, which a viewer does not hold (an app's output can carry
// its secrets, and SheerGlass has no redactor for it yet).
var appLogNeeds = appReadNeeds | authz.SetOf(authz.LogsRead)

// appLogReader reads one app's logs for a page whose route names no app in
// its path (the Logs page's stream, ?app=).
type appLogReader struct {
	gate logGate
	u    *UI
	a    api.Actor
	app  string
}

// appLogReads is a's appLogReader of app, admitted for appLogNeeds on it.
// An app a does not reach is refused as an unknown one is (404); one it
// reads without its logs, for the missing logs.read.
func (u *UI) appLogReads(ctx context.Context, a api.Actor, app string) (appLogReader, error) {
	for _, p := range authz.All() {
		if !appLogNeeds.Has(p) {
			continue
		}
		if err := u.svc.Admit(ctx, a, api.Check{Kind: api.CheckApp, Perm: p}, app); err != nil {
			return appLogReader{}, err
		}
	}
	return appLogReader{u: u, a: a, app: app}, nil
}

// appLogReadsOr is u.appLogReads for a handler: a refusal is answered, and
// ok is false.
func (u *UI) appLogReadsOr(w http.ResponseWriter, r *http.Request, a api.Actor, app string) (appLogReader, bool) {
	lr, err := u.appLogReads(r.Context(), a, app)
	if err != nil {
		serviceRefusal(w, err)
		return lr, false
	}
	return lr, true
}

// deployments are the app's latest deployments (limit of them).
func (lr appLogReader) deployments(ctx context.Context, limit int) ([]api.Deployment, error) {
	return lr.u.svc.Deployments(ctx, lr.a, lr.app, limit)
}

// logs is the app's log read (Service.Logs).
func (lr appLogReader) logs(ctx context.Context, service string, since time.Duration, follow bool) (io.ReadCloser, error) {
	return lr.u.svc.Logs(ctx, lr.a, lr.app, service, since, follow)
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
