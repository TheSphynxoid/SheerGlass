package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The prefix rename's tests run on the v0.15.3 fixture (upgrade_compose_test.go):
// galerie on box (api, caddy exposed on galerie.example.net, postgres db,
// web; api's DATABASE_URL names sg-galerie-db), shop on box, blog on far.
// box is the ingress node. galerie's api (volume media) and db (its data)
// mount volumes: they keep their legacy names (ruling F-1); its caddy and
// web, shop's web and blog's site are renamed.

// renameVersion is the running version of the rename rig's server.
const renameVersion = "v0.16.0"

// galerieHost is the domain galerie's caddy service is exposed on.
const galerieHost = "galerie.example.net"

type renameRig struct {
	t        *testing.T
	ctx      context.Context
	st       *store.Store
	srv      *Server
	svc      *Service
	wake     chan struct{}
	box, far string
	prefix   string
}

func newRenameRig(t *testing.T) *renameRig {
	t.Helper()
	wake := make(chan struct{}, 1)
	st, srv, _ := openV0153With(t, func(o *Options) {
		o.Version = renameVersion
		o.RenameWake = wake
	})
	r := &renameRig{t: t, ctx: context.Background(), st: st, srv: srv, svc: srv.Service(), wake: wake}
	nodes, err := st.AllNodes(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		switch n.Name {
		case "box":
			r.box = n.ID
		case "far":
			r.far = n.ID
		}
	}
	o, err := st.Org(r.ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	r.prefix = o.Prefix
	if r.box == "" || r.far == "" || r.prefix == "" {
		t.Fatalf("fixture: box %q far %q prefix %q", r.box, r.far, r.prefix)
	}
	return r
}

// complete records the box's upgrade to version to as completed, in the
// default organisation.
func (r *renameRig) complete(to string) {
	r.t.Helper()
	if err := r.svc.RecordUpgrade(r.ctx, OwnerActor(org, SourceCLI), UpgradeRecord{Event: "completed", From: "v0.15.3", To: to,
		Server: "upgraded", Agent: "upgraded"}); err != nil {
		r.t.Fatal(err)
	}
}

// renamesOn stores that nodes' agents rename (and roll), as their first
// A2b poll does, without composing them.
func (r *renameRig) renamesOn(nodes ...string) {
	r.t.Helper()
	for _, n := range nodes {
		if _, err := r.st.SetNodeRenames(r.ctx, n, true); err != nil {
			r.t.Fatal(err)
		}
		if _, err := r.st.SetNodeRolling(r.ctx, n, true); err != nil {
			r.t.Fatal(err)
		}
	}
}

// pass runs the rename pass at now.
func (r *renameRig) pass(now time.Time) {
	r.t.Helper()
	if err := r.svc.RenamePrefixes(r.ctx, now); err != nil {
		r.t.Fatalf("rename pass: %v", err)
	}
}

// objects is app's recorded containers by ref.
func (r *renameRig) objects(app string) map[string]store.Object {
	r.t.Helper()
	objs, err := allApps(r.st, org).Objects(r.ctx, app)
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]store.Object{}
	for _, o := range objs {
		if o.Kind == string(names.Container) {
			out[o.Ref] = o
		}
	}
	return out
}

// nextNames is app's pending targets by ref.
func (r *renameRig) nextNames(app string) map[string]string {
	out := map[string]string{}
	for ref, o := range r.objects(app) {
		if o.NextName != "" {
			out[ref] = o.NextName
		}
	}
	return out
}

func (r *renameRig) newName(app, ref string) string { return names.Object(r.prefix, app, ref) }

// stored is node's stored assignment and generation.
func (r *renameRig) stored(node string) (*model.Assignment, int64) {
	r.t.Helper()
	b, g, err := r.st.Assignment(r.ctx, node)
	if err != nil {
		r.t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		r.t.Fatal(err)
	}
	return &a, g
}

// report stores rep as node's report, as handleReport does, and has the
// renames note it.
func (r *renameRig) report(node string, rep Report) {
	r.t.Helper()
	b, err := json.Marshal(rep)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.st.PutNodeReport(r.ctx, node, string(b), time.Now()); err != nil {
		r.t.Fatal(err)
	}
	if err := r.svc.noteRenameReport(r.ctx, node, rep); err != nil {
		r.t.Fatalf("report: %v", err)
	}
}

// applied reports node's stored assignment applied at generation gen:
// every container running, one with a PriorName under its new name when
// renamed holds it (else under its PriorName), and events.
func (r *renameRig) applied(node string, gen int64, renamed []string, events ...Event) {
	r.t.Helper()
	a, _ := r.stored(node)
	rep := Report{Generation: gen, Events: events}
	for _, c := range a.Containers {
		n := c.Name
		if c.PriorName != "" && !slices.Contains(renamed, c.Name) {
			n = c.PriorName
		}
		rep.Containers = append(rep.Containers, ContainerState{Name: n, State: StateRunning})
	}
	r.report(node, rep)
}

// upstreams is the dials of the box's Caddy route for host, in order.
func (r *renameRig) upstreams(host string) []string {
	r.t.Helper()
	a, _ := r.stored(r.box)
	_, conf := caddyJSON(r.t, a)
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match  []map[string]any `json:"match"`
						Handle []struct {
							Handler   string `json:"handler"`
							Upstreams []struct {
								Dial string `json:"dial"`
							} `json:"upstreams"`
						} `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(conf), &cfg); err != nil {
		r.t.Fatal(err)
	}
	for _, srv := range cfg.Apps.HTTP.Servers {
		for _, rt := range srv.Routes {
			if len(rt.Match) != 1 {
				continue
			}
			hosts, _ := rt.Match[0]["host"].([]any)
			if len(hosts) != 1 || hosts[0] != host {
				continue
			}
			for _, h := range rt.Handle {
				if h.Handler == "reverse_proxy" {
					var out []string
					for _, u := range h.Upstreams {
						out = append(out, u.Dial)
					}
					return out
				}
			}
		}
	}
	r.t.Fatalf("no route to %s in Caddy's config", host)
	return nil
}

// priorNames is node's stored containers with a PriorName, by name.
func (r *renameRig) priorNames(node string) map[string]string {
	a, _ := r.stored(node)
	out := map[string]string{}
	for _, c := range a.Containers {
		if c.PriorName != "" {
			out[c.Name] = c.PriorName
		}
	}
	return out
}

// entries is the default organisation's audit entries of action.
func (r *renameRig) entries(action string) []audit.Entry {
	r.t.Helper()
	es, err := r.svc.log.List(r.ctx, allApps(r.st, org), audit.Filter{Action: action})
	if err != nil {
		r.t.Fatal(err)
	}
	return es
}

// woken reports whether a rename pass was asked for since the last call.
func (r *renameRig) woken() bool {
	select {
	case <-r.wake:
		return true
	default:
		return false
	}
}

// later is a pass time past renameSettle after every report so far.
func later(d time.Duration) time.Time { return time.Now().Add(renameSettle + time.Minute + d) }

// throughCaddy takes galerie through the Caddy step: the pass sets the
// targets and the routes, the box reports that generation applied.
func (r *renameRig) throughCaddy() {
	r.t.Helper()
	r.pass(time.Now())
	g, err := allApps(r.st, org).RenameGen(r.ctx, "galerie")
	if err != nil || g <= 0 {
		r.t.Fatalf("galerie's rename_gen %d, %v after the first pass: want the box's generation", g, err)
	}
	// The box's generation now: every app's Caddy step (shop's too).
	r.applied(r.box, r.gen(r.box), nil)
}

// The rename waits for the upgrade's completion record, of this version,
// in the default organisation's log.
func TestRenameWaitsForCompletionRecord(t *testing.T) {
	r := newRenameRig(t)
	r.renamesOn(r.box, r.far)
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Fatalf("next names %v with no completion record", n)
	}
	r.complete("v0.15.9")
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Fatalf("next names %v after a completion to another version", n)
	}
	// A completion of this version that a later run recorded late is an
	// earlier run's, rolled back since perhaps: it opens nothing.
	if err := r.svc.RecordUpgrade(r.ctx, OwnerActor(org, SourceCLI), UpgradeRecord{Event: "completed", From: "v0.15.3", To: renameVersion,
		Server: "upgraded", Agent: "upgraded", RecordedLate: true, HappenedAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RecordUpgrade(r.ctx, OwnerActor(org, SourceCLI), UpgradeRecord{Event: "completed", From: "v0.15.3", To: renameVersion,
		Server: "upgraded", Agent: "upgraded", Error: audit.UpgradeLateNote + "; it happened at 2026-12-19T14:30:00Z"}); err != nil {
		t.Fatal(err)
	}
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Fatalf("next names %v after a completion recorded late", n)
	}
	r.woken() // the record wakes the pass, whatever its version
	r.complete(renameVersion)
	if !r.woken() {
		t.Error("the completion record did not wake the rename pass")
	}
	r.pass(time.Now())
	want := map[string]string{"caddy": r.newName("galerie", "caddy"), "web": r.newName("galerie", "web")}
	if got := r.nextNames("galerie"); !maps.Equal(got, want) {
		t.Errorf("galerie's next names %v, want %v", got, want)
	}
	for _, app := range []string{"shop", "blog"} {
		if got := r.nextNames(app); len(got) == 0 {
			t.Errorf("%s has no next names", app)
		}
	}
}

// A completion recorded late (no server took it when it happened, and a
// later upgrade or rollback sent it) opens nothing: after a rollback it
// would stand for an upgrade the box no longer runs, and open the rename
// before the next upgrade to that version completes.
func TestRenameIgnoresALateCompletion(t *testing.T) {
	r := newRenameRig(t)
	r.renamesOn(r.box, r.far)
	if err := r.svc.RecordUpgrade(r.ctx, OwnerActor(org, SourceCLI), UpgradeRecord{Event: "completed", From: "v0.15.3", To: renameVersion,
		Server: "upgraded", Agent: "upgraded", RecordedLate: true, HappenedAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Fatalf("next names %v after a late completion record only", n)
	}
	r.complete(renameVersion)
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) == 0 {
		t.Error("no next names after the completion itself")
	}
}

// The rename waits for every node holding the app to rename: a node that
// has not said rename=1 keeps its apps' names; once it polls so, the pass
// is woken and goes on.
func TestRenameWaitsForAgentCapability(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.pass(time.Now())
	for _, app := range []string{"galerie", "shop", "blog"} {
		if n := r.nextNames(app); len(n) != 0 {
			t.Fatalf("%s next names %v on nodes that do not rename", app, n)
		}
	}
	r.woken()
	if err := r.srv.noteRenames(r.ctx, r.box, "node:box", true); err != nil {
		t.Fatal(err)
	}
	if !r.woken() {
		t.Error("a node saying rename=1 did not wake the rename pass")
	}
	r.pass(time.Now())
	if n := r.nextNames("galerie"); len(n) == 0 {
		t.Error("galerie, on box, has no next names after box said rename=1")
	}
	if n := r.nextNames("blog"); len(n) != 0 {
		t.Errorf("blog, on far (no rename=1), has next names %v", n)
	}
}

// A legacy app with no records (its names lost a clash at migration 0021)
// keeps its legacy names: never renamed.
func TestRenameSkipsAppWithoutRecords(t *testing.T) {
	r := newRenameRig(t)
	if _, err := store.Unscoped(r.st, "test: blog lost every name to a clash").ExecContext(r.ctx,
		`DELETE FROM objects WHERE org_id=? AND app_id=(SELECT id FROM apps WHERE org_id=? AND name='blog')`, org, org); err != nil {
		t.Fatal(err)
	}
	before, g := r.stored(r.far)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.pass(later(0))
	r.pass(later(renameRetry))
	if objs := r.objects("blog"); len(objs) != 0 {
		t.Fatalf("blog's records %v", objs)
	}
	after, g2 := r.stored(r.far)
	if g2 != g || !slices.Equal(containerNames(after), containerNames(before)) {
		t.Errorf("far's assignment moved: %v (gen %d) -> %v (gen %d)", containerNames(before), g, containerNames(after), g2)
	}
}

// A container whose name an Env value of its app names (api's PEER names
// sg-galerie-web) waits; the others are renamed, but for those that mount
// a volume (api, db), which are kept for good whatever names them. Once
// the value is gone and the app deployed again, the next pass renames the
// one that waited. The wait is audited by container name: no env key or
// value reaches an audit entry or a log line.
func TestRenameWaitsForEnvWithoutOldName(t *testing.T) {
	r := newRenameRig(t)
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	owner := OwnerActor(org, SourceCLI)
	api := fragmentContainer(t, r.st, "galerie", r.box, "sg-galerie-api")
	dbURL := api.Env["DATABASE_URL"]
	if !strings.Contains(dbURL, "sg-galerie-db") {
		t.Fatal("fixture: galerie's api does not name sg-galerie-db")
	}
	const peer = "http://sg-galerie-web:8080/peer-v4lue"
	if err := r.svc.SetEnv(r.ctx, owner, "galerie", "api.PEER", peer); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	for _, ref := range []string{"web", "api", "db"} {
		if _, ok := r.nextNames("galerie")[ref]; ok {
			t.Fatalf("%s has a next name: %v", ref, r.nextNames("galerie"))
		}
	}
	got := map[string][]string{}
	for _, e := range r.entries("app.names") {
		for _, k := range []string{"waiting", "kept"} {
			if v, ok := e.Data[k]; ok && e.Target == "galerie" {
				got[k] = anyStrings(v)
			}
		}
	}
	if !slices.Equal(got["waiting"], []string{"sg-galerie-web"}) || !slices.Equal(got["kept"], []string{"sg-galerie-api", "sg-galerie-db"}) {
		t.Fatalf("app.names entries %v, want web waiting, api and db kept", got)
	}
	// The batch goes through without web.
	r.pass(later(0))
	r.applied(r.box, r.gen(r.box), []string{r.newName("galerie", "caddy")})
	if got := r.nextNames("galerie"); len(got) != 0 {
		t.Fatalf("pending after the report %v", got)
	}
	if o := r.objects("galerie")["web"]; o.Name != "sg-galerie-web" || o.NextName != "" {
		t.Fatalf("web %+v", o)
	}
	if mode, _ := allApps(r.st, org).AppNames(r.ctx, "galerie"); mode != store.NamesLegacy {
		t.Errorf("galerie's names %q while web keeps its legacy name", mode)
	}

	// The value gone and the app deployed again: web goes, api and db stay.
	if err := r.svc.ResetEnv(r.ctx, owner, "galerie", "api.PEER"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.pass(later(time.Minute))
	if got := r.nextNames("galerie"); got["web"] != r.newName("galerie", "web") || got["api"] != "" || got["db"] != "" {
		t.Fatalf("next names after the deploy: %v", got)
	}

	secret := api.Env["POSTGRES_PASSWORD"]
	es, err := r.svc.log.List(r.ctx, allApps(r.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(es)
	for _, s := range []string{dbURL, "DATABASE_URL", "db-p4ssw0rd-value", secret, peer} {
		if s == "" {
			continue
		}
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("an audit entry carries an env key or value (%d bytes)", len(s))
		}
		if strings.Contains(logs.String(), s) {
			t.Errorf("a log line carries an env key or value (%d bytes)", len(s))
		}
	}
}

// A value of another app naming a container keeps it waiting too; the
// app's own value names none of its containers but db.
func TestRenameCandidatesReadOtherApps(t *testing.T) {
	c := func(app, name string, env map[string]string) model.Container {
		return model.Container{Name: name, Labels: map[string]string{"sheerglass.app": app}, Env: env}
	}
	frags := []*model.Assignment{{Containers: []model.Container{
		c("a", "sg-a-web", map[string]string{"X": "postgres://u:p@sg-a-db/a"}),
		c("a", "sg-a-db", nil), c("a", "sg-a-api", nil), c("a", "sg-a-cache", nil),
	}}}
	objs := []store.Object{
		{Kind: "container", Ref: "web", Name: "sg-a-web"}, {Kind: "container", Ref: "db", Name: "sg-a-db"},
		{Kind: "container", Ref: "api", Name: "sg-a-api"}, {Kind: "container", Ref: "cache", Name: "sg-a-cache", NextName: "sg-p-a-cache"},
	}
	other := &model.Assignment{Containers: []model.Container{c("b", "sg-b-web", nil)}}
	other.Containers[0].Cmd = []string{"--upstream", "http://sg-a-api:8080"}
	ok, waiting, files := renameCandidates(frags, "a", objs, other)
	if !slices.Equal(ok, []string{"web"}) || !slices.Equal(waiting, []string{"sg-a-api", "sg-a-db"}) || len(files) != 0 {
		t.Errorf("ok %v waiting %v files %v; want [web], [sg-a-api sg-a-db], []", ok, waiting, files)
	}
	if got := renamable(frags, "a", objs); !slices.Equal(got, []string{"api", "web"}) {
		t.Errorf("renamable %v without the other app", got)
	}
	// A health check command or a file's content naming one counts too; a
	// container with files is kept, by name.
	frags[0].Containers[1].Health = &model.Health{Cmd: []string{"curl", "http://sg-a-web/"}}
	frags[0].Containers[3].Files = []model.File{{Path: "/etc/x.conf", Content: []byte("upstream sg-a-cachex;")}}
	objs[3].NextName = ""
	ok, waiting, files = renameCandidates(frags, "a", objs, other)
	if len(ok) != 0 || !slices.Equal(waiting, []string{"sg-a-api", "sg-a-db", "sg-a-web"}) || !slices.Equal(files, []string{"sg-a-cache"}) {
		t.Errorf("ok %v waiting %v files %v", ok, waiting, files)
	}
}

// The waiting and kept audits are written when their set changes, not at
// every pass: several passes with web waiting (api's PEER names it) and
// api and db kept write one entry each; once web no longer waits, one
// entry with an empty set.
func TestRenameWaitingAuditedOnChange(t *testing.T) {
	r := newRenameRig(t)
	owner := OwnerActor(org, SourceCLI)
	if err := r.svc.SetEnv(r.ctx, owner, "galerie", "api.PEER", "sg-galerie-web:8080"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	for i := range 4 {
		r.pass(later(time.Duration(i) * time.Minute))
	}
	entries := func(state string) [][]string {
		var out [][]string
		for _, e := range r.entries("app.names") {
			if v, ok := e.Data[state]; ok && e.Target == "galerie" {
				out = append(out, anyStrings(v))
			}
		}
		return out
	}
	if got := entries("waiting"); len(got) != 1 || !slices.Equal(got[0], []string{"sg-galerie-web"}) {
		t.Fatalf("waiting entries after four passes: %v, want one naming sg-galerie-web", got)
	}
	if got := entries("kept"); len(got) != 1 || !slices.Equal(got[0], []string{"sg-galerie-api", "sg-galerie-db"}) {
		t.Fatalf("kept entries after four passes: %v, want one naming api and db", got)
	}
	if err := r.svc.ResetEnv(r.ctx, owner, "galerie", "api.PEER"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.pass(later(10 * time.Minute))
	r.pass(later(11 * time.Minute))
	if got := entries("waiting"); len(got) != 2 || len(got[1]) != 0 {
		t.Fatalf("waiting entries after the deploy: %v, want a second, empty one", got)
	}
	if got := entries("kept"); len(got) != 1 {
		t.Fatalf("kept entries after the deploy: %v, want still the one", got)
	}
}

// A value naming a container, set between its target being chosen and its
// rename being sent (an env set and a deploy in the Caddy step), keeps it
// from being renamed: its target is cleared, it waits (audited), its route
// loses its fallback; the others of the batch are renamed.
func TestRenameRecheckedWhenSent(t *testing.T) {
	r := newRenameRig(t)
	owner := OwnerActor(org, SourceCLI)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	nCaddy, nWeb := r.newName("galerie", "caddy"), r.newName("galerie", "web")
	r.throughCaddy()
	if got := r.nextNames("galerie"); got["caddy"] != nCaddy {
		t.Fatalf("caddy's target not chosen: %v", got)
	}
	// caddy (the exposed one) is named by api now.
	if err := r.svc.SetEnv(r.ctx, owner, "galerie", "api.UPSTREAM", "http://sg-galerie-caddy:80"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.pass(later(0))
	p := r.priorNames(r.box)
	if _, ok := p[nCaddy]; ok {
		t.Errorf("caddy was renamed though api names it: %v", p)
	}
	if p[nWeb] != "sg-galerie-web" {
		t.Errorf("the batch's other was not sent: %v", p)
	}
	if got := r.nextNames("galerie"); got["caddy"] != "" {
		t.Errorf("caddy keeps its target %q", got["caddy"])
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{"sg-galerie-caddy:80"}) {
		t.Errorf("caddy's route %v, want its old name alone", got)
	}
	r.pass(later(time.Minute))
	var waiting []string
	for _, e := range r.entries("app.names") {
		if v, ok := e.Data["waiting"]; ok && e.Target == "galerie" {
			waiting = anyStrings(v)
		}
	}
	if !slices.Contains(waiting, "sg-galerie-caddy") {
		t.Errorf("caddy is not audited as waiting: %v", waiting)
	}
}

// The check runs again inside the send's transaction: a value naming a
// container that reaches the fragments after the pass read them keeps it
// from being sent.
func TestSendRenamesRechecksInItsTransaction(t *testing.T) {
	r := newRenameRig(t)
	owner := OwnerActor(org, SourceCLI)
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	if err := r.svc.SetEnv(r.ctx, owner, "galerie", "api.PEER", "sg-galerie-web:8080"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	all := allApps(r.st, org)
	refs := slices.Sorted(maps.Keys(r.nextNames("galerie")))
	r.svc.renames.mu.Lock()
	err := r.svc.sendRenames(r.ctx, all, "galerie", r.box, []string{r.box}, refs)
	r.svc.renames.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	p := r.priorNames(r.box)
	if _, ok := p[r.newName("galerie", "web")]; ok {
		t.Errorf("web was sent though api names it: %v", p)
	}
	if p[r.newName("galerie", "caddy")] != "sg-galerie-caddy" {
		t.Errorf("caddy was not sent: %v", p)
	}
	if got := r.nextNames("galerie"); got["web"] != "" {
		t.Errorf("web keeps its target %q", got["web"])
	}
}

// Ruling F-1: v0.16.0 never renames a container that mounts a volume. On
// the v0.15.3 fixture, after upgrade.completed and a galerie deploy (which
// frees db's name from api's env), every pass, report and retry leaves
// galerie's db (postgres, its data) and api (media) under their legacy
// names: never a target, never a PriorName, never another name in the
// box's assignment. Its caddy and web, which mount nothing, are renamed.
func TestRenameNeverSendsAContainerWithVolumes(t *testing.T) {
	r := newRenameRig(t)
	if _, err := r.svc.Redeploy(r.ctx, OwnerActor(org, SourceCLI), "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	if db := fragmentContainer(t, r.st, "galerie", r.box, "sg-galerie-db"); len(db.Mounts) == 0 {
		t.Fatal("fixture: galerie's db mounts nothing")
	}
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	check := func(when string) {
		t.Helper()
		for _, ref := range []string{"db", "api"} {
			if o := r.objects("galerie")[ref]; o.Name != "sg-galerie-"+ref || o.NextName != "" {
				t.Errorf("%s: %s recorded %q next %q", when, ref, o.Name, o.NextName)
			}
		}
		a, _ := r.stored(r.box)
		for _, c := range a.Containers {
			if c.PriorName == "sg-galerie-db" || c.PriorName == "sg-galerie-api" {
				t.Errorf("%s: the box is sent %s as %s's rename", when, c.Name, c.PriorName)
			}
		}
		for _, n := range []string{"sg-galerie-db", "sg-galerie-api"} {
			if _, ok := container(a, n); !ok {
				t.Errorf("%s: the box's assignment lacks %s", when, n)
			}
		}
	}
	r.throughCaddy()
	check("the Caddy step")
	start := later(0)
	r.pass(start)
	check("the send")
	nCaddy, nWeb := r.newName("galerie", "caddy"), r.newName("galerie", "web")
	if p := r.priorNames(r.box); p[nCaddy] != "sg-galerie-caddy" || p[nWeb] != "sg-galerie-web" {
		t.Fatalf("caddy and web not sent: %v", p)
	}
	r.pass(start.Add(renameRetry + time.Minute))
	check("the retry")
	r.applied(r.box, r.gen(r.box), []string{nCaddy, nWeb, r.newName("shop", "web")})
	check("the confirmation")
	for i := range 3 {
		r.pass(start.Add(time.Duration(i+2) * renameRetry))
		check("a later pass")
	}
	if o := r.objects("galerie"); o["caddy"].Name != nCaddy || o["web"].Name != nWeb {
		t.Errorf("caddy and web not renamed: %+v", o)
	}
	var kept []string
	for _, e := range r.entries("app.names") {
		if v, ok := e.Data["kept"]; ok && e.Target == "galerie" {
			kept = anyStrings(v)
		}
	}
	if !slices.Equal(kept, []string{"sg-galerie-api", "sg-galerie-db"}) {
		t.Errorf("kept %v, want api and db", kept)
	}
}

// The send checks again, in its transaction, what the pass checked: a
// container that mounts something since its target was chosen is not
// sent (its target cleared), and nothing is sent while a node holding the
// app has no agent that renames (its targets kept).
func TestSendRenamesRechecksMountsAndNodes(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	all := allApps(r.st, org)
	send := func() {
		t.Helper()
		refs := slices.Sorted(maps.Keys(r.nextNames("galerie")))
		r.svc.renames.mu.Lock()
		err := r.svc.sendRenames(r.ctx, all, "galerie", r.box, []string{r.box}, refs)
		r.svc.renames.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := r.nextNames("galerie"); got["web"] == "" || got["caddy"] == "" {
		t.Fatalf("targets %v", got)
	}

	// The box's agent no longer says rename=1: nothing sent, targets kept.
	if _, err := r.st.SetNodeRenames(r.ctx, r.box, false); err != nil {
		t.Fatal(err)
	}
	_, g := r.stored(r.box)
	send()
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Errorf("sent to a node that does not rename: %v", p)
	}
	if _, g2 := r.stored(r.box); g2 != g {
		t.Errorf("the box's generation moved %d -> %d", g, g2)
	}
	if got := r.nextNames("galerie"); got["web"] == "" || got["caddy"] == "" {
		t.Errorf("targets dropped %v", got)
	}

	// web mounts a volume now (as a deploy since would store it).
	if _, err := r.st.SetNodeRenames(r.ctx, r.box, true); err != nil {
		t.Fatal(err)
	}
	if err := rewriteInTx(r.ctx, all, "galerie", func(f *model.Assignment) (bool, error) {
		for i := range f.Containers {
			if f.Containers[i].Name == "sg-galerie-web" {
				f.Containers[i].Mounts = []model.Mount{{Volume: "sg-galerie-media", ContainerPath: "/media"}}
				return true, nil
			}
		}
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	send()
	p := r.priorNames(r.box)
	if _, ok := p[r.newName("galerie", "web")]; ok {
		t.Errorf("web was sent though it mounts a volume: %v", p)
	}
	if p[r.newName("galerie", "caddy")] != "sg-galerie-caddy" {
		t.Errorf("caddy was not sent: %v", p)
	}
	if got := r.nextNames("galerie"); got["web"] != "" {
		t.Errorf("web keeps its target %q", got["web"])
	}
}

// A rename never confirmed is audited as stuck once, past renameStuck; its
// retries go on; the note is closed once it is confirmed.
func TestRenameStuckAuditedOnce(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	start := time.Now()
	r.pass(start) // blog on far: nothing exposed, sent at once
	site := r.newName("blog", "site")
	if p := r.priorNames(r.far); p[site] == "" {
		t.Fatalf("blog not sent: %v", p)
	}
	for i := range 4 {
		r.pass(start.Add(renameStuck + time.Duration(i)*renameRetry))
	}
	stuck := func() [][]string {
		var out [][]string
		es, err := r.svc.log.List(r.ctx, allApps(r.st, org), audit.Filter{Action: "app.names", Target: "blog"})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if v, ok := e.Data["stuck"]; ok {
				out = append(out, anyStrings(v))
			}
		}
		return out
	}
	if got := stuck(); len(got) != 1 || !slices.Equal(got[0], []string{"sg-blog-site"}) {
		t.Fatalf("stuck entries %v, want one naming sg-blog-site", got)
	}
	r.applied(r.far, r.gen(r.far), []string{site})
	if got := stuck(); len(got) != 2 || len(got[1]) != 0 {
		t.Fatalf("stuck entries after the confirmation %v, want a closing empty one", got)
	}
}

// The stuck note survives a restart (the send time is lost with the
// process: step 3 counts from the first pass that finds the rename
// pending), and is closed when the pending rename goes without a
// confirmation (its container no longer in any fragment), through
// finishRenames' early return.
func TestRenameStuckAfterRestartAndClosedWhenDropped(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	start := time.Now()
	r.pass(start)
	site := r.newName("blog", "site")
	if p := r.priorNames(r.far); p[site] == "" {
		t.Fatalf("blog not sent: %v", p)
	}
	// A restart: what the server remembered of its sends is gone.
	r.svc.renames.mu.Lock()
	r.svc.renames.sent, r.svc.renames.since = nil, nil
	r.svc.renames.mu.Unlock()
	after := start.Add(time.Hour)
	r.pass(after)
	if got := r.stuckEntries("blog"); len(got) != 0 {
		t.Fatalf("stuck entries at the first pass after a restart %v, want none yet", got)
	}
	for i := range 3 {
		r.pass(after.Add(renameStuck + time.Duration(i)*renameRetry))
	}
	stuck := func() [][]string { return r.stuckEntries("blog") }
	if got := stuck(); len(got) != 1 || !slices.Equal(got[0], []string{"sg-blog-site"}) {
		t.Fatalf("stuck entries after a restart %v, want one naming sg-blog-site", got)
	}
	// The container leaves blog's fragment unconfirmed (another, under a
	// legacy name, in its place: nothing to finish): the pending rename is
	// dropped, and the note closed.
	if err := rewriteInTx(r.ctx, allApps(r.st, org), "blog", func(f *model.Assignment) (bool, error) {
		for i := range f.Containers {
			if f.Containers[i].Name == site {
				f.Containers[i].Name, f.Containers[i].PriorName = "sg-blog-other", ""
			}
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	r.pass(after.Add(renameStuck + 4*renameRetry))
	if got := r.nextNames("blog"); len(got) != 0 {
		t.Fatalf("blog's pending renames %v", got)
	}
	if got := stuck(); len(got) != 2 || len(got[1]) != 0 {
		t.Fatalf("stuck entries once the rename is dropped %v, want a closing empty one", got)
	}
}

// stuckEntries is the sets app's app.names stuck entries named, oldest
// first.
func (r *renameRig) stuckEntries(app string) [][]string {
	r.t.Helper()
	var out [][]string
	es, err := r.svc.log.List(r.ctx, allApps(r.st, org), audit.Filter{Action: "app.names", Target: app})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, e := range es {
		if v, ok := e.Data["stuck"]; ok {
			out = append(out, anyStrings(v))
		}
	}
	return out
}

func anyStrings(v any) []string {
	xs, _ := v.([]any)
	var out []string
	for _, x := range xs {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// gen is node's stored generation.
func (r *renameRig) gen(node string) int64 {
	_, g := r.stored(node)
	return g
}

// Caddy dials both names before any rename is sent: the first pass gives
// the route the new name and the old one as its fallback, and sends no
// rename; a report below that generation (or one that is not clean)
// sends none either; once the box reports it applied, the renames go out;
// once they are confirmed, the fallback and the PriorNames go.
func TestRenameWaitsForCaddyBothNames(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	oldCaddy, newCaddy := "sg-galerie-caddy", r.newName("galerie", "caddy")
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{oldCaddy + ":80"}) {
		t.Fatalf("before: upstreams %v", got)
	}
	r.pass(time.Now())
	g, _ := allApps(r.st, org).RenameGen(r.ctx, "galerie")
	if g <= 0 || g > r.gen(r.box) {
		t.Fatalf("rename_gen %d, box's generation %d", g, r.gen(r.box))
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{newCaddy + ":80", oldCaddy + ":80"}) {
		t.Fatalf("pass 1: upstreams %v, want the new name then the old", got)
	}
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("pass 1 sent renames: %v", p)
	}

	// Below the generation: nothing sent.
	r.applied(r.box, g-1, nil)
	r.pass(later(0))
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("a report below rename_gen let renames out: %v", p)
	}
	// At it, but the apply failed: nothing sent.
	r.applied(r.box, g, nil, Event{Kind: "apply.failed", Message: "generation failed"})
	r.pass(later(0))
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("a failed apply let renames out: %v", p)
	}
	if got, _ := allApps(r.st, org).RenameGen(r.ctx, "galerie"); got != g {
		t.Fatalf("rename_gen %d after a failed apply, want %d", got, g)
	}
	// At it, clean: the pass is woken; it waits renameSettle, then sends.
	r.woken()
	r.applied(r.box, g, nil)
	if !r.woken() {
		t.Error("the box's report of rename_gen did not wake the rename pass")
	}
	r.pass(time.Now())
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("renames sent before renameSettle: %v", p)
	}
	r.pass(later(0))
	want := map[string]string{newCaddy: oldCaddy, r.newName("galerie", "web"): "sg-galerie-web"}
	if p := r.priorNames(r.box); !maps.Equal(p, want) {
		t.Fatalf("renames sent %v, want %v", p, want)
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{newCaddy + ":80", oldCaddy + ":80"}) {
		t.Fatalf("with the renames sent: upstreams %v", got)
	}

	// Confirmed: one upstream, no PriorName.
	r.applied(r.box, r.gen(r.box), slices.Collect(maps.Keys(want)))
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("PriorNames after the confirmation: %v", p)
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{newCaddy + ":80"}) {
		t.Fatalf("after the confirmation: upstreams %v", got)
	}
	if got, _ := allApps(r.st, org).RenameGen(r.ctx, "galerie"); got != 0 {
		t.Errorf("rename_gen %d after the confirmation", got)
	}
	var renamed []audit.Entry
	for _, e := range r.entries("app.names") {
		if e.Data["renamed"] != nil {
			renamed = append(renamed, e)
		}
	}
	if len(renamed) != 1 || renamed[0].Target != "galerie" {
		t.Fatalf("app.names renamed entries %+v", renamed)
	}
	if got := len(renamed[0].Data["renamed"].([]any)); got != 2 {
		t.Errorf("the entry names %d renames, want 2", got)
	}
}

// keptRenamed reports whether the agent keeps the running container old
// describes, renamed, when it is sent c: c is named next, with old's name
// as its PriorName, and its config hash, or for a container stored before
// U1's stamping its prior hash, is the one old runs with.
func keptRenamed(old, c model.Container, next string) bool {
	if c.Name != next || c.PriorName != old.Name {
		return false
	}
	run := runningHash(old)
	if c.BuildVersion > max(old.BuildVersion, 1) {
		return false
	}
	return c.ConfigHash == run || c.PriorHash == run
}

// The renames change only names: composed before and after they are sent,
// each node has the same containers (renamed ones under their new name,
// with their old one as PriorName), each kept as it runs (its hash, or the
// legacy hash it was built with, carried), and the same volumes and
// networks. far's blog was stored before U1's stamping (BuildVersion 0):
// it is renamed, not recreated (pre-flight P3).
func TestRenameChangesOnlyNames(t *testing.T) {
	r := newRenameRig(t)
	before := map[string]*model.Assignment{}
	before[r.box], _ = r.stored(r.box)
	before[r.far], _ = r.stored(r.far)
	site, ok := container(before[r.far], "sg-blog-site")
	if !ok || site.BuildVersion != 0 {
		t.Fatalf("fixture: far's blog %+v, want BuildVersion 0", site)
	}
	// galerie redeployed first, so db's name is free of api's env too.
	if _, err := r.svc.Redeploy(r.ctx, OwnerActor(org, SourceCLI), "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	before[r.box], _ = r.stored(r.box)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	r.pass(later(0))

	for _, node := range []string{r.box, r.far} {
		after, _ := r.stored(node)
		b, a := plainView(before[node]), plainView(after)
		if len(a.Containers) != len(b.Containers) {
			t.Errorf("%s: %d containers, were %d", node, len(a.Containers), len(b.Containers))
		}
		renamed := 0
		for _, old := range b.Containers {
			app := old.Labels["sheerglass.app"]
			ref, legacy := names.LegacyRef(app, old.Name)
			// A container that mounts anything keeps its name (F-1).
			if app == "" || strings.HasPrefix(app, "_") || !legacy || len(old.Mounts) > 0 {
				c, ok := container(&a, old.Name)
				if !ok || !kept(old, c) {
					t.Errorf("%s: %s would be recreated: %+v", node, old.Name, c)
				}
				continue
			}
			next := r.newName(app, ref)
			c, ok := container(&a, next)
			if !ok || !keptRenamed(old, c, next) {
				t.Errorf("%s: %s is not renamed to %s and kept: name %q prior %q hash %q prior hash %q build %d, was hash %q prior %q build %d",
					node, old.Name, next, c.Name, c.PriorName, c.ConfigHash, c.PriorHash, c.BuildVersion, old.ConfigHash, old.PriorHash, old.BuildVersion)
			}
			renamed++
		}
		if renamed == 0 {
			t.Errorf("%s: nothing renamed", node)
		}
		for _, p := range []struct {
			part     string
			old, new any
		}{{"networks", b.Networks, a.Networks}, {"volumes", b.Volumes, a.Volumes}} {
			if same, err := sameJSON(p.old, p.new); err != nil || !same {
				t.Errorf("%s: %s differ: %v", node, p.part, err)
			}
		}
	}
	if c, ok := container(plainPtr(r.stored(r.far)), r.newName("blog", "site")); !ok || c.PriorHash != site.ConfigHash {
		t.Errorf("blog's site prior hash %q, want the legacy hash it runs with %q", c.PriorHash, site.ConfigHash)
	}
}

func plainPtr(a *model.Assignment, _ int64) *model.Assignment {
	p := plainView(a)
	return &p
}

// A rename that fails half-way (Review Focus 3): the box reports caddy
// and shop's web under their new names and galerie's web still under its
// old one. Only the two are recorded; web keeps its target and its
// PriorName, Caddy both upstreams, its log reads the name that runs; the
// next pass past renameRetry sends the box its assignment again
// (generation raised, body unchanged); once web is reported renamed, the
// PriorNames and the fallback go, and app.names is audited. galerie's api
// and db, which mount volumes, keep their names throughout (so do db's
// backup job and their log reads), and galerie's names stay legacy.
func TestRenamePartialRecordsOnlyConfirmed(t *testing.T) {
	r := newRenameRig(t)
	if _, err := r.svc.Redeploy(r.ctx, OwnerActor(org, SourceCLI), "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	sentAt := later(0)
	r.pass(sentAt)
	nCaddy, nWeb, nShop := r.newName("galerie", "caddy"), r.newName("galerie", "web"), r.newName("shop", "web")
	if p := r.priorNames(r.box); len(p) != 3 || p[nCaddy] == "" || p[nWeb] == "" || p[nShop] == "" {
		t.Fatalf("renames sent %v, want galerie's caddy and web and shop's web", p)
	}
	if got := r.logNames("galerie", "web"); !slices.Equal(got, []string{"sg-galerie-web"}) {
		t.Errorf("web's logs read %v before its rename is confirmed", got)
	}

	r.applied(r.box, r.gen(r.box), []string{nCaddy, nShop})
	objs := r.objects("galerie")
	for ref, want := range map[string]store.Object{
		"caddy": {Name: nCaddy}, "web": {Name: "sg-galerie-web", NextName: nWeb},
		"api": {Name: "sg-galerie-api"}, "db": {Name: "sg-galerie-db"},
	} {
		if o := objs[ref]; o.Name != want.Name || o.NextName != want.NextName {
			t.Errorf("%s recorded %q next %q, want %q next %q", ref, o.Name, o.NextName, want.Name, want.NextName)
		}
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{nCaddy + ":80", "sg-galerie-caddy:80"}) {
		t.Errorf("upstreams %v while web's rename is pending", got)
	}
	// The batch's PriorNames stay until none of it is pending (a confirmed
	// one is harmless: the agent finds the container under its name).
	if p := r.priorNames(r.box); p[nWeb] != "sg-galerie-web" || len(p) != 2 {
		t.Errorf("PriorNames %v with only web's rename pending, want galerie's two", p)
	}
	if c := r.backupContainer("galerie", "db"); c != "sg-galerie-db" {
		t.Errorf("db's backup job reaches %q", c)
	}
	if got := r.logNames("galerie", ""); !slices.Equal(got, []string{"sg-galerie-api", "sg-galerie-db", "sg-galerie-web", nCaddy}) {
		t.Errorf("galerie's logs read %v", got)
	}
	if es := r.entries("app.names"); slices.ContainsFunc(es, func(e audit.Entry) bool { return e.Target == "galerie" && e.Data["renamed"] != nil }) {
		t.Errorf("app.names audited with a rename pending: %+v", es)
	}

	// Not yet renameRetry: nothing.
	body, g := r.storedBody(r.box)
	r.pass(sentAt.Add(time.Minute))
	if _, g2 := r.storedBody(r.box); g2 != g {
		t.Fatalf("the box's generation moved %d -> %d before renameRetry", g, g2)
	}
	// Past it: sent again, generation raised, body unchanged.
	r.pass(sentAt.Add(renameRetry + time.Minute))
	body2, g2 := r.storedBody(r.box)
	if g2 != g+1 || !bytes.Equal(body2, body) {
		t.Fatalf("the retry: generation %d -> %d, body changed %v; want raised once, unchanged", g, g2, !bytes.Equal(body2, body))
	}

	r.applied(r.box, g2, []string{nCaddy, nWeb, nShop})
	if mode, _ := allApps(r.st, org).AppNames(r.ctx, "galerie"); mode != store.NamesLegacy {
		t.Errorf("galerie's names %q while api and db keep theirs", mode)
	}
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Errorf("PriorNames %v once every rename is confirmed", p)
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, []string{nCaddy + ":80"}) {
		t.Errorf("upstreams %v once every rename is confirmed", got)
	}
	var renamed []audit.Entry
	for _, e := range r.entries("app.names") {
		if e.Target == "galerie" && e.Data["renamed"] != nil {
			renamed = append(renamed, e)
		}
	}
	if len(renamed) != 1 || renamed[0].Data["names"] != nil || len(renamed[0].Data["renamed"].([]any)) != 2 {
		t.Errorf("app.names entries %+v, want one naming two renames and no prefixed names", renamed)
	}
	// Done: the next pass leaves it alone.
	_, g3 := r.storedBody(r.box)
	r.pass(sentAt.Add(3 * renameRetry))
	if _, g4 := r.storedBody(r.box); g4 != g3 {
		t.Errorf("a pass after the renames were done moved the box's generation %d -> %d", g3, g4)
	}
}

func (r *renameRig) storedBody(node string) ([]byte, int64) {
	r.t.Helper()
	b, g, err := r.st.Assignment(r.ctx, node)
	if err != nil {
		r.t.Fatal(err)
	}
	return b, g
}

// backupContainer is the container of app's backup job of resource in
// the box's stored assignment.
func (r *renameRig) backupContainer(app, resource string) string {
	r.t.Helper()
	a, _ := r.stored(r.box)
	for _, j := range a.Backups {
		if j.App == app && j.Resource == resource {
			return j.Container
		}
	}
	r.t.Fatalf("no backup job of %s/%s", app, resource)
	return ""
}

// logNames is the containers a read of app's logs (of service, "" for
// all) names on the box, sorted.
func (r *renameRig) logNames(app, service string) []string {
	r.t.Helper()
	cs, _, _, err := r.svc.logContainers(r.ctx, allApps(r.st, org), app, service)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, c := range cs[r.box] {
		out = append(out, c.Name)
	}
	slices.Sort(out)
	return out
}

// A deploy between the Caddy step and the confirmation keeps the rename
// where it is: before the renames are sent, the fragment keeps the old
// name (no PriorName) and Caddy its fallback; after, the fragment holds
// the new name with the old as PriorName, the same config hash the pass
// gave it, and Caddy still both upstreams.
func TestDeployDuringRenameKeepsPriorName(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	owner := OwnerActor(org, SourceCLI)
	nWeb, nCaddy := r.newName("galerie", "web"), r.newName("galerie", "caddy")
	both := []string{nCaddy + ":80", "sg-galerie-caddy:80"}

	r.pass(time.Now())
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	web := fragmentContainer(t, r.st, "galerie", r.box, "sg-galerie-web")
	if web.PriorName != "" {
		t.Errorf("a deploy before the renames are sent gave web a PriorName %q", web.PriorName)
	}
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Errorf("a deploy before the renames are sent sent them: %v", p)
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, both) {
		t.Errorf("after a deploy before the renames: upstreams %v", got)
	}

	g, _ := allApps(r.st, org).RenameGen(r.ctx, "galerie")
	r.applied(r.box, max(g, r.gen(r.box)), nil)
	r.pass(later(0))
	sent := fragmentContainer(t, r.st, "galerie", r.box, nWeb)
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	deployed := fragmentContainer(t, r.st, "galerie", r.box, nWeb)
	if deployed.PriorName != "sg-galerie-web" || deployed.ConfigHash != sent.ConfigHash {
		t.Errorf("web after a deploy: prior %q hash %q; the pass sent prior %q hash %q", deployed.PriorName, deployed.ConfigHash, sent.PriorName, sent.ConfigHash)
	}
	if got := r.upstreams(galerieHost); !slices.Equal(got, both) {
		t.Errorf("after a deploy with the renames sent: upstreams %v", got)
	}
	if p := r.priorNames(r.box); p[nWeb] != "sg-galerie-web" {
		t.Errorf("the deploy took web's rename back: %v", p)
	}
}

// Ruling F-2: a deploy reads the app's names before its transaction and
// again in it. A rename sent between the two (sendRenames commits while
// the deploy prepares) makes the deploy retry: it never stores fragments
// naming the renamed containers by their old names. Deployed again, it
// keeps the renames where they are.
func TestDeployRetriesWhenARenameIsSentMeanwhile(t *testing.T) {
	r := newRenameRig(t)
	owner := OwnerActor(org, SourceCLI)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	nWeb, nCaddy := r.newName("galerie", "web"), r.newName("galerie", "caddy")
	if got := r.nextNames("galerie"); got["web"] != nWeb || got["caddy"] != nCaddy {
		t.Fatalf("targets %v", got)
	}
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("sent before the deploy: %v", p)
	}
	all := allApps(r.st, org)
	hook := func() {
		r.svc.beforeDeployTx.Store(nil)
		refs := slices.Sorted(maps.Keys(r.nextNames("galerie")))
		r.svc.renames.mu.Lock()
		err := r.svc.sendRenames(r.ctx, all, "galerie", r.box, []string{r.box}, refs)
		r.svc.renames.mu.Unlock()
		if err != nil {
			t.Error(err)
		}
	}
	r.svc.beforeDeployTx.Store(&hook)
	_, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{})
	r.svc.beforeDeployTx.Store(nil)
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "deploy again") {
		t.Fatalf("deploy across a send: %v, want a retry", err)
	}
	for _, n := range []string{nWeb, nCaddy} {
		if c := fragmentContainer(t, r.st, "galerie", r.box, n); c.PriorName == "" {
			t.Errorf("%s lost its PriorName: the deploy wrote the old name back", n)
		}
	}
	if p := r.priorNames(r.box); p[nWeb] != "sg-galerie-web" || p[nCaddy] != "sg-galerie-caddy" {
		t.Errorf("the box's renames after the refused deploy: %v", p)
	}
	a, _ := r.stored(r.box)
	for _, old := range []string{"sg-galerie-web", "sg-galerie-caddy"} {
		if _, ok := container(a, old); ok {
			t.Errorf("the box is sent %s again beside its rename", old)
		}
	}

	// Deployed again: the renames stay sent.
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	if p := r.priorNames(r.box); p[nWeb] != "sg-galerie-web" || p[nCaddy] != "sg-galerie-caddy" {
		t.Errorf("the box's renames after the deploy: %v", p)
	}
}

// The report's path: a node's report through POST /v1/nodes/{id}/report
// confirms its renames.
func TestReportConfirmsRenames(t *testing.T) {
	r := newRenameRig(t)
	first, _ := r.stored(r.far)
	old, ok := container(first, "sg-blog-site")
	if !ok || old.BuildVersion != 0 {
		t.Fatalf("fixture: far's blog %+v, want BuildVersion 0", old)
	}
	legacy := runningHash(old)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.pass(time.Now())
	site := r.newName("blog", "site")
	if p := r.priorNames(r.far); p[site] != "sg-blog-site" {
		t.Fatalf("blog's rename not sent: %v", p)
	}
	const tok = "sgn_test-far-token"
	if err := r.st.PutNodeToken(r.ctx, r.far, hashToken(tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(r.srv.Handler())
	t.Cleanup(hs.Close)
	b, _ := json.Marshal(Report{Generation: r.gen(r.far), Containers: []ContainerState{{Name: site, State: StateRunning}}})
	req, err := http.NewRequest(http.MethodPost, hs.URL+"/v1/nodes/"+r.far+"/report", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report: %d", resp.StatusCode)
	}
	if o := r.objects("blog")["site"]; o.Name != site || o.NextName != "" {
		t.Errorf("blog's site recorded %+v after the report", o)
	}
	if p := r.priorNames(r.far); len(p) != 0 {
		t.Errorf("far keeps PriorNames %v", p)
	}
	if mode, _ := allApps(r.st, org).AppNames(r.ctx, "blog"); mode != store.NamesPrefixed {
		t.Errorf("blog's names %q", mode)
	}
	// Finished, the container built before U1 is still the one that runs:
	// its new name, no PriorName, the hash it runs with.
	final, _ := r.stored(r.far)
	if c, ok := container(final, site); !ok || c.PriorName != "" || (c.ConfigHash != legacy && c.PriorHash != legacy) {
		t.Errorf("blog's site after the finish: %+v, want kept (running hash %q)", c, legacy)
	}
}

// rewriteFragments' UPDATE reaches only the handle's organisation and
// apps: two organisations of two apps each on one node; rewriting the
// default organisation's shop (through an all-apps handle, then through a
// handle on shop alone) changes no row of the other organisation or of
// the other app.
func TestRewriteFragmentsStaysInItsScope(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	deployAs(t, f, acme.ID, "galerie", exposedSpec("galerie", "galerie.acme.test"), nil)
	rows := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		rs, err := storetest.Read(t, f.st).QueryContext(ctx, `SELECT org_id, app, node_id, fragment FROM app_fragments`)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		for rs.Next() {
			var o, a, n, fr string
			if err := rs.Scan(&o, &a, &n, &fr); err != nil {
				t.Fatal(err)
			}
			out[o+"/"+a+"/"+n] = fr
		}
		return out
	}
	before := rows()
	for _, k := range []string{org + "/galerie", org + "/shop", acme.ID + "/galerie", acme.ID + "/shop"} {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(before)), func(r string) bool { return strings.HasPrefix(r, k+"/") }) {
			t.Fatalf("fixture: no fragment of %s in %v", k, slices.Collect(maps.Keys(before)))
		}
	}
	mark := func(a *model.Assignment) (bool, error) {
		for i := range a.Containers {
			a.Containers[i].Labels = maps.Clone(a.Containers[i].Labels)
			a.Containers[i].Labels["test.marked"] = "1"
		}
		return true, nil
	}
	shopID, err := allApps(f.st, org).AppIDByName(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []*store.Scoped{
		allApps(f.st, org),
		f.st.For(store.NewScope(org, store.AppSet{IDs: []string{shopID}})),
	} {
		if err := rewriteInTx(ctx, h, "shop", mark); err != nil {
			t.Fatal(err)
		}
		after := rows()
		for k, v := range after {
			changed := v != before[k]
			if mine := strings.HasPrefix(k, org+"/shop/"); changed != mine {
				t.Errorf("row %s changed %v, want %v", k, changed, mine)
			}
		}
		if len(after) != len(before) {
			t.Errorf("%d rows, were %d", len(after), len(before))
		}
	}
	// A handle on galerie alone cannot rewrite shop.
	galID, err := allApps(f.st, org).AppIDByName(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	mid := rows()
	if err := rewriteInTx(ctx, f.st.For(store.NewScope(org, store.AppSet{IDs: []string{galID}})), "shop", mark); err != nil {
		t.Fatal(err)
	}
	if after := rows(); !maps.Equal(after, mid) {
		t.Error("a handle on galerie alone rewrote a fragment")
	}
}

// rewriteInTx is rewriteFragments in a transaction of its own.
func rewriteInTx(ctx context.Context, sc *store.Scoped, app string, change func(*model.Assignment) (bool, error)) error {
	return sc.Tx(ctx, func(tx *store.Scoped) error { return rewriteFragments(ctx, tx, app, change) })
}
