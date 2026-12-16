package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Task 11: an app's logs and metrics are selected by what belongs to its
// id (its recorded container names, its run ids), never by the
// sheerglass.org and sheerglass.app labels its running containers were
// created with, which a rename or a move leaves as they were.

// idStores is a VictoriaLogs and a VictoriaMetrics that hold log lines and
// samples and answer a query with those its selector keeps: they evaluate
// the LogsQL filters (`"k":="v"`, `"k":in(...)`, `(a or b)`, all of them
// ANDed) and the PromQL matchers (`k="v"`, `k=~"re"`) the queries use, so
// a selection by the name labels would answer the labels' lines.
type idStores struct {
	mu      sync.Mutex
	lines   []map[string]string // the fields of each line, _msg included
	samples []map[string]string // the labels of each sample
	queries []string
}

// newIDStores serves s as both stores and returns the telemetry settings
// that read them.
func newIDStores(t *testing.T) (*idStores, config.TelemetryConf) {
	t.Helper()
	s := &idStores{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		s.mu.Lock()
		defer s.mu.Unlock()
		s.queries = append(s.queries, q)
		switch r.URL.Path {
		case "/select/logsql/query":
			sel, _, ok := strings.Cut(q, " _time:[")
			if !ok {
				t.Errorf("logs query %q has no time window", q)
			}
			keep := parseLogsQL(t, sel)
			for i, l := range s.lines {
				if keep(l) {
					e := map[string]string{"_time": time.Date(2026, 12, 14, 0, 0, i, 0, time.UTC).Format(time.RFC3339Nano)}
					for k, v := range l {
						e[k] = v
					}
					b, _ := json.Marshal(e)
					w.Write(append(b, '\n'))
				}
			}
		case "/api/v1/query", "/api/v1/query_range":
			keep := parsePromSelector(t, q)
			sums := map[[2]string]float64{}
			for _, smp := range s.samples {
				if keep(smp) {
					sums[[2]string{smp["sheerglass_service"], smp["sheerglass_resource"]}]++
				}
			}
			var res []any
			start, _ := strconv.ParseInt(r.FormValue("start"), 10, 64)
			for k, v := range sums {
				m := map[string]string{"sheerglass_service": k[0], "sheerglass_resource": k[1]}
				if r.URL.Path == "/api/v1/query" {
					res = append(res, map[string]any{"metric": m, "value": []any{1, strconv.FormatFloat(v, 'g', -1, 64)}})
				} else {
					res = append(res, map[string]any{"metric": m, "values": []any{[]any{float64(start), strconv.FormatFloat(v, 'g', -1, 64)}}})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": res}})
		default:
			http.Error(w, "nope", http.StatusTeapot)
		}
	})
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	conf := telemetryConf
	conf.VMPort, conf.VLPort = vm.Listener.Addr().(*net.TCPAddr).Port, vl.Listener.Addr().(*net.TCPAddr).Port
	return s, conf
}

// add stores a log line and a sample of container name (labelled with
// orgID and app, as the container was created) whose message, and whose
// sample's service, is msg. A run's line carries its run id.
func (s *idStores) add(orgID, app, name, run, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := map[string]string{"_msg": msg, "container_name": "/" + name,
		resolve.LabelOrg: orgID, resolve.LabelApp: app, resolve.LabelService: msg}
	if run != "" {
		line[resolve.LabelRun] = run
	}
	s.lines = append(s.lines, line)
	if run == "" { // docker_stats names a container without the slash
		s.samples = append(s.samples, map[string]string{"container_name": name,
			"sheerglass_org": orgID, "sheerglass_app": app, "sheerglass_service": msg})
	}
}

// queriesSeen is every query asked so far.
func (s *idStores) queriesSeen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.queries)
}

// parseLogsQL parses the filters of a LogsQL query into a predicate.
func parseLogsQL(t *testing.T, q string) func(map[string]string) bool {
	t.Helper()
	p := &logsQLParser{t: t, s: q}
	f := p.and()
	if p.s = strings.TrimSpace(p.s); p.s != "" {
		t.Fatalf("logs query %q: left over %q", q, p.s)
	}
	return f
}

type logsQLParser struct {
	t *testing.T
	s string
}

func (p *logsQLParser) quoted() string {
	p.t.Helper()
	lit, err := strconv.QuotedPrefix(p.s)
	if err != nil {
		p.t.Fatalf("logs query: a quoted string at %q: %v", p.s, err)
	}
	p.s = p.s[len(lit):]
	v, _ := strconv.Unquote(lit)
	return v
}

func (p *logsQLParser) eat(tok string) bool {
	if strings.HasPrefix(p.s, tok) {
		p.s = p.s[len(tok):]
		return true
	}
	return false
}

// and is filters separated by spaces, up to ")", " or " or the end.
func (p *logsQLParser) and() func(map[string]string) bool {
	p.t.Helper()
	var fs []func(map[string]string) bool
	for {
		p.s = strings.TrimLeft(p.s, " ")
		if p.s == "" || strings.HasPrefix(p.s, ")") || strings.HasPrefix(p.s, "or ") {
			break
		}
		fs = append(fs, p.term())
	}
	return func(l map[string]string) bool {
		for _, f := range fs {
			if !f(l) {
				return false
			}
		}
		return true
	}
}

func (p *logsQLParser) term() func(map[string]string) bool {
	p.t.Helper()
	if p.eat("(") {
		alts := []func(map[string]string) bool{p.and()}
		for p.eat("or ") {
			alts = append(alts, p.and())
		}
		if !p.eat(")") {
			p.t.Fatalf("logs query: no ) at %q", p.s)
		}
		return func(l map[string]string) bool {
			return slices.ContainsFunc(alts, func(f func(map[string]string) bool) bool { return f(l) })
		}
	}
	key := p.quoted()
	switch {
	case p.eat(":="):
		v := p.quoted()
		return func(l map[string]string) bool { return l[key] == v }
	case p.eat(":in("):
		var vs []string
		for !p.eat(")") {
			vs = append(vs, p.quoted())
			p.eat(",")
		}
		return func(l map[string]string) bool { v, ok := l[key]; return ok && slices.Contains(vs, v) }
	}
	p.t.Fatalf("logs query: unknown filter at %q", p.s)
	return nil
}

// parsePromSelector parses the first {...} selector of a PromQL query
// into a predicate.
func parsePromSelector(t *testing.T, q string) func(map[string]string) bool {
	t.Helper()
	i := strings.Index(q, "{")
	if i < 0 {
		t.Fatalf("metrics query %q has no selector", q)
	}
	s := q[i+1:]
	var fs []func(map[string]string) bool
	for {
		j := strings.IndexAny(s, "=!")
		if j < 0 {
			t.Fatalf("metrics query %q: matcher at %q", q, s)
		}
		name := s[:j]
		s = s[j:]
		op := "="
		for _, o := range []string{"=~", "!=", "="} {
			if strings.HasPrefix(s, o) {
				op, s = o, s[len(o):]
				break
			}
		}
		lit, err := strconv.QuotedPrefix(s)
		if err != nil {
			t.Fatalf("metrics query %q: value at %q: %v", q, s, err)
		}
		s = s[len(lit):]
		v, _ := strconv.Unquote(lit)
		switch op {
		case "=":
			fs = append(fs, func(m map[string]string) bool { return m[name] == v })
		case "!=":
			fs = append(fs, func(m map[string]string) bool { return m[name] != v })
		case "=~":
			re := regexp.MustCompile("^(?:" + v + ")$")
			fs = append(fs, func(m map[string]string) bool { return re.MatchString(m[name]) })
		}
		if strings.HasPrefix(s, "}") {
			break
		}
		if !strings.HasPrefix(s, ",") {
			t.Fatalf("metrics query %q: after a matcher %q", q, s)
		}
		s = s[1:]
	}
	return func(m map[string]string) bool {
		for _, f := range fs {
			if !f(m) {
				return false
			}
		}
		return true
	}
}

// appContainers is the names of app's containers (runs left out) in the
// node's stored assignment, by the label they carry there.
func appContainers(t *testing.T, f *fixture, app string) []string {
	t.Helper()
	a, _ := storedAssignment(t, f)
	var out []string
	for _, c := range a.Containers {
		if c.Labels[resolve.LabelApp] == app && c.Labels[resolve.LabelRun] == "" {
			out = append(out, c.Name)
		}
	}
	slices.Sort(out)
	return out
}

// telemetryOf reads app's logs (an hour), metrics and series as a, and
// returns the messages and services each shows, sorted.
func telemetryOf(t *testing.T, svc *Service, a Actor, app string) (logs, metrics, series []string) {
	t.Helper()
	ctx := context.Background()
	rc, err := svc.Logs(ctx, a, app, "", time.Hour, false)
	if err != nil {
		t.Fatalf("logs of %s: %v", app, err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("logs of %s: %v", app, err)
	}
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, " ", 3)
		if len(f) != 3 {
			t.Fatalf("logs of %s: line %q", app, line)
		}
		logs = append(logs, f[2])
	}
	sum, err := svc.Metrics(ctx, a, app)
	if err != nil {
		t.Fatalf("metrics of %s: %v", app, err)
	}
	for _, m := range sum.Services {
		metrics = append(metrics, m.Service)
	}
	ser, err := svc.MetricsSeries(ctx, a, app, time.Hour)
	if err != nil {
		t.Fatalf("series of %s: %v", app, err)
	}
	for name := range ser.CPU {
		series = append(series, name)
	}
	slices.Sort(logs)
	slices.Sort(metrics)
	slices.Sort(series)
	return logs, metrics, series
}

// wantTelemetry checks that a reads exactly want's lines (and samples,
// which runs have none of) of app.
func wantTelemetry(t *testing.T, svc *Service, a Actor, app string, want, wantRuns []string) {
	t.Helper()
	logs, metrics, series := telemetryOf(t, svc, a, app)
	all := slices.Sorted(slices.Values(append(slices.Clone(want), wantRuns...)))
	if !slices.Equal(logs, all) {
		t.Errorf("%s's logs show %q, want %q", app, logs, all)
	}
	w := slices.Sorted(slices.Values(want))
	if !slices.Equal(metrics, w) {
		t.Errorf("%s's metrics show %q, want %q", app, metrics, w)
	}
	if !slices.Equal(series, w) {
		t.Errorf("%s's series show %q, want %q", app, series, w)
	}
}

// noNameLabels checks that no query selected by the org or app label.
func noNameLabels(t *testing.T, s *idStores) {
	t.Helper()
	for _, q := range s.queriesSeen() {
		for _, l := range []string{resolve.LabelOrg, resolve.LabelApp, promLabel(resolve.LabelOrg), promLabel(resolve.LabelApp)} {
			if strings.Contains(q, l) {
				t.Errorf("query %q selects by %s", q, l)
			}
		}
	}
}

// promLabel is the Prometheus label of a resource attribute.
func promLabel(attr string) string { return strings.ReplaceAll(attr, ".", "_") }

// TestMovedAppTelemetry: galerie's lines and samples, from before and
// after its move into acme as perline, all carry the labels (d, galerie)
// its containers were created with. acme's perline reads all of them; d's
// new galerie (other container names, the same labels) reads none, only
// its own.
func TestMovedAppTelemetry(t *testing.T) {
	stores, conf := newIDStores(t)
	r := newMoveRig(t, func(c *moveRigConf) { c.fixture = withTelemetry(conf) })
	ctx := context.Background()
	old := appContainers(t, r.fixture, "galerie")
	if len(old) == 0 {
		t.Fatal("galerie has no containers")
	}
	var perline []string
	for _, n := range old {
		stores.add(org, "galerie", n, "", "before:"+n)
		perline = append(perline, "before:"+n)
	}

	r.move(t, "perline")
	if got := appContainers(t, r.fixture, "perline"); !slices.Equal(got, old) {
		t.Fatalf("perline's containers %v, want galerie's %v", got, old)
	}
	for _, n := range old {
		stores.add(org, "galerie", n, "", "after:"+n) // its labels as created
		perline = append(perline, "after:"+n)
	}

	if _, err := r.owner.DeployNew(ctx, "galerie", freshGalerieSpec, nil, ""); err != nil {
		t.Fatalf("the new galerie's deploy: %v", err)
	}
	var fresh []string
	for _, n := range appContainers(t, r.fixture, "galerie") {
		if slices.Contains(old, n) {
			t.Fatalf("the new galerie runs perline's container %s", n)
		}
		stores.add(org, "galerie", n, "", "new:"+n)
		fresh = append(fresh, "new:"+n)
	}
	if len(fresh) == 0 {
		t.Fatal("the new galerie has no containers")
	}

	wantTelemetry(t, r.svc, OwnerActor(r.acme.ID, SourceCLI), "perline", perline, nil)
	wantTelemetry(t, r.svc, OwnerActor(org, SourceCLI), "galerie", fresh, nil)
	// acme has no galerie: it reads nothing, not d's.
	wantTelemetry(t, r.svc, OwnerActor(r.acme.ID, SourceCLI), "galerie", nil, nil)
	noNameLabels(t, stores)
}

// TestRenamedAppTelemetry: galerie, with a run, is renamed to perline in
// the same organisation; its containers keep the label galerie. perline
// reads every line and sample of its containers and its run, from before
// and after the rename; a new galerie reads only its own.
func TestRenamedAppTelemetry(t *testing.T) {
	stores, conf := newIDStores(t)
	f := galerieToRename(t, true, withTelemetry(conf))
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	run, err := svc.StartRun(ctx, owner, "galerie", RunRequest{Service: "api", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	old := appContainers(t, f, "galerie")
	var perline []string
	for _, n := range old {
		stores.add(org, "galerie", n, "", "before:"+n)
		perline = append(perline, "before:"+n)
	}
	stores.add(org, "galerie", "sg-run-of-galerie", run.ID, "run:"+run.ID)
	// The run ended (a rename waits for runs); its lines stay in the window.
	if _, err := store.Unscoped(f.st, "test: the run finished").ExecContext(ctx, `UPDATE runs SET state='done' WHERE id=?`, run.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	for _, n := range old {
		stores.add(org, "galerie", n, "", "after:"+n)
		perline = append(perline, "after:"+n)
	}
	if _, err := f.owner.DeployNew(ctx, "galerie", freshGalerieSpec, nil, ""); err != nil {
		t.Fatalf("the new galerie's deploy: %v", err)
	}
	var fresh []string
	for _, n := range appContainers(t, f, "galerie") {
		if slices.Contains(old, n) {
			t.Fatalf("the new galerie runs perline's container %s", n)
		}
		stores.add(org, "galerie", n, "", "new:"+n)
		fresh = append(fresh, "new:"+n)
	}
	if len(fresh) == 0 {
		t.Fatal("the new galerie has no containers")
	}

	wantTelemetry(t, svc, owner, "perline", perline, []string{"run:" + run.ID})
	wantTelemetry(t, svc, owner, "galerie", fresh, nil)
	noNameLabels(t, stores)
}

// TestRenamedAppNodeLogs: with telemetry off, a logs read asks the node
// for the containers of the app's id. After galerie is renamed to perline
// and a new galerie is deployed, perline's read names perline's (old)
// containers, and the new galerie's names its own, none of perline's.
func TestRenamedAppNodeLogs(t *testing.T) {
	f := galerieToRename(t, true, nil)
	ctx := context.Background()
	old := appContainers(t, f, "galerie")
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.DeployNew(ctx, "galerie", freshGalerieSpec, nil, ""); err != nil {
		t.Fatalf("the new galerie's deploy: %v", err)
	}
	markDone(t, f, "galerie")
	fresh := slices.DeleteFunc(appContainers(t, f, "galerie"), func(n string) bool { return slices.Contains(old, n) })
	for _, tc := range []struct {
		app  string
		want []string
	}{{"perline", old}, {"galerie", fresh}} {
		ch := make(chan logsResult, 1)
		go func() {
			rc, err := f.srv.Service().Logs(ctx, OwnerActor(org, SourceCLI), tc.app, "", time.Hour, false)
			if err != nil {
				ch <- logsResult{err: err}
				return
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			ch <- logsResult{out: string(b), err: err}
		}()
		read := nextLogs(t, f.node, f.nodeID)
		var got []string
		for _, c := range read.Containers {
			got = append(got, c.Name)
		}
		slices.Sort(got)
		if read.App != tc.app || read.Org != org || !slices.Equal(got, tc.want) {
			t.Errorf("%s's node read: app %s, org %s, containers %v; want %v", tc.app, read.App, read.Org, got, tc.want)
		}
		answerAsync(f.node, f.nodeID, read.ID, strings.NewReader(fmt.Sprintf("2026-12-14T00:00:00Z web %s\n", tc.app)))
		if r := logsDone(t, ch); r.err != nil || r.out != "2026-12-14T00:00:00Z web "+tc.app+"\n" {
			t.Errorf("%s's logs %q, %v", tc.app, r.out, r.err)
		}
	}
}

// TestUnrecordedNameSelectsNothing: two organisations each run an app
// galerie. The default organisation's recorded its container names; acme's
// galerie holds one of them in its fragment, never recorded for it (a
// legacy name the other app recorded first), and one name recorded for
// it. Each reads only its own lines and samples: acme's never the other's
// under the shared name.
func TestUnrecordedNameSelectsNothing(t *testing.T) {
	stores, conf := newIDStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	ctx := context.Background()
	deployGalerie(t, f)
	dNames := appContainers(t, f, "galerie")
	if len(dNames) == 0 {
		t.Fatal("galerie has no containers")
	}
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	clash, own := dNames[0], "sg-acme-legacy-site"
	db := store.Unscoped(f.st, "test: an app whose legacy name another app recorded first")
	for _, q := range []string{
		`INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES('id-acme-galerie', ?, 'galerie', 1, 'legacy', ?, 'galerie')`,
		`INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at) VALUES(?, 'id-acme-galerie', 'container', 'site', 'sg-acme-legacy-site', 'migration', 1)`,
	} {
		args := []any{acme.ID}
		if strings.Count(q, "?") == 2 {
			args = append(args, acme.ID)
		}
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	labels := func(service string) map[string]string {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "galerie", resolve.LabelService: service}
	}
	putFragment(t, f.st, acme.ID, "galerie", f.nodeID, model.Assignment{Containers: []model.Container{
		{Name: clash, Image: "nginx:1.27", Labels: labels("web")},
		{Name: own, Image: "nginx:1.27", Labels: labels("site")},
	}})

	var dWant []string
	for _, n := range dNames {
		stores.add(org, "galerie", n, "", "d:"+n)
		dWant = append(dWant, "d:"+n)
	}
	stores.add(acme.ID, "galerie", own, "", "acme:"+own)

	wantTelemetry(t, f.srv.Service(), OwnerActor(org, SourceCLI), "galerie", dWant, nil)
	wantTelemetry(t, f.srv.Service(), OwnerActor(acme.ID, SourceCLI), "galerie", []string{"acme:" + own}, nil)
	noNameLabels(t, stores)
}
