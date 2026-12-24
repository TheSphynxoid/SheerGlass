package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// svcFixture is a route fixture with galerie deployed on the box node of
// the default organisation, an owner and a deployer there, and the
// deployment done when settled is set.
type svcFixture struct {
	*routeFixture
	id, prefix string
	gen        int64
	owner      store.Account
	deployer   store.Account
}

func newSvcFixture(t *testing.T, settled bool) *svcFixture {
	t.Helper()
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	if _, err := r.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := r.node.Assignment(ctx, r.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := &svcFixture{routeFixture: r, id: appID(t, r.fixture, "galerie"), prefix: appPrefix(t, r.st, org, "galerie"),
		gen:      a.Generation,
		owner:    putMember(t, r.st, org, "box-owner", RoleOwner, false),
		deployer: putMember(t, r.st, org, "box-deployer", RoleDeployer, false)}
	if settled {
		if err := r.node.Report(ctx, r.nodeID, healthyGalerie(t, r.fixture, a.Generation)); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// healthy is galerie's four containers running and healthy.
func (f *svcFixture) healthy() Report {
	return Report{Generation: f.gen, Containers: []ContainerState{
		{Name: f.prefix + "api", State: "running", Health: "healthy"},
		{Name: f.prefix + "web", State: "running"},
		{Name: f.prefix + "caddy", State: "running"},
		{Name: f.prefix + "db", State: "running", Health: "healthy"},
	}}
}

// with is the healthy report with api's state changed by change.
func (f *svcFixture) with(change func(c *ContainerState)) Report {
	rep := f.healthy()
	change(&rep.Containers[0])
	return rep
}

// report posts rep through the node route and marks the node seen, and
// the report made, at now (the route stamps both on the real clock).
func (f *svcFixture) report(t *testing.T, rep Report, now time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	body, _, err := f.st.NodeReportOf(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutNodeReport(ctx, f.nodeID, body, now); err != nil {
		t.Fatal(err)
	}
	f.seen(t, now)
}

// fragment is galerie's stored fragment on the node, as stored.
func (f *svcFixture) fragment(t *testing.T) string {
	t.Helper()
	var raw string
	if err := storetest.Read(t, f.st).QueryRowContext(context.Background(),
		`SELECT fragment FROM app_fragments WHERE org_id=? AND app='galerie' AND node_id=?`, org, f.nodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

// setFragment stores raw as galerie's fragment on the node.
func (f *svcFixture) setFragment(t *testing.T, raw string) {
	t.Helper()
	if err := storetest.Exec(context.Background(), f.st,
		`UPDATE app_fragments SET fragment=? WHERE org_id=? AND app='galerie' AND node_id=?`, raw, org, f.nodeID); err != nil {
		t.Fatal(err)
	}
}

// editFragment changes galerie's stored fragment on the node.
func (f *svcFixture) editFragment(t *testing.T, change func(a *model.Assignment)) {
	t.Helper()
	var a model.Assignment
	if err := json.Unmarshal([]byte(f.fragment(t)), &a); err != nil {
		t.Fatal(err)
	}
	change(&a)
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	f.setFragment(t, string(b))
}

// state is the default organisation's state of key.
func (f *svcFixture) state(t *testing.T, key string) (store.NotifyState, bool) {
	t.Helper()
	st, found, err := allApps(f.st, org).NotifyStateOf(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return st, found
}

// seen marks the node seen (polled) at now.
func (f *svcFixture) seen(t *testing.T, now time.Time) {
	t.Helper()
	if err := f.st.TouchNode(context.Background(), f.nodeID, now); err != nil {
		t.Fatal(err)
	}
}

// tick marks the node seen at now, runs the watcher, and returns the
// default organisation's pending events of kind k, then routes them.
func (f *svcFixture) tick(t *testing.T, now time.Time, k notify.Kind) []store.NotifyEvent {
	t.Helper()
	f.seen(t, now)
	watchAt(t, f.svc, now)
	es := pendingOf(t, f.fixture, org, k.Scope() == notify.ScopeBox, k)
	routeAt(t, f.svc, now)
	return es
}

// An exited container raises nothing at 1m59s and service.down at 2m,
// once; running again raises service.recovered, which reaches the people
// who got the alert, and nobody else.
func TestServiceDownAfterRecheck(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	finished := t0.Add(-time.Second)
	f.report(t, f.with(func(c *ContainerState) {
		c.State, c.Health, c.ExitCode, c.FinishedAt = "exited", "", 137, finished
	}), t0)
	for _, d := range []time.Duration{0, time.Minute, 2*time.Minute - time.Second} {
		if es := f.tick(t, t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down at %v: %+v", d, es)
		}
	}
	es := f.tick(t, t0.Add(2*time.Minute), notify.ServiceDown)
	if len(es) != 1 {
		t.Fatalf("service.down at 2m: %+v", es)
	}
	if e := es[0]; e.AppID != f.id || e.App != "galerie" || e.Subject != "api" || e.NodeID != f.nodeID ||
		e.Severity != string(notify.Critical) || e.Title != "galerie: api is down" || e.Link != "/apps/galerie" ||
		!strings.Contains(e.Body, "code 137") {
		t.Errorf("service.down = %+v", e)
	}
	for _, d := range []time.Duration{2*time.Minute + 30*time.Second, time.Hour} {
		if es := f.tick(t, t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down again at %v: %+v", d, es)
		}
	}
	back := t0.Add(time.Hour + time.Minute)
	f.report(t, f.healthy(), back)
	rec := f.tick(t, back, notify.ServiceRecovered)
	if len(rec) != 1 || rec[0].Subject != "api" || rec[0].Title != "galerie: api recovered" {
		t.Fatalf("service.recovered = %+v", rec)
	}
	if es := f.tick(t, back.Add(30*time.Second), notify.ServiceRecovered); len(es) != 0 {
		t.Fatalf("recovered again: %+v", es)
	}
	if got := f.inbox(t, org, f.owner.ID, false); !slices.Equal(got, []string{"service.down:api", "service.recovered:api"}) {
		t.Errorf("owner's inbox = %v", got)
	}
	if got := f.inbox(t, org, f.deployer.ID, false); len(got) != 0 {
		t.Errorf("deployer's inbox = %v, want none (no rule names deployers)", got)
	}
}

// A container missing from the reports while its app has a running
// deployment (it is being replaced) raises nothing, even past 2 minutes.
func TestDeployReplacementRaisesNothing(t *testing.T) {
	f := newSvcFixture(t, false)
	rep := f.healthy()
	rep.Containers = rep.Containers[1:] // api is gone
	// While the node applies the deployment, it reports the generation it
	// had: one of the deployment's own without api would end it failed.
	applying := rep
	applying.Generation = f.gen - 1
	f.report(t, applying, f.t0)
	for _, d := range []time.Duration{0, time.Minute, 2 * time.Minute, 3 * time.Minute, 10 * time.Minute} {
		if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down during a deployment at %v: %+v", d, es)
		}
	}
	// The deployment done, api missing starts its 2 minutes then.
	f.report(t, f.healthy(), f.t0.Add(11*time.Minute))
	f.report(t, rep, f.t0.Add(11*time.Minute))
	if es := f.tick(t, f.t0.Add(11*time.Minute), notify.ServiceDown); len(es) != 0 {
		t.Fatalf("service.down at once after the deployment: %+v", es)
	}
	if es := f.tick(t, f.t0.Add(13*time.Minute), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down 2m after the deployment: %+v", es)
	}
}

// Restart counts that rise by 1, 1, 1 in 9 minutes raise nothing; a
// fourth within the 10 minutes raises service.restarting. Increases spread
// over 30 minutes never raise it.
func TestRestartingFourInTenMinutes(t *testing.T) {
	disks := []DiskUsage{{Name: "docker", UsedBytes: 10, TotalBytes: 100}}
	at := func(f *svcFixture, count int, now time.Time) []store.NotifyEvent {
		t.Helper()
		rep := f.with(func(c *ContainerState) { c.RestartCount = count })
		rep.Disks = disks
		f.report(t, rep, now)
		return f.tick(t, now, notify.ServiceRestarting)
	}
	t.Run("four in ten minutes", func(t *testing.T) {
		f := newSvcFixture(t, true)
		t0 := f.t0
		for i, d := range []time.Duration{0, 3 * time.Minute, 6 * time.Minute, 9 * time.Minute} {
			if es := at(f, 5+i, t0.Add(d)); len(es) != 0 {
				t.Fatalf("service.restarting after %d increases: %+v", i, es)
			}
		}
		es := at(f, 9, t0.Add(9*time.Minute+30*time.Second))
		if len(es) != 1 || es[0].Subject != "api" || es[0].Title != "galerie: api keeps restarting" ||
			es[0].Severity != string(notify.Warning) {
			t.Fatalf("service.restarting = %+v", es)
		}
		// No restart for 10 minutes: recovered.
		if rec := f.tick(t, t0.Add(20*time.Minute), notify.ServiceRecovered); len(rec) != 1 {
			t.Fatalf("service.recovered = %+v", rec)
		}
	})
	t.Run("spread over thirty minutes", func(t *testing.T) {
		f := newSvcFixture(t, true)
		for i := range 5 {
			now := f.t0.Add(time.Duration(i) * 10 * time.Minute)
			if es := at(f, 5+i, now); len(es) != 0 {
				t.Fatalf("service.restarting at %v: %+v", now.Sub(f.t0), es)
			}
			for _, d := range []time.Duration{3 * time.Minute, 6 * time.Minute} {
				if es := f.tick(t, now.Add(d), notify.ServiceRestarting); len(es) != 0 {
					t.Fatalf("service.restarting: %+v", es)
				}
			}
		}
	})
	t.Run("a count from an old agent is unknown", func(t *testing.T) {
		// An agent that reports no disks may be older than restart counts:
		// its 0 is unknown, so the first count read is only the base.
		f := newSvcFixture(t, true)
		var raised int
		for i, count := range []int{0, 1, 2, 3, 4} {
			now := f.t0.Add(time.Duration(i) * time.Minute)
			f.report(t, f.with(func(c *ContainerState) { c.RestartCount = count }), now)
			raised += len(f.tick(t, now, notify.ServiceRestarting))
		}
		if raised != 0 {
			t.Fatalf("service.restarting from 0 (unknown) to 4: %d", raised)
		}
		// From an agent that reports disks, 0 is 0.
		g := newSvcFixture(t, true)
		raised = 0
		for i, count := range []int{0, 1, 2, 3, 4} {
			raised += len(at(g, count, g.t0.Add(time.Duration(i)*time.Minute)))
		}
		if raised != 1 {
			t.Fatalf("service.restarting from a known 0 to 4 raised %d times", raised)
		}
	})
}

// An unhealthy container raises nothing at 1m59s and service.unhealthy at
// 2m; healthy again raises service.recovered.
func TestUnhealthyAfterRecheck(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	f.report(t, f.with(func(c *ContainerState) { c.Health = "unhealthy" }), t0)
	for _, d := range []time.Duration{0, 2*time.Minute - time.Second} {
		if es := f.tick(t, t0.Add(d), notify.ServiceUnhealthy); len(es) != 0 {
			t.Fatalf("service.unhealthy at %v: %+v", d, es)
		}
	}
	es := f.tick(t, t0.Add(2*time.Minute), notify.ServiceUnhealthy)
	if len(es) != 1 || es[0].Title != "galerie: api is unhealthy" || es[0].Severity != string(notify.Warning) {
		t.Fatalf("service.unhealthy = %+v", es)
	}
	if es := f.tick(t, t0.Add(3*time.Minute), notify.ServiceDown); len(es) != 0 {
		t.Fatalf("service.down for a running unhealthy container: %+v", es)
	}
	f.report(t, f.healthy(), t0.Add(4*time.Minute))
	rec := f.tick(t, t0.Add(4*time.Minute), notify.ServiceRecovered)
	if len(rec) != 1 || rec[0].Clears != string(notify.Warning) {
		t.Fatalf("service.recovered = %+v", rec)
	}
}

// Docker calls a stopped or paused container with a health check unhealthy,
// and Docker 29 lists it so: it alerts as down, not as unhealthy too. Nothing
// is lost by that: one that then starts and is unhealthy alerts, as does one
// that was unhealthy before it stopped, and each is told recovered once.
func TestStoppedServiceIsDownNotUnhealthyToo(t *testing.T) {
	for _, state := range []string{"exited", "paused", "dead"} {
		for _, before := range []bool{false, true} {
			name := state
			if before {
				name += " after unhealthy"
			}
			t.Run(name, func(t *testing.T) {
				f := newSvcFixture(t, true)
				now := f.t0
				// during reports the api in state with health and counts what
				// is raised in the next 5 minutes.
				during := func(state, health string) map[notify.Kind]int {
					t.Helper()
					f.report(t, f.with(func(c *ContainerState) { c.State, c.Health = state, health }), now)
					got := map[notify.Kind]int{}
					for end := now.Add(5 * time.Minute); now.Before(end); now = now.Add(30 * time.Second) {
						f.seen(t, now)
						watchAt(t, f.svc, now)
						for _, k := range []notify.Kind{notify.ServiceDown, notify.ServiceUnhealthy, notify.ServiceRecovered} {
							got[k] += len(pendingOf(t, f.fixture, org, false, k))
						}
						routeAt(t, f.svc, now)
					}
					return got
				}
				want := func(step string, got map[notify.Kind]int, down, unhealthy, recovered int) {
					t.Helper()
					if got[notify.ServiceDown] != down || got[notify.ServiceUnhealthy] != unhealthy || got[notify.ServiceRecovered] != recovered {
						t.Fatalf("%s raised %v, want down %d, unhealthy %d, recovered %d", step, got, down, unhealthy, recovered)
					}
				}
				started := 1 // unhealthy alerts once it runs again: none when that one is still open
				if before {
					want("running, unhealthy", during("running", "unhealthy"), 0, 1, 0)
					started = 0
				}
				want(state, during(state, "unhealthy"), 1, 0, 0)
				want("started, unhealthy", during("running", "unhealthy"), 0, started, 0)
				want("healthy", during("running", "healthy"), 0, 0, 1)
			})
		}
	}
}

// A container between two restarts still counts as unhealthy: it is not
// down, so nothing else might say so.
func TestRestartingUnhealthyStillAlerts(t *testing.T) {
	f := newSvcFixture(t, true)
	f.report(t, f.with(func(c *ContainerState) { c.State, c.Health = "restarting", "unhealthy" }), f.t0)
	f.tick(t, f.t0, notify.ServiceUnhealthy)
	if es := f.tick(t, f.t0.Add(serviceRecheck), notify.ServiceUnhealthy); len(es) != 1 {
		t.Fatalf("service.unhealthy = %+v, want one", es)
	}
}

// A node not seen for 5 minutes raises node.down only: its last report
// raises no service event.
func TestOfflineNodeNoServiceEvents(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), t0)
	watchAt(t, f.svc, t0)
	later := t0.Add(5 * time.Minute)
	watchAt(t, f.svc, later)
	var watched []string
	for _, e := range outbox(t, f.fixture, org, false) {
		if e.Kind != string(notify.DeploySucceeded) { // the deployment's, before
			watched = append(watched, e.Kind)
		}
	}
	if !slices.Equal(watched, []string{string(notify.NodeDown)}) {
		t.Fatalf("events of an offline node = %v, want node.down only", watched)
	}
}

// A report that could not list the containers never raises service.down,
// nor closes one.
func TestUnknownContainersNeitherRaiseNorClose(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	unknown := Report{Generation: f.gen, ContainersUnknown: true}
	f.report(t, unknown, t0)
	for _, d := range []time.Duration{0, 3 * time.Minute, 10 * time.Minute} {
		if es := f.tick(t, t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down from an unknown listing: %+v", es)
		}
	}
	down := t0.Add(20 * time.Minute)
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), down)
	f.tick(t, down, notify.ServiceDown)
	if es := f.tick(t, down.Add(2*time.Minute), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down = %+v", es)
	}
	f.report(t, unknown, down.Add(3*time.Minute))
	if es := f.tick(t, down.Add(3*time.Minute), notify.ServiceRecovered); len(es) != 0 {
		t.Fatalf("an unknown listing closed service.down: %+v", es)
	}
}

// A filesystem at 86% raises disk.low as a warning, at 96% as critical,
// and at 86% again a day later as a warning again: box events, to
// operators.
func TestDiskLowLevels(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	at := func(pct int64, now time.Time) []store.NotifyEvent {
		t.Helper()
		rep := f.healthy()
		rep.Disks = []DiskUsage{{Name: "docker", UsedBytes: pct, TotalBytes: 100}, {Name: "data", UsedBytes: 10, TotalBytes: 100}}
		f.report(t, rep, now)
		return f.tick(t, now, notify.DiskLow)
	}
	es := at(86, t0)
	if len(es) != 1 {
		t.Fatalf("disk.low at 86%%: %+v", es)
	}
	if e := es[0]; !e.Box || e.Severity != string(notify.Warning) || e.Subject != "docker" || e.NodeID != f.nodeID ||
		e.AppID != "" || e.Title != "node box: docker is 86% full" {
		t.Errorf("disk.low = %+v", e)
	}
	if es := at(86, t0.Add(time.Minute)); len(es) != 0 {
		t.Fatalf("disk.low again within the day: %+v", es)
	}
	es = at(96, t0.Add(2*time.Minute))
	if len(es) != 1 || es[0].Severity != string(notify.Critical) || es[0].Title != "node box: docker is 96% full" {
		t.Fatalf("disk.low at 96%%: %+v", es)
	}
	if es := at(96, t0.Add(3*time.Minute)); len(es) != 0 {
		t.Fatalf("critical disk.low again within the day: %+v", es)
	}
	es = at(86, t0.Add(24*time.Hour+time.Minute))
	if len(es) != 1 || es[0].Severity != string(notify.Warning) {
		t.Fatalf("disk.low at 86%% a day later: %+v", es)
	}
	if es := pendingOf(t, f.fixture, org, false, notify.DiskLow); len(es) != 0 {
		t.Errorf("disk.low in the organisation's own outbox: %+v", es)
	}
}

// The container states are kept by the app's id.
func TestServiceStateKeyedByAppID(t *testing.T) {
	f := newSvcFixture(t, true)
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), f.t0)
	f.tick(t, f.t0, notify.ServiceDown)
	st, found, err := allApps(f.st, org).NotifyStateOf(context.Background(), "svc/"+f.id+"/"+f.prefix+"api")
	if err != nil || !found || !st.PendingSince.Equal(f.t0) {
		t.Fatalf("state = %+v found %v err %v", st, found, err)
	}
}

// No service event while the app's containers change on purpose: a
// rename, a move, the live prefix rename. A container is also found under
// its pending rename's prior name.
func TestOnPurposeRaisesNothing(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		set  func(t *testing.T, f *svcFixture)
		// absent: api is left out of the reports; otherwise it is reported
		// under its prior name only.
		absent bool
	}{
		{"renaming", func(t *testing.T, f *svcFixture) {
			if err := allApps(f.st, org).SetAppState(ctx, "galerie", store.AppRenaming, f.t0); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"moving", func(t *testing.T, f *svcFixture) {
			if err := allApps(f.st, org).SetAppState(ctx, "galerie", store.AppMoving, f.t0); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"prefix rename", func(t *testing.T, f *svcFixture) {
			if _, err := store.Unscoped(f.st, "test: a pending prefix rename").ExecContext(ctx,
				`UPDATE objects SET next_name=name||'-next' WHERE org_id=? AND app_id=? AND kind='container'`, org, f.id); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"prior name", func(t *testing.T, f *svcFixture) {
			f.editFragment(t, func(a *model.Assignment) {
				for i := range a.Containers {
					if c := &a.Containers[i]; c.Name == f.prefix+"api" {
						c.PriorName, c.Name = c.Name, c.Name+"-next"
					}
				}
			})
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSvcFixture(t, true)
			c.set(t, f)
			rep := f.healthy()
			if c.absent {
				rep.Containers = rep.Containers[1:]
			}
			f.report(t, rep, f.t0)
			for _, d := range []time.Duration{0, 2 * time.Minute, 3 * time.Minute, 10 * time.Minute} {
				for _, k := range serviceIncidents {
					if es := f.tick(t, f.t0.Add(d), k); len(es) != 0 {
						t.Fatalf("%s at %v: %+v", k, d, es)
					}
				}
			}
		})
	}
	// The control: with no pending rename, api reported under no name of
	// its fragment is down.
	f := newSvcFixture(t, true)
	rep := f.healthy()
	rep.Containers[0].Name = f.prefix + "elsewhere"
	f.report(t, rep, f.t0)
	f.tick(t, f.t0, notify.ServiceDown)
	if es := f.tick(t, f.t0.Add(2*time.Minute), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down for a container under no name of its fragment: %+v", es)
	}
}

// Work on purpose holds an app's alerts for onPurposeMax from its start,
// not for as long as it lasts: a deployment, a rename or a move that never
// ends, or a prefix rename that waits for days, hides nothing for good.
func TestOnPurposeIsBounded(t *testing.T) {
	ctx := context.Background()
	exec := func(t *testing.T, f *svcFixture, q string, args ...any) {
		t.Helper()
		if _, err := store.Unscoped(f.st, "test: work in progress").ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for name, set := range map[string]func(t *testing.T, f *svcFixture){
		"deployment": func(t *testing.T, f *svcFixture) {
			exec(t, f, `UPDATE deployments SET state='running', started_at=? WHERE org_id=? AND app='galerie'`, f.t0.UnixNano(), org)
		},
		"renaming": func(t *testing.T, f *svcFixture) {
			if err := allApps(f.st, org).SetAppState(ctx, "galerie", store.AppRenaming, f.t0); err != nil {
				t.Fatal(err)
			}
		},
		"moving": func(t *testing.T, f *svcFixture) {
			if err := allApps(f.st, org).SetAppState(ctx, "galerie", store.AppMoving, f.t0); err != nil {
				t.Fatal(err)
			}
		},
		"prefix rename": func(t *testing.T, f *svcFixture) {
			exec(t, f, `UPDATE objects SET next_name=name||'-next' WHERE org_id=? AND app_id=? AND kind='container'`, org, f.id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSvcFixture(t, true)
			set(t, f)
			f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), f.t0)
			for _, d := range []time.Duration{0, 5 * time.Minute, onPurposeMax - time.Second, onPurposeMax, onPurposeMax + serviceRecheck - time.Second} {
				if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 {
					t.Fatalf("service.down at %v: %+v", d, es)
				}
			}
			if es := f.tick(t, f.t0.Add(onPurposeMax+serviceRecheck), notify.ServiceDown); len(es) != 1 {
				t.Fatalf("service.down after the bound: %+v", es)
			}
		})
	}
}

// A deployment whose image takes 40 minutes to pull raises nothing while
// the old container serves: the node polls but reports nothing while it
// applies, and its last report shows the containers running.
func TestLongPullRaisesNothing(t *testing.T) {
	f := newSvcFixture(t, true)
	ctx := context.Background()
	f.report(t, f.healthy(), f.t0)
	watchAt(t, f.svc, f.t0)
	images := map[string]string{}
	for k, v := range galerieImages {
		images[k] = v
	}
	images["api"] = "ghcr.io/example/galerie-api:next"
	if _, err := f.fixture.owner.Deploy(ctx, "galerie", galerieSpec(t), images); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test: when it started").ExecContext(ctx,
		`UPDATE deployments SET started_at=? WHERE org_id=? AND state='running'`, f.t0.UnixNano(), org); err != nil {
		t.Fatal(err)
	}
	routeAt(t, f.svc, f.t0)
	for d := time.Duration(0); d <= 40*time.Minute; d += time.Minute {
		f.seen(t, f.t0.Add(d))
		watchAt(t, f.svc, f.t0.Add(d))
		for _, box := range []bool{false, true} {
			if es := outbox(t, f.fixture, org, box); len(es) != 0 {
				t.Fatalf("raised %v into a long pull: %+v", d, es)
			}
		}
	}
}

// A second failed deployment within deploy.failed's 15 minutes is not sent,
// so the app it takes down must be: service.down follows once the hold of
// its failure is over.
func TestSecondFailedDeployTellsTheAppIsDown(t *testing.T) {
	f := newSvcFixture(t, true)
	ctx := context.Background()
	sc := allApps(f.st, org)
	if _, err := store.Unscoped(f.st, "test: an earlier deployment").ExecContext(ctx,
		`UPDATE deployments SET started_at=? WHERE org_id=?`, f.t0.Add(-time.Hour).UnixNano(), org); err != nil {
		t.Fatal(err)
	}
	fail := func(id string, at time.Time) {
		t.Helper()
		d := store.Deployment{ID: id, OrgID: org, App: "galerie", SpecVersion: 1, State: DeployFailed, StartedAt: at.Add(-time.Minute), FinishedAt: at}
		if err := sc.PutDeployment(ctx, d); err != nil {
			t.Fatal(err)
		}
		f.svc.raiseDeploy(ctx, nil, sc, d)
	}
	// The first try fails with the old container serving: one alert.
	fail("d-try1", f.t0)
	f.report(t, f.healthy(), f.t0)
	if es := f.tick(t, f.t0, notify.DeployFailed); len(es) != 1 {
		t.Fatalf("deploy.failed = %+v", es)
	}
	// The second takes the app down.
	second := f.t0.Add(8 * time.Minute)
	fail("d-try2", second)
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), second)
	for _, d := range []time.Duration{0, 5 * time.Minute, failedHoldMax - time.Second, failedHoldMax, failedHoldMax + serviceRecheck - time.Second} {
		if es := f.tick(t, second.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down %v after the failure: %+v", d, es)
		}
	}
	es := f.tick(t, second.Add(failedHoldMax+serviceRecheck), notify.ServiceDown)
	if len(es) != 1 {
		t.Fatalf("service.down once the hold is over: %+v", es)
	}
	if es[0].Body != "Down since deployment d-try2 failed." {
		t.Errorf("service.down says %q", es[0].Body)
	}
}

// service.down names the failed deployment its service has been down since
// only when that is known: the service ran until the deployment, has not
// been seen running since it failed, and no deployment followed.
func TestServiceDownNamesTheFailedDeployOnlyWhenKnown(t *testing.T) {
	const named = "Down since deployment d-bad failed."
	// The deployment begins at 10 minutes and fails at 11; api is down at
	// the checks from down on, with exited as its exit time.
	const began, failed = 10 * time.Minute, 11 * time.Minute
	for _, c := range []struct {
		name         string
		down, exited time.Duration
		// back is when a check after the failure finds api running (0:
		// none), before it is down again a minute later.
		back time.Duration
		// next is when another deployment fails (0: none).
		next time.Duration
		// unseen leaves out the checks before the deployment.
		unseen bool
		want   bool
	}{
		{name: "it exits in the deployment", down: failed, exited: began + 30*time.Second, want: true},
		{name: "its container is gone with the deployment", down: failed, want: true},
		{name: "it exits in the deployment, not seen before", down: failed, exited: began + 30*time.Second, unseen: true, want: true},
		{name: "gone, not seen before", down: failed, unseen: true},
		{name: "it was down before", down: 5 * time.Minute, exited: 5 * time.Minute},
		{name: "it exited just before", down: failed, exited: began - 10*time.Second},
		{name: "its container was gone before", down: 5 * time.Minute},
		{name: "its container was gone just before", down: began - 30*time.Second},
		{name: "it exits after the failure", down: failed + 30*time.Second, exited: failed + 20*time.Second},
		{name: "it exits after the failure, before any check", down: failed, exited: failed + 10*time.Second},
		{name: "it ran again since", down: failed, exited: began + 30*time.Second, back: 20 * time.Minute},
		{name: "another deployment failed since", down: failed, exited: began + 30*time.Second, next: 14 * time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSvcFixture(t, true)
			sc, ctx := allApps(f.st, org), context.Background()
			if _, err := store.Unscoped(f.st, "test: galerie's first deployment, long done").ExecContext(ctx,
				`UPDATE deployments SET started_at=? WHERE org_id=?`, f.t0.Add(-time.Hour).UnixNano(), org); err != nil {
				t.Fatal(err)
			}
			put := func(id, state string, started, finished time.Duration) {
				t.Helper()
				d := store.Deployment{ID: id, OrgID: org, App: "galerie", SpecVersion: 1, State: state, StartedAt: f.t0.Add(started)}
				if finished != 0 {
					d.FinishedAt = f.t0.Add(finished)
				}
				if err := sc.PutDeployment(ctx, d); err != nil {
					t.Fatal(err)
				}
			}
			down := f.healthy()
			if c.exited == 0 {
				down.Containers = down.Containers[1:]
			} else {
				down = f.with(func(s *ContainerState) { s.State, s.ExitCode, s.FinishedAt = "exited", 1, f.t0.Add(c.exited) })
			}
			var got []store.NotifyEvent
			for d := time.Duration(0); d <= 45*time.Minute; d += 30 * time.Second {
				switch d {
				case began:
					put("d-bad", DeployRunning, began, 0)
				case failed:
					put("d-bad", DeployFailed, began, failed)
				case c.next:
					if d != 0 {
						put("d-worse", DeployFailed, c.next-30*time.Second, c.next)
					}
				}
				if c.unseen && d < failed {
					continue
				}
				rep := f.healthy()
				if d >= c.down && (c.back == 0 || d < c.back || d >= c.back+time.Minute) {
					rep = down
				}
				f.report(t, rep, f.t0.Add(d))
				got = append(got, f.tick(t, f.t0.Add(d), notify.ServiceDown)...)
			}
			if len(got) == 0 {
				t.Fatal("no service.down")
			}
			for _, e := range got {
				if strings.Contains(e.Body, "Down since") != c.want || (c.want && !strings.HasPrefix(e.Body, named)) {
					t.Errorf("service.down says %q, named %v wanted", e.Body, c.want)
				}
				if c.exited != 0 && !strings.Contains(e.Body, "Last exit: code 1 at ") {
					t.Errorf("service.down lost the exit: %q", e.Body)
				}
			}
		})
	}
}

// While a node applies, its last report stays as it was: one that caught a
// container between its exit and its restart raises nothing, for as long as
// the agent says that it applies, and the report after the apply counts
// afresh. With nothing said (the apply just began, or never does), that
// lasts nodeWorkMax.
func TestReportFrozenByAnApplyRaisesNothing(t *testing.T) {
	ctx := context.Background()
	for name, alive := range map[string]string{"the agent says it applies": aliveApplying, "a node polls and never takes its work": ""} {
		t.Run(name, func(t *testing.T) {
			f := newSvcFixture(t, true)
			exited := f.with(func(c *ContainerState) { c.State = "exited" })
			f.report(t, exited, f.t0)
			f.tick(t, f.t0, notify.ServiceDown)
			g, err := f.st.PutAssignment(ctx, f.nodeID, []byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			last := 29 * time.Minute
			if alive != "" {
				f.svc.follow.seen(nodeKey(f.nodeID), "v0.18.0", alive, time.Now())
				last = 110 * time.Minute // of the 2 hours the agent says so
			}
			for d := 30 * time.Second; d <= last; d += 30 * time.Second {
				if d%(5*time.Minute) == 0 { // the stale bound is not what is tested
					if err := f.st.PutNodeReport(ctx, f.nodeID, reportBody(t, f.st, f.nodeID), f.t0.Add(d)); err != nil {
						t.Fatal(err)
					}
				}
				if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 {
					t.Fatalf("service.down %v into the apply: %+v", d, es)
				}
			}
			if alive == "" {
				if es := f.tick(t, f.t0.Add(30*time.Second+nodeWorkMax), notify.ServiceDown); len(es) != 0 {
					t.Fatalf("service.down with no recheck: %+v", es)
				}
				if es := f.tick(t, f.t0.Add(nodeWorkMax+serviceRecheck), notify.ServiceDown); len(es) != 1 {
					t.Fatalf("service.down of a node that never takes its work: %+v", es)
				}
				return
			}
			// Applied, and still down: the 30 seconds before the apply
			// count, the apply itself does not.
			f.svc.follow.seen(nodeKey(f.nodeID), "v0.18.0", aliveYes, time.Now())
			exited.Generation = g
			end, rest := f.t0.Add(last+time.Minute), serviceRecheck-30*time.Second
			f.report(t, exited, end)
			for _, d := range []time.Duration{0, rest - time.Second} {
				if es := f.tick(t, end.Add(d), notify.ServiceDown); len(es) != 0 {
					t.Fatalf("service.down %v after the apply: %+v", d, es)
				}
			}
			if es := f.tick(t, end.Add(rest), notify.ServiceDown); len(es) != 1 {
				t.Fatalf("service.down after the apply: %+v", es)
			}
		})
	}
}

// applying says what the node's agent last said: that it applies an
// assignment, or that it is done.
func (f *svcFixture) applying(on bool) {
	alive := aliveYes
	if on {
		alive = aliveApplying
	}
	f.svc.follow.seen(nodeKey(f.nodeID), "v0.18.0", alive, time.Now())
}

// A node at work every few minutes hides no outage: the time a service was
// down between the applies adds up. One that the report after an apply
// shows up again starts afresh.
func TestFrequentAppliesDelayNoAlertForGood(t *testing.T) {
	down := map[string]struct {
		change func(c *ContainerState)
		kind   notify.Kind
	}{
		"down":      {func(c *ContainerState) { c.State = "exited" }, notify.ServiceDown},
		"unhealthy": {func(c *ContainerState) { c.Health = "unhealthy" }, notify.ServiceUnhealthy},
	}
	for _, p := range []struct{ every, taking, within time.Duration }{
		{5 * time.Minute, 3 * time.Minute, 10 * time.Minute},
		{3 * time.Minute, time.Minute, 6 * time.Minute},
		{2 * time.Minute, 30 * time.Second, 4 * time.Minute},
		{10 * time.Minute, 9*time.Minute + 30*time.Second, 50 * time.Minute},
	} {
		for name, c := range down {
			t.Run(name+" every "+p.every.String()+" taking "+p.taking.String(), func(t *testing.T) {
				f := newSvcFixture(t, true)
				broken := f.with(c.change)
				f.report(t, broken, f.t0)
				for d := time.Duration(0); d <= p.within; d += 30 * time.Second {
					at := f.t0.Add(d)
					f.applying(d%p.every < p.taking)
					if d%p.every == p.taking {
						f.report(t, broken, at)
					}
					if len(f.tick(t, at, c.kind)) != 0 {
						if d < serviceRecheck {
							t.Fatalf("%s already %v after the report", c.kind, d)
						}
						return
					}
				}
				t.Fatalf("no %s within %v", c.kind, p.within)
			})
			if p.every-p.taking < time.Minute {
				continue // no time for a report of each
			}
			t.Run(name+", up in between, every "+p.every.String()+" taking "+p.taking.String(), func(t *testing.T) {
				// Each apply begins with the service shown broken, and the
				// report after it shows it up again.
				f := newSvcFixture(t, true)
				broken := f.with(c.change)
				for d := time.Duration(0); d <= time.Hour; d += 30 * time.Second {
					at := f.t0.Add(d)
					f.applying(d%p.every < p.taking)
					switch d % p.every {
					case p.every - 30*time.Second:
						f.report(t, broken, at)
					case p.taking:
						f.report(t, f.healthy(), at)
					}
					if es := f.tick(t, at, c.kind); len(es) != 0 {
						t.Fatalf("%s %v in, of a service that comes back each time: %+v", c.kind, d, es)
					}
				}
			})
		}
	}
}

// A report that shows the service up again clears what its paused timer had
// counted, also when the next apply runs by then: down again after it, the
// service has its 2 minutes.
func TestUpBetweenTwoAppliesStartsAfresh(t *testing.T) {
	f := newSvcFixture(t, true)
	exited := f.with(func(c *ContainerState) { c.State = "exited" })
	f.report(t, exited, f.t0)
	f.tick(t, f.t0, notify.ServiceDown)
	f.applying(true)
	f.tick(t, f.t0.Add(90*time.Second), notify.ServiceDown)
	// The first apply is done with the service up, and the next began.
	f.report(t, f.healthy(), f.t0.Add(2*time.Minute))
	f.tick(t, f.t0.Add(2*time.Minute), notify.ServiceDown)
	again := f.t0.Add(3 * time.Minute)
	f.applying(false)
	f.report(t, exited, again)
	for _, d := range []time.Duration{0, serviceRecheck - time.Second} {
		if es := f.tick(t, again.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down %v after it stopped again: %+v", d, es)
		}
	}
	if es := f.tick(t, again.Add(serviceRecheck), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down after 2 minutes: %+v", es)
	}
}

// The server ends the hold of a node at work after applyHoldMax, whatever
// the node says, when its reports show a service down.
func TestNodeThatAppliesForEverHidesNothing(t *testing.T) {
	f := newSvcFixture(t, true)
	exited := f.with(func(c *ContainerState) { c.State = "exited" })
	f.applying(true)
	for d := time.Duration(0); d < applyHoldMax+serviceRecheck; d += 30 * time.Second {
		if d%(10*time.Minute) == 0 {
			f.report(t, exited, f.t0.Add(d))
		}
		f.applying(true)
		if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down %v into the apply: %+v", d, es)
		}
	}
	if es := f.tick(t, f.t0.Add(applyHoldMax+serviceRecheck), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down once the hold is over: %+v", es)
	}
	// Done, and at work again: a hold of its own.
	f.applying(false)
	later := f.t0.Add(applyHoldMax + time.Hour)
	f.report(t, f.healthy(), later)
	f.tick(t, later, notify.ServiceDown)
	f.applying(true)
	f.report(t, exited, later.Add(time.Minute))
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 20 * time.Minute} {
		if es := f.tick(t, later.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down %v into the next apply: %+v", d, es)
		}
	}
}

// Two organisations on one node: one deploys without a break, and the
// other is still told of its stopped container.
func TestAnotherOrgsDeploysHideNoOutage(t *testing.T) {
	f := newSvcFixture(t, true)
	ctx := context.Background()
	other := f.orgID("o1")
	if err := f.st.GrantNode(ctx, f.nodeID, other, "test", f.t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SaveSettings(ctx, OwnerActor(other, SourceCLI), settingsRequest(t, map[string]any{"domain": "o1.test", "registry": "ghcr.io/o1"}), false); err != nil {
		t.Fatal(err)
	}
	const every = 20 * time.Minute
	exited := f.with(func(c *ContainerState) { c.State = "exited" })
	for d := time.Duration(0); d <= applyHoldMax+serviceRecheck+30*time.Second; d += 30 * time.Second {
		at := f.t0.Add(d)
		if d%every == 0 {
			// The last apply is done, and the next deploy is there already.
			_, gen := nodeAssignment(t, f.fixture, f.nodeID)
			exited.Generation = gen
			f.report(t, exited, at)
			deployAs(t, f.fixture, other, "busy", fmt.Sprintf("name: busy\nservices:\n  web:\n    image: nginx:1.%d\n", d/every), nil)
			if _, now := nodeAssignment(t, f.fixture, f.nodeID); now <= gen {
				t.Fatal("the deploy gave the node nothing to do")
			}
		}
		f.applying(true)
		if es := f.tick(t, at, notify.ServiceDown); len(es) != 0 {
			return
		}
	}
	t.Fatal("no service.down: another organisation's deploys held it back")
}

// reportBody is the node's stored report.
func reportBody(t *testing.T, st *store.Store, node string) string {
	t.Helper()
	body, _, err := st.NodeReportOf(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// After SheerGlass starts, a report from before says nothing: the
// container it shows down may have been up again while SheerGlass was
// stopped. The next report, the node's answer to its first poll, does.
func TestReportFromBeforeTheStartRaisesNothing(t *testing.T) {
	f := newSvcFixture(t, true)
	down := f.with(func(c *ContainerState) { c.State = "exited" })
	down.Disks = []DiskUsage{{Name: "docker", UsedBytes: 90, TotalBytes: 100}}
	f.report(t, down, f.t0)
	f.tick(t, f.t0, notify.ServiceDown)
	restartWatch(f.svc)
	back := f.t0.Add(5 * time.Minute)
	for _, d := range []time.Duration{0, 3 * time.Minute, 6 * time.Minute} {
		if es := f.tick(t, back.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down from a report of before the start: %+v", es)
		}
	}
	f.report(t, down, back.Add(7*time.Minute))
	if es := f.tick(t, back.Add(7*time.Minute), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down once reported again: %+v", es)
	}
}

// A stored report older than the staleness bound raises nothing, though
// the node still polls.
func TestStaleReportRaisesNothing(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	f.svc.watch.started = t0.Add(-time.Hour) // SheerGlass runs since before the report
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), t0.Add(-reportStaleAfter))
	for _, d := range []time.Duration{0, 3 * time.Minute, 10 * time.Minute} {
		if es := f.tick(t, t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down from a stale report at %v: %+v", d, es)
		}
	}
	if _, found := f.state(t, "svc/"+f.id+"/"+f.prefix+"api"); found {
		t.Error("a stale report started a timer")
	}
}

// A report of a generation older than the node's assignment says nothing
// of the containers it does not list.
func TestOlderGenerationAbsentIsUnknown(t *testing.T) {
	f := newSvcFixture(t, true)
	rep := f.healthy()
	rep.Generation = f.gen - 1
	rep.Containers = rep.Containers[1:]
	f.report(t, rep, f.t0)
	for _, d := range []time.Duration{0, 3 * time.Minute} {
		if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down from an older generation at %v: %+v", d, es)
		}
	}
}

// A service.down open for a service no fragment holds any more (removed
// from the app, or the app gone from the node) is closed silently: no
// recovery, and its watch state is dropped. The service back and down
// alerts again.
func TestGoneServiceClosedSilently(t *testing.T) {
	for _, c := range []struct {
		name string
		// remove takes the service off the node; it returns what puts it back.
		remove func(t *testing.T, f *svcFixture) func()
	}{
		{"service removed", func(t *testing.T, f *svcFixture) func() {
			raw := f.fragment(t)
			f.editFragment(t, func(a *model.Assignment) {
				a.Containers = slices.DeleteFunc(a.Containers, func(c model.Container) bool { return c.Name == f.prefix+"api" })
			})
			return func() { f.setFragment(t, raw) }
		}},
		{"app moved off the node", func(t *testing.T, f *svcFixture) func() {
			move := func(from, to string) {
				if err := storetest.Exec(context.Background(), f.st,
					`UPDATE app_fragments SET node_id=? WHERE org_id=? AND app='galerie' AND node_id=?`, to, org, from); err != nil {
					t.Fatal(err)
				}
			}
			move(f.nodeID, "n-elsewhere")
			return func() { move("n-elsewhere", f.nodeID) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSvcFixture(t, true)
			t0 := f.t0
			exited := f.with(func(c *ContainerState) { c.State = "exited" })
			f.report(t, exited, t0)
			f.tick(t, t0, notify.ServiceDown)
			if es := f.tick(t, t0.Add(2*time.Minute), notify.ServiceDown); len(es) != 1 {
				t.Fatalf("service.down = %+v", es)
			}
			downKey := notify.Event{Kind: notify.ServiceDown, AppID: f.id, Node: f.nodeID, Subject: "api"}.Key()
			if st, found := f.state(t, downKey); !found || !st.Open {
				t.Fatalf("service.down's key = %+v %v, want open", st, found)
			}
			restore := c.remove(t, f)
			if es := f.tick(t, t0.Add(3*time.Minute), notify.ServiceRecovered); len(es) != 0 {
				t.Fatalf("a recovery for a service that is gone: %+v", es)
			}
			if st, found := f.state(t, downKey); !found || st.Open {
				t.Fatalf("service.down's key = %+v %v, want closed", st, found)
			}
			if _, found := f.state(t, "svc/"+f.id+"/"+f.prefix+"api"); found {
				t.Error("the watch state of a container that is gone is kept")
			}
			// Back, and down from its first report: alerted again.
			restore()
			back := t0.Add(time.Hour)
			f.report(t, exited, back)
			f.tick(t, back, notify.ServiceDown)
			if es := f.tick(t, back.Add(2*time.Minute), notify.ServiceDown); len(es) != 1 {
				t.Fatalf("service.down once back: %+v", es)
			}
		})
	}
}

// A fragment that does not parse is logged once per version, not on
// every tick, and closes nothing.
func TestBadFragmentLoggedOnce(t *testing.T) {
	f := newSvcFixture(t, true)
	t0 := f.t0
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), t0)
	f.tick(t, t0, notify.ServiceDown)
	f.tick(t, t0.Add(2*time.Minute), notify.ServiceDown)
	buf := captureLog(t)
	f.setFragment(t, `{"containers": 1}`)
	for _, d := range []time.Duration{3 * time.Minute, 4 * time.Minute, 5 * time.Minute} {
		f.tick(t, t0.Add(d), notify.ServiceDown)
	}
	const line = "the fragment of app galerie on node "
	if n := strings.Count(buf.String(), line); n != 1 {
		t.Fatalf("logged %d times: %q", n, buf.String())
	}
	f.setFragment(t, `{"containers": 2}`)
	f.tick(t, t0.Add(6*time.Minute), notify.ServiceDown)
	if n := strings.Count(buf.String(), line); n != 2 {
		t.Fatalf("a new version logged %d times in all: %q", n, buf.String())
	}
	downKey := notify.Event{Kind: notify.ServiceDown, AppID: f.id, Node: f.nodeID, Subject: "api"}.Key()
	if st, found := f.state(t, downKey); !found || !st.Open {
		t.Fatalf("an unreadable fragment closed service.down: %+v %v", st, found)
	}
}

// After deploy.failed, the deployment's down container raises no
// service.down for failedHoldMax, or until a report shows it running; down
// after either, it does.
func TestFailedDeployHoldsServiceDown(t *testing.T) {
	f := newSvcFixture(t, false)
	t0 := f.t0
	failed := f.with(func(c *ContainerState) { c.State, c.Error = "exited", "the image would not start" })
	f.report(t, failed, t0)
	if es := pendingOf(t, f.fixture, org, false, notify.DeployFailed); len(es) != 1 {
		t.Fatalf("deploy.failed = %+v", es)
	}
	for _, d := range []time.Duration{0, 2 * time.Minute, 10 * time.Minute} {
		if es := f.tick(t, t0.Add(d), notify.ServiceDown); len(es) != 0 {
			t.Fatalf("service.down after deploy.failed at %v: %+v", d, es)
		}
	}
	up := t0.Add(11 * time.Minute)
	f.report(t, f.healthy(), up)
	f.tick(t, up, notify.ServiceDown)
	f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), up.Add(time.Minute))
	f.tick(t, up.Add(time.Minute), notify.ServiceDown)
	if es := f.tick(t, up.Add(3*time.Minute), notify.ServiceDown); len(es) != 1 {
		t.Fatalf("service.down after it ran: %+v", es)
	}
}
