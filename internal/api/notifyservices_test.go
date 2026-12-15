package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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

// report posts rep through the node route and marks the node seen at now
// (the route marks it seen on the real clock).
func (f *svcFixture) report(t *testing.T, rep Report, now time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	f.seen(t, now)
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
	f.report(t, rep, f.t0)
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
