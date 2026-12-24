package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// watchAt runs the watcher at now, failing the test on an error.
func watchAt(t *testing.T, svc *Service, now time.Time) {
	t.Helper()
	if err := svc.NotifyWatch(context.Background(), now); err != nil {
		t.Fatalf("NotifyWatch at %v: %v", now, err)
	}
}

// routeAt routes every organisation's pending events at now.
func routeAt(t *testing.T, svc *Service, now time.Time) {
	t.Helper()
	ctx := context.Background()
	lanes, err := svc.lanes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.routeAll(ctx, lanes, now, svc.waitClock().Now().Add(passMax)); err != nil {
		t.Fatalf("route: %v", err)
	}
}

// pendingOf is o's pending events (box: the box's) of kind k.
func pendingOf(t *testing.T, f *fixture, o string, box bool, k notify.Kind) []store.NotifyEvent {
	t.Helper()
	return ofKind(outbox(t, f, o, box), string(k))
}

// A node is down once it has not polled for 3 minutes, not before:
// node.down reaches every organisation granted the node, once while it
// stays down, and its next poll raises node.recovered, clearing the
// critical alert, once.
func TestNodeDownAfterThreeMinutes(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	for _, o := range []string{r.o1, r.o2} {
		if err := r.st.GrantNode(ctx, r.nodeID, o, "test", r.t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.st.TouchNode(ctx, r.nodeID, r.t0); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, r.t0)
	watchAt(t, r.svc, r.t0.Add(3*time.Minute-time.Second))
	for _, o := range []string{r.o1, r.o2, org} {
		if es := pendingOf(t, r.fixture, o, false, notify.NodeDown); len(es) != 0 {
			t.Fatalf("node.down at 2m59s in %s: %+v", o, es)
		}
	}
	down := r.t0.Add(3 * time.Minute)
	watchAt(t, r.svc, down)
	for _, o := range []string{r.o1, r.o2, org} {
		es := pendingOf(t, r.fixture, o, false, notify.NodeDown)
		if len(es) != 1 {
			t.Fatalf("node.down at 3m in %s: %+v", o, es)
		}
		if e := es[0]; e.NodeID != r.nodeID || e.AppID != "" || e.Box || e.Title != "node box is not responding" || !e.At.Equal(down) {
			t.Errorf("node.down in %s = %+v", o, e)
		}
	}
	routeAt(t, r.svc, down)
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); len(got) != 1 || got[0] != "node.down:" {
		t.Errorf("o1 owner's inbox = %v", got)
	}
	// Still down: nothing more is raised.
	watchAt(t, r.svc, down.Add(30*time.Second))
	watchAt(t, r.svc, down.Add(time.Hour))
	for _, o := range []string{r.o1, r.o2} {
		if es := outbox(t, r.fixture, o, false); len(es) != 0 {
			t.Fatalf("raised again while down in %s: %+v", o, es)
		}
	}
	// A poll: the node is back.
	back := down.Add(time.Hour + time.Minute)
	if err := r.st.TouchNode(ctx, r.nodeID, back); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, back)
	for _, o := range []string{r.o1, r.o2} {
		es := pendingOf(t, r.fixture, o, false, notify.NodeRecovered)
		if len(es) != 1 || es[0].Clears != string(notify.Critical) || es[0].Title != "node box is back" {
			t.Fatalf("node.recovered in %s: %+v", o, es)
		}
	}
	routeAt(t, r.svc, back)
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); len(got) != 2 || got[1] != "node.recovered:" {
		t.Errorf("o1 owner's inbox = %v", got)
	}
	watchAt(t, r.svc, back.Add(30*time.Second))
	for _, o := range []string{r.o1, r.o2} {
		if es := outbox(t, r.fixture, o, false); len(es) != 0 {
			t.Fatalf("raised again once back in %s: %+v", o, es)
		}
	}
}

// restartWatch makes svc's watcher forget what it keeps in memory, as a
// restart does.
func restartWatch(svc *Service) {
	svc.watch.started, svc.watch.last, svc.watch.working, svc.watch.renaming, svc.watch.applying = time.Time{}, nil, nil, nil, nil
}

// nodeEvents is every node event raised at now and routed, of org.
func (r *routeFixture) nodeEvents(t *testing.T, now time.Time) []string {
	t.Helper()
	watchAt(t, r.svc, now)
	var out []string
	for _, k := range []notify.Kind{notify.NodeDown, notify.NodeRecovered} {
		for range pendingOf(t, r.fixture, org, false, k) {
			out = append(out, string(k))
		}
	}
	routeAt(t, r.svc, now)
	return out
}

// After SheerGlass was stopped, for an update or longer, a node has 3
// minutes from the start to poll again: no node.down for the time nobody
// could be polled, and no node.recovered from a silent node either.
func TestRestartRaisesNoNodeDown(t *testing.T) {
	r := newRouteFixture(t, nil)
	seen := func(at time.Time) {
		t.Helper()
		if err := r.st.TouchNode(context.Background(), r.nodeID, at); err != nil {
			t.Fatal(err)
		}
	}
	want := func(at time.Time, kinds ...string) {
		t.Helper()
		if got := r.nodeEvents(t, at); !eq(got, kinds) {
			t.Fatalf("at %v: %v, want %v", at.Sub(r.t0), got, kinds)
		}
	}
	seen(r.t0)
	want(r.t0)
	// Stopped for 10 minutes; the node polls 20 seconds after the start.
	restartWatch(r.svc)
	up := r.t0.Add(10 * time.Minute)
	want(up)
	want(up.Add(19 * time.Second))
	seen(up.Add(20 * time.Second))
	want(up.Add(30 * time.Second))
	// Stopped again, and the node does not come back: down 3 minutes after
	// the start.
	restartWatch(r.svc)
	up = up.Add(20 * time.Minute)
	want(up)
	want(up.Add(nodeDownAfter - time.Second))
	want(up.Add(nodeDownAfter), "node.down")
	// Stopped while it is down: nothing new is said until it polls.
	restartWatch(r.svc)
	up = up.Add(20 * time.Minute)
	want(up)
	want(up.Add(nodeDownAfter))
	seen(up.Add(nodeDownAfter + time.Minute))
	want(up.Add(nodeDownAfter+time.Minute), "node.recovered")
}

// An agent older than v0.18.0 is silent while it applies. A node that was
// given an assignment while it polled may be silent for nodeWorkMax; one
// that was silent already, or that reported the assignment applied or
// refused, is down after 3 minutes.
func TestLongApplyRaisesNoNodeDown(t *testing.T) {
	type world struct {
		r   *routeFixture
		gen int64
	}
	ctx := context.Background()
	setup := func(t *testing.T) *world {
		w := &world{r: newRouteFixture(t, nil)}
		w.r.st.TouchNode(ctx, w.r.nodeID, w.r.t0)
		return w
	}
	seen := func(t *testing.T, w *world, at time.Time) {
		t.Helper()
		if err := w.r.st.TouchNode(ctx, w.r.nodeID, at); err != nil {
			t.Fatal(err)
		}
	}
	assign := func(t *testing.T, w *world) {
		t.Helper()
		g, err := w.r.st.PutAssignment(ctx, w.r.nodeID, []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		w.gen = g
	}
	report := func(t *testing.T, w *world, body string, at time.Time) {
		t.Helper()
		if err := w.r.st.PutNodeReport(ctx, w.r.nodeID, body, at); err != nil {
			t.Fatal(err)
		}
		seen(t, w, at)
	}
	want := func(t *testing.T, w *world, d time.Duration, kinds ...string) {
		t.Helper()
		if got := w.r.nodeEvents(t, w.r.t0.Add(d)); !eq(got, kinds) {
			t.Fatalf("at %v: %v, want %v", d, got, kinds)
		}
	}
	t.Run("finished in 20 minutes", func(t *testing.T) {
		w := setup(t)
		want(t, w, 0)
		assign(t, w)
		for _, d := range []time.Duration{30 * time.Second, 3 * time.Minute, 10 * time.Minute, 20 * time.Minute} {
			want(t, w, d)
		}
		report(t, w, fmt.Sprintf(`{"generation":%d}`, w.gen), w.r.t0.Add(20*time.Minute))
		want(t, w, 20*time.Minute+time.Second)
		// Done: the next silence is no work.
		want(t, w, 23*time.Minute-time.Second)
		want(t, w, 23*time.Minute, "node.down")
	})
	t.Run("never finished", func(t *testing.T) {
		w := setup(t)
		assign(t, w)
		want(t, w, 30*time.Second)
		want(t, w, 15*time.Minute)
		assign(t, w) // more work does not start the time again
		want(t, w, 30*time.Second+nodeWorkMax-time.Second)
		want(t, w, 30*time.Second+nodeWorkMax, "node.down")
	})
	// An agent that polls while it applies gets no such time: silent, it is
	// gone. Until it polls after a start, nothing says that it does.
	for _, alive := range []string{aliveYes, aliveApplying} {
		t.Run("the agent polls while it applies: "+alive, func(t *testing.T) {
			w := setup(t)
			w.r.svc.follow.seen(nodeKey(w.r.nodeID), "", alive, time.Now())
			want(t, w, 0)
			assign(t, w)
			want(t, w, 30*time.Second)
			want(t, w, nodeDownAfter-time.Second)
			want(t, w, nodeDownAfter, "node.down")
		})
	}
	t.Run("refused", func(t *testing.T) {
		w := setup(t)
		assign(t, w)
		want(t, w, 30*time.Second)
		report(t, w, fmt.Sprintf(`{"generation":0,"seen":%d}`, w.gen), w.r.t0.Add(time.Minute))
		want(t, w, 2*time.Minute)
		want(t, w, 4*time.Minute, "node.down")
	})
	t.Run("silent before it was given any", func(t *testing.T) {
		w := setup(t)
		want(t, w, 0)
		want(t, w, 2*time.Minute)
		assign(t, w)
		want(t, w, 2*time.Minute+30*time.Second)
		want(t, w, 3*time.Minute, "node.down")
	})
	t.Run("SheerGlass restarts meanwhile", func(t *testing.T) {
		w := setup(t)
		assign(t, w)
		want(t, w, 30*time.Second)
		restartWatch(w.r.svc)
		want(t, w, 10*time.Minute)
		want(t, w, 15*time.Minute)
		want(t, w, nodeWorkMax-time.Second)
		want(t, w, nodeWorkMax, "node.down")
	})
}

// A node that never polled is not watched.
func TestNodeNeverSeenNotDown(t *testing.T) {
	r := newRouteFixture(t, nil)
	if err := r.st.TouchNode(context.Background(), r.nodeID, time.Time{}); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, r.t0)
	if es := pendingOf(t, r.fixture, org, false, notify.NodeDown); len(es) != 0 {
		t.Fatalf("node.down for a node never seen: %+v", es)
	}
}

// backupWatchFixture deploys galerie with spec (daily backups at 03:00: db
// and media to local); it returns the fixture and galerie's id.
func backupWatchFixture(t *testing.T, spec string) (*fixture, string) {
	t.Helper()
	f := newBackupFixture(t, b2Conf)
	if _, err := f.owner.Deploy(context.Background(), "galerie", spec, galerieImages); err != nil {
		t.Fatal(err)
	}
	return f, appID(t, f, "galerie")
}

// missed is org's pending backup.missed events of subject.
func missed(t *testing.T, f *fixture, subject string) []store.NotifyEvent {
	t.Helper()
	var out []store.NotifyEvent
	for _, e := range pendingOf(t, f, org, false, notify.BackupMissed) {
		if e.Subject == subject {
			out = append(out, e)
		}
	}
	return out
}

// A daily backup whose last run was 49 hours ago is not missed; at 50h01m
// (its day and 26 hours) it is, raised once, and again only a day after it
// was sent. Its subject is <resource>@<target>, as backup.failed's.
func TestBackupMissed(t *testing.T) {
	f, id := backupWatchFixture(t, galerieSpec(t))
	svc := f.srv.Service()
	ctx := context.Background()
	last := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, OK: true, At: last}); err != nil {
		t.Fatal(err)
	}
	// The run's backup.recovered is routed when it is raised (it closes
	// nothing).
	routeAt(t, svc, last)
	watchAt(t, svc, last.Add(49*time.Hour))
	if es := missed(t, f, "db@local"); len(es) != 0 {
		t.Fatalf("missed at 49h: %+v", es)
	}
	at := last.Add(50*time.Hour + time.Minute)
	watchAt(t, svc, at)
	es := missed(t, f, "db@local")
	if len(es) != 1 {
		t.Fatalf("missed at 50h01m: %+v", es)
	}
	if e := es[0]; e.AppID != id || e.App != "galerie" || e.Title != "galerie: no backup of db@local for over a day" {
		t.Errorf("backup.missed = %+v", e)
	}
	routeAt(t, svc, at)
	for _, d := range []time.Duration{10 * time.Minute, 12 * time.Hour, 22 * time.Hour} {
		watchAt(t, svc, at.Add(d))
		if es := missed(t, f, "db@local"); len(es) != 0 {
			t.Fatalf("missed again %v after it was sent: %+v", d, es)
		}
	}
	watchAt(t, svc, at.Add(24*time.Hour))
	if es := missed(t, f, "db@local"); len(es) != 1 {
		t.Fatalf("not sent again a day later: %+v", es)
	}
}

// A job with no run yet is missed once the watcher first saw it its period
// and 26 hours ago; the first-seen time is kept by the app's id.
func TestBackupMissedNeverRun(t *testing.T) {
	f, id := backupWatchFixture(t, galerieSpec(t))
	svc := f.srv.Service()
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	watchAt(t, svc, t0)
	if es := missed(t, f, "db@local"); len(es) != 0 {
		t.Fatalf("missed when first seen: %+v", es)
	}
	st, found, err := allApps(f.st, org).NotifyStateOf(context.Background(), "seen/"+id+"/db@local")
	if err != nil || !found || !st.PendingSince.Equal(t0) {
		t.Fatalf("first-seen state = %+v found %v err %v", st, found, err)
	}
	watchAt(t, svc, t0.Add(50*time.Hour))
	if es := missed(t, f, "db@local"); len(es) != 0 {
		t.Fatalf("missed at exactly 50h: %+v", es)
	}
	watchAt(t, svc, t0.Add(50*time.Hour+10*time.Minute))
	if es := missed(t, f, "db@local"); len(es) != 1 {
		t.Fatalf("not missed 50h10m after first seen: %+v", es)
	}
}

// A backup on weekdays only is not missed over the weekend: it is due at its
// next fire, Monday's, and missed a day and 2 hours after that.
func TestWeekdayBackupNotMissedAtTheWeekend(t *testing.T) {
	spec := strings.Replace(galerieSpec(t), "  db:\n    postgres: \"17\"\n", "  db:\n    postgres: \"17\"\n    backup:\n      schedule: \"0 2 * * 1-5\"\n", 1)
	if !strings.Contains(spec, "1-5") {
		t.Fatal("no schedule in the spec")
	}
	f, _ := backupWatchFixture(t, spec)
	svc := f.srv.Service()
	ctx := context.Background()
	friday := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, OK: true, At: friday}); err != nil {
		t.Fatal(err)
	}
	routeAt(t, svc, friday)
	for _, d := range []time.Duration{51 * time.Hour, 72 * time.Hour, 3*24*time.Hour + 26*time.Hour} { // Sunday 05:00, Monday 02:00, Tuesday 04:00
		watchAt(t, svc, friday.Add(d))
		if es := missed(t, f, "db@local"); len(es) != 0 {
			t.Fatalf("missed %v after Friday's backup: %+v", d, es)
		}
	}
	watchAt(t, svc, friday.Add(3*24*time.Hour+27*time.Hour)) // the watch runs once an hour
	if es := missed(t, f, "db@local"); len(es) != 1 {
		t.Fatalf("Monday's backup not missed on Tuesday: %+v", es)
	}
}

// A run dated ahead of the server's clock is stored at the server's now: it
// stands for the newest run no longer than a real one, and backup.missed
// comes as it would.
func TestFutureRunStoredAtNow(t *testing.T) {
	f, _ := backupWatchFixture(t, galerieSpec(t))
	svc := f.srv.Service()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, OK: true, At: now.Add(10 * 365 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rs, err := runs(ctx, allApps(f.st, org), "galerie", "db")
	if err != nil || len(rs) != 1 || !rs[0].At.Equal(now) {
		t.Fatalf("runs = %+v, %v; want one at %v", rs, err, now)
	}
	routeAt(t, svc, now)
	watchAt(t, svc, now.Add(51*time.Hour))
	if es := missed(t, f, "db@local"); len(es) != 1 {
		t.Fatalf("not missed two days later: %+v", es)
	}
}

// A backup turned off is never missed, even with targets.
func TestBackupMissedSkipsOffJobs(t *testing.T) {
	f, _ := backupWatchFixture(t, galerieSpec(t))
	svc := f.srv.Service()
	ctx := context.Background()
	a, err := svc.assignment(ctx, f.nodeID)
	if err != nil || a == nil {
		t.Fatalf("assignment %v: %v", a, err)
	}
	for i := range a.Backups {
		if a.Backups[i].Resource == "db" {
			a.Backups[i].Off = true
		}
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.PutAssignment(ctx, f.nodeID, b); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	watchAt(t, svc, t0)
	watchAt(t, svc, t0.Add(10*24*time.Hour))
	if es := missed(t, f, "db@local"); len(es) != 0 {
		t.Fatalf("a turned-off backup was missed: %+v", es)
	}
	if es := missed(t, f, "media@local"); len(es) != 1 {
		t.Fatalf("media (still on) not missed: %+v", es)
	}
}

// schedulePeriod is the gap between two fires, in UTC.
func TestSchedulePeriod(t *testing.T) {
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	for spec, want := range map[string]time.Duration{
		"0 3 * * *": 24 * time.Hour, "*/15 * * * *": 15 * time.Minute, "0 4 * * 0": 7 * 24 * time.Hour,
		"@every 6h": 6 * time.Hour, "@daily": 24 * time.Hour,
	} {
		if got, ok := schedulePeriod(spec, at); !ok || got != want {
			t.Errorf("schedulePeriod(%q) = %v %v, want %v", spec, got, ok, want)
		}
	}
	if _, ok := schedulePeriod("not a schedule", at); ok {
		t.Error("a bad schedule has a period")
	}
}

// A token expiring in 6 days raises token.expiring once over three hourly
// checks; an agent's token (of a grant) never does, nor one expiring in
// 8 days, one already expired, or a 12-hour sign-in token.
func TestTokenExpiringOnce(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	sc := allApps(r.st, r.o1)
	for _, tok := range []store.APIToken{
		{Hash: "h-ci", ID: "tokci", Kind: kindIntegration, Name: "ci", CreatedAt: r.t0.Add(-30 * 24 * time.Hour), ExpiresAt: r.t0.Add(6 * 24 * time.Hour)},
		{Hash: "h-agent", ID: "tokagent", Kind: kindAgent, Name: "helper", GrantID: "grant-1", AccountID: r.people["o1-owner"].ID,
			ExpiresAt: r.t0.Add(time.Hour)},
		{Hash: "h-later", ID: "toklater", Kind: kindIntegration, Name: "later", CreatedAt: r.t0.Add(-30 * 24 * time.Hour), ExpiresAt: r.t0.Add(8 * 24 * time.Hour)},
		{Hash: "h-gone", ID: "tokgone", Kind: kindIntegration, Name: "gone", CreatedAt: r.t0.Add(-30 * 24 * time.Hour), ExpiresAt: r.t0.Add(-time.Hour)},
		{Hash: "h-signin", ID: "toksignin", Kind: kindPersonal, Name: "signin", AccountID: r.people["o1-owner"].ID,
			CreatedAt: r.t0, ExpiresAt: r.t0.Add(12 * time.Hour)},
	} {
		if _, err := sc.PutAPIToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	var raised []store.NotifyEvent
	for i := range 3 {
		now := r.t0.Add(time.Duration(i) * time.Hour)
		watchAt(t, r.svc, now)
		raised = append(raised, pendingOf(t, r.fixture, r.o1, false, notify.TokenExpiring)...)
		routeAt(t, r.svc, now)
	}
	if len(raised) != 1 {
		t.Fatalf("token.expiring raised %d times: %+v", len(raised), raised)
	}
	if e := raised[0]; e.Subject != "ci (tokci)" || e.AppID != "" || !strings.HasPrefix(e.Title, "token ci (tokci) expires 2026-12-21") {
		t.Errorf("token.expiring = %+v", e)
	}
}

// selfSigned is a certificate for host that expires at notAfter.
func selfSigned(t *testing.T, host string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// entryServer is a local TLS listener serving cert, standing in for the
// public entry's Caddy; it returns its address.
func entryServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

const entryHost = "entry.example.net"

// directFixture is a route fixture whose public entry is in direct mode on
// entryHost.
func directFixture(t *testing.T) *routeFixture {
	t.Helper()
	return newRouteFixture(t, func(c *fixtureConf) {
		c.Settings["public.mode"] = "direct"
		c.Settings["public.hostname"] = entryHost
	})
}

// In direct mode, a certificate that expires in 10 days raises
// cert.expiring, a box event; one that expires in 30 days does not.
func TestCertExpiring(t *testing.T) {
	t.Run("10 days", func(t *testing.T) {
		r := directFixture(t)
		r.svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, r.t0.Add(10*24*time.Hour)))
		watchAt(t, r.svc, r.t0)
		es := pendingOf(t, r.fixture, org, true, notify.CertExpiring)
		if len(es) != 1 {
			t.Fatalf("cert.expiring = %+v", es)
		}
		if e := es[0]; !e.Box || e.Subject != entryHost || e.Title != "certificate for "+entryHost+" expires 2026-12-25" {
			t.Errorf("cert.expiring = %+v", e)
		}
		if es := pendingOf(t, r.fixture, org, false, notify.CertExpiring); len(es) != 0 {
			t.Errorf("cert.expiring in the organisation's own outbox: %+v", es)
		}
	})
	t.Run("30 days", func(t *testing.T) {
		r := directFixture(t)
		r.svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, r.t0.Add(30*24*time.Hour)))
		watchAt(t, r.svc, r.t0)
		if es := pendingOf(t, r.fixture, org, true, notify.CertExpiring); len(es) != 0 {
			t.Fatalf("cert.expiring for a 30-day certificate: %+v", es)
		}
	})
	// The date comes from an older read: the alert says from when, as the
	// certificate may have been renewed since.
	t.Run("from an older read", func(t *testing.T) {
		r := directFixture(t)
		r.svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, r.t0.Add(20*24*time.Hour)))
		watchAt(t, r.svc, r.t0)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		r.svc.watch.certAddr = l.Addr().String()
		l.Close()
		watchAt(t, r.svc, r.t0.Add(10*24*time.Hour))
		es := pendingOf(t, r.fixture, org, true, notify.CertExpiring)
		if len(es) != 1 {
			t.Fatalf("cert.expiring = %+v", es)
		}
		if want := "last read on " + r.t0.UTC().Format(time.DateOnly); !strings.Contains(es[0].Body, want) {
			t.Errorf("body = %q, want %q in it", es[0].Body, want)
		}
	})
	t.Run("not direct", func(t *testing.T) {
		r := newRouteFixture(t, nil)
		r.svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, r.t0.Add(24*time.Hour)))
		watchAt(t, r.svc, r.t0)
		if es := pendingOf(t, r.fixture, org, true, notify.CertExpiring); len(es) != 0 {
			t.Fatalf("cert.expiring with the public entry off: %+v", es)
		}
	})
	t.Run("no entry", func(t *testing.T) {
		r := directFixture(t)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		r.svc.watch.certAddr = l.Addr().String()
		l.Close()
		buf := captureLog(t)
		watchAt(t, r.svc, r.t0)
		watchAt(t, r.svc, r.t0.Add(certEvery))
		if es := pendingOf(t, r.fixture, org, true, notify.CertExpiring); len(es) != 0 {
			t.Fatalf("cert.expiring on a failed read: %+v", es)
		}
		if n := strings.Count(buf.String(), "could not read the certificate of "+entryHost); n != 1 {
			t.Errorf("logged %d times: %q", n, buf.String())
		}
	})
}

// upgrade.available, a box event, is raised once per version.
func TestUpgradeAvailableOncePerVersion(t *testing.T) {
	r := newRouteFixture(t, nil)
	svc := r.svc
	svc.version = "v0.17.3"
	seen := func(v ...string) {
		svc.latestCache.mu.Lock()
		svc.latestCache.versions, svc.latestCache.okAt = v, time.Now()
		svc.latestCache.mu.Unlock()
	}
	seen("v0.18.0")
	var raised []string
	for i := range 6 {
		now := r.t0.Add(time.Duration(i) * time.Hour)
		switch i {
		case 2:
			seen("v0.18.1")
		case 3: // a patch of the running minor, beside the newest release
			seen("v0.18.1", "v0.17.4")
		case 5:
			seen("v0.17.4", "v0.17.5", "v0.18.1")
		}
		watchAt(t, svc, now)
		for _, e := range pendingOf(t, r.fixture, org, true, notify.UpgradeAvailable) {
			if !e.Box || e.Title != "SheerGlass "+e.Subject+" is available" {
				t.Errorf("upgrade.available = %+v", e)
			}
			raised = append(raised, e.Subject)
		}
		routeAt(t, svc, now)
	}
	if strings.Join(raised, ",") != "v0.18.0,v0.18.1,v0.17.4,v0.17.5" {
		t.Fatalf("upgrade.available raised for %v", raised)
	}
}

// A watch that panics is reported as an error; the others still run, and
// the watcher runs again.
func TestNotifyWatchRecoversPanics(t *testing.T) {
	r := newRouteFixture(t, nil)
	err := r.svc.watchSafely(context.Background(), "boom", r.t0, func(context.Context, time.Time) error { panic("boom secret") })
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("watchSafely = %v", err)
	}
	if err := r.st.TouchNode(context.Background(), r.nodeID, r.t0); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, r.t0)
	watchAt(t, r.svc, r.t0.Add(time.Hour))
	if es := pendingOf(t, r.fixture, org, false, notify.NodeDown); len(es) != 1 {
		t.Fatalf("node.down after a panic: %+v", es)
	}
}

// A best-effort node that stops polling is down as a warning; its return
// still raises node.recovered.
func TestNodeDownBestEffortIsWarning(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	if _, err := store.Unscoped(r.st, "test: a best-effort node").ExecContext(ctx,
		`UPDATE nodes SET availability='best-effort' WHERE id=?`, r.nodeID); err != nil {
		t.Fatal(err)
	}
	if err := r.st.TouchNode(ctx, r.nodeID, r.t0); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, r.t0)
	down := r.t0.Add(3 * time.Minute)
	watchAt(t, r.svc, down)
	es := pendingOf(t, r.fixture, org, false, notify.NodeDown)
	if len(es) != 1 || es[0].Severity != string(notify.Warning) {
		t.Fatalf("node.down = %+v", es)
	}
	routeAt(t, r.svc, down)
	back := down.Add(time.Minute)
	if err := r.st.TouchNode(ctx, r.nodeID, back); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, back)
	rec := pendingOf(t, r.fixture, org, false, notify.NodeRecovered)
	if len(rec) != 1 {
		t.Fatalf("node.recovered = %+v", rec)
	}
	routeAt(t, r.svc, back)
}

// The 15-minute flap hold, through the watcher: a node down (sent), back,
// and down again 4 minutes after the alert is held; the held alert is sent
// once, 15 minutes after the first.
func TestNodeFlapHeldThroughWatcher(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	if err := r.st.GrantNode(ctx, r.nodeID, r.o1, "test", r.t0); err != nil {
		t.Fatal(err)
	}
	count := func(now time.Time) int {
		t.Helper()
		watchAt(t, r.svc, now)
		n := len(pendingOf(t, r.fixture, r.o1, false, notify.NodeDown))
		routeAt(t, r.svc, now)
		return n
	}
	if err := r.st.TouchNode(ctx, r.nodeID, r.t0); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, r.t0)
	first := r.t0.Add(3 * time.Minute)
	if n := count(first); n != 1 {
		t.Fatalf("first node.down raised %d times", n)
	}
	// Back a minute later: the recovery closes the alert.
	if err := r.st.TouchNode(ctx, r.nodeID, first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	watchAt(t, r.svc, first.Add(time.Minute))
	if rec := pendingOf(t, r.fixture, r.o1, false, notify.NodeRecovered); len(rec) != 1 {
		t.Fatalf("node.recovered = %+v", rec)
	}
	routeAt(t, r.svc, first.Add(time.Minute))
	// Down again 4 minutes after the alert: held for the window.
	total := 0
	for _, d := range []time.Duration{4 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15*time.Minute - time.Second} {
		total += count(first.Add(d))
	}
	if total != 0 {
		t.Fatalf("node.down raised %d times within 15 minutes of the alert", total)
	}
	for _, d := range []time.Duration{15 * time.Minute, 15*time.Minute + 30*time.Second, time.Hour} {
		total += count(first.Add(d))
	}
	if total != 1 {
		t.Fatalf("held node.down raised %d times after the window, want 1", total)
	}
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); len(got) != 3 {
		t.Errorf("inbox = %v, want down, recovered, down", got)
	}
}
