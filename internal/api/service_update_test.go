package api

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

type updFixture struct {
	*fixture
	paths UpdatePaths
	wants string // what says that the check's path unit is enabled
}

func newUpdateFixture(t *testing.T, running string, extra map[string]any) *updFixture {
	t.Helper()
	return newUpdateFixtureWith(t, running, extra, "")
}

// newUpdateFixtureWith also gives the server a release.yaml path for its
// on-demand release check.
func newUpdateFixtureWith(t *testing.T, running string, extra map[string]any, releaseConfig string) *updFixture {
	t.Helper()
	dir := t.TempDir()
	paths := UpdatePaths{Request: filepath.Join(dir, "state", "upgrade-request.json"),
		Status: filepath.Join(dir, "root", "status.json"), Latest: filepath.Join(dir, "root", "latest.json"),
		Security: filepath.Join(dir, "root", "security.json"), ReleaseConfig: releaseConfig}
	for _, p := range []string{paths.Request, paths.Status} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Version, c.UpdatePaths = running, paths
		for k, v := range extra {
			c.Settings[k] = v
		}
	})
	return &updFixture{fixture: f, paths: paths}
}

func (u *updFixture) latest(t *testing.T, v string) {
	t.Helper()
	if err := upgrade.WriteLatest(u.paths.Latest, upgrade.Latest{Version: v, CheckedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
}

func (u *updFixture) status(t *testing.T, state, to string, at time.Time) {
	t.Helper()
	if err := upgrade.WriteStatus(u.paths.Status, upgrade.Status{State: state, From: "v0.4.0", To: to, At: at}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateInfoWithMissingFiles(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	info, err := u.owner.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Running != "v0.4.0" || info.Latest != "" || info.Pending != nil || info.Last != nil || info.AutoPatch || !info.CheckedAt.IsZero() {
		t.Fatalf("info = %+v", info)
	}
}

func TestUpdateInfoReportsFilesAndSurvivesCorruptOnes(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.latest(t, "v0.4.1")
	u.status(t, upgrade.StateFetching, "v0.4.1", time.Now().UTC())
	if err := upgrade.WriteRequest(u.paths.Request, upgrade.Request{Version: "v0.4.1", By: "owner"}); err != nil {
		t.Fatal(err)
	}
	info, err := u.owner.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Latest != "v0.4.1" || info.CheckedAt.IsZero() || info.Pending == nil || info.Pending.Version != "v0.4.1" ||
		info.Last == nil || info.Last.State != upgrade.StateFetching || !info.AutoPatch {
		t.Fatalf("info = %+v", info)
	}
	for _, p := range []string{u.paths.Latest, u.paths.Status, u.paths.Request} {
		if err := os.WriteFile(p, []byte("{garbage"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	info, err = u.owner.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Latest != "" || info.Last != nil || info.Pending != nil {
		t.Fatalf("corrupt files reported: %+v", info)
	}
}

func TestUpdateInfoWithoutPaths(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Version = "v0.4.0" })
	info, err := f.owner.Update(context.Background())
	if err != nil || info.Running != "v0.4.0" || info.Pending != nil {
		t.Fatalf("info = %+v, %v", info, err)
	}
	err = f.owner.RequestUpdate(context.Background(), "v0.4.1")
	wantStatus(t, err, http.StatusBadGateway)
}

func TestRequestUpdateWritesAnAuditedRequest(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	if err := u.owner.RequestUpdate(context.Background(), "v0.4.2"); err != nil {
		t.Fatal(err)
	}
	req, err := upgrade.ReadRequest(u.paths.Request)
	if err != nil {
		t.Fatal(err)
	}
	if req.Version != "v0.4.2" || req.Auto || req.By != "owner" {
		t.Fatalf("request = %+v", req)
	}
	if fi, _ := os.Stat(u.paths.Request); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	es := auditActions(t, u.fixture, "upgrade.requested")
	if len(es) != 1 || es[0].Data["version"] != "v0.4.2" || es[0].Data["auto"] != false || es[0].Actor != "owner" {
		t.Fatalf("audit = %+v", es)
	}
}

func TestRequestUpdateRefusals(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil)
	for _, v := range []string{"", "v0.4", "0.4.1", "v0.4.1-rc1", "v0.4.1+x", "../x", "v0.4.0", "v0.3.9", "v0.1.0"} {
		wantStatus(t, u.owner.RequestUpdate(ctx, v), http.StatusBadRequest)
	}
	if _, err := os.Stat(u.paths.Request); err == nil {
		t.Fatal("a refused request was written")
	}
	if n := len(auditActions(t, u.fixture, "upgrade.requested")); n != 0 {
		t.Fatalf("%d audit entries for refused requests", n)
	}

	// A pending request.
	if err := upgrade.WriteRequest(u.paths.Request, upgrade.Request{Version: "v0.4.1"}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, u.owner.RequestUpdate(ctx, "v0.4.2"), http.StatusConflict)
	os.Remove(u.paths.Request)

	// A running upgrade, fresh and stale.
	for _, st := range []string{upgrade.StateFetching, upgrade.StateVerified, upgrade.StateUpgrading} {
		u.status(t, st, "v0.4.1", time.Now().UTC().Add(-5*time.Minute))
		wantStatus(t, u.owner.RequestUpdate(ctx, "v0.4.2"), http.StatusConflict)
	}
	u.status(t, upgrade.StateUpgrading, "v0.4.1", time.Now().UTC().Add(-31*time.Minute))
	wantStatus(t, u.owner.RequestUpdate(ctx, "v0.4.2"), http.StatusConflict)
	u.status(t, upgrade.StateUpgrading, "v0.4.1", time.Now().UTC().Add(-76*time.Minute))
	if err := u.owner.RequestUpdate(ctx, "v0.4.2"); err != nil {
		t.Fatalf("stale running status blocked a request: %v", err)
	}
	os.Remove(u.paths.Request)
	// Cut off while the clock was ahead.
	for _, st := range []string{upgrade.StateFetching, upgrade.StateVerified, upgrade.StateUpgrading} {
		u.status(t, st, "v0.4.2", time.Now().UTC().Add(720*time.Hour))
		if err := u.owner.RequestUpdate(ctx, "v0.4.2"); err != nil {
			t.Fatalf("%s from the future blocked a request: %v", st, err)
		}
		os.Remove(u.paths.Request)
	}
	for _, st := range []string{upgrade.StateFailed, upgrade.StateRolledBack, upgrade.StateCompleted, upgrade.StateRequested} {
		u.status(t, st, "v0.4.1", time.Now().UTC())
		if err := u.owner.RequestUpdate(ctx, "v0.4.2"); err != nil {
			t.Fatalf("%s blocked a request: %v", st, err)
		}
		os.Remove(u.paths.Request)
	}
}

func TestRequestUpdateRefusesABuildWithoutAReleaseVersion(t *testing.T) {
	for _, v := range []string{"dev", "v0.4.1+3.gabc.dirty", ""} {
		u := newUpdateFixture(t, v, nil)
		wantStatus(t, u.owner.RequestUpdate(context.Background(), "v0.9.0"), http.StatusConflict)
		if _, err := u.owner.Update(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpdateRoutesAreOwnerOnly(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	_, err := u.node.Update(context.Background())
	wantStatus(t, err, http.StatusForbidden)
	wantStatus(t, u.node.RequestUpdate(context.Background(), "v0.4.1"), http.StatusForbidden)
	_, err = NewClient(u.http.URL, "").Update(context.Background())
	wantStatus(t, err, http.StatusUnauthorized)
}

func TestStatusWarnsOfANewerRelease(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	find := func() *Warning {
		st, err := u.owner.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range st.Warnings {
			if w.Kind == WarnUpdateAvailable {
				return &w
			}
		}
		return nil
	}
	if find() != nil {
		t.Fatal("warned with no latest")
	}
	u.latest(t, "v0.4.0")
	if find() != nil {
		t.Fatal("warned for the running version")
	}
	u.latest(t, "v0.3.0")
	if find() != nil {
		t.Fatal("warned for an older version")
	}
	u.latest(t, "v0.5.0")
	if w := find(); w == nil || w.Message != "SheerGlass v0.5.0 is available (running v0.4.0)" {
		t.Fatalf("warning = %+v", w)
	}
}

func TestAutoPatchDecision(t *testing.T) {
	now := time.Now()
	failed := func(to string) *upgrade.Status { return &upgrade.Status{State: upgrade.StateFailed, To: to, At: now} }
	rolled := func(to string) *upgrade.Status {
		return &upgrade.Status{State: upgrade.StateRolledBack, To: to, At: now}
	}
	for _, c := range []struct {
		name        string
		running     string
		published   string // separated by spaces
		last        *upgrade.Status
		pending, on bool
		want        string
	}{
		{"newer patch", "v0.4.0", "v0.4.1", nil, false, true, "v0.4.1"},
		{"setting off", "v0.4.0", "v0.4.1", nil, false, false, ""},
		{"pending request", "v0.4.0", "v0.4.1", nil, true, true, ""},
		{"same version", "v0.4.1", "v0.4.1", nil, false, true, ""},
		{"older latest", "v0.4.2", "v0.4.1", nil, false, true, ""},
		{"newer minor", "v0.4.0", "v0.5.0", nil, false, true, ""},
		{"newer major", "v0.4.0", "v1.4.1", nil, false, true, ""},
		{"the newest of several patches", "v0.4.0", "v0.4.1 v0.4.10 v0.4.9", nil, false, true, "v0.4.10"},
		{"patch beside a newer minor", "v0.4.0", "v0.5.1 v0.4.3 v0.5.0", nil, false, true, "v0.4.3"},
		{"older patch beside a newer minor", "v0.4.3", "v0.5.1 v0.4.3 v0.4.2", nil, false, true, ""},
		{"failed newest patch, an older one untried", "v0.4.0", "v0.4.1 v0.4.2", failed("v0.4.2"), false, true, ""},
		{"no latest", "v0.4.0", "", nil, false, true, ""},
		{"invalid latest", "v0.4.0", "v0.4.1-rc1", nil, false, true, ""},
		{"dev build", "dev", "v0.4.1", nil, false, true, ""},
		{"dirty build", "v0.4.0+3.gabc.dirty", "v0.4.1", nil, false, true, ""},
		{"failed same version", "v0.4.0", "v0.4.2", failed("v0.4.2"), false, true, ""},
		{"rolled back same version", "v0.4.0", "v0.4.2", rolled("v0.4.2"), false, true, ""},
		{"failed older attempt", "v0.4.0", "v0.4.2", failed("v0.4.1"), false, true, "v0.4.2"},
		{"completed same version", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateCompleted, To: "v0.4.2"}, false, true, ""},
		{"completed unrelated", "v0.4.1", "v0.4.2", &upgrade.Status{State: upgrade.StateCompleted, From: "v0.4.0", To: "v0.4.1"}, false, true, "v0.4.2"},
		{"completed to newer than running", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateCompleted, From: "v0.4.0", To: "v0.4.1"}, false, true, ""},
		{"manual rollback from the candidate", "v0.4.1", "v0.4.2", &upgrade.Status{State: upgrade.StateRolledBack, From: "v0.4.2", To: "v0.4.1"}, false, true, ""},
		{"failed from the candidate", "v0.4.1", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.2", To: "v0.4.1"}, false, true, ""},
		{"stale running upgrade", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateUpgrading, To: "v0.4.1", At: now.Add(-76 * time.Minute)}, false, true, "v0.4.2"},
		{"running upgrade", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateUpgrading, To: "v0.4.1", At: now}, false, true, ""},
		// A failure before anything changed (no backup) is retried a day later.
		{"pre-change failure, fresh", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(-23 * time.Hour)}, false, true, ""},
		{"pre-change failure, from when the clock was ahead", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(720 * time.Hour)}, false, true, "v0.4.2"},
		{"pre-change failure, a little ahead", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(time.Minute)}, false, true, ""},
		{"failure with a backup, from when the clock was ahead", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", Backup: "/b", At: now.Add(720 * time.Hour)}, false, true, ""},
		{"cut off while the clock was ahead", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFetching, From: "v0.4.0", To: "v0.4.2", At: now.Add(720 * time.Hour)}, false, true, "v0.4.2"},
		{"pre-change failure, a day old", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(-24 * time.Hour)}, false, true, "v0.4.2"},
		{"pre-change failure, older", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(-72 * time.Hour)}, false, true, "v0.4.2"},
		{"failure with a backup, old", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", Backup: "/b", At: now.Add(-72 * time.Hour)}, false, true, ""},
		{"rolled back, old", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateRolledBack, From: "v0.4.0", To: "v0.4.2", Backup: "/b", At: now.Add(-72 * time.Hour)}, false, true, ""},
		{"failed from the candidate, old", "v0.4.1", "v0.4.2", &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.2", To: "v0.4.1", At: now.Add(-72 * time.Hour)}, false, true, ""},
		{"completed same version, old", "v0.4.0", "v0.4.2", &upgrade.Status{State: upgrade.StateCompleted, To: "v0.4.2", At: now.Add(-72 * time.Hour)}, false, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if upgrade.Outdated(c.last, now) {
				c.last.State, c.last.CutOffIn = upgrade.StateFailed, c.last.State // as lastUpgrade gives it
			}
			got, ok := autoPatchDecision(c.running, strings.Fields(c.published), c.last, c.pending, c.on, now, nil)
			if got != c.want || ok != (c.want != "") {
				t.Fatalf("got %q, %v; want %q", got, ok, c.want)
			}
		})
	}
}

func TestAutoUpdateWritesAnAutoRequestAndAuditsIt(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.latest(t, "v0.4.3")
	v, err := u.srv.Service().AutoUpdate(ctx, org)
	if err != nil || v != "v0.4.3" {
		t.Fatalf("AutoUpdate = %q, %v", v, err)
	}
	req, err := upgrade.ReadRequest(u.paths.Request)
	if err != nil || !req.Auto || req.By != "auto" || req.Version != "v0.4.3" {
		t.Fatalf("request = %+v, %v", req, err)
	}
	es := auditActions(t, u.fixture, "upgrade.requested")
	if len(es) != 1 || es[0].Actor != "system" || es[0].Data["auto"] != true || es[0].Source != "system" {
		t.Fatalf("audit = %+v", es)
	}
	// A pending request: nothing more.
	if v, err := u.srv.Service().AutoUpdate(ctx, org); err != nil || v != "" {
		t.Fatalf("second AutoUpdate = %q, %v", v, err)
	}

	off := newUpdateFixture(t, "v0.4.0", nil)
	off.latest(t, "v0.4.3")
	if v, err := off.srv.Service().AutoUpdate(ctx, org); err != nil || v != "" {
		t.Fatalf("with the setting off: %q, %v", v, err)
	}
	if _, err := os.Stat(off.paths.Request); err == nil {
		t.Fatal("request written with the setting off")
	}
}

func TestUpdatesBelongToTheDefaultOrg(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.latest(t, "v0.5.0")
	svc := u.srv.Service()
	other := Actor{Org: "other", Name: "owner", Source: "cli"}
	if err := svc.RequestUpdate(ctx, other, "v0.4.1"); err == nil || errCode(err) != http.StatusForbidden {
		t.Fatalf("other org request: %v", err)
	}
	if _, err := os.Stat(u.paths.Request); err == nil {
		t.Fatal("request written for another org")
	}
	info, err := svc.UpdateInfo(ctx, other)
	if err != nil || info.Running != "v0.4.0" || info.Latest != "" || info.Pending != nil || info.Last != nil {
		t.Fatalf("other org info = %+v, %v", info, err)
	}
	if v, err := svc.AutoUpdate(ctx, "other"); err != nil || v != "" {
		t.Fatalf("other org auto = %q, %v", v, err)
	}
	if w := svc.updateWarning("other"); len(w) != 0 {
		t.Fatalf("other org warning = %+v", w)
	}
	if w := svc.updateWarning(org); len(w) != 1 {
		t.Fatalf("default org warning = %+v", w)
	}
}

func TestUpdateRouteBodies(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	post := func(body string) int {
		req, _ := http.NewRequest(http.MethodPost, u.http.URL+"/v1/update", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+u.owner.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, body := range []string{`{`, `not json`, `{"version":"v0.4.1","extra":1}`, `{"version":" v0.4.1"}`} {
		if c := post(body); c != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, c)
		}
	}
	if c := post(`{"version":"v0.4.1"}`); c != http.StatusAccepted {
		t.Fatalf("good request: %d, want 202", c)
	}
}

func errCode(err error) int { code, _ := ErrorStatus(err); return code }

func TestUpdateRouteRefusesAnotherOrgsOwner(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil)
	tok, err := CreateLegacyOwnerToken(ctx, u.st, u.log, "other")
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(u.http.URL, tok)
	wantStatus(t, c.RequestUpdate(ctx, "v0.4.1"), http.StatusForbidden)
	info, err := c.Update(ctx)
	if err != nil || info.Running != "v0.4.0" || info.Latest != "" {
		t.Fatalf("info = %+v, %v", info, err)
	}
}

func TestNewestPatch(t *testing.T) {
	for _, c := range []struct{ running, published, want string }{
		{"v0.18.0", "v0.18.4 v0.19.2 v0.18.5 v0.17.9 v1.18.7", "v0.18.5"},
		{"v0.18.5", "v0.18.4 v0.18.5 v0.19.0", ""},
		{"v0.18.0", "v0.18.6-rc1 v0.18.5+x nightly v0.18.7.1", ""},
		{"v0.18.0", "", ""},
		{"dev", "v0.18.5", ""},
		{"v0.18.0+3.gabc.dirty", "v0.18.5", ""},
		{"", "v0.18.5", ""},
	} {
		if got := newestPatch(c.running, strings.Fields(c.published)); got != c.want {
			t.Errorf("newestPatch(%q, %s) = %q, want %q", c.running, c.published, got, c.want)
		}
	}
}

// A server behind a newer minor still takes the patches of its own, and
// never the minor.
func TestAutoPatchBehindANewMinor(t *testing.T) {
	auto := map[string]any{"updates.auto_patch": true}
	for list, want := range map[string]string{
		`[{"tag_name":"v0.19.2"},{"tag_name":"v0.18.5"},{"tag_name":"v0.18.4"}]`: "v0.18.5",
		`[{"tag_name":"v0.19.2"}]`: "",
	} {
		c := newCheckFixtureAuto(t, 200, list, "", auto)
		svc := c.srv.Service()
		svc.version = "v0.18.0"
		c.latestFile(t, "v0.19.2", time.Minute)
		if v, err := svc.AutoUpdate(context.Background(), org); err != nil || v != want {
			t.Errorf("%s: requested %q, %v, want %q", list, v, err, want)
		}
		req, err := upgrade.ReadRequest(c.paths.Request)
		if want == "" && err == nil || want != "" && (err != nil || req.Version != want || !req.Auto) {
			t.Errorf("%s: request %+v, %v", list, req, err)
		}
	}
}

// A patch that was rolled back is waited out: nothing is requested until a
// newer one is there, never an older one.
func TestSkippedPatch(t *testing.T) {
	now := time.Now()
	skipped := map[string]bool{"v0.18.5": true}
	last := &upgrade.Status{State: upgrade.StateRolledBack, From: "v0.18.0", To: "v0.18.5", Backup: "/b", At: now.Add(-72 * time.Hour)}
	for _, l := range []*upgrade.Status{last, nil} {
		if v, ok := autoPatchDecision("v0.18.0", []string{"v0.19.2", "v0.18.4", "v0.18.5"}, l, false, true, now, skipped); ok || v != "" {
			t.Errorf("requested %q after the rollback of v0.18.5", v)
		}
		if v, ok := autoPatchDecision("v0.18.0", []string{"v0.19.2", "v0.18.4", "v0.18.5", "v0.18.6"}, l, false, true, now, skipped); !ok || v != "v0.18.6" {
			t.Errorf("v0.18.6 published: %q, %v", v, ok)
		}
	}

	// A bad release may be withdrawn: the ones before it stay out too. The
	// last status says so as well, should skipped.json lack the version.
	byHand := &upgrade.Status{State: upgrade.StateRolledBack, From: "v0.18.5", To: "v0.18.0", At: now}
	failed := &upgrade.Status{State: upgrade.StateFailed, From: "v0.18.0", To: "v0.18.5", Backup: "/b", At: now}
	for name, tc := range map[string]struct {
		last    *upgrade.Status
		skipped map[string]bool
	}{
		"skipped":                 {nil, skipped},
		"rolled back":             {last, nil},
		"rolled back by hand":     {byHand, nil},
		"failed after its backup": {failed, nil},
	} {
		if v, ok := autoPatchDecision("v0.18.0", []string{"v0.19.2", "v0.18.4"}, tc.last, false, true, now, tc.skipped); ok || v != "" {
			t.Errorf("%s, v0.18.5 withdrawn: requested %q", name, v)
		}
		if v, ok := autoPatchDecision("v0.18.0", []string{"v0.19.2", "v0.18.4", "v0.18.6"}, tc.last, false, true, now, tc.skipped); !ok || v != "v0.18.6" {
			t.Errorf("%s, v0.18.6 published: %q, %v", name, v, ok)
		}
	}
	// A failure that changed nothing, such as a download's, holds nothing back.
	download := &upgrade.Status{State: upgrade.StateFailed, From: "v0.18.0", To: "v0.18.5", At: now}
	if v, ok := autoPatchDecision("v0.18.0", []string{"v0.18.4"}, download, false, true, now, nil); !ok || v != "v0.18.4" {
		t.Errorf("v0.18.5 failed without a backup: %q, %v", v, ok)
	}
	// One of another minor holds nothing back.
	if v, ok := autoPatchDecision("v0.18.0", []string{"v0.18.4"}, nil, false, true, now, map[string]bool{"v0.19.2": true}); !ok || v != "v0.18.4" {
		t.Errorf("v0.19.2 skipped: %q, %v", v, ok)
	}
}

func TestAutoPatchDecisionSkipsSkippedVersions(t *testing.T) {
	now := time.Now()
	skipped := map[string]bool{"v0.4.2": true}
	if v, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, nil, false, true, now, skipped); ok {
		t.Fatalf("skipped version chosen: %q", v)
	}
	// An unrelated later status does not lift the skip.
	unrelated := &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: ""}
	if _, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, unrelated, false, true, now, skipped); ok {
		t.Fatal("an unrelated status lifted the skip")
	}
	// A day-old failure that changed nothing does not override the list.
	oldFail := &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(-48 * time.Hour)}
	if _, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, oldFail, false, true, now, skipped); ok {
		t.Fatal("a skipped version was retried after a pre-change failure")
	}
	if v, ok := autoPatchDecision("v0.4.0", []string{"v0.4.3"}, nil, false, true, now, skipped); !ok || v != "v0.4.3" {
		t.Fatalf("another version: %q, %v", v, ok)
	}
}

func TestAutoUpdateHonoursTheSkipList(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.paths.Skipped = filepath.Join(filepath.Dir(u.paths.Status), "skipped.json")
	u.srv.Service().updatePaths = u.paths
	u.latest(t, "v0.4.2")
	if _, err := upgrade.AddSkipped(u.paths.Skipped, "v0.4.2", upgrade.SkipManualRollback, time.Now()); err != nil {
		t.Fatal(err)
	}
	if v, err := u.srv.Service().AutoUpdate(context.Background(), org); err != nil || v != "" {
		t.Fatalf("AutoUpdate = %q, %v", v, err)
	}
	// A manual request is not blocked by it.
	if err := u.owner.RequestUpdate(context.Background(), "v0.4.2"); err != nil {
		t.Fatal(err)
	}
}

func TestAutoUpdateFailsClosedOnAnUnreadableSkipList(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.paths.Skipped = filepath.Join(filepath.Dir(u.paths.Status), "skipped.json")
	u.srv.Service().updatePaths = u.paths
	u.latest(t, "v0.4.2")
	if err := os.WriteFile(u.paths.Skipped, []byte("{garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := u.srv.Service().AutoUpdate(context.Background(), org)
	if err == nil || v != "" {
		t.Fatalf("AutoUpdate = %q, %v", v, err)
	}
	if _, err := os.Stat(u.paths.Request); err == nil {
		t.Fatal("a request was written")
	}
	os.Remove(u.paths.Skipped) // missing is empty
	if v, err := u.srv.Service().AutoUpdate(context.Background(), org); err != nil || v != "v0.4.2" {
		t.Fatalf("with no list: %q, %v", v, err)
	}
}

func TestUnreadableLatestIsLoggedOncePerFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "latest.json")
	if err := os.WriteFile(p, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	for i := 0; i < 5; i++ {
		readOptional(p, upgrade.ReadLatest)
	}
	if n := strings.Count(buf.String(), "is unreadable"); n != 1 {
		t.Errorf("logged %d times, want 1", n)
	}
}

// age backdates the request file, as one the box never picked up.
func (u *updFixture) ageRequest(t *testing.T, d time.Duration) {
	t.Helper()
	old := time.Now().Add(-d)
	if err := os.Chtimes(u.paths.Request, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestAStuckRequestIsReportedAndReplacedWithTheHint(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	u.latest(t, "v0.4.3")
	if err := upgrade.WriteRequest(u.paths.Request, upgrade.Request{Version: "v0.4.1", By: "owner"}); err != nil {
		t.Fatal(err)
	}
	// A fresh request is waiting, not stuck, and is not replaced.
	info, err := u.owner.Update(ctx)
	if err != nil || info.Stuck || info.Pending == nil {
		t.Fatalf("info = %+v, %v", info, err)
	}
	err = u.owner.RequestUpdate(ctx, "v0.4.2")
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "already waiting") {
		t.Fatalf("err = %v", err)
	}

	u.ageRequest(t, 3*time.Minute)
	info, err = u.owner.Update(ctx)
	if err != nil || !info.Stuck || info.Pending == nil || info.Pending.Version != "v0.4.1" {
		t.Fatalf("info = %+v, %v", info, err)
	}
	// The automatic updater never replaces it.
	if v, err := u.srv.Service().AutoUpdate(ctx, org); err != nil || v != "" {
		t.Fatalf("auto = %q, %v", v, err)
	}
	// The owner's request replaces it, and is told how to revive the units.
	err = u.owner.RequestUpdate(ctx, "v0.4.2")
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), UpdateResetCommand) || !strings.Contains(err.Error(), "v0.4.2") {
		t.Fatalf("err = %v", err)
	}
	req, err := upgrade.ReadRequest(u.paths.Request)
	if err != nil || req.Version != "v0.4.2" {
		t.Fatalf("request = %+v, %v", req, err)
	}
	es := auditActions(t, u.fixture, "upgrade.requested")
	if len(es) != 1 || es[0].Data["version"] != "v0.4.2" || es[0].Data["replaced_stuck"] != true {
		t.Fatalf("audit = %+v", es)
	}
	// The replacement is fresh again: a further request waits for it.
	err = u.owner.RequestUpdate(ctx, "v0.4.3")
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "already waiting") {
		t.Fatalf("err = %v", err)
	}
}

func TestAStuckRequestThatIsNotAFileIsLeftAlone(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	if err := os.MkdirAll(filepath.Join(u.paths.Request, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	u.ageRequest(t, 3*time.Minute)
	err := u.owner.RequestUpdate(context.Background(), "v0.4.2")
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), UpdateResetCommand) {
		t.Fatalf("err = %v", err)
	}
	if fi, err := os.Lstat(u.paths.Request); err != nil || !fi.IsDir() {
		t.Fatalf("the directory was touched: %v", err)
	}
	if n := len(auditActions(t, u.fixture, "upgrade.requested")); n != 0 {
		t.Fatalf("%d audit entries", n)
	}
}
