package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

type checkFixture struct {
	*updFixture
	hits *atomic.Int32
}

// newCheckFixture serves body with status from a fake release API and
// points release.yaml at it (extra lines are appended to the file).
func newCheckFixture(t *testing.T, status int, body, extra string) *checkFixture {
	t.Helper()
	return newCheckFixtureAuto(t, status, body, extra, nil)
}

func newCheckFixtureAuto(t *testing.T, status int, body, extra string, settings map[string]any) *checkFixture {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// The list, never releases/latest: what GitHub marks as the latest
		// release must not matter.
		if r.URL.Path != "/repos/acme/box/releases" || r.URL.Query().Get("per_page") != "100" {
			t.Errorf("unexpected request %s", r.URL)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	key := release.EncodePublicKey(release.DefaultRootKeys()[0])
	cfg := filepath.Join(t.TempDir(), "release.yaml")
	yaml := "repo: acme/box\napi_url: " + srv.URL + "\nroot_keys: [" + key + "]\n" + extra
	if err := os.WriteFile(cfg, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	u := newUpdateFixtureWith(t, "v0.4.0", settings, cfg)
	return &checkFixture{u, hits}
}

func (c *checkFixture) latestFile(t *testing.T, v string, age time.Duration) {
	t.Helper()
	if err := upgrade.WriteLatest(c.paths.Latest, upgrade.Latest{Version: v, CheckedAt: time.Now().Add(-age).UTC()}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateInfoOffersANewerFetchedRelease(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.2"}]`, "")
	c.latestFile(t, "v0.4.1", time.Hour)
	info, err := c.owner.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Latest != "v0.4.2" || time.Since(info.CheckedAt) > time.Minute || c.hits.Load() != 1 {
		t.Fatalf("latest %q checked %v hits %d", info.Latest, info.CheckedAt, c.hits.Load())
	}
	// A second look inside ten minutes does not fetch again.
	if _, err := c.owner.Update(context.Background()); err != nil || c.hits.Load() != 1 {
		t.Fatalf("hits %d, err %v", c.hits.Load(), err)
	}
}

func TestUpdateInfoFetchesWhenLatestFileIsMissing(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.2"}]`, "")
	info, err := c.owner.Update(context.Background())
	if err != nil || info.Latest != "v0.4.2" {
		t.Fatalf("%+v, %v", info, err)
	}
}

func TestUpdateInfoKeepsAFreshLatestFileWithoutFetching(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.9"}]`, "")
	c.latestFile(t, "v0.4.1", time.Minute)
	info, _ := c.owner.Update(context.Background())
	if info.Latest != "v0.4.1" || c.hits.Load() != 0 {
		t.Fatalf("latest %q hits %d", info.Latest, c.hits.Load())
	}
}

func TestUpdateInfoSkipsTheFetchWhenReleaseConfigNamesATokenFile(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.9"}]`, "token_file: /etc/sheerglass/release.token\n")
	c.latestFile(t, "v0.4.1", time.Hour)
	info, _ := c.owner.Update(context.Background())
	if info.Latest != "v0.4.1" || c.hits.Load() != 0 {
		t.Fatalf("latest %q hits %d", info.Latest, c.hits.Load())
	}
}

func TestUpdateInfoIgnoresInvalidAndFailedFetches(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"invalid tag": {200, `[{"tag_name":"v0.4.2-rc1"}]`},
		"not json":    {200, `<html>`},
		"too long":    {200, `[{"tag_name":"v0.4.` + strings.Repeat("9", 60) + `"}]`},
		"after 100":   {200, `[` + strings.Repeat(`{},`, 100) + `{"tag_name":"v0.4.2"}]`},
		"not a list":  {200, `{"tag_name":"v0.4.2"}`},
		"empty list":  {200, `[]`},
		"error":       {500, `secret-looking body`},
		"too large":   {200, `[{"tag_name":"v0.4.2","pad":"` + strings.Repeat("x", 17<<20) + `"}]`},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCheckFixture(t, tc.status, tc.body, "")
			c.latestFile(t, "v0.4.1", time.Hour)
			info, _ := c.owner.Update(context.Background())
			if info.Latest != "v0.4.1" || c.hits.Load() != 1 {
				t.Fatalf("latest %q hits %d", info.Latest, c.hits.Load())
			}
			// The failure is cached too.
			c.owner.Update(context.Background())
			if c.hits.Load() != 1 {
				t.Fatalf("hits %d after a second look", c.hits.Load())
			}
		})
	}
}

func TestFetchedReleaseOlderThanLatestFileDoesNotWin(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.1"}]`, "")
	c.latestFile(t, "v0.4.3", time.Hour)
	info, _ := c.owner.Update(context.Background())
	if info.Latest != "v0.4.3" {
		t.Fatalf("latest %q", info.Latest)
	}
}

func TestUpdateAvailableUsesTheFetchedVersionFromTheCacheOnly(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.5.0"}]`, "")
	svc := c.srv.Service()
	if v := svc.UpdateAvailable(DefaultOrg); v != "" || c.hits.Load() != 0 {
		t.Fatalf("before any fetch: %q, hits %d", v, c.hits.Load())
	}
	if _, err := c.owner.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := svc.UpdateAvailable(DefaultOrg); v != "v0.5.0" || c.hits.Load() != 1 {
		t.Fatalf("after a fetch: %q, hits %d", v, c.hits.Load())
	}
}

func TestAutoUpdateRequestsAFetchedPatchNotAMinor(t *testing.T) {
	auto := map[string]any{"updates.auto_patch": true}
	c := newCheckFixtureAuto(t, 200, `[{"tag_name":"v0.4.5"}]`, "", auto)
	if v, err := c.srv.Service().AutoUpdate(context.Background(), DefaultOrg); err != nil || v != "v0.4.5" {
		t.Fatalf("patch: %q, %v", v, err)
	}
	c = newCheckFixtureAuto(t, 200, `[{"tag_name":"v0.5.0"},{"tag_name":"v0.4.5"}]`, "", auto)
	if v, err := c.srv.Service().AutoUpdate(context.Background(), DefaultOrg); err != nil || v != "v0.4.5" {
		t.Fatalf("patch behind a minor: %q, %v", v, err)
	}
	c = newCheckFixtureAuto(t, 200, `[{"tag_name":"v0.5.0"}]`, "", auto)
	if v, err := c.srv.Service().AutoUpdate(context.Background(), DefaultOrg); err != nil || v != "" {
		t.Fatalf("minor: %q, %v", v, err)
	}
	c = newCheckFixtureAuto(t, 200, `[{"tag_name":"v0.4.5"}]`, "", nil)
	if v, _ := c.srv.Service().AutoUpdate(context.Background(), DefaultOrg); v != "" || c.hits.Load() != 0 {
		t.Fatalf("auto off: %q, hits %d", v, c.hits.Load())
	}
}

func TestAFailedFetchKeepsThePreviousGoodVersion(t *testing.T) {
	fail := atomic.Bool{}
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.2"}]`, "")
	svc := c.srv.Service()
	if v, _ := svc.published(context.Background(), true); newestRelease(v) != "v0.4.2" {
		t.Fatalf("first: %q", v)
	}
	// Age the cache, then point the check at a failing server.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fail.Store(true); w.WriteHeader(500) }))
	defer bad.Close()
	key := release.EncodePublicKey(release.DefaultRootKeys()[0])
	if err := os.WriteFile(svc.updatePaths.ReleaseConfig, []byte("repo: acme/box\napi_url: "+bad.URL+"\nroot_keys: ["+key+"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc.latestCache.mu.Lock()
	svc.latestCache.tried = time.Now().Add(-time.Hour)
	svc.latestCache.mu.Unlock()
	if v, _ := svc.published(context.Background(), true); newestRelease(v) != "v0.4.2" || !fail.Load() {
		t.Fatalf("after a failure: %q (failing server hit: %v)", v, fail.Load())
	}
}

func TestACancelledCallerDoesNotPoisonTheCache(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.2"}]`, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v, _ := c.srv.Service().published(ctx, true); newestRelease(v) != "v0.4.2" {
		t.Fatalf("latest %q", v)
	}
}

// The server's own check reads the list of releases: it finds the newest
// release and the newest patch of its own minor, in whatever order they
// come, and ignores drafts, prereleases and tags that are no version.
func TestQuickCheckReadsTheList(t *testing.T) {
	c := newCheckFixture(t, 200, `[
		{"tag_name":"v0.4.2"},
		{"tag_name":"v0.4.9","draft":true},
		{"tag_name":"v0.4.8","prerelease":true},
		{"tag_name":"v0.4.7-rc1"},
		{"tag_name":"nightly"},
		{"tag_name":""},
		{"tag_name":"v0.5.0"},
		{"tag_name":"v0.10.1"},
		{"tag_name":"v0.4.10"},
		{"tag_name":"v0.9.3"},
		{"tag_name":"v0.11.0","prerelease":true},
		{"tag_name":"v0.3.12"}]`, "")
	ctx := context.Background()
	info, err := c.owner.Update(ctx)
	if err != nil || info.Latest != "v0.10.1" || info.LatestPatch != "v0.4.10" {
		t.Fatalf("latest %q, patch %q, %v", info.Latest, info.LatestPatch, err)
	}
	// Both are offered, each by name.
	svc := c.srv.Service()
	if v, p := svc.UpdateAvailable(DefaultOrg), svc.PatchAvailable(DefaultOrg); v != "v0.10.1" || p != "v0.4.10" {
		t.Errorf("available %q and %q", v, p)
	}
	st, err := c.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range st.Warnings {
		if w.Kind == WarnUpdateAvailable {
			got = append(got, w.Message)
		}
	}
	if len(got) != 2 || got[0] != "SheerGlass v0.10.1 is available (running v0.4.0)" ||
		got[1] != "SheerGlass v0.4.10, the newest patch of v0.4, is available (running v0.4.0)" {
		t.Errorf("warnings = %q", got)
	}
	if svc.PatchAvailable("other") != "" {
		t.Error("another organisation is told of a patch")
	}
	if err := c.owner.RequestUpdate(ctx, info.LatestPatch); err != nil {
		t.Errorf("the patch by name: %v", err)
	}
}

// The box's own check names the newest release only. One of a newer minor
// hides the patches of the running one, so the server reads the list
// however fresh latest.json is.
func TestAFreshNewerMinorDoesNotHideThePatch(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.5.0"},{"tag_name":"v0.4.5"}]`, "")
	c.latestFile(t, "v0.5.0", time.Minute)
	info, err := c.owner.Update(context.Background())
	if err != nil || info.Latest != "v0.5.0" || info.LatestPatch != "v0.4.5" || c.hits.Load() != 1 {
		t.Fatalf("latest %q, patch %q, hits %d, %v", info.Latest, info.LatestPatch, c.hits.Load(), err)
	}
}

// With automatic patches off and nobody looking, the watcher still finds a
// patch behind a newer minor: it reads the list once a day, and only then.
func TestWatcherFindsThePatchBehindANewerMinor(t *testing.T) {
	list := `[{"tag_name":"v0.5.0"},{"tag_name":"v0.4.5"}]`
	ctx := context.Background()
	raised := func(c *checkFixture) string {
		var subjects []string
		for _, e := range pendingOf(t, c.fixture, org, true, notify.UpgradeAvailable) {
			subjects = append(subjects, e.Subject)
		}
		// Both are raised at one time, and kept in no order; a version not
		// yet routed is raised again by the next pass.
		slices.Sort(subjects)
		return strings.Join(slices.Compact(subjects), ",")
	}

	c := newCheckFixture(t, 200, list, "")
	c.latestFile(t, "v0.5.0", time.Minute)
	now := time.Now()
	for _, at := range []struct {
		after time.Duration
		hits  int32
	}{{0, 1}, {time.Hour, 1}, {23 * time.Hour, 1}} {
		if err := c.srv.Service().watchReleases(ctx, now.Add(at.after)); err != nil {
			t.Fatal(err)
		}
		if n := c.hits.Load(); n != at.hits {
			t.Errorf("after %v: %d requests, want %d", at.after, n, at.hits)
		}
	}
	if got := raised(c); got != "v0.4.5,v0.5.0" {
		t.Errorf("raised %s", got)
	}
	lc := &c.srv.Service().latestCache
	lc.mu.Lock()
	lc.tried = now.Add(-25 * time.Hour)
	lc.okAt = lc.tried
	lc.mu.Unlock()
	if err := c.srv.Service().watchReleases(ctx, now); err != nil || c.hits.Load() != 2 {
		t.Errorf("a day later: %d requests, %v", c.hits.Load(), err)
	}

	// Nothing hides a patch: latest.json is enough.
	c = newCheckFixture(t, 200, list, "")
	c.latestFile(t, "v0.4.5", time.Hour)
	if err := c.srv.Service().watchReleases(ctx, now); err != nil || c.hits.Load() != 0 {
		t.Errorf("on the newest minor: %d requests, %v", c.hits.Load(), err)
	}
	if got := raised(c); got != "v0.4.5" {
		t.Errorf("raised %q, want the one release once", got)
	}
}

// securityFile writes what the root side's check left, age ago.
func (c *checkFixture) securityFile(t *testing.T, age time.Duration, change func(*upgrade.SecurityFile), versions ...string) {
	t.Helper()
	at := time.Now().Add(-age).UTC()
	f := upgrade.SecurityFile{CheckedAt: at, OKAt: at, Versions: versions, Notice: sheerglass.SecurityNotice}
	if change != nil {
		change(&f)
	}
	if err := upgrade.WriteSecurity(c.paths.Security, f); err != nil {
		t.Fatal(err)
	}
}

// The root side's check leaves the whole list, so a patch behind a newer
// minor is found without asking the API again, and also when the server
// can't ask: the token of a private repository is root's.
func TestTheRootChecksListFindsThePatch(t *testing.T) {
	auto := map[string]any{"updates.auto_patch": true}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		extra string
		age   time.Duration
	}{
		"fresh":              {"", time.Minute},
		"private repository": {"token_file: /etc/sheerglass/release.token\n", 5 * time.Hour},
	} {
		c := newCheckFixtureAuto(t, 200, `[{"tag_name":"v0.4.9"}]`, tc.extra, auto)
		c.latestFile(t, "v0.5.0", tc.age)
		c.securityFile(t, tc.age, nil, "v0.5.0", "v0.4.5", "v0.4.4")
		info, err := c.owner.Update(ctx)
		if err != nil || info.Latest != "v0.5.0" || info.LatestPatch != "v0.4.5" {
			t.Errorf("%s: latest %q, patch %q, %v", name, info.Latest, info.LatestPatch, err)
		}
		if d := time.Since(info.CheckedAt) - tc.age; d < 0 || d > time.Minute {
			t.Errorf("%s: checked at %v", name, info.CheckedAt)
		}
		if v, err := c.srv.Service().AutoUpdate(ctx, DefaultOrg); err != nil || v != "v0.4.5" {
			t.Errorf("%s: requested %q, %v", name, v, err)
		}
		if n := c.hits.Load(); n != 0 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}

// In doubt about the root side's file the server asks the API itself,
// however fresh latest.json is, and keeps what the file names too.
func TestADoubtfulRootListIsCheckedAgain(t *testing.T) {
	ctx := context.Background()
	raw := func(body string) func(*testing.T, *checkFixture) {
		return func(t *testing.T, c *checkFixture) {
			if err := os.WriteFile(c.paths.Security, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for name, write := range map[string]func(*testing.T, *checkFixture){
		"old": func(t *testing.T, c *checkFixture) { c.securityFile(t, 11*time.Minute, nil, "v0.4.1") },
		"from the future": func(t *testing.T, c *checkFixture) {
			c.securityFile(t, -time.Hour, nil, "v0.4.1")
		},
		"a problem": func(t *testing.T, c *checkFixture) {
			c.securityFile(t, time.Minute, func(f *upgrade.SecurityFile) { f.Problem = upgrade.SecurityOlder }, "v0.4.1")
		},
		// The list then is that of an earlier check.
		"unreachable": func(t *testing.T, c *checkFixture) {
			c.securityFile(t, time.Minute, func(f *upgrade.SecurityFile) { f.Problem = upgrade.SecurityUnreachable }, "v0.4.1")
		},
		"no versions":     func(t *testing.T, c *checkFixture) { c.securityFile(t, time.Minute, nil) },
		"an unknown word": raw(`{"checked_at":"` + now + `","ok_at":"0001-01-01T00:00:00Z","problem":"expired","versions":["v0.4.1"]}`),
		"no time":         raw(`{"versions":["v0.4.1"]}`),
		"unreadable":      raw(`{garbage`),
	} {
		t.Run(name, func(t *testing.T) {
			c := newCheckFixture(t, 200, `[{"tag_name":"v0.5.0"},{"tag_name":"v0.4.5"}]`, "")
			c.latestFile(t, "v0.4.1", time.Minute)
			write(t, c)
			info, err := c.owner.Update(ctx)
			if err != nil || info.Latest != "v0.5.0" || info.LatestPatch != "v0.4.5" || c.hits.Load() != 1 {
				t.Fatalf("latest %q, patch %q, hits %d, %v", info.Latest, info.LatestPatch, c.hits.Load(), err)
			}
		})
	}

	// Somebody may be hiding releases from the server's own check instead:
	// what the file names still counts.
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.0"}]`, "")
	c.securityFile(t, time.Minute, func(f *upgrade.SecurityFile) { f.Problem = upgrade.SecurityOlder }, "v0.5.0", "v0.4.5")
	if info, err := c.owner.Update(ctx); err != nil || info.Latest != "v0.5.0" || info.LatestPatch != "v0.4.5" || c.hits.Load() != 1 {
		t.Fatalf("%+v, hits %d, %v", info, c.hits.Load(), err)
	}
}

// When the server's own check fails too, the answer carries the time of the
// last check in order, or none: never "checked just now".
func TestDoubtIsNeverUpToDate(t *testing.T) {
	ctx := context.Background()
	c := newCheckFixture(t, 500, ``, "")
	c.latestFile(t, "v0.4.0", time.Minute)
	c.securityFile(t, time.Minute, func(f *upgrade.SecurityFile) {
		f.Problem, f.OKAt = upgrade.SecurityOlder, f.OKAt.Add(-48*time.Hour)
	}, "v0.4.0")
	info, err := c.owner.Update(ctx)
	if err != nil || c.hits.Load() != 1 {
		t.Fatalf("hits %d, %v", c.hits.Load(), err)
	}
	if d := time.Since(info.CheckedAt); d < 48*time.Hour || d > 49*time.Hour {
		t.Errorf("a problem: checked at %v", info.CheckedAt)
	}
	if err := os.WriteFile(c.paths.Security, []byte("{garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := c.owner.Update(ctx); err != nil || info.Latest != "v0.4.0" || !info.CheckedAt.IsZero() {
		t.Errorf("unreadable: %+v, %v", info, err)
	}
	// Missing is "not checked yet": latest.json counts as before.
	os.Remove(c.paths.Security)
	if info, err := c.owner.Update(ctx); err != nil || info.CheckedAt.IsZero() {
		t.Errorf("missing: %+v, %v", info, err)
	}
}

// With a good list from the root side the watcher asks nobody; in doubt it
// looks itself once a day, also when no newer minor is known.
func TestWatcherUsesTheRootList(t *testing.T) {
	ctx := context.Background()
	list := `[{"tag_name":"v0.5.0"},{"tag_name":"v0.4.5"}]`
	raised := func(c *checkFixture) string {
		var subjects []string
		for _, e := range pendingOf(t, c.fixture, org, true, notify.UpgradeAvailable) {
			subjects = append(subjects, e.Subject)
		}
		slices.Sort(subjects)
		return strings.Join(slices.Compact(subjects), ",")
	}

	c := newCheckFixture(t, 200, list, "")
	c.latestFile(t, "v0.5.0", 5*time.Hour)
	c.securityFile(t, 5*time.Hour, nil, "v0.5.0", "v0.4.3")
	if err := c.srv.Service().watchReleases(ctx, time.Now()); err != nil || c.hits.Load() != 0 {
		t.Errorf("a good list: %d requests, %v", c.hits.Load(), err)
	}
	if got := raised(c); got != "v0.4.3,v0.5.0" {
		t.Errorf("a good list: raised %s", got)
	}

	for name, age := range map[string]time.Duration{"a problem": time.Minute, "a day old": 25 * time.Hour} {
		c := newCheckFixture(t, 200, list, "")
		c.latestFile(t, "v0.4.0", age)
		c.securityFile(t, age, func(f *upgrade.SecurityFile) {
			if name == "a problem" {
				f.Problem = upgrade.SecurityOlder
			}
		}, "v0.4.0")
		now := time.Now()
		for range 2 {
			if err := c.srv.Service().watchReleases(ctx, now); err != nil || c.hits.Load() != 1 {
				t.Errorf("%s: %d requests, %v", name, c.hits.Load(), err)
			}
		}
		if got := raised(c); got != "v0.4.5,v0.5.0" {
			t.Errorf("%s: raised %s", name, got)
		}
	}
}

// The server's own answer gives way to a newer list of the root side that is
// in order: a release may have been withdrawn since.
func TestAnOlderOwnAnswerGivesWay(t *testing.T) {
	c := newCheckFixture(t, 200, `[]`, "")
	svc := c.srv.Service()
	own := func(age time.Duration) {
		svc.latestCache.mu.Lock()
		defer svc.latestCache.mu.Unlock()
		svc.latestCache.versions, svc.latestCache.okAt = []string{"v0.4.9"}, time.Now().Add(-age)
	}
	own(48 * time.Hour)
	c.securityFile(t, time.Minute, nil, "v0.4.5")
	if v := svc.UpdateAvailable(org); v != "v0.4.5" {
		t.Errorf("an older own answer: %q", v)
	}
	c.securityFile(t, time.Minute, func(f *upgrade.SecurityFile) { f.Problem = upgrade.SecurityOlder }, "v0.4.5")
	if v := svc.UpdateAvailable(org); v != "v0.4.9" {
		t.Errorf("the newer list is in doubt: %q", v)
	}
	own(0)
	c.securityFile(t, time.Minute, nil, "v0.4.5")
	if v := svc.UpdateAvailable(org); v != "v0.4.9" {
		t.Errorf("a newer own answer: %q", v)
	}
}

// A time in the future is no time: it neither stops the server's own check
// nor is shown.
func TestLatestFileFromTheFuture(t *testing.T) {
	c := newCheckFixture(t, 200, `[{"tag_name":"v0.4.5"}]`, "")
	c.latestFile(t, "v0.4.1", -48*time.Hour)
	info, err := c.owner.Update(context.Background())
	if err != nil || info.Latest != "v0.4.5" || c.hits.Load() != 1 {
		t.Errorf("latest %q, hits %d, %v", info.Latest, c.hits.Load(), err)
	}
	c = newCheckFixture(t, 200, `[]`, "")
	c.latestFile(t, "v0.4.5", -48*time.Hour)
	c.securityFile(t, time.Minute, nil, "v0.4.5")
	if info, err := c.owner.Update(context.Background()); err != nil || info.Latest != "v0.4.5" || info.CheckedAt.After(time.Now()) {
		t.Errorf("beside a good list: %+v, %v", info, err)
	}
}
