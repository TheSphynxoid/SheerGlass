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
