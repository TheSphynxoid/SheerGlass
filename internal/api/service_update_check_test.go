package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/repos/acme/box/releases/latest" {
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
	u := newUpdateFixtureWith(t, "v0.4.0", nil, cfg)
	return &checkFixture{u, hits}
}

func (c *checkFixture) latestFile(t *testing.T, v string, age time.Duration) {
	t.Helper()
	if err := upgrade.WriteLatest(c.paths.Latest, upgrade.Latest{Version: v, CheckedAt: time.Now().Add(-age).UTC()}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateInfoOffersANewerFetchedRelease(t *testing.T) {
	c := newCheckFixture(t, 200, `{"tag_name":"v0.4.2"}`, "")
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
	c := newCheckFixture(t, 200, `{"tag_name":"v0.4.2"}`, "")
	info, err := c.owner.Update(context.Background())
	if err != nil || info.Latest != "v0.4.2" {
		t.Fatalf("%+v, %v", info, err)
	}
}

func TestUpdateInfoKeepsAFreshLatestFileWithoutFetching(t *testing.T) {
	c := newCheckFixture(t, 200, `{"tag_name":"v0.4.9"}`, "")
	c.latestFile(t, "v0.4.1", time.Minute)
	info, _ := c.owner.Update(context.Background())
	if info.Latest != "v0.4.1" || c.hits.Load() != 0 {
		t.Fatalf("latest %q hits %d", info.Latest, c.hits.Load())
	}
}

func TestUpdateInfoSkipsTheFetchWhenReleaseConfigNamesATokenFile(t *testing.T) {
	c := newCheckFixture(t, 200, `{"tag_name":"v0.4.9"}`, "token_file: /etc/sheerglass/release.token\n")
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
		"invalid tag": {200, `{"tag_name":"v0.4.2-rc1"}`},
		"not json":    {200, `<html>`},
		"error":       {500, `secret-looking body`},
		"too large":   {200, `{"tag_name":"v0.4.2","pad":"` + strings.Repeat("x", 2<<20) + `"}`},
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
	c := newCheckFixture(t, 200, `{"tag_name":"v0.4.1"}`, "")
	c.latestFile(t, "v0.4.3", time.Hour)
	info, _ := c.owner.Update(context.Background())
	if info.Latest != "v0.4.3" {
		t.Fatalf("latest %q", info.Latest)
	}
}
