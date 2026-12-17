package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const (
	// latestFresh is how old latest.json, or a fetched answer, may be
	// before the server asks the release API again.
	latestFresh = 10 * time.Minute
	// latestFetchTimeout and latestMaxBody bound one fetch.
	latestFetchTimeout       = 10 * time.Second
	latestMaxBody      int64 = 16 << 20 // a page of 100 releases with their assets
	// patchLookEvery is how often the watcher reads the list on its own
	// while a newer minor hides the running one's patches (watchReleases).
	patchLookEvery = 24 * time.Hour
)

// latestCache remembers the last on-demand fetch, a failure too, so a page
// view does not become an API call. Only one fetch runs at a time.
type latestCache struct {
	mu       sync.Mutex
	tried    time.Time // the last attempt, ok or not
	versions []string  // the last good answer; a failure keeps it
	okAt     time.Time // when versions was fetched
	fetching bool
}

// cached is the last good fetched list, without fetching.
func (s *Service) cached() ([]string, time.Time) {
	c := &s.latestCache
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.versions, c.okAt
}

// newestRelease is the newest of versions; "" for none.
func newestRelease(versions []string) string {
	best := ""
	for _, v := range versions {
		if best == "" || semver.Compare(v, best) > 0 {
			best = v
		}
	}
	return best
}

// newestPatch is the newest of published that is a patch of running's own
// major.minor and newer than it; "" for none. A release of a newer minor
// does not hide it.
func newestPatch(running string, published []string) string {
	if !release.ValidVersion(running) {
		return ""
	}
	best := running
	for _, v := range published {
		if release.ValidVersion(v) && semver.MajorMinor(v) == semver.MajorMinor(running) && semver.Compare(v, best) > 0 {
			best = v
		}
	}
	if best == running {
		return ""
	}
	return best
}

// hidesPatches reports whether latest, the only release latest.json names,
// is of a newer minor than the running one, so a newer patch of the running
// one may exist that it does not name.
func (s *Service) hidesPatches(latest string) bool {
	return release.ValidVersion(s.version) && release.ValidVersion(latest) &&
		semver.Compare(semver.MajorMinor(latest), semver.MajorMinor(s.version)) > 0
}

// published is every release the box knows, in no order, and when the
// newest of them was seen last: the one latest.json names (written by the root
// side's daily check) and the list this server fetched itself. With fetch
// it reads that list again, unless latest.json is younger than latestFresh
// and hides no patch. The root side verifies a release before installing it;
// this only decides what to offer.
func (s *Service) published(ctx context.Context, fetch bool) ([]string, time.Time) {
	l := readOptional(s.updatePaths.Latest, upgrade.ReadLatest)
	if l != nil && time.Since(l.CheckedAt) < latestFresh && !s.hidesPatches(l.Version) {
		fetch = false
	}
	if fetch {
		s.fetchLatest(ctx)
	}
	versions, at := s.cached()
	if l == nil {
		return versions, at
	}
	// Both may name the newest one: the later look counts, unless its clock
	// was wrong.
	c := semver.Compare(l.Version, newestRelease(versions))
	if c > 0 || c == 0 && l.CheckedAt.After(at) && !l.CheckedAt.After(time.Now()) {
		at = l.CheckedAt
	}
	return append(slices.Clone(versions), l.Version), at
}

// fetchLatest asks the release API for the published releases, at most once
// per latestFresh, and caches them. A failure keeps the previous good answer.
func (s *Service) fetchLatest(ctx context.Context) {
	if s.updatePaths.ReleaseConfig == "" {
		return
	}
	c := &s.latestCache
	c.mu.Lock()
	if c.fetching || time.Since(c.tried) < latestFresh {
		c.mu.Unlock()
		return
	}
	c.fetching = true
	c.mu.Unlock()

	// A caller that gives up must not cache a failure for everyone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), latestFetchTimeout)
	defer cancel()
	versions, why := s.fetchVersions(ctx)
	if why != "" {
		logOnce("sheerglassd: update: the release check failed (" + why + "); using the daily check's answer")
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetching, c.tried = false, now
	if len(versions) > 0 {
		c.versions, c.okAt = versions, now
	}
}

// fetchVersions returns the versions of the published releases (drafts,
// prereleases and tags that are no version left out), or why it could not
// (a short reason without URLs or response bodies). It reads the newest 100,
// as the root side's check does, and not the one GitHub marks as latest,
// which may be a patch of an older minor.
func (s *Service) fetchVersions(ctx context.Context) ([]string, string) {
	r, err := config.LoadRelease(s.updatePaths.ReleaseConfig)
	if errors.Is(err, os.ErrNotExist) {
		r, err = &config.Release{Repo: release.DefaultRepo, APIURL: config.DefaultReleaseAPIURL}, nil
	}
	if err != nil {
		return nil, "release.yaml is invalid; run sheerglassd release-config"
	}
	if r.TokenFile != "" {
		return nil, "" // the token is root's; the daily check serves a private repository
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(r.APIURL, "/")+"/repos/"+r.Repo+"/releases?per_page=100", nil)
	if err != nil {
		return nil, "bad request"
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	client := http.Client{}
	if s.releaseHTTP != nil {
		client = *s.releaseHTTP
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "request failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, latestMaxBody+1))
	if err != nil || int64(len(body)) > latestMaxBody {
		return nil, "unreadable or oversized response"
	}
	var rels []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(body, &rels) != nil {
		return nil, "the response is not a list of releases"
	}
	var versions []string
	for _, r := range rels {
		if !r.Draft && !r.Prerelease && release.ValidVersion(r.Tag) {
			versions = append(versions, r.Tag)
		}
	}
	if len(versions) == 0 {
		return nil, "no published release in the response"
	}
	return versions, ""
}
