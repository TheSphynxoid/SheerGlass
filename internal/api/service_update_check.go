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
	// latestFresh is how old the root side's check, or a fetched answer, may
	// be before the server asks the release API again.
	latestFresh = 10 * time.Minute
	// latestFetchTimeout and latestMaxBody bound one fetch.
	latestFetchTimeout       = 10 * time.Second
	latestMaxBody      int64 = 16 << 20 // a page of 100 releases with their assets
	// maxVersionLen is the root side's limit too; ValidVersion has none.
	maxVersionLen = 64
	// patchLookEvery is how often the watcher reads the list on its own
	// while the root side's files may not show a patch (patchesUnknown).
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

// inFuture reports whether at says nothing at now, because the clock was
// wrong then or is now. A little ahead counts as now (upgrade.Age).
func inFuture(at, now time.Time) bool {
	_, ok := upgrade.Age(at, now)
	return !ok
}

// rootList is the list of releases the root side's check left in
// security.json. It is not signed: it decides what to offer or request,
// and the root side verifies that release before installing it.
type rootList struct {
	versions []string
	// at is the last check known to have been in order; zero for none.
	at time.Time
	// missing: there is no file, so nothing was checked yet. good: the last
	// check was in order, and at is its time. Neither is doubt: a problem
	// (also one this version has no word for), no version, a time in the
	// future, or a file that can't be read.
	missing, good bool
}

func (s *Service) rootList(now time.Time) rootList {
	if s.updatePaths.Security == "" {
		return rootList{missing: true}
	}
	f, err := upgrade.ReadSecurity(s.updatePaths.Security)
	if errors.Is(err, os.ErrNotExist) {
		return rootList{missing: true}
	}
	if err != nil {
		logOnce("sheerglassd: update: " + s.updatePaths.Security + " is unreadable and ignored")
		return rootList{}
	}
	l := rootList{versions: f.Versions}
	switch {
	case f.Problem == "" && len(f.Versions) > 0 && !inFuture(f.CheckedAt, now):
		l.at, l.good = f.CheckedAt, true
	case !inFuture(f.OKAt, now):
		l.at = f.OKAt
	}
	return l
}

// goodWithin reports whether a check younger than d was in order.
func (l rootList) goodWithin(d time.Duration, now time.Time) bool {
	return l.good && now.Sub(l.at) < d
}

// published is every release the box knows, in no order, and when the
// newest of them was seen: the root side's list, the one release
// latest.json names, and the list this server fetched itself, unless the
// root side's is in order and newer. With fetch it
// reads that list again, unless the root side's is good and younger than
// latestFresh. Before the root side's first check, a latest.json that young
// will do, if it hides no patch. In doubt about the root side's list, the
// time is that of the last check that was in order, the root side's or this
// server's, so that doubt never looks like a fresh answer.
func (s *Service) published(ctx context.Context, fetch bool) ([]string, time.Time) {
	now := time.Now()
	root := s.rootList(now)
	l := readOptional(s.updatePaths.Latest, upgrade.ReadLatest)
	if l != nil && inFuture(l.CheckedAt, now) {
		l.CheckedAt = time.Time{} // the clock was wrong then, or is now
	}
	enough := root.goodWithin(latestFresh, now) ||
		root.missing && l != nil && now.Sub(l.CheckedAt) < latestFresh && !s.hidesPatches(l.Version)
	if fetch && !enough {
		s.fetchLatest(ctx)
	}
	versions, at := s.cached()
	if root.good && root.at.After(at) {
		versions, at = nil, time.Time{} // a release may have been withdrawn since
	}
	versions = slices.Clone(versions)
	doubt := !root.missing && !root.good
	add := func(more []string, seen time.Time) {
		c := semver.Compare(newestRelease(more), newestRelease(versions))
		if !doubt && (c > 0 || c == 0 && seen.After(at)) {
			at = seen
		}
		versions = append(versions, more...)
	}
	add(root.versions, root.at)
	if l != nil {
		add([]string{l.Version}, l.CheckedAt)
	}
	if doubt && root.at.After(at) {
		at = root.at
	}
	return versions, at
}

// patchesUnknown reports whether the running minor may have a newer patch
// that the root side's files don't show: its last good list is a day old, or
// in doubt. Before its first check, only a newer minor in latest.json hides
// one.
func (s *Service) patchesUnknown(now time.Time) bool {
	root := s.rootList(now)
	if root.missing {
		return s.hidesPatches(s.UpdateAvailable(s.settings.DefaultOrg()))
	}
	return !root.goodWithin(patchLookEvery, now)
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
		logOnce("sheerglassd: update: the release check failed (" + why + "); using the regular check's answer")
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
		return nil, "" // the token is root's; the regular check serves a private repository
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
	// Of a longer list the rest is dropped as it is read: millions of "{}"
	// fit into the body, and each would take many times that in memory.
	var rels [release.MaxVersions]struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(body, &rels) != nil {
		return nil, "the response is not a list of releases"
	}
	var versions []string
	for _, r := range rels {
		if !r.Draft && !r.Prerelease && len(r.Tag) <= maxVersionLen && release.ValidVersion(r.Tag) {
			versions = append(versions, r.Tag)
		}
	}
	if len(versions) == 0 {
		return nil, "no published release in the response"
	}
	return versions, ""
}
