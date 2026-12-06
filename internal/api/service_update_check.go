package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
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
	latestMaxBody      int64 = 1 << 20
)

// latestCache remembers the last on-demand fetch, a failure too, so a page
// view does not become an API call. Only one fetch runs at a time.
type latestCache struct {
	mu       sync.Mutex
	tried    time.Time // the last attempt, ok or not
	version  string    // the last good answer; a failure keeps it
	okAt     time.Time // when version was fetched
	fetching bool
}

// cached is the last good fetched version, without fetching.
func (s *Service) cached() (string, time.Time) {
	c := &s.latestCache
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version, c.okAt
}

// newer picks the newer of two versions (and its time).
func newer(v string, at time.Time, fv string, fat time.Time) (string, time.Time) {
	if fv == "" {
		return v, at
	}
	if v == "" || semver.Compare(fv, v) > 0 {
		return fv, fat
	}
	return v, at
}

// latestRelease is the newest release the box knows: the newer of
// latest.json (written by the root side's daily check) and, when that file
// is missing or older than latestFresh, what this server fetched itself.
// The root side verifies a release before installing it; this only decides
// what to offer.
func (s *Service) latestRelease(ctx context.Context, fetch bool) (string, time.Time) {
	var v string
	var at time.Time
	if l := readOptional(s.updatePaths.Latest, upgrade.ReadLatest); l != nil {
		v, at = l.Version, l.CheckedAt
		if time.Since(at) < latestFresh {
			fetch = false
		}
	}
	if fetch {
		s.fetchLatest(ctx)
	}
	fv, fat := s.cached()
	v, at = newer(v, at, fv, fat)
	if fv != "" && v == fv {
		at = fat
	}
	return v, at
}

// fetchLatest asks the release API for the newest release tag, at most once
// per latestFresh, and caches it. A failure keeps the previous good answer.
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
	v, why := s.fetchLatestTag(ctx)
	if why != "" {
		logOnce("sheerglassd: update: the release check failed (" + why + "); using the daily check's answer")
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetching, c.tried = false, now
	if v != "" {
		c.version, c.okAt = v, now
	}
}

// fetchLatestTag returns the tag of the latest release, or why it could not
// (a short reason without URLs or response bodies).
func (s *Service) fetchLatestTag(ctx context.Context) (string, string) {
	r, err := config.LoadRelease(s.updatePaths.ReleaseConfig)
	if errors.Is(err, os.ErrNotExist) {
		r, err = &config.Release{Repo: release.DefaultRepo, APIURL: config.DefaultReleaseAPIURL}, nil
	}
	if err != nil {
		return "", "release.yaml is invalid; run sheerglassd release-config"
	}
	if r.TokenFile != "" {
		return "", "" // the token is root's; the daily check serves a private repository
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(r.APIURL, "/")+"/repos/"+r.Repo+"/releases/latest", nil)
	if err != nil {
		return "", "bad request"
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	client := http.Client{}
	if s.releaseHTTP != nil {
		client = *s.releaseHTTP
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "request failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, latestMaxBody+1))
	if err != nil || int64(len(body)) > latestMaxBody {
		return "", "unreadable or oversized response"
	}
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if json.Unmarshal(body, &rel) != nil || !release.ValidVersion(rel.Tag) {
		return "", "no usable tag in the response"
	}
	return rel.Tag, ""
}
