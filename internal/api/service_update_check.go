package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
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
	version  string    // "" after a failed attempt
	fetching bool
}

// latestRelease is the newest release the box knows: the newer of
// latest.json (written by the root side's daily check) and, when that file
// is missing or older than latestFresh, what this server fetched itself.
// The root side verifies a release before installing it; this only decides
// what to offer.
func (s *Service) latestRelease(ctx context.Context) (string, time.Time) {
	var v string
	var at time.Time
	if l := readOptional(s.updatePaths.Latest, upgrade.ReadLatest); l != nil {
		v, at = l.Version, l.CheckedAt
		if time.Since(at) < latestFresh {
			return v, at
		}
	}
	fv, fat := s.fetchLatest(ctx)
	if fv == "" {
		return v, at
	}
	if v == "" || semver.Compare(fv, v) > 0 {
		v = fv
	}
	return v, fat
}

// fetchLatest asks the release API for the newest release tag, at most once
// per latestFresh. "" means no answer.
func (s *Service) fetchLatest(ctx context.Context) (string, time.Time) {
	if s.updatePaths.ReleaseConfig == "" {
		return "", time.Time{}
	}
	c := &s.latestCache
	c.mu.Lock()
	if c.fetching || time.Since(c.tried) < latestFresh {
		v, t := c.version, c.tried
		c.mu.Unlock()
		return v, t
	}
	c.fetching = true
	c.mu.Unlock()

	v, err := s.fetchLatestTag(ctx)
	if err != "" {
		logOnce("sheerglassd: update: the release check failed (" + err + "); using the daily check's answer")
	}
	now := time.Now()
	c.mu.Lock()
	c.fetching, c.tried, c.version = false, now, v
	c.mu.Unlock()
	return v, now
}

// fetchLatestTag returns the tag of the latest release, or why it could not
// (a short reason without URLs or response bodies).
func (s *Service) fetchLatestTag(ctx context.Context) (string, string) {
	r, err := config.LoadRelease(s.updatePaths.ReleaseConfig)
	if err != nil {
		return "", "release.yaml does not load"
	}
	if r.TokenFile != "" {
		return "", "" // the token is root's; the daily check serves a private repository
	}
	ctx, cancel := context.WithTimeout(ctx, latestFetchTimeout)
	defer cancel()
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
