// Package github is SheerGlass's client of GitHub's REST API. In Part A of
// Deploy from Git it makes one call: the unauthenticated lookup of a public
// repository's IDs when a trust rule is created (RepoIDs).
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultAPI is the REST API's base on github.com.
const DefaultAPI = "https://api.github.com"

// lookupTimeout bounds one lookup, redirects included.
const lookupTimeout = 5 * time.Second

// maxAnswer caps an answer's body.
const maxAnswer = 1 << 20

// userAgent names SheerGlass to GitHub, which refuses a request with none.
const userAgent = "SheerGlass"

// Client calls GitHub's REST API at API (DefaultAPI on github.com), with
// HTTP (nil: a plain client over http.DefaultTransport).
type Client struct {
	API  string
	HTTP *http.Client
}

// fullNameRe is a repository's full name, <owner>/<repo>: an owner is
// letters, digits and hyphens; a repository adds . and _.
var fullNameRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)

// RepoIDs asks GitHub, unauthenticated, for the IDs of the repository
// fullName (<owner>/<repo>): GET {API}/repos/{owner}/{repo}. A 200 gives its
// id and its owner's id, as decimal text, and found. A 404 is a repository
// GitHub does not show without credentials (a private one, or none):
// found false and a nil error. Anything else is an error, and so is a
// fullName that is not an owner and a repository. A redirect (a renamed
// repository) is followed on the API's own host only. The lookup takes at
// most 5 s.
func (c *Client) RepoIDs(ctx context.Context, fullName string) (repoID, ownerID string, found bool, err error) {
	owner, repo, ok := strings.Cut(fullName, "/")
	if !fullNameRe.MatchString(fullName) || !ok || repo == "." || repo == ".." {
		return "", "", false, fmt.Errorf("github: %q is not <owner>/<repo>", fullName)
	}
	base, err := url.Parse(strings.TrimSuffix(c.api(), "/"))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return "", "", false, errors.New("github: the API base is not an http(s) URL")
	}
	u := *base
	u.Path = base.Path + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	u.RawPath = ""
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.client(base.Host).Do(req)
	if err != nil {
		return "", "", false, fmt.Errorf("github: repository %s: %w", fullName, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", "", false, nil
	default:
		return "", "", false, fmt.Errorf("github: repository %s: GitHub answered %s", fullName, resp.Status)
	}
	var body struct {
		ID    json.RawMessage `json:"id"`
		Owner struct {
			ID json.RawMessage `json:"id"`
		} `json:"owner"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&body); err != nil {
		return "", "", false, fmt.Errorf("github: repository %s: the answer is not a repository: %w", fullName, err)
	}
	repoID, ok1 := positive(body.ID)
	ownerID, ok2 := positive(body.Owner.ID)
	if !ok1 || !ok2 {
		return "", "", false, fmt.Errorf("github: repository %s: the answer has no repository id and owner id", fullName)
	}
	return repoID, ownerID, true, nil
}

// positive is raw, a JSON number, as decimal text if it is a whole number
// above 0 (a string, a fraction or an exponent is not).
func positive(raw json.RawMessage) (string, bool) {
	v, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || v == 0 {
		return "", false
	}
	return strconv.FormatUint(v, 10), true
}

func (c *Client) api() string {
	if c.API == "" {
		return DefaultAPI
	}
	return c.API
}

// client is c.HTTP (or a plain client) that follows redirects on host
// alone, at most 5.
func (c *Client) client(host string) *http.Client {
	hc := &http.Client{}
	if c.HTTP != nil {
		cp := *c.HTTP
		hc = &cp
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Host != host {
			return fmt.Errorf("a redirect to another host (%s)", req.URL.Host)
		}
		return nil
	}
	return hc
}
