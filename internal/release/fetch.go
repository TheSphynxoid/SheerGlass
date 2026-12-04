package release

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Limits. Variables so tests can lower them.
var (
	maxDownload  int64 = 256 << 20
	maxMeta      int64 = 1 << 20
	maxAPI       int64 = 16 << 20 // JSON documents from the GitHub API
	fetchTimeout       = 15 * time.Minute
	idleTimeout        = 60 * time.Second
)

const maxErrBody = 200

// Source is a GitHub repository that publishes signed releases.
type Source struct {
	APIURL string // e.g. https://api.github.com
	Repo   string // owner/name
	Token  string // optional; sent only to APIURL's host
	Roots  []ed25519.PublicKey
	HTTP   *http.Client // optional
}

type ghAsset struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type ghRelease struct {
	Tag        string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

var metaNames = []string{"signing-keys.pub", "signing-keys.pub.sig", "SHA256SUMS", "SHA256SUMS.sig", "release.json"}

// Latest returns the highest valid, published, non-prerelease version.
func (s Source) Latest(ctx context.Context) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	b, err := s.get(ctx, "/repos/"+s.Repo+"/releases?per_page=100", "application/vnd.github+json", maxAPI)
	if err != nil {
		return "", s.scrub(err)
	}
	var rels []ghRelease
	if err := json.Unmarshal(b, &rels); err != nil {
		return "", errors.New("release list is not valid JSON")
	}
	best := ""
	for _, r := range rels {
		if r.Draft || r.Prerelease || !ValidVersion(r.Tag) {
			continue
		}
		if best == "" || semver.Compare(r.Tag, best) > 0 {
			best = r.Tag
		}
	}
	if best == "" {
		return "", errors.New("no published release found")
	}
	return best, nil
}

// Fetch downloads the release metadata and the named assets into dir and
// verifies the whole chain. On error it removes what it wrote. Files are
// created with mode 0600 (the caller sets final modes).
func (s Source) Fetch(ctx context.Context, version string, names []string, dir string) (m *Manifest, err error) {
	if !ValidVersion(version) {
		return nil, errors.New("invalid release version")
	}
	if dir == "" {
		return nil, errors.New("no destination directory")
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	want := []string{}
	seen := map[string]bool{}
	for _, n := range metaNames {
		seen[n] = true
	}
	for _, n := range names {
		if !ValidName(n) {
			return nil, fmt.Errorf("invalid asset name %q", n)
		}
		if !seen[n] {
			seen[n] = true
			want = append(want, n)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	var temps []string // temp files written
	var done []string  // final files created by us
	defer func() {
		for _, t := range temps {
			os.Remove(t)
		}
		if err != nil {
			for _, f := range done {
				os.Remove(f)
			}
			m = nil
			err = s.scrub(err)
		}
	}()

	b, err := s.get(ctx, "/repos/"+s.Repo+"/releases/tags/"+version, "application/vnd.github+json", maxAPI)
	if err != nil {
		return nil, err
	}
	var rel ghRelease
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, errors.New("release is not valid JSON")
	}
	if rel.Draft || rel.Prerelease {
		return nil, errors.New("release is a draft or pre-release")
	}
	if rel.Tag != version {
		return nil, errors.New("release tag does not match the requested version")
	}
	assets := map[string]ghAsset{}
	for _, a := range rel.Assets {
		assets[a.Name] = a
	}

	type got struct {
		tmp string
		sum string
	}
	files := map[string]got{}
	fetchOne := func(name string, limit int64) error {
		a, ok := assets[name]
		if !ok {
			return fmt.Errorf("release has no asset %s", name)
		}
		tmp, sum, err := s.download(ctx, a.ID, limit, dir)
		if tmp != "" {
			temps = append(temps, tmp)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files[name] = got{tmp, sum}
		return nil
	}
	readMeta := func(name string) ([]byte, error) { return os.ReadFile(files[name].tmp) }

	for _, n := range metaNames[:4] {
		if err := fetchOne(n, maxMeta); err != nil {
			return nil, err
		}
	}
	var in [4][]byte
	for i, n := range metaNames[:4] {
		if in[i], err = readMeta(n); err != nil {
			return nil, err
		}
	}
	sums, err := VerifyRelease(s.Roots, in[0], in[1], in[2], in[3])
	if err != nil {
		return nil, err
	}
	if err := fetchOne("release.json", maxMeta); err != nil {
		return nil, err
	}
	for _, n := range []string{"signing-keys.pub", "signing-keys.pub.sig", "release.json"} {
		w, ok := sums[n]
		if !ok {
			return nil, fmt.Errorf("%s is not listed in SHA256SUMS", n)
		}
		if files[n].sum != w {
			return nil, fmt.Errorf("%s does not match SHA256SUMS", n)
		}
	}
	mb, err := readMeta("release.json")
	if err != nil {
		return nil, err
	}
	man, err := ParseManifest(mb)
	if err != nil {
		return nil, err
	}
	if man.Version != version {
		return nil, fmt.Errorf("release.json version is %s, expected %s", man.Version, version)
	}
	for _, n := range want {
		w, ok := sums[n]
		if !ok {
			return nil, fmt.Errorf("%s is not listed in SHA256SUMS", n)
		}
		if err := fetchOne(n, maxDownload); err != nil {
			return nil, err
		}
		if files[n].sum != w {
			return nil, fmt.Errorf("%s does not match SHA256SUMS", n)
		}
	}

	for _, n := range append(append([]string{}, metaNames...), want...) {
		final := filepath.Join(dir, n)
		_, statErr := os.Lstat(final)
		existed := statErr == nil
		if err := os.Rename(files[n].tmp, final); err != nil {
			return nil, err
		}
		if !existed {
			done = append(done, final)
		}
	}
	return man, nil
}

// download streams asset id to a temp file in dir, bounded by limit.
func (s Source) download(ctx context.Context, id, limit int64, dir string) (tmp, sum string, err error) {
	resp, cancel, err := s.do(ctx, fmt.Sprintf("/repos/%s/releases/assets/%d", s.Repo, id), "application/octet-stream")
	if err != nil {
		return "", "", err
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", statusErr(resp, s.Token)
	}
	if resp.ContentLength > limit {
		return "", "", errors.New("download is larger than the limit")
	}
	f, err := os.CreateTemp(dir, ".fetch-*")
	if err != nil {
		return "", "", err
	}
	tmp = f.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return tmp, "", err
	}
	if n > limit {
		return tmp, "", errors.New("download is larger than the limit")
	}
	return tmp, hex.EncodeToString(h.Sum(nil)), nil
}

// get fetches a small API document into memory.
func (s Source) get(ctx context.Context, path, accept string, limit int64) ([]byte, error) {
	resp, cancel, err := s.do(ctx, path, accept)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusErr(resp, s.Token)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("response is larger than the limit")
	}
	return b, nil
}

// idleBody cancels the request when no byte arrives within idleTimeout.
type idleBody struct {
	io.ReadCloser
	t *time.Timer
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.t.Reset(idleTimeout)
	return n, err
}

func (b *idleBody) Close() error { b.t.Stop(); return b.ReadCloser.Close() }

func (s Source) do(ctx context.Context, path, accept string) (*http.Response, context.CancelFunc, error) {
	api, err := url.Parse(s.APIURL)
	if err != nil || api.Host == "" {
		return nil, nil, errors.New("invalid API URL")
	}
	rctx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(idleTimeout, cancel)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, strings.TrimSuffix(s.APIURL, "/")+path, nil)
	if err != nil {
		timer.Stop()
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	var c http.Client
	if s.HTTP != nil {
		c = *s.HTTP
	}
	c.CheckRedirect = redirectPolicy(api)
	resp, err := c.Do(req)
	if err != nil {
		timer.Stop()
		cancel()
		var ue *url.Error
		if errors.As(err, &ue) {
			// A *url.Error carries the full URL, possibly a presigned one.
			return nil, nil, fmt.Errorf("%s %s: %v", ue.Op, redact(ue.URL), ue.Err)
		}
		return nil, nil, err
	}
	resp.Body = &idleBody{resp.Body, timer}
	return resp, func() { timer.Stop(); cancel() }, nil
}

// redirectPolicy follows at most 5 redirects and keeps the Authorization
// header only for the API's own scheme and host.
func redirectPolicy(api *url.URL) func(*http.Request, []*http.Request) error {
	return func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != api.Scheme || r.URL.Host != api.Host {
			r.Header.Del("Authorization")
		}
		return nil
	}
}

// check validates the source: https, or http only for a loopback host.
func (s Source) check() error {
	u, err := url.Parse(s.APIURL)
	if err != nil || u.Host == "" {
		return errors.New("invalid API URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if h != "localhost" && !(net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback()) {
			return errors.New("API URL must be https unless the host is loopback")
		}
	default:
		return errors.New("invalid API URL")
	}
	return nil
}

// redact reduces a URL to scheme://host/path, dropping userinfo and query.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func statusErr(resp *http.Response, token string) error {
	// Read past the cut so a token straddling it is replaced whole, then cut.
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody+4096))
	msg := string(b)
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "***")
	}
	if len(msg) > maxErrBody {
		msg = msg[:maxErrBody]
	}
	msg = strings.TrimSpace(msg)
	where := ""
	if resp.Request != nil {
		where = " for " + resp.Request.Method + " " + redact(resp.Request.URL.String())
	}
	if msg == "" {
		return fmt.Errorf("GitHub returned %s%s", resp.Status, where)
	}
	return fmt.Errorf("GitHub returned %s%s: %s", resp.Status, where, msg)
}

// scrub removes the token from an error and drops the URL wrapping detail.
func (s Source) scrub(err error) error {
	if err == nil || s.Token == "" {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), s.Token, "***"))
}
