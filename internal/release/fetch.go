package release

import (
	"bytes"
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
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/semver"
)

// Limits. Variables so tests can lower them.
var (
	maxDownload  int64 = 256 << 20
	maxMeta      int64 = 1 << 20
	maxAPI       int64 = 16 << 20 // the list of releases from the GitHub API
	maxRelease   int64 = 4 << 20  // one release from it
	fetchTimeout       = 15 * time.Minute
	idleTimeout        = 60 * time.Second
	// The regular check reads the list of releases and then up to three
	// notices, and its unit is stopped after 15 minutes.
	listTimeout   = 5 * time.Minute
	noticeTimeout = 2 * time.Minute
)

const (
	maxErrBody = 200
	maxErr     = 1000 // a whole error, in bytes
	maxAssets  = 1000 // GitHub's own limit for one release
)

var errTooLarge = errors.New("response is larger than the limit")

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
	// Address serves the file without the API, and so without counting
	// against its limit of requests.
	Address string `json:"browser_download_url"`
}

// assetList is a release's assets, at most maxAssets.
type assetList []ghAsset

func (l *assetList) UnmarshalJSON(b []byte) (err error) {
	if string(b) == "null" {
		*l = nil
		return nil
	}
	*l, err = decodeList[ghAsset](b, maxAssets)
	return err
}

// listedRelease is a release as the list of them is read: without its assets.
type listedRelease struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

type ghRelease struct {
	listedRelease
	Assets assetList `json:"assets"`
}

var errTooMany = errors.New("too many elements")

// decodeList reads b, a JSON list of at most limit elements. It stops at the
// limit: millions of "{}" fit into an answer of allowed size, and each takes
// many times that in memory.
func decodeList[T any](b []byte, limit int) ([]T, error) {
	bad := errors.New("not a valid JSON list")
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, bad
	}
	var list []T
	for dec.More() {
		if len(list) == limit {
			return nil, errTooMany
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return nil, bad
		}
		list = append(list, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	return list, nil
}

func parseReleases(b []byte) ([]listedRelease, error) {
	rels, err := decodeList[listedRelease](b, MaxVersions)
	if err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	return rels, nil
}

func parseRelease(b []byte) (*ghRelease, error) {
	var rel ghRelease
	err := json.Unmarshal(b, &rel)
	if errors.Is(err, errTooMany) {
		return nil, fmt.Errorf("release: its assets: %w", errTooMany)
	}
	if err != nil {
		return nil, errors.New("release is not valid JSON")
	}
	return &rel, nil
}

var metaNames = []string{"signing-keys.pub", "signing-keys.pub.sig", "SHA256SUMS", "SHA256SUMS.sig", "release.json"}

// MaxVersions is the most releases Versions returns: one page of the API.
const MaxVersions = 100

// maxVersionLen is far above a real version; ValidVersion has no limit.
const maxVersionLen = 64

// Latest returns the highest valid, published, non-prerelease version.
func (s Source) Latest(ctx context.Context) (string, error) {
	vs, _, err := s.Versions(ctx)
	if err != nil {
		return "", err
	}
	return vs[0], nil
}

// Versions returns the published releases, the highest version first: of the
// 100 published last, those that are no draft or pre-release and whose tag is
// a version. There is at least one, or an error. The list is not signed. full
// says that there may be more: 100 were returned, counting those left out.
func (s Source) Versions(ctx context.Context) (versions []string, full bool, err error) {
	if err := s.check(); err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	b, err := s.get(ctx, fmt.Sprintf("/repos/%s/releases?per_page=%d", s.Repo, MaxVersions), "application/vnd.github+json", maxAPI)
	if err != nil {
		return nil, false, s.scrub(err)
	}
	rels, err := parseReleases(b)
	if err != nil {
		return nil, false, err
	}
	var vs []string
	for _, r := range rels {
		if !r.Draft && !r.Prerelease && len(r.Tag) <= maxVersionLen && ValidVersion(r.Tag) {
			vs = append(vs, r.Tag)
		}
	}
	if len(vs) == 0 {
		return nil, false, errors.New("no published release found")
	}
	slices.SortFunc(vs, func(a, b string) int { return semver.Compare(b, a) })
	vs = slices.Compact(vs)
	return vs, len(rels) == MaxVersions, nil
}

// noticeAsset is the security notice in a release.
const noticeAsset = "security-notice.json"

// Why FetchNotice returned no list. With any other error it could not find
// out (no connection, an error answer, a timeout).
var (
	// ErrNoNotice: the release's own signed files say that it was published
	// without a list.
	ErrNoNotice = errors.New("the release was published without a security notice")
	// ErrNotVerified: the release is not what its keys signed. A file is
	// changed, missing, too large, or from another release.
	ErrNotVerified = errors.New("the release does not match its signatures")
)

// ErrNoRelease: the repository has no published release of that version.
var ErrNoRelease = errors.New("no such release")

// FetchNotice returns the security notice of a release: the exact bytes that
// were checked against the whole signature chain, not parsed. It writes no
// file.
//
// Only the signed SHA256SUMS, tied to this version by the signed
// release.json, can say that there is no list (ErrNoNotice). A list that was
// taken out of the release is still named there, and the files of an older
// release, from before there were lists, name another version: both are
// ErrNotVerified.
func (s Source) FetchNotice(ctx context.Context, version string) ([]byte, error) {
	if !ValidVersion(version) {
		return nil, errors.New("invalid release version")
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, noticeTimeout)
	defer cancel()
	b, err := s.fetchNotice(ctx, version)
	if err != nil {
		return nil, s.scrub(err)
	}
	return b, nil
}

func (s Source) fetchNotice(ctx context.Context, version string) ([]byte, error) {
	assets, err := s.assets(ctx, version)
	if err != nil {
		return nil, err
	}
	fetch := func(name string, limit int64) ([]byte, error) {
		a, ok := assets[name]
		if !ok {
			return nil, fmt.Errorf("%w: it has no asset %s", ErrNotVerified, name)
		}
		b, err := s.getURL(ctx, s.downloadURL(a), "application/octet-stream", limit)
		if errors.Is(err, errTooLarge) {
			return nil, fmt.Errorf("%w: %s: %w", ErrNotVerified, name, err)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return b, nil
	}
	var in [4][]byte
	for i, n := range metaNames[:4] {
		if in[i], err = fetch(n, maxMeta); err != nil {
			return nil, err
		}
	}
	sums, err := VerifyRelease(s.Roots, in[0], in[1], in[2], in[3])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotVerified, err)
	}
	listed := func(name string, b []byte) error {
		h := sha256.Sum256(b)
		if err := sums.check(name, hex.EncodeToString(h[:])); err != nil {
			return fmt.Errorf("%w: %w", ErrNotVerified, err)
		}
		return nil
	}
	for i, n := range metaNames[:2] {
		if err := listed(n, in[i]); err != nil {
			return nil, err
		}
	}
	mb, err := fetch("release.json", maxMeta)
	if err != nil {
		return nil, err
	}
	if err := listed("release.json", mb); err != nil {
		return nil, err
	}
	man, err := ParseManifest(mb)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotVerified, err)
	}
	if man.Version != version {
		return nil, fmt.Errorf("%w: release.json version is %s, expected %s", ErrNotVerified, man.Version, version)
	}
	if _, ok := sums[noticeAsset]; !ok {
		if _, there := assets[noticeAsset]; there {
			return nil, fmt.Errorf("%w: %s is not listed in SHA256SUMS", ErrNotVerified, noticeAsset)
		}
		return nil, ErrNoNotice
	}
	b, err := fetch(noticeAsset, maxNotice)
	if err != nil {
		return nil, err
	}
	if err := listed(noticeAsset, b); err != nil {
		return nil, err
	}
	return b, nil
}

// assets asks the API for the assets of a published release, by name.
func (s Source) assets(ctx context.Context, version string) (map[string]ghAsset, error) {
	b, err := s.get(ctx, "/repos/"+s.Repo+"/releases/tags/"+version, "application/vnd.github+json", maxRelease)
	var se statusError
	if errors.As(err, &se) && se.code == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %w", ErrNoRelease, err)
	}
	if err != nil {
		return nil, err
	}
	rel, err := parseRelease(b)
	if err != nil {
		return nil, err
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
	return assets, nil
}

// HasAsset reports whether the published release has a file of that name. The
// answer is not signed: it is for saying early what Fetch would find. With no
// such release the error is ErrNoRelease.
func (s Source) HasAsset(ctx context.Context, version, name string) (bool, error) {
	if !ValidVersion(version) {
		return false, errors.New("invalid release version")
	}
	if err := s.check(); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	assets, err := s.assets(ctx, version)
	if err != nil {
		return false, s.scrub(err)
	}
	_, ok := assets[name]
	return ok, nil
}

func (s Source) apiURL(path string) string { return strings.TrimSuffix(s.APIURL, "/") + path }

func (s Source) assetURL(id int64) string {
	return s.apiURL(fmt.Sprintf("/repos/%s/releases/assets/%d", s.Repo, id))
}

// downloadURL is where to get an asset with the fewest API requests: GitHub
// allows 60 an hour without a token, shared by everything behind the same
// address, and a check needs six files of up to three releases. A token is
// for the API alone, which then has a far higher limit. An address that check
// would not accept for the API is not used.
func (s Source) downloadURL(a ghAsset) string {
	if s.Token != "" || (Source{APIURL: a.Address}).check() != nil {
		return s.assetURL(a.ID)
	}
	// Both parse: check has seen them. Parsing puts a scheme in lower case.
	addr, err := url.Parse(a.Address)
	api, apiErr := url.Parse(s.APIURL)
	if err != nil || apiErr != nil || addr.Scheme == "http" && api.Scheme != "http" {
		return s.assetURL(a.ID)
	}
	return a.Address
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

	assets, err := s.assets(ctx, version)
	if err != nil {
		return nil, err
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
		if err := sums.check(n, files[n].sum); err != nil {
			return nil, err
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
	resp, cancel, err := s.do(ctx, s.assetURL(id), "application/octet-stream")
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
	return s.getURL(ctx, s.apiURL(path), accept, limit)
}

func (s Source) getURL(ctx context.Context, addr, accept string, limit int64) ([]byte, error) {
	resp, cancel, err := s.do(ctx, addr, accept)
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
		return nil, errTooLarge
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

// do asks addr. Only the API gets the token.
func (s Source) do(ctx context.Context, addr, accept string) (*http.Response, context.CancelFunc, error) {
	api, err := url.Parse(s.APIURL)
	if err != nil || api.Host == "" {
		return nil, nil, errors.New("invalid API URL")
	}
	rctx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(idleTimeout, cancel)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, addr, nil)
	if err != nil {
		timer.Stop()
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if s.Token != "" && req.URL.Scheme == api.Scheme && req.URL.Host == api.Host {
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
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

// statusError is an answer that is no success.
type statusError struct {
	code int
	text string
}

func (e statusError) Error() string { return e.text }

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
		return statusError{resp.StatusCode, fmt.Sprintf("GitHub returned %s%s", resp.Status, where)}
	}
	return statusError{resp.StatusCode, fmt.Sprintf("GitHub returned %s%s: %s", resp.Status, where, msg)}
}

// scrub makes an error fit for the journal and status.json. Any part of it
// can come from outside (a path, a header, a status text, a body), so it
// removes the token, then makes the whole one line of limited length with
// nothing that a terminal acts on. Of what err wraps, only ErrNoNotice,
// ErrNotVerified and ErrNoRelease can still be told.
func (s Source) scrub(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	if s.Token != "" {
		text = strings.ReplaceAll(text, s.Token, "***")
	}
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, text)
	if len(text) > maxErr {
		text = strings.ToValidUTF8(text[:maxErr], "") + " (cut)"
	}
	e := scrubbed{text: text}
	for _, kind := range []error{ErrNoNotice, ErrNotVerified, ErrNoRelease} {
		if errors.Is(err, kind) {
			e.kind = kind
		}
	}
	return e
}

type scrubbed struct {
	text string
	kind error // ErrNoNotice, ErrNotVerified, ErrNoRelease or nil: never the error scrubbed
}

func (e scrubbed) Error() string { return e.text }
func (e scrubbed) Unwrap() error { return e.kind }
