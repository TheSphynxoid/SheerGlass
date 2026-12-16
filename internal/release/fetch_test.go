package release

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const testToken = "ghp_SECRETTOKENVALUE123"

type fakeGH struct {
	t         *testing.T
	api, blob *httptest.Server
	mu        sync.Mutex
	assets    map[int64][]byte
	names     map[string]int64
	served    int64
	blobAuth  []string
	apiAuth   []string
	listJSON  string
	rootPub   ed25519.PublicKey
	sigPriv   ed25519.PrivateKey
	rootPriv  ed25519.PrivateKey
	// behaviours
	stall    bool // blob: send 10 bytes, then hang
	clen     int  // blob: declare this Content-Length, send nothing
	loop     bool // api: asset endpoint redirects to itself
	back     bool // blob: redirect back to the API host
	backAuth []string
	direct   bool // api: name each asset's download address
}

func sumHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// newFake serves release v1.2.3 with a good chain. Tests mutate f.set before use.
func newFake(t *testing.T) *fakeGH {
	f := &fakeGH{t: t, assets: map[int64][]byte{}, names: map[string]int64{}}
	var sigPub ed25519.PublicKey
	f.rootPub, f.rootPriv = genKey(t)
	sigPub, f.sigPriv = genKey(t)
	f.blob = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.blobAuth = append(f.blobAuth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/blob/"), 10, 64)
		b := f.assets[id]
		if f.back {
			http.Redirect(w, r, f.api.URL+"/back/"+strconv.FormatInt(id, 10), http.StatusFound)
			return
		}
		if f.clen > 0 {
			w.Header().Set("Content-Length", strconv.Itoa(f.clen))
			return
		}
		if f.stall {
			w.Write(b[:10])
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		for i := 0; i < len(b); i += 1024 {
			end := i + 1024
			if end > len(b) {
				end = len(b)
			}
			n, err := w.Write(b[i:end])
			f.mu.Lock()
			f.served += int64(n)
			f.mu.Unlock()
			if err != nil {
				return
			}
		}
	}))
	f.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.apiAuth = append(f.apiAuth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		switch {
		case r.URL.Path == "/repos/o/r/releases/tags/v1.2.3":
			var as []string
			for n, id := range f.names {
				addr := ""
				if f.direct {
					addr = fmt.Sprintf("%s/blob/%d", f.blob.URL, id)
				}
				as = append(as, fmt.Sprintf(`{"id":%d,"name":%q,"size":%d,"browser_download_url":%q}`, id, n, len(f.assets[id]), addr))
			}
			fmt.Fprintf(w, `{"tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[%s]}`, strings.Join(as, ","))
		case r.URL.Path == "/repos/o/r/releases":
			fmt.Fprint(w, f.listJSON)
		case strings.HasPrefix(r.URL.Path, "/back/"):
			f.mu.Lock()
			f.backAuth = append(f.backAuth, r.Header.Get("Authorization"))
			f.mu.Unlock()
			id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/back/"), 10, 64)
			w.Write(f.assets[id])
		case f.loop && strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/assets/"):
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/assets/"):
			if r.Header.Get("Accept") != "application/octet-stream" {
				http.Error(w, "bad accept", 400)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases/assets/")
			http.Redirect(w, r, f.blob.URL+"/blob/"+id, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() { f.api.Close(); f.blob.Close() })

	bin := []byte("binary-one")
	man := []byte(fmt.Sprintf(`{"version":"v1.2.3","commit":"%s","schema":3}`, strings.Repeat("a", 40)))
	keys := []byte(EncodePublicKey(sigPub) + "\n")
	keysSig := Sign(f.rootPriv, keys)
	f.set("sheerglass-linux-amd64", bin)
	f.set("release.json", man)
	f.set("signing-keys.pub", keys)
	f.set("signing-keys.pub.sig", keysSig)
	f.resign()
	return f
}

func (f *fakeGH) set(name string, b []byte) {
	id, ok := f.names[name]
	if !ok {
		id = int64(len(f.names) + 1)
		f.names[name] = id
	}
	f.assets[id] = b
}

// resign rebuilds SHA256SUMS from the current assets (except the sums files).
func (f *fakeGH) resign() {
	s := Sums{}
	for n, id := range f.names {
		if n == "SHA256SUMS" || n == "SHA256SUMS.sig" {
			continue
		}
		s[n] = sumHex(f.assets[id])
	}
	f.set("SHA256SUMS", s.Bytes())
	f.set("SHA256SUMS.sig", Sign(f.sigPriv, s.Bytes()))
}

func (f *fakeGH) source() Source {
	return Source{APIURL: f.api.URL, Repo: "o/r", Token: testToken, Roots: []ed25519.PublicKey{f.rootPub}}
}

func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	return n
}

func TestFetchGood(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	m, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglass-linux-amd64"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v1.2.3" || m.Schema != 3 {
		t.Fatalf("manifest %+v", m)
	}
	b, err := os.ReadFile(filepath.Join(dir, "sheerglass-linux-amd64"))
	if err != nil || string(b) != "binary-one" {
		t.Fatalf("binary: %q %v", b, err)
	}
	if got := len(dirFiles(t, dir)); got != 6 {
		t.Fatalf("want 6 files, got %v", dirFiles(t, dir))
	}
}

func TestFetchTamperedBinary(t *testing.T) {
	f := newFake(t)
	f.set("sheerglass-linux-amd64", []byte("evil"))
	// sums still list the old hash: put it back by re-signing from the original
	s, _ := ParseSums(f.assets[f.names["SHA256SUMS"]])
	s["sheerglass-linux-amd64"] = sumHex([]byte("binary-one"))
	f.set("SHA256SUMS", s.Bytes())
	f.set("SHA256SUMS.sig", Sign(f.sigPriv, s.Bytes()))
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglass-linux-amd64"}, dir)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchOldSumsUnderNewTag(t *testing.T) {
	f := newFake(t)
	f.set("release.json", []byte(fmt.Sprintf(`{"version":"v1.2.2","commit":"%s","schema":3}`, strings.Repeat("a", 40))))
	f.resign()
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir)
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchSigningKeyNotRooted(t *testing.T) {
	f := newFake(t)
	_, other := genKey(t)
	f.set("signing-keys.pub.sig", Sign(other, f.assets[f.names["signing-keys.pub"]]))
	f.resign()
	dir := t.TempDir()
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir); err == nil {
		t.Fatal("accepted a signing key bundle not signed by a root")
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchMissingAsset(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	// not in the release at all
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglassd-linux-arm64"}, dir); err == nil {
		t.Fatal("missing asset accepted")
	}
	// in the release but not listed in SHA256SUMS
	f.set("sheerglassd-linux-arm64", []byte("x"))
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglassd-linux-arm64"}, dir); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
	// a file already in dir survives a failed fetch
	os.WriteFile(filepath.Join(dir, "keep"), []byte("k"), 0o600)
	f.source().Fetch(context.Background(), "v1.2.3", []string{"nope-nope"}, dir)
	if n := dirFiles(t, dir); len(n) != 1 || n[0] != "keep" {
		t.Fatalf("files %v", n)
	}
}

func TestFetchOversize(t *testing.T) {
	f := newFake(t)
	old := maxDownload
	maxDownload = 4096
	defer func() { maxDownload = old }()
	// The server may get ahead of the client by what the loopback socket
	// buffers hold (several MiB on Linux, and it varies by runner), so the
	// asset is much larger than that and the bound sits well between the
	// two: a client that reads to the end is still caught.
	big := make([]byte, 64<<20)
	f.set("sheerglass-linux-amd64", big)
	f.resign()
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglass-linux-amd64"}, dir)
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	served := f.served
	f.mu.Unlock()
	if served > 16<<20 {
		t.Fatalf("server sent %d bytes of a 64 MiB asset; reading did not stop at the limit", served)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchTokenOnlyToAPIHost(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", []string{"sheerglass-linux-amd64"}, dir); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.blobAuth) == 0 {
		t.Fatal("redirect was not followed")
	}
	for _, a := range f.blobAuth {
		if a != "" {
			t.Fatalf("redirect host saw Authorization %q", a)
		}
	}
	for _, a := range f.apiAuth {
		if a != "Bearer "+testToken {
			t.Fatalf("API host saw %q", a)
		}
	}
	for _, n := range dirFiles(t, dir) {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		if strings.Contains(string(b), testToken) {
			t.Fatalf("%s contains the token", n)
		}
	}
}

func TestFetchErrorsCarryNoTokenOrLongBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, strings.Repeat("B", 5000)+testToken)
	}))
	defer srv.Close()
	s := Source{APIURL: srv.URL, Repo: "o/r", Token: testToken}
	_, err := s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || strings.Contains(err.Error(), testToken) || len(err.Error()) > 400 {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.Fetch(context.Background(), "../x", nil, t.TempDir()); err == nil {
		t.Fatal("bad version accepted")
	}
	early := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, "bad credentials "+testToken+" "+strings.Repeat("C", 500))
	}))
	defer early.Close()
	s.APIURL = early.URL
	_, err = s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || strings.Contains(err.Error(), testToken) || !strings.Contains(err.Error(), "bad credentials") {
		t.Fatalf("err = %v", err)
	}
}

func TestErrorBodyTokenStraddlingTheCut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, strings.Repeat("x", 190)+testToken+strings.Repeat("y", 300))
	}))
	defer srv.Close()
	s := Source{APIURL: srv.URL, Repo: "o/r", Token: testToken}
	_, err := s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || strings.Contains(err.Error(), testToken[:6]) {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestLargeList(t *testing.T) {
	f := newFake(t)
	var rels []string
	for i := 0; i < 100; i++ {
		var as []string
		for j := 0; j < 14; j++ {
			as = append(as, fmt.Sprintf(`{"url":"https://api.github.com/repos/o/r/releases/assets/%d","id":%d,"node_id":"RA_kwDOAAAAAA","name":"sheerglass-asset-%d","label":null,"uploader":{"login":"github-actions[bot]","id":41898282,"node_id":"MDM6Qm90NDE4OTgyODI=","avatar_url":"https://avatars.githubusercontent.com/in/15368?v=4","gravatar_id":"","url":"https://api.github.com/users/github-actions%%5Bbot%%5D","html_url":"https://github.com/apps/github-actions","followers_url":"https://api.github.com/users/github-actions%%5Bbot%%5D/followers","type":"Bot","site_admin":false},"content_type":"application/octet-stream","state":"uploaded","size":12345678,"download_count":3,"created_at":"2026-12-04T10:00:00Z","updated_at":"2026-12-04T10:00:00Z","browser_download_url":"https://github.com/o/r/releases/download/v0.%d.0/sheerglass-asset-%d"}`, i*100+j, i*100+j, j, i, j))
		}
		rels = append(rels, fmt.Sprintf(`{"url":"https://api.github.com/repos/o/r/releases/%d","tag_name":"v0.%d.0","name":"v0.%d.0","draft":false,"prerelease":false,"body":"%s","assets":[%s]}`, i, i, i, strings.Repeat("notes ", 200), strings.Join(as, ",")))
	}
	f.listJSON = "[" + strings.Join(rels, ",") + "]"
	if int64(len(f.listJSON)) <= maxMeta {
		t.Fatalf("fixture only %d bytes", len(f.listJSON))
	}
	v, err := f.source().Latest(context.Background())
	if err != nil || v != "v0.99.0" {
		t.Fatalf("got %q %v", v, err)
	}
}

func TestSourceRefusesPlainHTTPToARemoteHost(t *testing.T) {
	s := Source{APIURL: "http://api.example.com", Repo: "o/r", Token: testToken}
	if _, err := s.Latest(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir()); err == nil {
		t.Fatal("accepted")
	}
}

func TestRedirectPolicyKeepsTokenOnlyOnAPIOrigin(t *testing.T) {
	api, _ := url.Parse("https://api.example.com")
	cases := []struct {
		to   string
		keep bool
	}{
		{"https://api.example.com/x", true},
		{"http://api.example.com/x", false}, // same host, other scheme
		{"https://api.example.com:8443/x", false},
		{"https://objects.example.com/x", false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest("GET", c.to, nil)
		r.Header.Set("Authorization", "Bearer x")
		if err := redirectPolicy(api)(r, nil); err != nil {
			t.Fatal(err)
		}
		if (r.Header.Get("Authorization") != "") != c.keep {
			t.Errorf("%s: keep=%v, header %q", c.to, c.keep, r.Header.Get("Authorization"))
		}
	}
}

func TestFetchErrorDropsPresignedQuery(t *testing.T) {
	f := newFake(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // connection refused
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/assets/") {
			http.Redirect(w, r, deadURL+"/bucket/obj?X-Amz-Signature=sigsecret", http.StatusFound)
			return
		}
		fmt.Fprint(w, `{"tag_name":"v1.2.3","assets":[{"id":1,"name":"signing-keys.pub","size":3}]}`)
	}))
	defer api.Close()
	s := f.source()
	s.APIURL = api.URL
	_, err := s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || strings.Contains(err.Error(), "sigsecret") || strings.Contains(err.Error(), "X-Amz") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "/bucket/obj") {
		t.Fatalf("error lost the path: %v", err)
	}
	// a non-200 from the storage host
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "denied", 403) }))
	defer store.Close()
	deadURL = store.URL
	_, err = s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || strings.Contains(err.Error(), "sigsecret") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchRequiresMetadataInSums(t *testing.T) {
	f := newFake(t)
	s, _ := ParseSums(f.assets[f.names["SHA256SUMS"]])
	delete(s, "signing-keys.pub")
	f.set("SHA256SUMS", s.Bytes())
	f.set("SHA256SUMS.sig", Sign(f.sigPriv, s.Bytes()))
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir)
	if err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchReleaseJSONHashMismatch(t *testing.T) {
	f := newFake(t)
	f.set("release.json", []byte(fmt.Sprintf(`{"version":"v1.2.3","commit":"%s","schema":3}`, strings.Repeat("b", 40)))) // sums not refreshed
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir)
	if err == nil || !strings.Contains(err.Error(), "release.json does not match") {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchEmptyDirRefused(t *testing.T) {
	f := newFake(t)
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", nil, ""); err == nil {
		t.Fatal("accepted an empty dir")
	}
}

func TestFetchIdleTimeout(t *testing.T) {
	f := newFake(t)
	f.stall = true
	old := idleTimeout
	idleTimeout = 300 * time.Millisecond
	defer func() { idleTimeout = old }()
	dir := t.TempDir()
	start := time.Now()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir)
	if err == nil {
		t.Fatal("a stalled download succeeded")
	}
	// The default idle time is a minute: a stall cut within the ceiling
	// was cut by the test's 300 ms.
	if took := time.Since(start); took > testwait.Ceiling {
		t.Fatalf("took %v", took)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchContentLengthPrecheck(t *testing.T) {
	f := newFake(t)
	f.clen = 10 << 20
	old := maxMeta
	maxMeta = 4096
	defer func() { maxMeta = old }()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.served != 0 {
		t.Fatalf("served %d bytes", f.served)
	}
}

func TestFetchRedirectLoop(t *testing.T) {
	f := newFake(t)
	f.loop = true
	dir := t.TempDir()
	_, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir)
	if err == nil || !strings.Contains(err.Error(), "redirect") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("err = %v", err)
	}
	if n := dirFiles(t, dir); len(n) != 0 {
		t.Fatalf("left behind %v", n)
	}
}

func TestFetchRedirectBackToAPIHost(t *testing.T) {
	f := newFake(t)
	f.back = true
	dir := t.TempDir()
	if _, err := f.source().Fetch(context.Background(), "v1.2.3", nil, dir); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.blobAuth {
		if a != "" {
			t.Fatalf("storage host saw %q", a)
		}
	}
	if len(f.backAuth) == 0 {
		t.Fatal("never came back to the API host")
	}
	for _, a := range f.backAuth {
		if a != "Bearer "+testToken {
			t.Fatalf("API host saw %q on return", a)
		}
	}
}

func TestLatestIgnoresDraftsAndPrereleases(t *testing.T) {
	f := newFake(t)
	f.listJSON = `[
	 {"tag_name":"v0.9.0","draft":false,"prerelease":false},
	 {"tag_name":"v0.10.0","draft":false,"prerelease":false},
	 {"tag_name":"v2.0.0","draft":true,"prerelease":false},
	 {"tag_name":"v1.5.0","draft":false,"prerelease":true},
	 {"tag_name":"v1.0.0-rc1","draft":false,"prerelease":false},
	 {"tag_name":"nightly","draft":false,"prerelease":false}]`
	v, err := f.source().Latest(context.Background())
	if err != nil || v != "v0.10.0" {
		t.Fatalf("got %q %v", v, err)
	}
	f.listJSON = `[]`
	if _, err := f.source().Latest(context.Background()); err == nil {
		t.Fatal("empty list accepted")
	}
}

func TestVersionsNewestFirst(t *testing.T) {
	f := newFake(t)
	f.listJSON = `[
	 {"tag_name":"v0.18.5"},
	 {"tag_name":"v0.19.1"},
	 {"tag_name":"v0.19.1"},
	 {"tag_name":"v0.9.0"},
	 {"tag_name":"v0.18.10"},
	 {"tag_name":"v2.0.0","draft":true},
	 {"tag_name":"v1.5.0","prerelease":true},
	 {"tag_name":"v1.0.0-rc1"},
	 {"tag_name":"v1.0.` + strings.Repeat("1", 5000) + `"},
	 {"tag_name":"nightly"}]`
	got, full, err := f.source().Versions(context.Background())
	if err != nil || full || strings.Join(got, " ") != "v0.19.1 v0.18.10 v0.18.5 v0.9.0" {
		t.Fatalf("got %v %v", got, err)
	}
	for _, list := range []string{`[]`, `{}`, `[{"tag_name":"nightly"}]`, `nonsense`} {
		f.listJSON = list
		if got, _, err := f.source().Versions(context.Background()); err == nil {
			t.Errorf("%s: no error, got %v", list, got)
		}
	}
	var many []string
	for i := range MaxVersions {
		many = append(many, fmt.Sprintf(`{"tag_name":"v0.%d.0"}`, i))
	}
	f.listJSON = "[" + strings.Join(many, ",") + "]"
	got, full, err = f.source().Versions(context.Background())
	if err != nil || !full || len(got) != MaxVersions || got[0] != fmt.Sprintf("v0.%d.0", MaxVersions-1) {
		t.Fatalf("got %v, %v", got, err)
	}
	// The page is full also where some of it is left out.
	many[0] = `{"tag_name":"v0.0.0","prerelease":true}`
	f.listJSON = "[" + strings.Join(many, ",") + "]"
	got, full, err = f.source().Versions(context.Background())
	if err != nil || !full || len(got) != MaxVersions-1 {
		t.Fatalf("%d versions, full %v, %v", len(got), full, err)
	}
	// More than was asked for.
	f.listJSON = "[" + strings.Join(append(many, `{"tag_name":"v9.0.0"}`), ",") + "]"
	if got, _, err := f.source().Versions(context.Background()); err == nil {
		t.Fatalf("%d versions", len(got))
	}
}

// What FetchNotice returns is what the release's keys signed, byte for byte,
// and it says which of three things went wrong: the chain does not hold, the
// signed release never had a list, or neither could be found out.
func TestFetchNoticeChecksTheChain(t *testing.T) {
	const name = "security-notice.json"
	// Not a notice, nor JSON: FetchNotice must not parse it.
	list := []byte(" {\"not\": a <list> & never parsed\r\n\n")
	_, stranger := genKey(t)
	remove := func(f *fakeGH, name string) { delete(f.names, name) }
	cases := []struct {
		name  string
		spoil func(f *fakeGH)
		want  error // nil: any error but the two
	}{
		{"a changed byte", func(f *fakeGH) { f.assets[f.names[name]] = append([]byte("x"), list[1:]...) }, ErrNotVerified},
		{"sums signed by an unknown key", func(f *fakeGH) {
			f.set("SHA256SUMS.sig", Sign(stranger, f.assets[f.names["SHA256SUMS"]]))
		}, ErrNotVerified},
		{"keys signed by an unknown root", func(f *fakeGH) {
			f.set("signing-keys.pub.sig", Sign(stranger, f.assets[f.names["signing-keys.pub"]]))
			f.resign()
		}, ErrNotVerified},
		{"no signature", func(f *fakeGH) { remove(f, "SHA256SUMS.sig") }, ErrNotVerified},
		{"there, but not in SHA256SUMS", func(f *fakeGH) {
			s, _ := ParseSums(f.assets[f.names["SHA256SUMS"]])
			delete(s, name)
			f.set("SHA256SUMS", s.Bytes())
			f.set("SHA256SUMS.sig", Sign(f.sigPriv, s.Bytes()))
		}, ErrNotVerified},
		{"in SHA256SUMS, but taken out of the release", func(f *fakeGH) { remove(f, name) }, ErrNotVerified},
		{"never had one", func(f *fakeGH) {
			id := f.names[name]
			remove(f, name)
			f.resign()
			delete(f.assets, id)
		}, ErrNoNotice},
		// The signed files of an older release, which had no list, in the
		// place of this one's.
		{"another release's files without a list", func(f *fakeGH) {
			remove(f, name)
			f.set("release.json", []byte(fmt.Sprintf(`{"version":"v1.2.2","commit":"%s","schema":3}`, strings.Repeat("a", 40))))
			f.resign()
		}, ErrNotVerified},
		{"over the limit", func(f *fakeGH) {
			f.set(name, make([]byte, maxNotice+1))
			f.resign()
		}, ErrNotVerified},
		{"no answer", func(f *fakeGH) { f.loop = true }, nil},
	}
	tmp := t.TempDir()
	for _, env := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(env, tmp)
	}
	fresh := func(t *testing.T) *fakeGH {
		f := newFake(t)
		f.set(name, list)
		f.resign()
		return f
	}
	t.Run("good", func(t *testing.T) {
		b, err := fresh(t).source().FetchNotice(context.Background(), "v1.2.3")
		if err != nil || string(b) != string(list) {
			t.Fatalf("got %q %v", b, err)
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := fresh(t)
			c.spoil(f)
			for _, token := range []string{testToken, ""} {
				s := f.source()
				s.Token = token
				b, err := s.FetchNotice(context.Background(), "v1.2.3")
				if err == nil || b != nil {
					t.Fatalf("got %q %v", b, err)
				}
				for _, kind := range []error{ErrNotVerified, ErrNoNotice} {
					if errors.Is(err, kind) != (kind == c.want) {
						t.Errorf("token %q: is %q: %v, for: %v", token, kind, errors.Is(err, kind), err)
					}
				}
			}
		})
	}
	if n := dirFiles(t, tmp); len(n) != 0 {
		t.Errorf("temporary files left: %v", n)
	}
	if _, err := fresh(t).source().FetchNotice(context.Background(), "../v1.2.3"); err == nil {
		t.Error("a bad version was asked for")
	}
}

// A list that is far too large is not read to its end.
func TestFetchNoticeStopsAtTheLimit(t *testing.T) {
	f := newFake(t)
	f.set("security-notice.json", make([]byte, 64<<20))
	f.resign()
	if _, err := f.source().FetchNotice(context.Background(), "v1.2.3"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.served > 16<<20 { // as in TestFetchOversize: what the socket buffers may hold
		t.Fatalf("server sent %d bytes", f.served)
	}
}

func TestFetchNoticeGivesUpInTime(t *testing.T) {
	f := newFake(t)
	f.stall = true
	old := noticeTimeout
	noticeTimeout = 300 * time.Millisecond
	defer func() { noticeTimeout = old }()
	start := time.Now()
	_, err := f.source().FetchNotice(context.Background(), "v1.2.3")
	if err == nil || errors.Is(err, ErrNotVerified) || errors.Is(err, ErrNoNotice) {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > testwait.Ceiling {
		t.Fatalf("took %v", took)
	}
}

func TestFetchNoticeTokenOnlyToAPIHost(t *testing.T) {
	f := newFake(t)
	f.set("security-notice.json", []byte("x"))
	f.resign()
	if _, err := f.source().FetchNotice(context.Background(), "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.blobAuth) != 6 {
		t.Fatalf("%d downloads, want 6", len(f.blobAuth))
	}
	for _, a := range f.blobAuth {
		if a != "" {
			t.Fatalf("the storage host saw Authorization %q", a)
		}
	}
}

// What a server answers goes to the journal, and for an upgrade to
// status.json: whatever part of the answer it was, it is one line, of
// limited length, with nothing a terminal acts on.
func TestErrorsAreOneLine(t *testing.T) {
	const evil = "oops\nrelease check: forged \x1b[31mred\u202e"
	var answer func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	defer srv.Close()
	raw := func(w http.ResponseWriter, head string) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprintf(c, "%s\r\nContent-Length: 0\r\n\r\n", head)
		c.Close()
	}
	for name, f := range map[string]func(w http.ResponseWriter, r *http.Request){
		"body": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500); fmt.Fprint(w, evil) },
		"path of a redirect": func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/x") {
				w.WriteHeader(500)
				return
			}
			w.Header().Set("Location", "/x"+url.PathEscape(evil))
			w.WriteHeader(302)
		},
		"a long path": func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/x") {
				w.WriteHeader(500)
				return
			}
			w.Header().Set("Location", "/x"+strings.Repeat("y", 50000))
			w.WriteHeader(302)
		},
		"status text": func(w http.ResponseWriter, r *http.Request) { raw(w, "HTTP/1.1 500 \x1b[31mred\u202e") },
		"a bad Location": func(w http.ResponseWriter, r *http.Request) {
			raw(w, "HTTP/1.1 302 Found\r\nLocation: http://[\x1b\u202e")
		},
		"a malformed head": func(w http.ResponseWriter, r *http.Request) { raw(w, "HTTP/1.1 \x1b[31m\u202e") },
	} {
		for _, token := range []string{testToken, ""} {
			answer = f
			s := Source{APIURL: srv.URL, Repo: "o/r", Token: token}
			_, _, verr := s.Versions(context.Background())
			_, nerr := s.FetchNotice(context.Background(), "v1.2.3")
			_, ferr := s.Fetch(context.Background(), "v1.2.3", nil, t.TempDir())
			for _, err := range []error{verr, nerr, ferr} {
				if err == nil || len(err.Error()) > 1100 || strings.ContainsFunc(err.Error(), func(r rune) bool { return !unicode.IsPrint(r) }) {
					t.Errorf("%s: %.300q", name, fmt.Sprint(err))
				}
			}
		}
	}
}

// An answer within the size limit can hold millions of small elements, each
// many times larger in memory.
func TestAnswersWithTooManyElements(t *testing.T) {
	many := "[" + strings.Repeat("{},", int(maxAPI)/3-2) + "{}]"
	cases := map[string]func() error{
		"releases": func() error { _, err := parseReleases([]byte(many)); return err },
		"assets of a release": func() error {
			_, err := parseRelease([]byte(`{"tag_name":"v1.2.3","assets":` + many + `}`))
			return err
		},
	}
	for name, parse := range cases {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := parse()
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "too many") {
			t.Errorf("%s: %v", name, err)
		}
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 150 {
			t.Errorf("%s: %d MiB", name, used)
		}
	}
	// The assets in the list of releases are not read at all.
	before := runtime.MemStats{}
	runtime.ReadMemStats(&before)
	rels, err := parseReleases([]byte(`[{"tag_name":"v1.2.3","assets":` + many + `}]`))
	after := runtime.MemStats{}
	runtime.ReadMemStats(&after)
	if err != nil || len(rels) != 1 || (after.TotalAlloc-before.TotalAlloc)>>20 > 150 {
		t.Errorf("assets in the list: %d, %v, %d MiB", len(rels), err, (after.TotalAlloc-before.TotalAlloc)>>20)
	}
	for _, bad := range []string{``, `{}`, `[{}`, `[{}] x`, `[1]`} {
		if _, err := parseReleases([]byte(bad)); err == nil {
			t.Errorf("%q: parsed", bad)
		}
	}
	if rel, err := parseRelease([]byte(`{"tag_name":"v1.2.3","assets":null}`)); err != nil || len(rel.Assets) != 0 {
		t.Errorf("no assets: %v", err)
	}
}

// GitHub counts API requests, 60 an hour without a token, and not downloads.
func TestFetchNoticeSparesTheAPI(t *testing.T) {
	get := func(f *fakeGH, token string) (api, blob int, err error) {
		f.set("security-notice.json", []byte("x"))
		f.resign()
		s := f.source()
		s.Token = token
		_, err = s.FetchNotice(context.Background(), "v1.2.3")
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, a := range f.blobAuth {
			if a != "" {
				t.Errorf("the storage host saw Authorization %q", a)
			}
		}
		return len(f.apiAuth), len(f.blobAuth), err
	}
	f := newFake(t)
	f.direct = true
	if api, blob, err := get(f, ""); err != nil || api != 1 || blob != 6 {
		t.Errorf("%d API requests, %d downloads, %v", api, blob, err)
	}
	// A private repository's files come through the API only.
	f = newFake(t)
	f.direct = true
	if api, _, err := get(f, testToken); err != nil || api != 7 {
		t.Errorf("with a token: %d API requests, %v", api, err)
	}
}

func TestDownloadAddress(t *testing.T) {
	for _, c := range []struct{ api, token, address, want string }{
		{"https://api.example.com", "", "https://example.com/a", "https://example.com/a"},
		{"https://api.example.com", "t", "https://example.com/a", "https://api.example.com/repos/o/r/releases/assets/7"},
		{"https://api.example.com/", "", "", "https://api.example.com/repos/o/r/releases/assets/7"},
		{"https://api.example.com", "", "http://example.com/a", "https://api.example.com/repos/o/r/releases/assets/7"},
		{"https://api.example.com", "", "HTTP://127.0.0.1:9/a", "https://api.example.com/repos/o/r/releases/assets/7"},
		{"HTTPS://api.example.com", "", "HTTP://127.0.0.1:9/a", "HTTPS://api.example.com/repos/o/r/releases/assets/7"},
		{"HTTP://127.0.0.1:1", "", "http://127.0.0.1:2/a", "http://127.0.0.1:2/a"},
		{"https://api.example.com", "", "file:///etc/passwd", "https://api.example.com/repos/o/r/releases/assets/7"},
		{"http://127.0.0.1:1", "", "http://127.0.0.1:2/a", "http://127.0.0.1:2/a"},
		{"http://127.0.0.1:1", "", "http://example.com/a", "http://127.0.0.1:1/repos/o/r/releases/assets/7"},
	} {
		s := Source{APIURL: c.api, Repo: "o/r", Token: c.token}
		if got := s.downloadURL(ghAsset{ID: 7, Address: c.address}); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestHasAsset(t *testing.T) {
	f := newFake(t)
	ctx := context.Background()
	for name, want := range map[string]bool{"sheerglass-linux-amd64": true, "sheerglass-plan9-386": false} {
		if got, err := f.source().HasAsset(ctx, "v1.2.3", name); err != nil || got != want {
			t.Errorf("HasAsset(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := f.source().HasAsset(ctx, "v9.9.9", "sheerglass-linux-amd64"); !errors.Is(err, ErrNoRelease) {
		t.Errorf("a version nobody published: %v, want ErrNoRelease", err)
	}
	if _, err := f.source().HasAsset(ctx, "v1.2.3/../x", "sheerglass-linux-amd64"); err == nil || errors.Is(err, ErrNoRelease) {
		t.Errorf("an invalid version: %v", err)
	}
	f.api.Close()
	if _, err := f.source().HasAsset(ctx, "v1.2.3", "sheerglass-linux-amd64"); err == nil || errors.Is(err, ErrNoRelease) {
		t.Errorf("no connection: %v, want an error that doesn't say the release is missing", err)
	}
}
