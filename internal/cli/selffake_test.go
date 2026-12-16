package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/release"
)

const selfprogPath = "github.com/TheSphynxoid/sheerglass/internal/cli/testdata/selfprog"

var selfprogs = struct {
	sync.Mutex
	b map[string][]byte
}{b: map[string][]byte{}}

// testEnv is the environment before TestMain moves the home directory away:
// with it, the go command finds its caches.
var testEnv = os.Environ()

// selfprog is the small test program (testdata/selfprog), built as version.
func selfprog(t *testing.T, version string) []byte {
	t.Helper()
	selfprogs.Lock()
	defer selfprogs.Unlock()
	if b := selfprogs.b[version]; b != nil {
		return b
	}
	out := filepath.Join(t.TempDir(), "selfprog.exe")
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -X main.version="+version, "-o", out, "./testdata/selfprog")
	build.Env = testEnv
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the test program: %v\n%s", err, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	selfprogs.b[version] = b
	return b
}

// fakeReleases is a release server with its own root and signing keys.
type fakeReleases struct {
	root     ed25519.PublicKey
	rootPriv ed25519.PrivateKey
	sign     ed25519.PrivateKey
	keys     []byte
	url      string

	mu       sync.Mutex
	versions []string                     // as the list gives them
	files    map[string]map[string][]byte // by version
	sentAuth []string
	requests int
	short    string                  // a file served with half its bytes, then cut
	onGet    func(name string) error // called before a file is served
}

func newFakeReleases(t *testing.T) *fakeReleases {
	t.Helper()
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv
	}
	f := &fakeReleases{files: map[string]map[string][]byte{}}
	f.root, f.rootPriv = key()
	pub, priv := key()
	f.sign, f.keys = priv, []byte(release.EncodePublicKey(pub)+"\n")
	hs := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(hs.Close)
	f.url = hs.URL
	return f
}

func (f *fakeReleases) source() *release.Source {
	return &release.Source{APIURL: f.url, Repo: "o/r", Roots: []ed25519.PublicKey{f.root}}
}

// publish adds a signed release that holds prog for this computer.
func (f *fakeReleases) publish(version string, prog []byte) {
	f.publishAs(version, version, selfAsset(), prog)
}

// publishAs publishes under tag a release whose release.json says version.
func (f *fakeReleases) publishAs(tag, version, asset string, prog []byte) {
	files := map[string][]byte{
		"signing-keys.pub": f.keys, "signing-keys.pub.sig": release.Sign(f.rootPriv, f.keys),
		"release.json": []byte(fmt.Sprintf(`{"version":%q,"commit":%q,"schema":3}`, version, strings.Repeat("a", 40))),
		asset:          prog,
	}
	sums := release.Sums{}
	for n, b := range files {
		h := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(h[:])
	}
	files["SHA256SUMS"] = sums.Bytes()
	files["SHA256SUMS.sig"] = release.Sign(f.sign, sums.Bytes())
	f.mu.Lock()
	defer f.mu.Unlock()
	f.versions = append(f.versions, tag)
	f.files[tag] = files
}

func (f *fakeReleases) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	f.sentAuth = append(f.sentAuth, r.Header.Get("Authorization"), r.Header.Get("Cookie"))
	versions, short, onGet := slices.Clone(f.versions), f.short, f.onGet
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases")
	names := func(v string) []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []string
		for n := range f.files[v] {
			out = append(out, n)
		}
		slices.Sort(out)
		return out
	}
	switch {
	case path == "":
		var rels []map[string]any
		for _, v := range versions {
			rels = append(rels, map[string]any{"tag_name": v})
		}
		_ = json.NewEncoder(w).Encode(rels)
	case strings.HasPrefix(path, "/tags/"):
		v := strings.TrimPrefix(path, "/tags/")
		i := slices.Index(versions, v)
		if i < 0 {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		var assets []map[string]any
		for j, n := range names(v) {
			assets = append(assets, map[string]any{"id": i*100 + j, "name": n})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": v, "assets": assets})
	case strings.HasPrefix(path, "/assets/"):
		id, err := strconv.Atoi(strings.TrimPrefix(path, "/assets/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		v := versions[id/100]
		name := names(v)[id%100]
		if onGet != nil {
			if err := onGet(name); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		f.mu.Lock()
		b := f.files[v][name]
		f.mu.Unlock()
		if name == short {
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			_, _ = w.Write(b[:len(b)/2])
			return
		}
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeReleases) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// dayClock tells the time a test sets; what waits on it waits for real.
type dayClock struct {
	clock.Clock
	now time.Time
}

func (c *dayClock) Now() time.Time { return c.now }

// selfFixture is a CLI of some version that takes the copy of the test
// program in folder for itself.
type selfFixture struct {
	*harness
	rel    *fakeReleases
	clk    *dayClock
	folder string
	prog   string
}

// newSelf makes the fixture; the folder's name has spaces and letters
// outside ASCII.
func newSelf(t *testing.T, version string) *selfFixture {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "Mes outils été 工具")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(folder); err == nil {
		folder = resolved // macOS: /var is a link
	}
	name := "sheerglass"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	s := &selfFixture{harness: newHarness(t), rel: newFakeReleases(t), folder: folder, prog: filepath.Join(folder, name),
		clk: &dayClock{Clock: clock.Real, now: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)}}
	if err := os.WriteFile(s.prog, selfprog(t, version), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cli.Version = version
	s.cli.clk = s.clk
	s.cli.self.releases = s.rel.source()
	s.cli.self.executable = func() (string, error) { return s.prog, nil }
	s.cli.self.mainPath = selfprogPath
	return s
}

// runs is the version the program under the fixture's name prints.
func (s *selfFixture) runs(t *testing.T) string {
	t.Helper()
	out, err := exec.Command(s.prog, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("no working program under its name: %v %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// wantOnly fails unless the folder holds the program and names only.
func (s *selfFixture) wantOnly(t *testing.T, names ...string) {
	t.Helper()
	es, err := os.ReadDir(s.folder)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Name())
	}
	want := append([]string{filepath.Base(s.prog)}, names...)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the folder holds %q, want %q", got, want)
	}
}

// aside is what a finished update leaves: the old program, on Windows.
func (s *selfFixture) aside() []string {
	if runtime.GOOS == "windows" {
		return []string{filepath.Base(asidePath(s.prog))}
	}
	return nil
}

func (s *selfFixture) wantUntouched(t *testing.T, version string) {
	t.Helper()
	if got := s.runs(t); got != version {
		t.Errorf("the program is %s now, want %s", got, version)
	}
	s.wantOnly(t)
}

// hold starts prog and leaves it running until the returned func is called.
func hold(t *testing.T, prog string) (end func()) {
	t.Helper()
	cmd := exec.Command(prog, "hold")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	end = func() { once.Do(func() { in.Close(); _ = cmd.Wait() }) }
	t.Cleanup(end)
	if _, err := io.ReadFull(out, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	return end
}
