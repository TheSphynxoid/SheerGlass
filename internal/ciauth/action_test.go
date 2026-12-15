package ciauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// The Action under action/ at the repository's root: a composite action
// (bash) that downloads the SheerGlass CLI of a pinned version, verifies
// it through the release signature chain (verify.sh) and deploys with
// the job's OIDC token (Ruling 15).
const actionDir = "../../action"

// keyLines are the key lines of a root keys file: blank lines and
// comments left out.
func keyLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func TestActionRootKeysMatch(t *testing.T) {
	got := keyLines(t, filepath.Join(actionDir, "rootkeys.txt"))
	want := keyLines(t, "../release/rootkeys.txt")
	if len(want) == 0 {
		t.Fatal("internal/release/rootkeys.txt holds no key")
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("action/rootkeys.txt keys = %q, want internal/release/rootkeys.txt's %q", got, want)
	}
}

// actionYAML is action/action.yml, parsed.
type actionYAML struct {
	Inputs map[string]struct {
		Required bool   `yaml:"required"`
		Default  string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Using string `yaml:"using"`
		Image string `yaml:"image"`
		Steps []struct {
			Name  string            `yaml:"name"`
			Uses  string            `yaml:"uses"`
			Shell string            `yaml:"shell"`
			Run   string            `yaml:"run"`
			Env   map[string]string `yaml:"env"`
			With  map[string]string `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func readAction(t *testing.T) actionYAML {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(actionDir, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var a actionYAML
	if err := yaml.Unmarshal(b, &a); err != nil {
		t.Fatalf("action.yml: %v", err)
	}
	return a
}

func TestActionNotDocker(t *testing.T) {
	a := readAction(t)
	if a.Runs.Using != "composite" || a.Runs.Image != "" {
		t.Errorf("runs.using = %q (image %q), want composite", a.Runs.Using, a.Runs.Image)
	}
	for _, s := range a.Runs.Steps {
		if s.Uses != "" {
			t.Errorf("step %q uses %s; the Action runs its own bash steps only", s.Name, s.Uses)
		}
		if s.Shell != "bash" {
			t.Errorf("step %q shell = %q, want bash", s.Name, s.Shell)
		}
	}
	for _, in := range []string{"server", "org", "app", "images", "spec", "timeout", "version", "cli-sha256"} {
		if _, ok := a.Inputs[in]; !ok {
			t.Errorf("action.yml has no input %s", in)
		}
	}
	if d := a.Inputs["timeout"].Default; d != "10m" {
		t.Errorf("timeout's default = %q, want 10m", d)
	}
	var pinned string
	for _, s := range a.Runs.Steps {
		if v, ok := s.Env["SHEERGLASS_VERSION"]; ok {
			pinned = v
		}
	}
	if !release.ValidVersion(pinned) {
		t.Errorf("SHEERGLASS_VERSION = %q, want a plain vMAJOR.MINOR.PATCH", pinned)
	}
}

var (
	setX       = regexp.MustCompile(`(?m)^\s*set\s+(-[a-wyz]*x|-o\s+xtrace)`)
	echoInput  = regexp.MustCompile(`\$\{\{\s*(inputs|secrets|github\.token|env)\b`)
	tokenValue = regexp.MustCompile(`(?i)secrets\.|github\.token|token`)
)

func TestActionSHAInputsNeverEchoed(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(actionDir, "verify.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if setX.Match(b) || strings.Contains(string(b), "xtrace") {
		t.Error("verify.sh turns on tracing (set -x), which would print every value it reads")
	}
	if !strings.Contains(string(b), "set -euo pipefail") {
		t.Error("verify.sh does not set -euo pipefail")
	}
	a := readAction(t)
	for _, s := range a.Runs.Steps {
		if setX.MatchString(s.Run) || strings.Contains(s.Run, "xtrace") {
			t.Errorf("step %q turns on tracing", s.Name)
		}
		// An expression in a run script is expanded into the script's
		// text before bash reads it: an input goes through env instead.
		if echoInput.MatchString(s.Run) {
			t.Errorf("step %q expands an expression in its script; pass it through env", s.Name)
		}
		for k, v := range s.Env {
			if tokenValue.MatchString(k) || tokenValue.MatchString(v) {
				t.Errorf("step %q passes a token through env (%s)", s.Name, k)
			}
		}
		for k, v := range s.With {
			if tokenValue.MatchString(k) || tokenValue.MatchString(v) {
				t.Errorf("step %q passes a token through with (%s)", s.Name, k)
			}
		}
	}
}

// testRelease is a release of version v made in a temp dir: a test root
// key, a signing key signed by it, SHA256SUMS signed by the signing key,
// and a fake CLI binary for linux/amd64.
type testRelease struct {
	files map[string][]byte
	roots string // a root keys file naming the test root
	cli   []byte
}

const testVersion = "v0.19.0"

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// makeRelease signs with rootPriv (the bundle) and signPriv (SHA256SUMS);
// either may be a key nothing trusts.
func makeRelease(t *testing.T, rootPub ed25519.PublicKey, rootPriv, signPriv ed25519.PrivateKey, signPub ed25519.PublicKey) *testRelease {
	t.Helper()
	cli := []byte("#!/bin/sh\necho fake sheerglass\n")
	bundle := []byte("# signing keys\n" + release.EncodePublicKey(signPub) + "\n")
	files := map[string][]byte{
		"sheerglass-linux-amd64": cli,
		"sheerglass-linux-arm64": []byte("#!/bin/sh\necho fake arm64\n"),
		"signing-keys.pub":       bundle,
		"signing-keys.pub.sig":   release.Sign(rootPriv, bundle),
	}
	sums := release.Sums{}
	for n, b := range files {
		h := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(h[:])
	}
	files["SHA256SUMS"] = sums.Bytes()
	files["SHA256SUMS.sig"] = release.Sign(signPriv, files["SHA256SUMS"])
	dir := t.TempDir()
	roots := filepath.Join(dir, "rootkeys.txt")
	if err := os.WriteFile(roots, []byte("# test root\n\n"+release.EncodePublicKey(rootPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &testRelease{files: files, roots: roots, cli: cli}
}

// serve answers GET /<version>/<name> from r.files.
func (r *testRelease) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name, ok := strings.CutPrefix(req.URL.Path, "/"+testVersion+"/")
		b, found := r.files[name]
		if !ok || !found {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runVerify runs bash action/verify.sh <version> amd64 <dir> against base,
// answering its combined output and exit error.
func runVerify(t *testing.T, base, roots, dir string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(actionDir, "verify.sh"), testVersion, "amd64", dir)
	// A minimal environment: no proxy reaches the fake release.
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "RUNNER_OS=Linux",
		"SHEERGLASS_RELEASE_BASE=" + base, "SHEERGLASS_ROOT_KEYS=" + roots,
	}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestActionVerifyChain(t *testing.T) {
	for _, tool := range []string{"bash", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
	rootPub, rootPriv := newKey(t)
	signPub, signPriv := newKey(t)

	t.Run("passes", func(t *testing.T) {
		rel := makeRelease(t, rootPub, rootPriv, signPriv, signPub)
		srv := rel.serve(t)
		dir := t.TempDir()
		h := sha256.Sum256(rel.cli)
		out, err := runVerify(t, srv.URL, rel.roots, dir, "SHEERGLASS_CLI_SHA256="+hex.EncodeToString(h[:]))
		if err != nil {
			t.Fatalf("verify.sh: %v\n%s", err, out)
		}
		got, err := os.ReadFile(filepath.Join(dir, "sheerglass"))
		if err != nil || string(got) != string(rel.cli) {
			t.Fatalf("the verified CLI = %q, %v; want the release's", got, err)
		}
		if fi, err := os.Stat(filepath.Join(dir, "sheerglass")); err != nil || fi.Mode()&0o111 == 0 {
			t.Errorf("the verified CLI is not executable: %v %v", fi, err)
		}
		if n := entries(t, dir); len(n) != 1 {
			t.Errorf("dir holds %v, want the CLI alone", n)
		}
	})

	otherPub, otherPriv := newKey(t)
	cases := []struct {
		name  string
		rel   func() *testRelease
		env   []string
		check string
	}{
		{"a flipped byte in the binary", func() *testRelease {
			rel := makeRelease(t, rootPub, rootPriv, signPriv, signPub)
			b := []byte(string(rel.files["sheerglass-linux-amd64"]))
			b[3] ^= 0x01
			rel.files["sheerglass-linux-amd64"] = b
			return rel
		}, nil, "SHA256SUMS hash check of sheerglass-linux-amd64"},
		{"SHA256SUMS signed by an unlisted key", func() *testRelease {
			rel := makeRelease(t, rootPub, rootPriv, signPriv, signPub)
			rel.files["SHA256SUMS.sig"] = release.Sign(otherPriv, rel.files["SHA256SUMS"])
			return rel
		}, nil, "SHA256SUMS signature check"},
		{"signing-keys.pub signed by a non-root key", func() *testRelease {
			return makeRelease(t, rootPub, otherPriv, signPriv, signPub)
		}, nil, "signing-keys.pub signature check"},
		{"the bundle's own key signing it", func() *testRelease {
			return makeRelease(t, rootPub, otherPriv, otherPriv, otherPub)
		}, nil, "signing-keys.pub signature check"},
		{"a wrong cli-sha256", func() *testRelease {
			return makeRelease(t, rootPub, rootPriv, signPriv, signPub)
		}, []string{"SHEERGLASS_CLI_SHA256=" + strings.Repeat("ab", 32)}, "cli-sha256 check"},
		{"a missing file", func() *testRelease {
			rel := makeRelease(t, rootPub, rootPriv, signPriv, signPub)
			delete(rel.files, "SHA256SUMS.sig")
			return rel
		}, nil, "download of SHA256SUMS.sig"},
		{"a macOS runner", func() *testRelease {
			return makeRelease(t, rootPub, rootPriv, signPriv, signPub)
		}, []string{"RUNNER_OS=macOS"}, "runner check (macOS"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rel := c.rel()
			srv := rel.serve(t)
			dir := t.TempDir()
			// A CLI left by an earlier run goes too: this version's failed.
			if err := os.WriteFile(filepath.Join(dir, "sheerglass"), []byte("old"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, err := runVerify(t, srv.URL, rel.roots, dir, c.env...)
			if err == nil {
				t.Fatalf("verify.sh passed; want %s to fail\n%s", c.check, out)
			}
			if want := "sheerglass action: " + c.check; !strings.Contains(out, want) || !strings.Contains(out, "failed") {
				t.Errorf("output = %q, want %q ... failed", out, want)
			}
			if n := entries(t, dir); len(n) != 0 {
				t.Errorf("dir holds %v after a failure, want nothing", n)
			}
		})
	}
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}
