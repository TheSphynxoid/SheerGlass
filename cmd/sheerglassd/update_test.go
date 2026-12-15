package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const testToken = "ghp_SECRETtoken1234567890"

// fakeSource is a release source that writes the named assets into the
// stage directory (as Fetch does, mode 0600) or fails.
type fakeSource struct {
	latest    string
	versions  []string          // the published releases; nil is latest alone
	notices   map[string]string // by version; one not here was published without a list
	noticeErr map[string]error
	read      []string // the versions whose notice was asked for
	err       error
	schema    int
	fetched   []string
	gotNames  []string
}

func (f *fakeSource) Versions(ctx context.Context) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.versions == nil {
		return []string{f.latest}, nil
	}
	return f.versions, nil
}

func (f *fakeSource) FetchNotice(ctx context.Context, version string) ([]byte, error) {
	f.read = append(f.read, version)
	if err := f.noticeErr[version]; err != nil {
		return nil, err
	}
	if n, ok := f.notices[version]; ok {
		return []byte(n), nil
	}
	return nil, release.ErrNoNotice
}

func (f *fakeSource) Fetch(ctx context.Context, version string, names []string, dir string) (*release.Manifest, error) {
	f.fetched = append(f.fetched, version)
	f.gotNames = names
	if f.err != nil {
		// A half-written download, as a network loss leaves it.
		os.WriteFile(filepath.Join(dir, ".partial"), []byte("x"), 0o600)
		return nil, f.err
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("binary "+n), 0o600); err != nil {
			return nil, err
		}
	}
	return &release.Manifest{Version: version, Commit: strings.Repeat("a", 40), Schema: f.schema}, nil
}

type execCall struct {
	path       string
	argv, env  []string
	stageFiles map[string]os.FileMode
}

type harness struct {
	u     *updater
	src   *fakeSource
	execs []execCall
	locks int
	out   *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root := t.TempDir()
	h := &harness{src: &fakeSource{latest: "v0.5.1", schema: 14}, out: &bytes.Buffer{}}
	state := filepath.Join(root, "sheerglass-update")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sheerglassd"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.u = &updater{
		paths: updatePaths{
			Request:       filepath.Join(root, "sheerglassd", "upgrade-request.json"),
			StateDir:      state,
			ReleaseConfig: filepath.Join(root, "release.yaml"),
			ServerConfig:  filepath.Join(root, "sheerglassd.yaml"),
			AgentConfig:   filepath.Join(root, "agent.yaml"),
		},
		running: "v0.5.0",
		arch:    "amd64",
		now:     func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) },
		source:  func() (releaseClient, string, error) { return h.src, testToken, nil },
		schema:  func(context.Context) (int, error) { return 14, nil },
		lock: func() (func(), error) {
			h.locks++
			return func() { h.locks-- }, nil
		},
		exec: func(path string, argv, env []string) error {
			c := execCall{path: path, argv: argv, env: env, stageFiles: map[string]os.FileMode{}}
			if len(argv) > 3 {
				entries, _ := os.ReadDir(argv[3])
				for _, e := range entries {
					fi, _ := e.Info()
					c.stageFiles[e.Name()] = fi.Mode().Perm()
				}
			}
			if h.locks != 0 {
				t.Errorf("exec with the upgrade lock still held")
			}
			h.execs = append(h.execs, c)
			return nil
		},
		environ: func() []string { return []string{"PATH=/usr/bin", "LANG=C"} },
		builtin: []byte(noticeJSON(1, "v0.4.1")),
		log:     h.out,
	}
	if err := os.WriteFile(h.u.paths.AgentConfig, []byte("node_name: box\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) writeStatus(t *testing.T, s upgrade.Status) {
	t.Helper()
	if err := upgrade.WriteStatus(filepath.Join(h.u.paths.StateDir, "status.json"), s); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) request(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(h.u.paths.Request, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) status(t *testing.T) *upgrade.Status {
	t.Helper()
	s, err := upgrade.ReadStatus(filepath.Join(h.u.paths.StateDir, "status.json"))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return s
}

func (h *harness) requestGone(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat(h.u.paths.Request); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the request is still there: %v", err)
	}
}

func (h *harness) stages(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(h.u.paths.StateDir, "stage-*"))
	return m
}

// refused runs a request that must be refused: exit 0, request removed,
// status failed with want in the message, nothing fetched or executed.
func (h *harness) refused(t *testing.T, want string) {
	t.Helper()
	if err := h.u.request(context.Background()); err != nil {
		t.Fatalf("a refused request must exit 0: %v", err)
	}
	h.requestGone(t)
	s := h.status(t)
	if s.State != upgrade.StateFailed || !strings.Contains(s.Message, want) {
		t.Fatalf("status = %+v, want failed with %q", s, want)
	}
	if len(h.execs) != 0 {
		t.Fatalf("exec called: %+v", h.execs)
	}
	if len(h.stages(t)) != 0 {
		t.Fatalf("stage left: %v", h.stages(t))
	}
}

func TestRequestSymlinkRefused(t *testing.T) {
	h := newHarness(t)
	target := filepath.Join(filepath.Dir(h.u.paths.ReleaseConfig), "shadow")
	if err := os.WriteFile(target, []byte(`{"version":"v0.9.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, h.u.paths.Request); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	h.refused(t, "symbolic link")
	if b, err := os.ReadFile(target); err != nil || string(b) != `{"version":"v0.9.0"}` {
		t.Fatalf("the link's target was touched: %q %v", b, err)
	}
	if len(h.src.fetched) != 0 {
		t.Fatal("fetched through a symlinked request")
	}
}

func TestRequestTooLarge(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.6.0","by":"`+strings.Repeat("a", 1<<20)+`"}`)
	h.refused(t, "larger")
}

func TestRequestGarbage(t *testing.T) {
	h := newHarness(t)
	h.request(t, "\x00\xffnot json at all")
	h.refused(t, "invalid upgrade request")
}

func TestRequestTraversalVersionRefused(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"../x"}`)
	h.refused(t, "invalid upgrade request")
}

func TestRequestDowngradeRefused(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.1.0","by":"owner"}`)
	h.refused(t, "rollback")
	if s := h.status(t); s.To != "v0.1.0" || s.From != "v0.5.0" {
		t.Fatalf("status = %+v", s)
	}
}

func TestRequestSameVersionRefused(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.5.0"}`)
	h.refused(t, "not newer")
}

func TestRequestAutoMinorRefused(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.6.0","auto":true,"by":"auto"}`)
	h.refused(t, "patch")
	if !h.status(t).Auto {
		t.Fatal("status does not say auto")
	}
}

func TestRequestAutoSchemaRefused(t *testing.T) {
	h := newHarness(t)
	h.src.schema = 15
	h.request(t, `{"version":"v0.5.1","auto":true,"by":"auto"}`)
	h.refused(t, "schema")
	if len(h.src.fetched) != 1 {
		t.Fatalf("fetched %v", h.src.fetched)
	}
}

func TestRequestAutoSchemaMatches(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.5.1","auto":true,"by":"auto"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.execs) != 1 {
		t.Fatalf("not executed: %s", h.out)
	}
}

func TestRequestManualMinorAllowedWithoutSchemaCheck(t *testing.T) {
	h := newHarness(t)
	h.src.schema = 15
	h.u.schema = func(context.Context) (int, error) { t.Fatal("schema read for a manual request"); return 0, nil }
	h.request(t, `{"version":"v0.6.0","by":"owner"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.execs) != 1 {
		t.Fatalf("not executed: %s", h.out)
	}
}

func TestRequestRemovedEvenWhenInvalid(t *testing.T) {
	for name, body := range map[string]string{
		"garbage":   "{",
		"downgrade": `{"version":"v0.0.1"}`,
		"unknown":   `{"version":"v0.6.0","run":"rm -rf /"}`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.request(t, body)
			h.refused(t, "")
		})
	}
}

// The request is removed before anything that can fail: a broken
// release.yaml, a missing state database, a dev build, a busy lock.
func TestRequestRemovedBeforeAnythingElse(t *testing.T) {
	t.Run("invalid release.yaml", func(t *testing.T) {
		h := newHarness(t)
		os.WriteFile(h.u.paths.ReleaseConfig, []byte("root_keys: [\n"), 0o644)
		h.u.source = nil // the real loader
		h.request(t, `{"version":"v0.6.0"}`)
		h.refused(t, "release config")
	})
	t.Run("missing release.yaml", func(t *testing.T) {
		h := newHarness(t)
		h.u.source = nil
		h.request(t, `{"version":"v0.6.0"}`)
		h.refused(t, "release config")
	})
	t.Run("missing state database", func(t *testing.T) {
		h := newHarness(t)
		os.WriteFile(h.u.paths.ServerConfig, []byte("org_default: default\nlisten: \"127.0.0.1:7700\"\nstate_dir: "+filepath.ToSlash(filepath.Join(t.TempDir(), "nope"))+"\n"), 0o600)
		h.u.schema = nil // the real lookup
		h.request(t, `{"version":"v0.5.1","auto":true}`)
		h.refused(t, "schema")
	})
	t.Run("missing server config", func(t *testing.T) {
		h := newHarness(t)
		h.u.schema = nil
		h.request(t, `{"version":"v0.5.1","auto":true}`)
		h.refused(t, "schema")
	})
	t.Run("dev build", func(t *testing.T) {
		h := newHarness(t)
		h.u.running = "dev"
		h.request(t, `{"version":"v0.6.0"}`)
		h.refused(t, "sheerglass upgrade --ssh")
	})
	t.Run("busy lock", func(t *testing.T) {
		h := newHarness(t)
		h.u.lock = func() (func(), error) { return nil, errors.New("another upgrade is already running on this box") }
		h.request(t, `{"version":"v0.6.0"}`)
		if err := h.u.request(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.requestGone(t)
		if !strings.Contains(h.out.String(), "another upgrade is running") {
			t.Fatalf("log: %s", h.out)
		}
	})
	t.Run("agent config unreadable", func(t *testing.T) {
		h := newHarness(t)
		h.u.paths.AgentConfig = "bad\x00path"
		h.request(t, `{"version":"v0.6.0"}`)
		h.refused(t, "agent config")
	})
	t.Run("unknown arch", func(t *testing.T) {
		h := newHarness(t)
		h.u.arch = "riscv64"
		h.request(t, `{"version":"v0.6.0"}`)
		h.refused(t, "riscv64")
	})
	t.Run("not root", func(t *testing.T) {
		h := newHarness(t)
		h.u.preflight = func() error { return errors.New("upgrade runs as root on the box") }
		h.request(t, `{"version":"v0.6.0"}`)
		if err := h.u.request(context.Background()); err == nil {
			t.Fatal("no error")
		}
		h.requestGone(t)
	})
}

func TestNoRequestIsANoOp(t *testing.T) {
	h := newHarness(t)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.u.paths.StateDir, "status.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status written: %v", err)
	}
}

func TestFetchFailureCleansStage(t *testing.T) {
	h := newHarness(t)
	h.src.err = errors.New("connection reset by peer")
	h.request(t, `{"version":"v0.6.0"}`)
	h.refused(t, "connection reset")
	if h.locks != 0 {
		t.Fatal("lock not released")
	}
	// The next request works.
	h.src.err = nil
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.execs) != 1 {
		t.Fatalf("second request not executed: %s", h.out)
	}
}

func TestGoodRequestExecsStagedBinary(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.6.0","by":"owner"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.requestGone(t)
	if len(h.execs) != 1 {
		t.Fatalf("execs = %+v", h.execs)
	}
	st := h.stages(t)
	if len(st) != 1 {
		t.Fatalf("stages = %v", st)
	}
	stage := st[0]
	if !stageNameRe.MatchString(filepath.Base(stage)) {
		t.Fatalf("stage name %s", stage)
	}
	bin := filepath.Join(stage, "sheerglassd")
	want := []string{bin, "upgrade", "--stage", stage, "--status-file", filepath.Join(h.u.paths.StateDir, "status.json")}
	c := h.execs[0]
	if c.path != bin || strings.Join(c.argv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("exec %s %q, want %q", c.path, c.argv, want)
	}
	if want := []string{"sheerglassd-linux-amd64", "sheerglass-agent-linux-amd64"}; strings.Join(h.src.gotNames, ",") != strings.Join(want, ",") {
		t.Fatalf("fetched %v", h.src.gotNames)
	}
	for _, n := range []string{"sheerglassd", "sheerglass-agent"} {
		mode, ok := c.stageFiles[n]
		if !ok {
			t.Fatalf("%s not in the stage: %v", n, c.stageFiles)
		}
		if mode != 0o755 && !isWindows() {
			t.Errorf("%s mode %v", n, mode)
		}
	}
	if _, ok := c.stageFiles["sheerglassd-linux-amd64"]; ok {
		t.Error("the arch-named binary is still there")
	}
	if fi, err := os.Stat(stage); err != nil || (!isWindows() && fi.Mode().Perm() != 0o700) {
		t.Fatalf("stage mode: %v %v", fi.Mode(), err)
	}
	if s := h.status(t); s.State != upgrade.StateVerified || s.To != "v0.6.0" || s.From != "v0.5.0" {
		t.Fatalf("status = %+v", s)
	}
}

// A box without the agent: only sheerglassd is fetched, and the child runs
// a server-only upgrade.
func TestServerOnlyRequestWithoutAgent(t *testing.T) {
	h := newHarness(t)
	os.Remove(h.u.paths.AgentConfig)
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.execs) != 1 {
		t.Fatalf("execs = %+v (%s)", h.execs, h.out)
	}
	c := h.execs[0]
	stage := c.argv[3]
	want := []string{filepath.Join(stage, "sheerglassd"), "upgrade", "--stage", stage, "--status-file",
		filepath.Join(h.u.paths.StateDir, "status.json"), "--server-only"}
	if strings.Join(c.argv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv %q, want %q", c.argv, want)
	}
	if strings.Join(h.src.gotNames, ",") != "sheerglassd-linux-amd64" {
		t.Fatalf("fetched %v", h.src.gotNames)
	}
	if _, ok := c.stageFiles["sheerglassd"]; !ok || len(c.stageFiles) != 1 {
		t.Fatalf("stage = %v", c.stageFiles)
	}
}

func TestRefusalKeepsARunningUpgradesStatus(t *testing.T) {
	running := upgrade.Status{State: upgrade.StateUpgrading, From: "v0.5.0", To: "v0.5.1", Backup: "/root/sheerglass-backups/x"}
	t.Run("recent status", func(t *testing.T) {
		h := newHarness(t)
		running.At = h.u.now().Add(-10 * time.Minute)
		h.writeStatus(t, running)
		h.request(t, `{"version":"v0.1.0"}`)
		if err := h.u.request(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.requestGone(t)
		if s := h.status(t); *s != running {
			t.Fatalf("status overwritten: %+v", s)
		}
		if !strings.Contains(h.out.String(), "not newer") {
			t.Fatalf("refusal not logged: %s", h.out)
		}
	})
	t.Run("busy lock", func(t *testing.T) {
		h := newHarness(t)
		running.At = h.u.now().Add(-10 * time.Minute)
		running.State = upgrade.StateCompleted // the lock alone decides
		h.writeStatus(t, running)
		h.u.lock = func() (func(), error) { return nil, errors.New("another upgrade is already running on this box") }
		h.request(t, `garbage`)
		if err := h.u.request(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s := h.status(t); *s != running {
			t.Fatalf("status overwritten: %+v", s)
		}
	})
}

func TestStaleStatusMarkedInterrupted(t *testing.T) {
	old := upgrade.Status{State: upgrade.StateUpgrading, From: "v0.5.0", To: "v0.5.1"}
	t.Run("request", func(t *testing.T) {
		h := newHarness(t)
		old.At = h.u.now().Add(-2 * time.Hour)
		h.writeStatus(t, old)
		if err := h.u.request(context.Background()); err != nil { // no request at all
			t.Fatal(err)
		}
		s := h.status(t)
		if s.State != upgrade.StateFailed || !strings.Contains(s.Message, "interrupted") || s.To != "v0.5.1" {
			t.Fatalf("status = %+v", s)
		}
	})
	t.Run("check", func(t *testing.T) {
		h := newHarness(t)
		old.At = h.u.now().Add(-2 * time.Hour)
		h.writeStatus(t, old)
		if err := h.u.check(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s := h.status(t); s.State != upgrade.StateFailed || !strings.Contains(s.Message, "journalctl -u sheerglass-update") {
			t.Fatalf("status = %+v", s)
		}
	})
	t.Run("recent is kept", func(t *testing.T) {
		h := newHarness(t)
		old.At = h.u.now().Add(-30 * time.Minute)
		h.writeStatus(t, old)
		if err := h.u.check(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s := h.status(t); *s != old {
			t.Fatalf("status = %+v", s)
		}
	})
}

func TestRequestLoggedWhenRemoved(t *testing.T) {
	h := newHarness(t)
	h.request(t, `{"version":"v0.1.0","by":"alice"}`)
	h.u.request(context.Background())
	if !strings.Contains(h.out.String(), "v0.1.0") || !strings.Contains(h.out.String(), `"alice"`) {
		t.Fatalf("log: %s", h.out)
	}
}

func TestRequestArm64Names(t *testing.T) {
	h := newHarness(t)
	h.u.arch = "arm64"
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(h.src.gotNames, ",") != "sheerglassd-linux-arm64,sheerglass-agent-linux-arm64" {
		t.Fatalf("fetched %v", h.src.gotNames)
	}
}

func TestExecFailureCleansStage(t *testing.T) {
	h := newHarness(t)
	h.u.exec = func(string, []string, []string) error { return errors.New("exec format error") }
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err == nil {
		t.Fatal("an exec failure must exit non-zero")
	}
	if s := h.status(t); s.State != upgrade.StateFailed || !strings.Contains(s.Message, "exec format error") {
		t.Fatalf("status = %+v", s)
	}
	if len(h.stages(t)) != 0 {
		t.Fatalf("stage left: %v", h.stages(t))
	}
}

func TestStatusHasNoToken(t *testing.T) {
	h := newHarness(t)
	h.src.err = errors.New("GitHub returned 401 for token " + testToken)
	h.request(t, `{"version":"v0.6.0"}`)
	h.refused(t, "401")
	raw, _ := os.ReadFile(filepath.Join(h.u.paths.StateDir, "status.json"))
	if strings.Contains(string(raw), testToken) {
		t.Fatalf("status.json carries the token: %s", raw)
	}
	if strings.Contains(h.out.String(), testToken) {
		t.Fatalf("log carries the token: %s", h.out)
	}
	// A good request: neither the child's argv nor its env carry it.
	h.src.err = nil
	h.u.environ = os.Environ
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := h.execs[0]
	for _, s := range append(append([]string{}, c.argv...), c.env...) {
		if strings.Contains(s, testToken) {
			t.Fatalf("exec carries the token: %q", s)
		}
	}
	raw, _ = os.ReadFile(filepath.Join(h.u.paths.StateDir, "status.json"))
	if strings.Contains(string(raw), testToken) || strings.Contains(h.out.String(), testToken) {
		t.Fatal("token in the status or log")
	}
}

func TestOldStagesPruned(t *testing.T) {
	h := newHarness(t)
	old := filepath.Join(h.u.paths.StateDir, "stage-123")
	fresh := filepath.Join(h.u.paths.StateDir, "stage-456")
	other := filepath.Join(h.u.paths.StateDir, "keep-me")
	for _, d := range []string{old, fresh, other} {
		os.MkdirAll(d, 0o700)
	}
	long := h.u.now().Add(-48 * time.Hour)
	os.Chtimes(old, long, long)
	os.Chtimes(other, long, long)
	recent := h.u.now().Add(-time.Hour)
	os.Chtimes(fresh, recent, recent)
	h.request(t, `{"version":"v0.1.0"}`)
	h.u.request(context.Background())
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old stage left: %v", err)
	}
	for _, d := range []string{fresh, other} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%s removed: %v", d, err)
		}
	}
}

func TestIsStageDir(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/lib/sheerglass-update/stage-123456":         true,
		"/var/lib/sheerglass-update/stage-abcXYZ09":       true,
		"/var/lib/sheerglass-update/stage-":               false,
		"/var/lib/sheerglass-update/stage-1/../../../etc": false,
		"/var/lib/sheerglass-update/stage-1/":             false,
		"/var/lib/sheerglass-update/stage-1/x":            false,
		"/var/lib/sheerglass-update//stage-1":             false,
		"/var/lib/sheerglass-update/stage-1.2":            false,
		"/usr/local/bin":                                  false,
		"/":                                               false,
		"":                                                false,
		"stage-1":                                         false,
	} {
		if got := isStageDir(p); got != want {
			t.Errorf("isStageDir(%q) = %v", p, got)
		}
	}
}

func TestCheckWritesLatest(t *testing.T) {
	h := newHarness(t)
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	l, err := upgrade.ReadLatest(filepath.Join(h.u.paths.StateDir, "latest.json"))
	if err != nil || l.Version != "v0.5.1" || !l.CheckedAt.Equal(h.u.now()) {
		t.Fatalf("latest = %+v %v", l, err)
	}
}

func TestCheckKeepsLastGoodOnError(t *testing.T) {
	h := newHarness(t)
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(h.u.paths.StateDir, "latest.json")
	before, _ := os.ReadFile(p)
	h.src.err = errors.New("GitHub returned 500 " + testToken)
	err := h.u.check(context.Background())
	if err == nil {
		t.Fatal("a failed check must exit non-zero")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("error carries the token: %v", err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatalf("latest.json changed: %s -> %s", before, after)
	}
	// A broken release.yaml is an error too, and leaves the file.
	h.u.source = nil
	if err := h.u.check(context.Background()); err == nil {
		t.Fatal("missing release.yaml: no error")
	}
	after, _ = os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("latest.json changed")
	}
}

// noticeJSON is a list with one flaw, fixed in the version named.
func noticeJSON(serial int, fixed string) string {
	return fmt.Sprintf(`{"format": 1, "serial": %d, "issued": "2026-12-15", "fixes": [
 {"id": "SG-2026-001", "severity": "high", "title": "A <flaw>", "allows": "Something.", "do": "Upgrade.",
  "affected": [{"from": "v0.4.0", "to": "v0.4.0"}], "fixed": [%q], "fixed_from": ""}]}
`, serial, fixed)
}

func (h *harness) security(t *testing.T) *upgrade.SecurityFile {
	t.Helper()
	f, err := upgrade.ReadSecurity(filepath.Join(h.u.paths.StateDir, "security.json"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// serial is the kept list's serial; 0 for none.
func (h *harness) serial(t *testing.T) int64 {
	t.Helper()
	f := h.security(t)
	if len(f.Notice) == 0 {
		return 0
	}
	n, err := release.ParseNotice(f.Notice)
	if err != nil {
		t.Fatal(err)
	}
	return n.Serial
}

// checkAt runs a check at the given hour of the test's day; problem is the
// word it must leave, with an error exactly when there is one.
func (h *harness) checkAt(t *testing.T, hour int, problem string) {
	t.Helper()
	at := time.Date(2026, 12, 15, hour, 0, 0, 0, time.UTC)
	h.u.now = func() time.Time { return at }
	err := h.u.check(context.Background())
	if (err != nil) != (problem != "") {
		t.Fatalf("check: %v, want problem %q", err, problem)
	}
	f := h.security(t)
	if f.Problem != problem || !f.CheckedAt.Equal(at) {
		t.Fatalf("problem %q at %v, want %q at %v\n%s", f.Problem, f.CheckedAt, problem, at, h.out)
	}
}

func (h *harness) okHour(t *testing.T) int {
	t.Helper()
	ok := h.security(t).OKAt
	if ok.IsZero() {
		return -1
	}
	return ok.Hour()
}

func TestNoticeReleases(t *testing.T) {
	for _, c := range []struct{ running, published, want string }{
		{"v0.18.4", "v0.19.1 v0.19.0 v0.18.5 v0.18.4", "v0.19.1 v0.18.5"},
		{"v0.17.2", "v0.20.0 v0.19.3 v0.18.9 v0.17.4 v0.17.3", "v0.20.0 v0.19.3 v0.17.4"},
		{"v0.17.2+3.gabc1234", "v0.20.0 v0.19.3 v0.18.9 v0.17.4", "v0.20.0 v0.19.3 v0.17.4"},
		{"v0.20.0", "v0.20.0 v0.18.9 v0.17.4", "v0.20.0 v0.18.9"},
		{"v1.0.0", "v1.0.0 v0.20.1 v0.20.0", "v1.0.0 v0.20.1"},
		{"v0.16.0", "v0.19.1 v0.18.5", "v0.19.1 v0.18.5"},
		{"dev", "v0.19.1 v0.18.5 v0.17.4", "v0.19.1 v0.18.5"},
		{"v0.19.0", "v0.19.0", "v0.19.0"},
	} {
		if got := strings.Join(noticeReleases(c.running, strings.Fields(c.published)), " "); got != c.want {
			t.Errorf("%s of %s: got %s, want %s", c.running, c.published, got, c.want)
		}
	}
}

func TestCheckTakesTheHighestSerial(t *testing.T) {
	h := newHarness(t)
	h.u.running = "v0.17.2"
	h.src.versions = strings.Fields("v0.19.1 v0.19.0 v0.18.5 v0.18.4 v0.17.4 v0.17.3 v0.16.0")
	h.src.notices = map[string]string{"v0.19.1": noticeJSON(4, "v0.4.1"), "v0.18.5": noticeJSON(5, "v0.4.1")}
	h.checkAt(t, 1, "")
	if got := strings.Join(h.src.read, " "); got != "v0.19.1 v0.18.5 v0.17.4" {
		t.Fatalf("read %s", got)
	}
	f := h.security(t)
	if string(f.Notice) != strings.TrimSpace(noticeJSON(5, "v0.4.1")) {
		t.Fatalf("kept %s", f.Notice)
	}
	if h.okHour(t) != 1 || strings.Join(f.Versions, " ") != strings.Join(h.src.versions, " ") {
		t.Fatalf("got %+v", f)
	}
	// The same list again is a success.
	h.checkAt(t, 7, "")
	if h.okHour(t) != 7 || h.serial(t) != 5 {
		t.Fatalf("got %+v", h.security(t))
	}
}

func TestCheckKeepsTheLastGood(t *testing.T) {
	notVerified := fmt.Errorf("%w: changed", release.ErrNotVerified)
	for name, c := range map[string]struct {
		problem string
		spoil   func(h *harness)
	}{
		"no list of releases": {upgrade.SecurityUnreachable, func(h *harness) { h.src.err = errors.New("GitHub returned 500") }},
		"no release.yaml":     {upgrade.SecurityUnreachable, func(h *harness) { h.u.source = nil }},
		"no notice":           {upgrade.SecurityUnreachable, func(h *harness) { h.src.noticeErr["v0.5.1"] = errors.New("timeout") }},
		"a broken chain":      {upgrade.SecuritySignature, func(h *harness) { h.src.noticeErr["v0.5.1"] = notVerified }},
		"a list with a fault": {upgrade.SecurityMalformed, func(h *harness) { h.src.notices["v0.5.1"] = noticeJSON(9, "v0.4") }},
		"not JSON":            {upgrade.SecurityMalformed, func(h *harness) { h.src.notices["v0.5.1"] = "" }},
		"a newer format": {upgrade.SecurityFormat, func(h *harness) {
			h.src.notices["v0.5.1"] = strings.Replace(noticeJSON(9, "v0.4.1"), `"format": 1`, `"format": 2`, 1)
		}},
		"an older list": {upgrade.SecurityOlder, func(h *harness) { h.src.notices["v0.5.1"] = noticeJSON(2, "v0.4.1") }},
		"another list under the same serial": {upgrade.SecurityMalformed, func(h *harness) {
			h.src.notices["v0.5.1"] = strings.Replace(noticeJSON(3, "v0.4.1"), "high", "low", 1)
		}},
		// Releases had a list, and the ones published now say they never did.
		"no release has one any more": {upgrade.SecurityOlder, func(h *harness) { h.src.notices = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.src.noticeErr = map[string]error{}
			h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
			h.checkAt(t, 1, "")
			before := h.security(t)
			c.spoil(h)
			h.checkAt(t, 7, c.problem)
			after := h.security(t)
			if !bytes.Equal(before.Notice, after.Notice) || h.okHour(t) != 1 || strings.Join(after.Versions, " ") != "v0.5.1" {
				t.Fatalf("before %+v\nafter %+v", before, after)
			}
		})
	}
}

// One release that can't be checked may hold the newest list: what the others
// say is kept, and the check is no success.
func TestCheckPartlyFailed(t *testing.T) {
	notVerified := fmt.Errorf("%w: changed", release.ErrNotVerified)
	for _, c := range []struct {
		name    string
		err     error
		other   string
		problem string
		serial  int64
	}{
		{"newer list elsewhere", errors.New("timeout"), noticeJSON(4, "v0.4.1"), upgrade.SecurityUnreachable, 4},
		{"newer list elsewhere, broken chain", notVerified, noticeJSON(4, "v0.4.1"), upgrade.SecuritySignature, 4},
		{"same list elsewhere", errors.New("timeout"), noticeJSON(3, "v0.4.1"), upgrade.SecurityUnreachable, 3},
		{"older list elsewhere", errors.New("timeout"), noticeJSON(2, "v0.4.1"), upgrade.SecurityUnreachable, 3},
		{"older list elsewhere, broken chain", notVerified, noticeJSON(2, "v0.4.1"), upgrade.SecuritySignature, 3},
		{"two problems", errors.New("timeout"), "{}", upgrade.SecurityMalformed, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.src.versions = []string{"v0.6.0", "v0.5.1"}
			h.src.notices = map[string]string{"v0.6.0": noticeJSON(3, "v0.4.1")}
			h.checkAt(t, 1, "")
			h.src.noticeErr = map[string]error{"v0.6.0": c.err}
			h.src.notices["v0.5.1"] = c.other
			h.checkAt(t, 7, c.problem)
			if h.okHour(t) != 1 || h.serial(t) != c.serial {
				t.Fatalf("got %+v", h.security(t))
			}
		})
	}
}

func TestCheckRefusesAReplay(t *testing.T) {
	h := newHarness(t)
	h.u.builtin = []byte(noticeJSON(5, "v0.4.1"))
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(4, "v0.4.1")}
	h.checkAt(t, 1, upgrade.SecurityOlder) // than the built-in list
	if h.okHour(t) != -1 || h.serial(t) != 0 {
		t.Fatalf("got %+v", h.security(t))
	}
	h.src.notices["v0.5.1"] = noticeJSON(7, "v0.4.1")
	h.checkAt(t, 2, "")
	h.src.notices["v0.5.1"] = noticeJSON(6, "v0.4.1")
	h.checkAt(t, 3, upgrade.SecurityOlder) // than the kept one
	if h.okHour(t) != 2 || h.serial(t) != 7 {
		t.Fatalf("got %+v", h.security(t))
	}
	if !strings.Contains(h.out.String(), "serial 6") {
		t.Fatalf("not logged: %s", h.out)
	}
	// The same list as the built-in one is in order.
	h = newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": string(h.u.builtin)}
	h.checkAt(t, 1, "")
	if h.okHour(t) != 1 || h.serial(t) != 1 {
		t.Fatalf("got %+v", h.security(t))
	}
}

// No release had a list before v0.18.5: nothing is wrong, and nothing was
// found that could call a version safe.
func TestCheckWithoutAnyNotice(t *testing.T) {
	h := newHarness(t)
	h.checkAt(t, 1, "")
	if h.okHour(t) != -1 || h.serial(t) != 0 {
		t.Fatalf("got %+v", h.security(t))
	}
}

// Without the list that a check succeeded with, the success says nothing.
func TestCheckWithALostFile(t *testing.T) {
	h := newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
	p := filepath.Join(h.u.paths.StateDir, "security.json")
	for name, body := range map[string]string{
		"not JSON": "{",
		"a list of a later format": `{"checked_at":"2026-12-15T00:00:00Z","ok_at":"2026-12-15T00:00:00Z","versions":["v0.5.1"],"notice":` +
			strings.Replace(noticeJSON(9, "v0.4.1"), `"format": 1`, `"format": 2`, 1) + `}`,
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		h.src.err = errors.New("timeout")
		h.checkAt(t, 1, upgrade.SecurityUnreachable)
		if h.okHour(t) != -1 || h.serial(t) != 0 {
			t.Fatalf("%s: got %+v", name, h.security(t))
		}
		h.src.err = nil
		h.checkAt(t, 2, "")
		if h.okHour(t) != 2 || h.serial(t) != 3 {
			t.Fatalf("%s: got %+v", name, h.security(t))
		}
	}
}

// A success dated by a clock that was wrong would look recent for years.
func TestCheckAfterTheClockWentBack(t *testing.T) {
	h := newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
	h.checkAt(t, 20, "")
	h.src.err = errors.New("timeout")
	h.checkAt(t, 3, upgrade.SecurityUnreachable)
	if h.okHour(t) != -1 || h.serial(t) != 3 {
		t.Fatalf("got %+v", h.security(t))
	}
}

func TestCheckFailureKeepsLatest(t *testing.T) {
	h := newHarness(t)
	h.src.noticeErr = map[string]error{"v0.5.1": release.ErrNotVerified}
	h.checkAt(t, 1, upgrade.SecuritySignature)
	l, err := upgrade.ReadLatest(h.u.paths.latest())
	if err != nil || l.Version != "v0.5.1" || l.CheckedAt.Hour() != 1 {
		t.Fatalf("latest = %+v %v", l, err)
	}
	// Nor does a security.json that can't be written.
	if err := os.Remove(h.u.paths.security()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.u.paths.security(), "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.src.latest, h.src.noticeErr = "v0.5.2", nil
	if err := h.u.check(context.Background()); err == nil {
		t.Fatal("no error for security.json")
	}
	if l, err := upgrade.ReadLatest(h.u.paths.latest()); err != nil || l.Version != "v0.5.2" {
		t.Fatalf("latest = %+v %v", l, err)
	}
}

// The real source against a loopback API that repeats the token wherever it
// can, with the files on another host, as GitHub has them.
func TestCheckNeverPrintsTheToken(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(nil)
	sigPub, sigPriv, _ := ed25519.GenerateKey(nil)
	files := map[string][]byte{
		"security-notice.json": []byte(noticeJSON(3, "v0.4.1")),
		"release.json":         []byte(`{"version":"v0.5.1","commit":"` + strings.Repeat("a", 40) + `","schema":3}`),
		"signing-keys.pub":     []byte(release.EncodePublicKey(sigPub) + "\n"),
	}
	files["signing-keys.pub.sig"] = release.Sign(rootPriv, files["signing-keys.pub"])
	sums := release.Sums{}
	for n, b := range files {
		h := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(h[:])
	}
	files["SHA256SUMS"] = sums.Bytes()
	files["SHA256SUMS.sig"] = release.Sign(sigPriv, files["SHA256SUMS"])
	names := slices.Sorted(maps.Keys(files))

	var mu sync.Mutex
	var elsewhere []string // Authorization as the other host saw it
	fail := ""             // the part of the path that fails
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = append(elsewhere, fmt.Sprint(r.Header))
		if fail == "blob" {
			http.Error(w, "no "+testToken, http.StatusForbidden)
			return
		}
		w.Write(files[strings.TrimPrefix(r.URL.Path, "/")])
	}))
	defer blob.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("the API got %q", r.Header.Get("Authorization"))
		}
		rest := strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases")
		if rest == "" {
			rest = "/list"
		}
		if fail != "" && strings.HasPrefix(rest, fail) {
			http.Error(w, "bad token "+testToken, http.StatusUnauthorized)
			return
		}
		switch {
		case rest == "/list":
			fmt.Fprint(w, `[{"tag_name":"v0.5.1"}]`)
		case rest == "/tags/v0.5.1":
			var as []string
			for i, n := range names {
				as = append(as, fmt.Sprintf(`{"id":%d,"name":%q}`, i, n))
			}
			fmt.Fprintf(w, `{"tag_name":"v0.5.1","assets":[%s]}`, strings.Join(as, ","))
		default:
			i, _ := strconv.Atoi(strings.TrimPrefix(rest, "/assets/"))
			http.Redirect(w, r, blob.URL+"/"+names[i]+"?sig="+testToken, http.StatusFound)
		}
	}))
	defer api.Close()

	h := newHarness(t)
	h.u.source = func() (releaseClient, string, error) {
		return release.Source{APIURL: api.URL, Repo: "o/r", Token: testToken, Roots: []ed25519.PublicKey{rootPub}}, testToken, nil
	}
	clean := func(err error) {
		t.Helper()
		seen := h.out.String() + fmt.Sprint(err)
		es, _ := os.ReadDir(h.u.paths.StateDir)
		for _, e := range es {
			b, _ := os.ReadFile(filepath.Join(h.u.paths.StateDir, e.Name()))
			seen += string(b)
		}
		if strings.Contains(seen, testToken) {
			t.Fatalf("the token is in %s", seen)
		}
	}
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	clean(nil)
	if h.serial(t) != 3 || h.okHour(t) != 12 {
		t.Fatalf("got %+v", h.security(t))
	}
	for part, problem := range map[string]string{"/list": upgrade.SecurityUnreachable, "/tags": upgrade.SecurityUnreachable,
		"/assets": upgrade.SecurityUnreachable, "blob": upgrade.SecurityUnreachable} {
		mu.Lock()
		fail = part
		mu.Unlock()
		err := h.u.check(context.Background())
		if err == nil || h.security(t).Problem != problem || h.serial(t) != 3 {
			t.Fatalf("%s: %v, %+v", part, err, h.security(t))
		}
		clean(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(elsewhere) < 6 {
		t.Fatalf("only %d downloads", len(elsewhere))
	}
	for _, a := range elsewhere {
		if strings.Contains(a, "Authorization") {
			t.Fatalf("the other host saw %s", a)
		}
	}
}

func TestBuiltInNoticeParses(t *testing.T) {
	if _, err := release.ParseNotice(newBoxUpdater(nil).builtin); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseTokenFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "release.token")
	if _, err := readReleaseToken(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("missing: %v", err)
	}
	os.WriteFile(p, []byte(testToken+"\n"), 0o600)
	if tok, err := readReleaseToken(p); err != nil || tok != testToken {
		t.Fatalf("got %q %v", tok, err)
	}
	os.WriteFile(p, []byte(testToken+"\nsecond line\n"), 0o600)
	if _, err := readReleaseToken(p); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("two lines: %v", err)
	}
	os.WriteFile(p, []byte("\n"), 0o600)
	if _, err := readReleaseToken(p); err == nil {
		t.Fatal("empty token accepted")
	}
}

// The child: --status-file gets upgrading, then the outcome, keeping what
// the parent wrote (from, auto).
func TestChildStatus(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	upgrade.WriteStatus(p, upgrade.Status{State: upgrade.StateVerified, From: "v0.5.0", To: "v0.6.0", Auto: true})
	r := newStatusReporter(p, "v0.6.0")
	r.start()
	if s, _ := upgrade.ReadStatus(p); s.State != upgrade.StateUpgrading || s.From != "v0.5.0" || !s.Auto {
		t.Fatalf("status = %+v", s)
	}
	r.addSecret("owner-SECRET-token")
	r.addSecret(testToken)
	r.finish(upgrade.Outcome{Backup: "/root/sheerglass-backups/x", Server: upgrade.PartRolledBack},
		errors.New("server upgrade failed: 401 for owner-SECRET-token and "+testToken))
	s, _ := upgrade.ReadStatus(p)
	if s.State != upgrade.StateRolledBack || s.Backup != "/root/sheerglass-backups/x" || !strings.HasPrefix(s.Message, "server upgrade failed") || s.To != "v0.6.0" {
		t.Fatalf("status = %+v", s)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "owner-SECRET-token") || strings.Contains(string(raw), testToken) {
		t.Fatalf("status.json carries a token: %s", raw)
	}
}

func isWindows() bool { return runtime.GOOS == "windows" }
