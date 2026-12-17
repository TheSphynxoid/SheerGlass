package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	versions  []string          // the published releases; nil is latest and v0.5.0, which runs
	notices   map[string]string // by version; one not here was published without a list
	noticeErr map[string]error
	read      []string // the versions whose notice was asked for
	page      bool     // the page of releases was full
	err       error
	schema    int
	fetched   []string
	gotNames  []string
}

func (f *fakeSource) Versions(ctx context.Context) ([]string, bool, error) {
	if f.err != nil {
		return nil, false, f.err
	}
	if f.versions == nil {
		return []string{f.latest, "v0.5.0"}, f.page, nil
	}
	return f.versions, f.page, nil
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
	u        *updater
	src      *fakeSource
	execs    []execCall
	locks    int
	checking bool // a check holds its lock
	out      *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root := t.TempDir()
	h := &harness{src: &fakeSource{latest: "v0.5.1", schema: 14, notices: map[string]string{"v0.5.1": noticeJSON(1, "v0.4.1")}}, out: &bytes.Buffer{}}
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
		// The same lock; only the way to it differs.
		lockExisting: func() (func(), error) { return h.u.lock() },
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
		tryLock: func(p string) (func(), error) {
			if p != filepath.Join(state, "check.lock") {
				t.Errorf("lock at %s", p)
			}
			if h.checking {
				return nil, upgrade.ErrLocked
			}
			h.checking = true
			return func() { h.checking = false }, nil
		},
		log: h.out,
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

// A date in the future says nothing about an upgrade; the box's lock does.
func TestStatusFromTheFuture(t *testing.T) {
	month := 30 * 24 * time.Hour
	busy := func() (func(), error) { return nil, errors.New("another upgrade is already running on this box") }
	for _, state := range []string{upgrade.StateFetching, upgrade.StateVerified, upgrade.StateUpgrading} {
		old := upgrade.Status{State: state, From: "v0.5.0", To: "v0.5.1", Auto: true}
		t.Run(state+", cut off, the check", func(t *testing.T) {
			h := newHarness(t)
			old.At = h.u.now().Add(month)
			h.writeStatus(t, old)
			if err := h.u.check(context.Background()); err != nil {
				t.Fatal(err)
			}
			s := h.status(t)
			if s.State != upgrade.StateFailed || !strings.Contains(s.Message, "interrupted") || !strings.Contains(s.Message, "clock") ||
				!s.At.Equal(h.u.now()) || s.To != old.To || !s.Auto {
				t.Fatalf("status = %+v", s)
			}
			if h.locks != 0 {
				t.Fatal("the lock is still held")
			}
		})
		t.Run(state+", cut off, the next request", func(t *testing.T) {
			h := newHarness(t)
			old.At = h.u.now().Add(month)
			h.writeStatus(t, old)
			h.request(t, `{"version":"v0.5.1"}`)
			if err := h.u.request(context.Background()); err != nil {
				t.Fatal(err)
			}
			if s := h.status(t); len(h.execs) != 1 || s.State != upgrade.StateVerified || !s.At.Equal(h.u.now()) {
				t.Fatalf("%d started, status = %+v", len(h.execs), s)
			}
		})
		t.Run(state+", cut off, a refused request", func(t *testing.T) {
			h := newHarness(t)
			old.At = h.u.now().Add(month)
			h.writeStatus(t, old)
			h.request(t, `{"version":"v0.1.0"}`)
			h.refused(t, "not newer")
		})
		// The clock was set back, or far ahead, while the upgrade runs.
		for _, at := range []time.Duration{month, -month} {
			t.Run(state+", still running", func(t *testing.T) {
				h := newHarness(t)
				old.At = h.u.now().Add(at)
				h.writeStatus(t, old)
				h.u.lock = busy
				if err := h.u.check(context.Background()); err != nil {
					t.Fatal(err)
				}
				h.request(t, `{"version":"v0.5.1"}`)
				if err := h.u.request(context.Background()); err != nil {
					t.Fatal(err)
				}
				if s := h.status(t); *s != old || len(h.execs) != 0 || len(h.src.fetched) != 0 {
					t.Fatalf("status = %+v, started %d, fetched %v", s, len(h.execs), h.src.fetched)
				}
				h.requestGone(t)
			})
		}
	}
}

// The check can't make or write a lock file: its unit sees /run read-only.
func TestTheCheckNeverNeedsToWriteTheLock(t *testing.T) {
	h := newHarness(t)
	h.writeStatus(t, upgrade.Status{State: upgrade.StateFetching, To: "v0.5.1", At: h.u.now().Add(time.Hour)})
	h.u.lockExisting = func() (func(), error) { return func() {}, nil }
	h.u.lock = func() (func(), error) {
		t.Error("the check took the lock for writing")
		return nil, errors.New("read-only file system")
	}
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := h.status(t); s.State != upgrade.StateFailed {
		t.Fatalf("status = %+v", s)
	}
}

// The release is installed here: only whether the server runs it, which the
// server knows, tells how to call it.
func TestTheCheckLeavesAnUpgradeToTheInstalledRelease(t *testing.T) {
	h := newHarness(t)
	old := upgrade.Status{State: upgrade.StateUpgrading, From: "v0.4.9", To: "v0.5.0", At: h.u.now().Add(-2 * time.Hour)}
	h.writeStatus(t, old)
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := h.status(t); *s != old {
		t.Fatalf("status = %+v", s)
	}
}

// A stage may be in use as long as the lock is held.
func TestNoStageIsPrunedWhileAnUpgradeRuns(t *testing.T) {
	h := newHarness(t)
	p := filepath.Join(h.u.paths.StateDir, "stage-1")
	long := h.u.now().Add(-48 * time.Hour)
	if err := errors.Join(os.Mkdir(p, 0o700), os.Chtimes(p, long, long)); err != nil {
		t.Fatal(err)
	}
	free := h.u.lock
	h.u.lock = func() (func(), error) { return nil, errors.New("another upgrade is already running on this box") }
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("pruned: %v", err)
	}
	h.u.lock = free
	h.request(t, `{"version":"v0.6.0"}`)
	if err := h.u.request(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left: %v", err)
	}
}

// The outcome may be written while the check waits to look.
func TestExpireLooksAgainUnderTheLock(t *testing.T) {
	h := newHarness(t)
	h.writeStatus(t, upgrade.Status{State: upgrade.StateUpgrading, To: "v0.5.1", At: h.u.now().Add(time.Hour)})
	done := upgrade.Status{State: upgrade.StateCompleted, To: "v0.5.1", At: h.u.now()}
	h.u.lock = func() (func(), error) {
		h.writeStatus(t, done)
		return func() {}, nil
	}
	h.u.expireStale()
	if s := h.status(t); *s != done {
		t.Fatalf("status = %+v", s)
	}
}

// Whoever follows a request must not read that the one before it failed.
func TestARequestDoesNotMarkTheOneBefore(t *testing.T) {
	for _, at := range []time.Duration{-2 * time.Hour, 30 * 24 * time.Hour} {
		h := newHarness(t)
		old := upgrade.Status{State: upgrade.StateFetching, To: "v0.5.1", At: h.u.now().Add(at)}
		h.writeStatus(t, old)
		src := h.u.source
		h.u.source = func() (releaseClient, string, error) {
			if s := h.status(t); *s != old {
				t.Errorf("status while the request is taken = %+v", s)
			}
			return src()
		}
		h.request(t, `{"version":"v0.5.1"}`)
		if err := h.u.request(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// The clock is set back while an upgrade runs, so its status is dated in the
// future and says nothing. The lock still keeps a second one out, and the
// first one's status is left to it.
func TestNoSecondUpgradeWithTheClockSetBack(t *testing.T) {
	for _, state := range []string{upgrade.StateFetching, upgrade.StateVerified, upgrade.StateUpgrading} {
		h := newHarness(t)
		running := upgrade.Status{State: state, From: "v0.5.0", To: "v0.5.1", At: h.u.now()}
		h.writeStatus(t, running)
		set := h.u.now().Add(-time.Hour)
		h.u.now = func() time.Time { return set }
		h.u.lock = func() (func(), error) { return nil, errors.New("another upgrade is already running on this box") }
		for _, body := range []string{`{"version":"v0.6.0"}`, `{"version":"v0.5.1","auto":true}`, `garbage`} {
			h.request(t, body)
			if err := h.u.request(context.Background()); err != nil {
				t.Fatal(err)
			}
			h.requestGone(t)
		}
		if s := h.status(t); len(h.src.fetched) != 0 || len(h.execs) != 0 || *s != running {
			t.Errorf("%s: fetched %v, started %d, status %+v", state, h.src.fetched, len(h.execs), s)
		}
	}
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
	future := filepath.Join(h.u.paths.StateDir, "stage-789") // the clock was ahead
	os.MkdirAll(future, 0o700)
	ahead := h.u.now().Add(30 * 24 * time.Hour)
	os.Chtimes(future, ahead, ahead)
	h.request(t, `{"version":"v0.6.0"}`)
	h.u.request(context.Background())
	for _, d := range []string{old, future} {
		if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("old stage %s left: %v", d, err)
		}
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

// The release check holds the lock for a moment while it marks an old
// upgrade: a request waits that long, and no longer than lockTries looks.
func TestRequestTriesTheLockAgain(t *testing.T) {
	for _, tc := range []struct{ busy, waits int }{{0, 0}, {1, 1}, {lockTries - 1, lockTries - 1}, {lockTries + 5, lockTries - 1}} {
		h := newHarness(t)
		free, left, waits := h.u.lock, tc.busy, 0
		h.u.lock = func() (func(), error) {
			if left > 0 {
				left--
				return nil, fmt.Errorf("busy: %w", upgrade.ErrLocked)
			}
			return free()
		}
		h.u.lockWait = func(context.Context) error { waits++; return nil }
		h.request(t, `{"version":"v0.5.1"}`)
		if err := h.u.request(context.Background()); err != nil {
			t.Fatal(err)
		}
		if refused := strings.Contains(h.out.String(), "refused"); refused != (tc.busy >= lockTries) || waits != tc.waits {
			t.Errorf("busy %d times: refused %v, waited %d times\n%s", tc.busy, refused, waits, h.out.String())
		}
	}
	// Another error is none that passes.
	h := newHarness(t)
	h.u.lock = func() (func(), error) { return nil, errors.New("no such directory") }
	h.u.lockWait = func(context.Context) error { t.Error("waited"); return nil }
	h.request(t, `{"version":"v0.5.1"}`)
	if err := h.u.request(context.Background()); err != nil || !strings.Contains(h.out.String(), "no such directory") {
		t.Errorf("%v\n%s", err, h.out.String())
	}
}
