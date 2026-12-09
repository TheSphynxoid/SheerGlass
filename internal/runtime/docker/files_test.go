package docker

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/moby/moby/api/types/container"
)

func hashed(t *testing.T, c model.Container) model.Container {
	t.Helper()
	if err := resolve.SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReloadFilesAreNotHashed(t *testing.T) {
	base := model.Container{Name: "sg-caddy", Image: "caddy:2", Labels: map[string]string{}}
	withFiles := func(reload, fixed string) model.Container {
		c := base
		c.Labels = map[string]string{}
		c.Files = []model.File{
			{Path: "/etc/x/watched.json", Content: []byte(reload), Reload: true},
			{Path: "/etc/x/fixed.conf", Content: []byte(fixed)},
		}
		return hashed(t, c)
	}
	old := withFiles("routes v1", "fixed v1")
	running := &container.Summary{Labels: map[string]string{resolve.LabelConfigHash: old.ConfigHash}, State: container.StateRunning}

	if act, _ := decide(withFiles("routes v2", "fixed v1"), running, "", false); act != actKeep {
		t.Errorf("changed Reload file: action %v, want keep (file is rewritten in place)", act)
	}
	if act, _ := decide(withFiles("routes v1", "fixed v2"), running, "", false); act != actRecreate {
		t.Errorf("changed non-Reload file: action %v, want recreate", act)
	}
	if hashed(t, base).ConfigHash == old.ConfigHash {
		t.Error("adding a non-Reload file did not change the hash")
	}
	// A Reload file's path and mode are hashed (they shape the mount), only
	// its content is not.
	moved := withFiles("routes v1", "fixed v1")
	moved.Files[0].Path = "/etc/x/moved.json"
	if hashed(t, moved).ConfigHash == old.ConfigHash {
		t.Error("moving a Reload file did not change the hash")
	}
	chmod := withFiles("routes v1", "fixed v1")
	chmod.Files[0].Mode = 0o600
	if hashed(t, chmod).ConfigHash == old.ConfigHash {
		t.Error("changing a Reload file's mode did not change the hash")
	}
	only := base
	only.Labels = map[string]string{}
	only.Files = []model.File{{Path: "/etc/x/watched.json", Content: []byte("v1"), Reload: true}}
	if hashed(t, only).ConfigHash == hashed(t, base).ConfigHash {
		t.Error("adding a Reload file did not change the hash")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "caddy.json")
	changed, err := writeFileAtomic(p, []byte("one"), 0o644)
	if err != nil || !changed {
		t.Fatalf("first write: changed=%v err=%v", changed, err)
	}
	changed, err = writeFileAtomic(p, []byte("one"), 0o644)
	if err != nil || changed {
		t.Fatalf("same content: changed=%v err=%v, want unchanged", changed, err)
	}
	changed, err = writeFileAtomic(p, []byte("two"), 0o644)
	if err != nil || !changed {
		t.Fatalf("new content: changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Errorf("content = %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Errorf("dir holds %v, want only caddy.json (temp files left behind)", names)
	}
}

func TestPlanFiles(t *testing.T) {
	root := t.TempDir()
	ok := model.Container{Name: "sg-caddy", Files: []model.File{
		{Path: "/etc/sheerglass/caddy.json", Content: []byte("{}"), Reload: true},
		{Path: "/etc/sheerglass/other.txt"},
	}}
	plans, err := planFiles(root, []model.Container{ok, {Name: "sg-plain"}})
	if err != nil {
		t.Fatal(err)
	}
	want := fileSet{dir: filepath.Join(root, "platform", "sg-caddy"), mountAt: "/etc/sheerglass"}
	if plans["sg-caddy"] != want {
		t.Errorf("plan = %+v, want %+v", plans["sg-caddy"], want)
	}
	if _, has := plans["sg-plain"]; has {
		t.Error("container without files got a files dir")
	}

	bad := []struct {
		name  string
		c     model.Container
		error string
	}{
		{"relative", model.Container{Name: "sg-a", Files: []model.File{{Path: "etc/a"}}}, "absolute"},
		{"unclean", model.Container{Name: "sg-a", Files: []model.File{{Path: "/etc/../a/b"}}}, "absolute"},
		{"root", model.Container{Name: "sg-a", Files: []model.File{{Path: "/a"}}}, "directory"},
		{"two parents", model.Container{Name: "sg-a", Files: []model.File{{Path: "/etc/a/x"}, {Path: "/etc/b/y"}}}, "one directory"},
		{"twice", model.Container{Name: "sg-a", Files: []model.File{{Path: "/etc/a/x"}, {Path: "/etc/a/x"}}}, "twice"},
		{"escaping name", model.Container{Name: "../evil", Files: []model.File{{Path: "/etc/a/x"}}}, "single path element"},
		{"nested name", model.Container{Name: "a/b", Files: []model.File{{Path: "/etc/a/x"}}}, "single path element"},
	}
	for _, tc := range bad {
		_, err := planFiles(root, []model.Container{tc.c})
		if err == nil || !strings.Contains(err.Error(), tc.error) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.error)
		}
	}
}

// A container name becomes a directory under <DataRoot>/platform, so the
// agent refuses one that is not a single path element, files or not, and
// before anything is written.
func TestPlanFilesRefusesUnsafeNames(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "/", `\`} {
		for _, files := range [][]model.File{nil, {{Path: "/etc/a/x", Content: []byte("x")}}} {
			root := t.TempDir()
			cs := []model.Container{{Name: "sg-ok", Files: []model.File{{Path: "/etc/b/y"}}}, {Name: name, Files: files}}
			_, err := planFiles(root, cs)
			if err == nil || !strings.Contains(err.Error(), "single path element") {
				t.Errorf("name %q (files %d): err = %v", name, len(files), err)
			}
			if entries, _ := os.ReadDir(root); len(entries) != 0 {
				t.Errorf("name %q: %d entries written to the data root", name, len(entries))
			}
		}
	}
}

func TestPlanFilesNeedsAbsoluteDataRoot(t *testing.T) {
	c := model.Container{Name: "sg-caddy", Files: []model.File{{Path: "/etc/sheerglass/caddy.json"}}}
	if _, err := planFiles("", []model.Container{c}); err == nil || !strings.Contains(err.Error(), "data_root") {
		t.Errorf("err = %v", err)
	}
}

// The files directory and its files are world-readable, so a container
// running as a non-root user (the OpenTelemetry collector runs as uid
// 10001) can read them. An existing directory with a tighter mode, as an
// agent with UMask=0077 leaves it, is corrected.
func TestWriteFilesAreWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := filepath.Join(t.TempDir(), "platform", "sg-otel")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := model.Container{Name: "sg-otel", Files: []model.File{
		{Path: "/etc/sheerglass/otel.yaml", Content: []byte("a: 1\n")},
		{Path: "/etc/sheerglass/other.conf", Content: []byte("b\n"), Mode: 0o640},
	}}
	if _, err := writeFiles(c, fileSet{dir: dir, mountAt: "/etc/sheerglass"}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		dir:                              0o755,
		filepath.Join(dir, "otel.yaml"):  0o644,
		filepath.Join(dir, "other.conf"): 0o640,
	} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", p, got, want)
		}
	}
}
