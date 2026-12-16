package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
)

// futureSchema gives the database at path a migration no build knows, as a
// newer release would leave it.
func futureSchema(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'0999_future.sql',0)`); err != nil {
		t.Fatal(err)
	}
}

// refusedAsNewer checks err is the refusal: it names both versions and what
// to do.
func refusedAsNewer(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s accepted a newer database", what)
		return
	}
	for _, w := range []string{"0999_future.sql", "schema 999", "sheerglassd " + version, "sheerglass rollback"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%s: the error lacks %q: %v", what, w, err)
		}
	}
}

// Every command that opens the state database refuses one from a newer
// release, and leaves the state directory as it was.
func TestEveryCommandRefusesANewerDatabase(t *testing.T) {
	b := newBox(t)
	b.st.Close()
	cfg, err := config.LoadServer(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	futureSchema(t, filepath.Join(cfg.StateDir, stateDB))
	state := func() map[string]string {
		out := map[string]string{}
		if err := filepath.WalkDir(cfg.StateDir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			out[p] = string(b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before, boxBefore := state(), b.readFile(t, b.boxToken)
	asRoot(t, true)
	withStdin(t, "a long enough password\n")
	for _, args := range [][]string{
		{"serve", "-config", b.cfg},
		{"join-token", "-config", b.cfg},
		{"join-token", "-config", b.cfg, "-replace", "node"},
		{"claim-owner", "-config", b.cfg, "-name", "olga", "-box-token-file", b.boxToken},
		{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken},
		{"revoke-legacy-tokens", "-config", b.cfg, "-box-token-file", b.boxToken},
	} {
		refusedAsNewer(t, args[0], run(args, &bytes.Buffer{}))
	}
	after := state()
	for name, v := range before {
		if after[name] != v {
			t.Errorf("%s changed", name)
		}
	}
	for name := range after {
		// What a start writes about itself is nothing of the state.
		if base := filepath.Base(name); base == startup.File || base == "serve.lock" || filepath.Base(filepath.Dir(name)) == tlsDirName {
			continue
		}
		if _, ok := before[name]; !ok {
			t.Errorf("%s was made", name)
		}
	}
	if got := b.readFile(t, b.boxToken); got != boxBefore {
		t.Error("box.token changed")
	}
}

// A state backup a newer release took is refused by restore, which leaves
// nothing behind, so the newer program can restore it next.
func TestRestoreRefusesANewerBackup(t *testing.T) {
	restic := writeFakeRestic(t)
	repo := filepath.Join(t.TempDir(), "repo")
	recovery := lostBox(t, restic, repo, "0wner-p4ss")
	snaps, err := filepath.Glob(filepath.Join(repo, "snap-*"))
	if err != nil || len(snaps) != 1 {
		t.Fatalf("snapshots %v, %v", snaps, err)
	}
	futureSchema(t, snaps[0])
	b := newRestoreBox(t, restic)
	_, err = b.restore(t, recovery, "-repo", repo)
	refusedAsNewer(t, "restore", err)
	if es, _ := os.ReadDir(b.state); len(es) != 0 {
		t.Errorf("files left after the refusal: %v", es)
	}
}
