package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

const namedRepo = "rest:https://user:a-made-up-pw@backup.example.net/repo"

// A repository's name in the state file is keyed: nobody who reads the file
// can test a guessed URL (with its password) against it.
func TestRepoNamesKeyed(t *testing.T) {
	dir := t.TempDir()
	n, err := RepoNamer(dir)
	if err != nil {
		t.Fatal(err)
	}
	name := n.Name(namedRepo)
	if name == repoKey(namedRepo) || !strings.HasPrefix(name, "repo:") {
		t.Errorf("name %q", name)
	}
	if !n.WasNamed(repoKey(namedRepo), namedRepo) || n.WasNamed(name, namedRepo) {
		t.Error("WasNamed")
	}
	again, err := RepoNamer(dir)
	if err != nil || again.Name(namedRepo) != name {
		t.Errorf("a second namer of the folder names it otherwise: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, NamesKeyFile))
	if err != nil || fi.Size() != 32 {
		t.Fatalf("%v", err)
	}
	other, _ := RepoNamer(t.TempDir())
	if other.Name(namedRepo) == name {
		t.Error("two boxes name a repository alike")
	}
}

// The state of a node from before (unkeyed names): the repository's last
// prune, check and the jobs' sizes are carried to the keyed name once, and
// the old names are gone from the file, so no backup or prune runs twice and
// none is skipped.
func TestRepoNamesMigrated(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	old := repoKey(namedRepo)
	j := model.BackupJob{Org: "default", App: "shop", Resource: "db", Kind: model.BackupPostgres, Schedule: "0 3 * * *",
		Targets: []model.BackupTarget{{Name: "offsite", Repo: namedRepo, Password: "x"}}}
	state := map[string]*jobState{
		key(j): {LastOK: at, Sizes: map[string]*sizeState{old: {Measured: 42, At: at}}},
		old:    {LastPrune: at, LastCheck: at, Slice: 3},
		// A repository no job names any more: its unkeyed name goes too.
		repoKey("rest:https://u:gone@old.example.net/"): {LastPrune: at},
	}
	b, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(dir, StateFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := RepoNamer(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := NewScheduler(&Restic{Runner: newFakeRunner(), Names: n}, nil, t.TempDir(), dir, func(context.Context, Result) error { return nil })
	s.Now = func() time.Time { return at.Add(time.Hour) }
	s.SetJobs([]model.BackupJob{j})
	s.load()
	s.migrateNames([]model.BackupJob{j})
	name := n.Name(namedRepo)
	if st := s.state[name]; st == nil || !st.LastPrune.Equal(at) || st.Slice != 3 {
		t.Fatalf("repository state %+v", st)
	}
	if sz := s.state[key(j)].Sizes[name]; sz == nil || sz.Measured != 42 {
		t.Fatalf("size %+v", sz)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, StateFile))
	if bytes.Contains(raw, []byte(old)) || bytes.Contains(raw, []byte(repoKey("rest:https://u:gone@old.example.net/"))) {
		t.Errorf("an unkeyed name is left: %s", raw)
	}
	if !s.state[key(j)].LastOK.Equal(at) {
		t.Error("the job's last run was lost")
	}
}

// A lost key file: a new one is made, and at worst a check or a size
// measurement runs early.
func TestNamesKeyLost(t *testing.T) {
	dir := t.TempDir()
	n, err := RepoNamer(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := n.Name(namedRepo)
	if err := os.Remove(filepath.Join(dir, NamesKeyFile)); err != nil {
		t.Fatal(err)
	}
	n2, err := RepoNamer(dir)
	if err != nil || n2.Name(namedRepo) == first {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, NamesKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n3, err := RepoNamer(dir); err != nil || n3 == nil {
		t.Errorf("a damaged key file: %v", err)
	}
}

// The control plane's own state backup names its repository the same keyed
// way, in memory.
func TestSelfBackupNames(t *testing.T) {
	r := &Restic{}
	k := r.keyOf(model.BackupTarget{Name: "offsite", Repo: namedRepo})
	if k == repoKey(namedRepo) || !strings.HasPrefix(k, "repo:") {
		t.Errorf("%q", k)
	}
	if r.keyOf(model.BackupTarget{Name: "offsite", Repo: namedRepo}) != k {
		t.Error("not stable")
	}
}
