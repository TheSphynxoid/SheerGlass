package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

var testMaster = bytes.Repeat([]byte{7}, 32)

func TestSelfRecoveryPasswordIsDerivedFromTheMasterKey(t *testing.T) {
	a, err := SelfRecoveryPassword(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SelfRecoveryPassword(testMaster)
	other, _ := SelfRecoveryPassword(bytes.Repeat([]byte{8}, 32))
	if a != b || a == other || !strings.HasPrefix(a, recoveryPrefix) || len(a) < 40 {
		t.Fatalf("passwords %q %q %q", a, b, other)
	}
	if strings.Contains(a, string(testMaster)) {
		t.Fatal("the password carries the master key")
	}
	if _, err := SelfRecoveryPassword(testMaster[:31]); err == nil {
		t.Fatal("a short master key was accepted")
	}
}

// selfHarness backs the state up to a fake repository that models keys.
func selfHarness(t *testing.T, r *fakeRunner) (*Self, *[]Result, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: testMaster})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	var rec []Result
	self := &Self{Store: st, Restic: &Restic{Runner: r}, TempDir: tmp, Org: "default", Master: testMaster,
		Target: func(context.Context) (*model.BackupTarget, error) { t := offboxTarget; return &t, nil },
		Record: func(_ context.Context, res Result) error { rec = append(rec, res); return nil }}
	return self, &rec, tmp
}

func TestSelfBackupAddsTheRecoveryKeyOnce(t *testing.T) {
	r := newFakeRunner()
	r.keys = map[string]map[string]bool{}
	self, rec, tmp := selfHarness(t, r)
	ctx := context.Background()
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("first run = %+v", res)
	}
	pw, _ := SelfRecoveryPassword(testMaster)
	if !r.keys[offboxTarget.Repo][pw] || !r.keys[offboxTarget.Repo][offboxPassword] {
		t.Fatalf("keys after the first run: the recovery key %v, the owner's %v",
			r.keys[offboxTarget.Repo][pw], r.keys[offboxTarget.Repo][offboxPassword])
	}
	if adds := r.sub("key"); len(adds) != 1 || adds[0].args[1] != "add" {
		t.Fatalf("key calls = %+v", adds)
	}
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("second run = %+v", res)
	}
	if adds := r.sub("key"); len(adds) != 1 {
		t.Errorf("the second run added the key again: %+v", adds)
	}
	if len(*rec) != 2 {
		t.Errorf("recorded %+v", *rec)
	}
	if es, _ := os.ReadDir(tmp); len(es) != 0 {
		t.Errorf("files left in the temp dir (the password file?): %v", es)
	}
	for _, c := range r.all() {
		if strings.Contains(strings.Join(c.args, " "), pw) || strings.Contains(c.stdin, pw) {
			t.Fatalf("the recovery password reached argv or stdin: %+v", c)
		}
	}
}

func TestSelfBackupFailsWhenTheRecoveryKeyCannotBeAdded(t *testing.T) {
	r := newFakeRunner()
	r.keys = map[string]map[string]bool{}
	r.fail["key"] = "Fatal: permission denied for " + offboxPassword
	self, rec, _ := selfHarness(t, r)
	res, _ := self.Once(context.Background())
	pw, _ := SelfRecoveryPassword(testMaster)
	switch {
	case res.OK:
		t.Fatalf("run = %+v, want failed", res)
	case !strings.Contains(res.Error, "recovery key"):
		t.Errorf("error %q does not name the recovery key", res.Error)
	case strings.Contains(res.Error, offboxPassword) || strings.Contains(res.Error, pw):
		t.Errorf("error carries a password: %q", res.Error)
	case len(*rec) != 1 || (*rec)[0].OK:
		t.Errorf("recorded %+v", *rec)
	}
	if len(r.sub("backup")) != 1 {
		t.Error("the backup itself did not run")
	}
}

// stateSnapshots is `restic snapshots --json` for two state snapshots and
// one of an app on the same repository.
const stateSnapshots = `[
 {"id":"aaaa1111aaaa1111","short_id":"aaaa1111","time":"2026-12-10T03:00:00Z","paths":["/sheerglass-state.db"],"tags":["org=default","app=_platform","resource=state"]},
 {"id":"bbbb2222bbbb2222","short_id":"bbbb2222","time":"2026-12-11T03:00:00Z","paths":["/sheerglass-state.db"],"tags":["org=default","app=_platform","resource=state"]},
 {"id":"cccc3333cccc3333","short_id":"cccc3333","time":"2026-12-12T03:00:00Z","paths":["/galerie-db.dump"],"tags":["org=default","app=galerie","resource=db"]}
]`

func restoreRunner(t *testing.T) *fakeRunner {
	r := newFakeRunner()
	pw, _ := SelfRecoveryPassword(testMaster)
	r.keys = map[string]map[string]bool{offboxTarget.Repo: {pw: true, offboxPassword: true}}
	r.inited[offboxTarget.Repo] = true
	r.out["snapshots"] = stateSnapshots
	r.out["dump"] = sqliteHeader + "restored state"
	return r
}

func TestRestoreSelfWritesTheNewestStateSnapshot(t *testing.T) {
	r := restoreRunner(t)
	dst := filepath.Join(t.TempDir(), "state.db")
	snap, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ID != "bbbb2222bbbb2222" {
		t.Errorf("restored %s, want the newest state snapshot", snap.ID)
	}
	dumps := r.sub("dump")
	if len(dumps) != 1 || !slices.Equal(dumps[0].args, []string{"dump", "bbbb2222bbbb2222", "sheerglass-state.db"}) {
		t.Fatalf("dump calls = %+v", dumps)
	}
	if got := r.sub("snapshots"); len(got) != 1 || !slices.Contains(got[0].args, "org=default,app=_platform,resource=state") {
		t.Errorf("snapshots calls = %+v", got)
	}
	if len(r.sub("init")) != 0 {
		t.Error("restore created a repository")
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != sqliteHeader+"restored state" {
		t.Fatalf("restored file = %q, %v", b, err)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("restored file mode %v", fi.Mode().Perm())
	}
}

// Until the whole database is there, its own name is an empty file, which no
// server opens; another restore meanwhile is refused.
func TestRestoreSelfWritesBesideAndRenames(t *testing.T) {
	r := restoreRunner(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.db")
	dumped := false
	probe := runnerFunc(func(ctx context.Context, c Cmd) error {
		if len(c.Args) > 0 && c.Args[0] == "dump" {
			dumped = true
			if fi, err := os.Stat(dst); err != nil || fi.Size() != 0 {
				t.Errorf("during the dump, state.db: %v", err)
			}
			if es, _ := os.ReadDir(dir); len(es) != 2 || es[1].Name() != "state.db.restore" {
				t.Errorf("files during the dump: %v", es)
			}
			if _, err := RestoreSelf(ctx, &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil {
				t.Error("a second restore ran over the first")
			}
			if _, err := os.Stat(RestoreTemp(dst)); err != nil {
				t.Errorf("the second restore took the first's file: %v", err)
			}
		}
		return r.Run(ctx, c)
	})
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: probe}, offboxTarget.Repo, testMaster, "", "default", "", dst); err != nil || !dumped {
		t.Fatalf("dumped %v, %v", dumped, err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("files after the restore: %v", es)
	}
	if b, _ := os.ReadFile(dst); string(b) != sqliteHeader+"restored state" {
		t.Error("state.db is not the snapshot's")
	}
}

// A restore that was stopped leaves its file, which holds the state: the
// next one doesn't leave it there.
func TestRestoreSelfReplacesAStoppedRestoresFile(t *testing.T) {
	r := restoreRunner(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.db")
	if err := os.WriteFile(filepath.Join(dir, "state.db.restore"), []byte("a longer text than the database that is restored, from another run"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst); err != nil {
		t.Fatal(err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 || es[0].Name() != "state.db" {
		t.Errorf("files after the restore: %v", es)
	}
	if b, _ := os.ReadFile(dst); string(b) != sqliteHeader+"restored state" {
		t.Error("state.db is not the snapshot's")
	}
}

// Someone removes both files while a restore runs, and starts another: the
// first never puts the second's unfinished file in place.
func TestRestoreSelfNeverRenamesAnotherRestoresFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open file can't be taken away here")
	}
	r := restoreRunner(t)
	dst := filepath.Join(t.TempDir(), "state.db")
	const half = sqliteHeader + "the second, half written"
	probe := runnerFunc(func(ctx context.Context, c Cmd) error {
		err := r.Run(ctx, c)
		if len(c.Args) > 0 && c.Args[0] == "dump" {
			for _, f := range []string{RestoreTemp(dst), dst} {
				if err := os.Remove(f); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(RestoreTemp(dst), []byte(half), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return err
	})
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: probe}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil || !strings.Contains(err.Error(), "another restore") {
		t.Errorf("err = %v, want one that names another restore", err)
	}
	if b, err := os.ReadFile(RestoreTemp(dst)); err != nil || string(b) != half {
		t.Errorf("the second's file: %q, %v", b, err)
	}
	if b, err := os.ReadFile(dst); err == nil {
		t.Errorf("state.db holds %q", b)
	}
}

// Nor does it take away the database that one has finished meanwhile, whether
// its own dump fails or not.
func TestRestoreSelfKeepsAnotherRestoresDatabase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open file can't be taken away here")
	}
	for name, end := range map[string]error{"dumped": nil, "failed": errors.New("killed")} {
		t.Run(name, func(t *testing.T) {
			r := restoreRunner(t)
			dst := filepath.Join(t.TempDir(), "state.db")
			second := false
			probe := runnerFunc(func(ctx context.Context, c Cmd) error {
				err := r.Run(ctx, c)
				if len(c.Args) == 0 || c.Args[0] != "dump" || second {
					return err
				}
				second = true
				for _, f := range []string{RestoreTemp(dst), dst} {
					if err := os.Remove(f); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := RestoreSelf(ctx, &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst); err != nil {
					t.Fatalf("the second: %v", err)
				}
				return end
			})
			if _, err := RestoreSelf(context.Background(), &Restic{Runner: probe}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil {
				t.Error("the first reports success")
			}
			if b, err := os.ReadFile(dst); err != nil || string(b) != sqliteHeader+"restored state" {
				t.Errorf("the second's database: %q, %v", b, err)
			}
		})
	}
}

// Someone removes the empty state.db while a restore runs and lets `init` make
// a new one: the restore never puts its own over it.
func TestRestoreSelfKeepsADatabaseMadeMeanwhile(t *testing.T) {
	const made = sqliteHeader + "made by init"
	for name, put := range map[string]func(t *testing.T, dst string){
		"another file": func(t *testing.T, dst string) {
			// Beside and renamed, so it can't have the removed file's number.
			if err := os.WriteFile(dst+".new", []byte(made), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(dst+".new", dst); err != nil {
				t.Fatal(err)
			}
		},
		"the same file, written to": func(t *testing.T, dst string) {
			if err := os.WriteFile(dst, []byte(made), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"none": func(t *testing.T, dst string) {
			if err := os.Remove(dst); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := restoreRunner(t)
			dir := t.TempDir()
			dst := filepath.Join(dir, "state.db")
			probe := runnerFunc(func(ctx context.Context, c Cmd) error {
				err := r.Run(ctx, c)
				if len(c.Args) > 0 && c.Args[0] == "dump" {
					put(t, dst)
				}
				return err
			})
			if _, err := RestoreSelf(context.Background(), &Restic{Runner: probe}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil || !strings.Contains(err.Error(), "state.db") {
				t.Errorf("err = %v, want one that names state.db", err)
			}
			b, err := os.ReadFile(dst)
			if name == "none" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("state.db: %q, %v, want none", b, err)
				}
			} else if err != nil || string(b) != made {
				t.Errorf("the new database: %q, %v", b, err)
			}
			if _, err := os.Stat(RestoreTemp(dst)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the temporary file is left: %v", err)
			}
		})
	}
}

func TestRestoreSelfBySnapshotAndOwnPassword(t *testing.T) {
	r := restoreRunner(t)
	dst := filepath.Join(t.TempDir(), "state.db")
	snap, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, nil, offboxPassword, "default", "aaaa1111", dst)
	if err != nil || snap.ID != "aaaa1111aaaa1111" {
		t.Fatalf("snapshot %+v, %v", snap, err)
	}
	// Another resource's snapshot is never restored as the state.
	os.Remove(dst)
	r.out["snapshots"] = `[` + strings.SplitN(stateSnapshots, "\n", 5)[3] + `]`
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "cccc3333", dst); err == nil {
		t.Fatal("restored an app's snapshot as the state")
	}
	for _, bad := range []string{"latest", "--help", "aaaa", "AAAA1111"} {
		if _, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", bad, dst); err == nil {
			t.Errorf("snapshot %q accepted", bad)
		}
	}
}

func TestRestoreSelfWithAnotherKeyFails(t *testing.T) {
	r := restoreRunner(t)
	dst := filepath.Join(t.TempDir(), "state.db")
	wrong := bytes.Repeat([]byte{9}, 32)
	_, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, wrong, "", "default", "", dst)
	wpw, _ := SelfRecoveryPassword(wrong)
	if !errors.Is(err, ErrNoRecoveryKey) || strings.Contains(err.Error(), wpw) {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(dst); serr == nil {
		t.Error("a file was left")
	}
}

func TestRestoreSelfRefusesWhatIsNotADatabase(t *testing.T) {
	r := restoreRunner(t)
	r.out["dump"] = "not a database"
	dst := filepath.Join(t.TempDir(), "state.db")
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil {
		t.Fatal("restored a file that is not SQLite")
	}
	if es, _ := os.ReadDir(filepath.Dir(dst)); len(es) != 0 {
		t.Errorf("files left: %v", es)
	}
	// An existing file is never overwritten.
	os.WriteFile(dst, []byte("keep"), 0o600)
	r.out["dump"] = sqliteHeader
	if _, err := RestoreSelf(context.Background(), &Restic{Runner: r}, offboxTarget.Repo, testMaster, "", "default", "", dst); err == nil {
		t.Fatal("restored over an existing file")
	}
	if b, _ := os.ReadFile(dst); string(b) != "keep" {
		t.Errorf("existing file changed to %q", b)
	}
}
