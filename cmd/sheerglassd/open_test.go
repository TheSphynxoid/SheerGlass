package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// openBoxState opens the state init made in stateDir, with its master key.
func openBoxState(t *testing.T, stateDir string) (*store.Store, error) {
	t.Helper()
	master, err := secrets.ReadMasterKey(filepath.Join(stateDir, masterKeyFile))
	if err != nil {
		return nil, err
	}
	return store.Open(filepath.Join(stateDir, stateDB), store.Options{Master: master})
}

// dirFiles is every file under dir with its content ("dir" for a
// directory).
func dirFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || d.IsDir() {
			out[p] = "dir"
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

// sameDir checks dir is as it was, naming files only: they hold keys.
func sameDir(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for p, v := range before {
		if got, ok := after[p]; !ok || got != v {
			t.Errorf("%s: %s changed (still there: %v)", what, filepath.Base(p), ok)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s: %s was made", what, filepath.Base(p))
		}
	}
}

// openCommands is every command but serve, init and restore that opens the
// state.
func openCommands(b *box) [][]string {
	return [][]string{
		{"join-token", "-config", b.cfg},
		{"join-token", "-config", b.cfg, "-replace", "node"},
		{"claim-owner", "-config", b.cfg, "-name", "olga", "-box-token-file", b.boxToken},
		{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken},
		{"revoke-legacy-tokens", "-config", b.cfg, "-box-token-file", b.boxToken},
	}
}

func stateDirOf(t *testing.T, cfgPath string) string {
	t.Helper()
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.StateDir
}

func TestOnlyServerCommandsMigrate(t *testing.T) {
	b := newBox(t)
	b.st.Close()
	dbPath := filepath.Join(stateDirOf(t, b.cfg), stateDB)
	latest, err := store.LatestMigration()
	if err != nil {
		t.Fatal(err)
	}
	asRoot(t, true)
	refuse := func(t *testing.T) {
		t.Helper()
		for _, args := range openCommands(b) {
			withStdin(t, "a long enough password\n")
			before := dirFiles(t, b.dir)
			err := run(args, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), "start sheerglassd first") {
				t.Errorf("%s: %v", args[0], err)
			}
			sameDir(t, args[0], before, dirFiles(t, b.dir))
		}
	}

	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version=?`, latest); err != nil {
		t.Fatal(err)
	}
	db.Close()
	refuse(t)

	// A database no release has opened is schema 0: refused too, and serve
	// migrates it.
	if err := os.Remove(dbPath); err != nil {
		t.Fatal(err)
	}
	if db, err = sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE unrelated (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	refuse(t)
	s, err := openServer(context.Background(), b.cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	if v, err := store.SchemaVersion(context.Background(), dbPath); err != nil || v != latest {
		t.Errorf("schema after serve = %d, %v; want %d", v, err, latest)
	}
}

// A master key that is missing or damaged stops every command, which names
// the file; none makes a new one beside the database.
func TestNoCommandStartsWithoutItsMasterKey(t *testing.T) {
	b := newBox(t)
	b.st.Close()
	state := stateDirOf(t, b.cfg)
	key := filepath.Join(state, masterKeyFile)
	good, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	asRoot(t, true)
	cmds := append(openCommands(b), []string{"serve", "-config", b.cfg},
		[]string{"init", "-config", b.cfg, "-invite-file", filepath.Join(b.dir, "invite2"), "-box-token-file", filepath.Join(b.dir, "box2")})
	for name, spoil := range map[string]func() error{
		"missing":     func() error { return os.Remove(key) },
		"empty":       func() error { return os.WriteFile(key, nil, 0o600) },
		"cut":         func() error { return os.WriteFile(key, good[:31], 0o600) },
		"a directory": func() error { return errors.Join(os.Remove(key), os.Mkdir(key, 0o700)) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := spoil(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := errors.Join(os.RemoveAll(key), os.WriteFile(key, good, 0o600)); err != nil {
					t.Fatal(err)
				}
			}()
			for _, args := range cmds {
				withStdin(t, "a long enough password\n")
				before := dirFiles(t, b.dir)
				err := run(args, &bytes.Buffer{})
				want := "master key"
				if args[0] == "init" {
					want = "already exists"
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s: %v", args[0], err)
				} else if args[0] != "init" && (!strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "recovery key")) {
					t.Errorf("%s: the error lacks the file or the way back: %v", args[0], err)
				} else if strings.Contains(err.Error(), string(good[:31])) {
					t.Errorf("%s: the error shows the key", args[0])
				}
				sameDir(t, args[0], before, dirFiles(t, b.dir))
			}
		})
	}
}

// A failing init takes back all it made, so that neither a database without
// a key nor a key without a database is left, and init can run again.
func TestInitMakesTheKeyFirst(t *testing.T) {
	for name, c := range map[string]struct {
		block string // a path init needs, made unusable
		dir   bool   // a directory there, else a file
	}{
		"the database can't be made":  {filepath.Join("state", stateDB+"-journal"), true},
		"the invite can't be written": {"invites", false},
		"the box token can't be":      {"tokens", false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"init", "-config", writeConfig(t, dir),
				"-invite-file", filepath.Join(dir, "invites", "invite"), "-box-token-file", filepath.Join(dir, "tokens", "box")}
			block := filepath.Join(dir, c.block)
			err := os.MkdirAll(filepath.Join(dir, "state"), 0o700)
			if c.dir {
				err = errors.Join(err, os.MkdirAll(filepath.Join(block, "in-use"), 0o700))
			} else {
				err = errors.Join(err, os.WriteFile(block, nil, 0o600))
			}
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := run(args, &out); err == nil {
				t.Fatal("init succeeded")
			}
			if out.Len() != 0 {
				t.Error("a failed init printed something")
			}
			for p := range dirFiles(t, dir) {
				switch filepath.Base(p) {
				case stateDB, stateDB + "-wal", stateDB + "-shm", masterKeyFile, "invite", "box":
					t.Errorf("%s was left behind", p)
				}
			}
			if err := os.RemoveAll(block); err != nil {
				t.Fatal(err)
			}
			if err := run(args, &out); err != nil {
				t.Fatalf("init after the failed one: %v", err)
			}
			st, err := openBoxState(t, filepath.Join(dir, "state"))
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
		})
	}
}

// init makes nothing beside what is there: a database, what is left of one,
// or a key, which may be all that opens a lost box's backups.
func TestInitRefusesWhatIsThere(t *testing.T) {
	for _, name := range []string{stateDB, stateDB + "-wal", masterKeyFile} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := writeConfig(t, dir)
			there := filepath.Join(dir, "state", name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(there), 0o700), os.WriteFile(there, []byte("was here"), 0o600)); err != nil {
				t.Fatal(err)
			}
			before := dirFiles(t, dir)
			err := run([]string{"init", "-config", cfg, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box")}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), there+" already exists") {
				t.Errorf("init = %v", err)
			}
			sameDir(t, "init", before, dirFiles(t, dir))
		})
	}
}

// serve makes no database: an empty control plane beside a key would look
// healthy with every organisation gone.
func TestServeNeedsItsDatabase(t *testing.T) {
	b := newBox(t)
	b.st.Close()
	state := stateDirOf(t, b.cfg)
	db := filepath.Join(state, stateDB)
	for name, spoil := range map[string]func() error{
		"missing":      func() error { return os.RemoveAll(db) },
		"empty":        func() error { return os.WriteFile(db, nil, 0o600) },
		"only its WAL": func() error { return errors.Join(os.RemoveAll(db), os.WriteFile(db+"-wal", []byte("was here"), 0o600)) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := spoil(); err != nil {
				t.Fatal(err)
			}
			before := dirFiles(t, b.dir)
			s, err := openServer(context.Background(), b.cfg, &bytes.Buffer{})
			if err == nil {
				s.st.Close()
				t.Fatal("serve started")
			}
			for _, w := range []string{db, "sheerglassd restore", "sheerglassd init", "empty folder"} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the error lacks %q: %v", w, err)
				}
			}
			sameDir(t, "serve", before, dirFiles(t, b.dir))
		})
	}
}

// funcReader runs f once, at the first read.
type funcReader struct {
	f func()
	r *strings.Reader
}

func (r *funcReader) Read(p []byte) (int, error) {
	if r.f != nil {
		r.f()
		r.f = nil
	}
	return r.r.Read(p)
}

const madeUpRecovery = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"

// A restore that fails removes only what it made, whatever another command
// put there while it waited or worked.
func TestFailedRestoreRemovesOnlyItsOwn(t *testing.T) {
	setup := func(t *testing.T) (b *box, restore func(whileAsking func()) error) {
		dir := t.TempDir()
		b = &box{dir: dir, cfg: writeConfig(t, dir)}
		return b, func(whileAsking func()) error {
			withStdin(t, "")
			stdin = &funcReader{whileAsking, strings.NewReader(madeUpRecovery + "\n")}
			return run([]string{"restore", "-config", b.cfg, "-repo", "nowhere"}, &bytes.Buffer{})
		}
	}
	useRestoreSelf := func(t *testing.T, f func(dst string) error) {
		old := restoreSelf
		t.Cleanup(func() { restoreSelf = old })
		restoreSelf = func(_ context.Context, _ *backup.Restic, _ string, _ []byte, _, _, _, dst string) (backup.Snapshot, error) {
			return backup.Snapshot{}, f(dst)
		}
	}
	write := func(t *testing.T, path string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte("another command's"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("init ran while it asked", func(t *testing.T) {
		b, restore := setup(t)
		called := false
		useRestoreSelf(t, func(string) error { called = true; return errors.New("no repository") })
		var before map[string]string
		err := restore(func() {
			if err := run([]string{"init", "-config", b.cfg, "-invite-file", filepath.Join(b.dir, "invite"), "-box-token-file", filepath.Join(b.dir, "box")}, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
			before = dirFiles(t, b.dir)
		})
		if err == nil || !strings.Contains(err.Error(), "already exists") || called {
			t.Errorf("restore = %v (reached the repository: %v)", err, called)
		}
		sameDir(t, "restore", before, dirFiles(t, b.dir))
	})

	for _, name := range []string{stateDB, stateDB + "-wal", masterKeyFile} {
		t.Run(name+" made before its own database", func(t *testing.T) {
			b, restore := setup(t)
			theirs := filepath.Join(b.dir, "state", name)
			useRestoreSelf(t, func(string) error { write(t, theirs); return errors.New("it already exists") })
			if err := restore(nil); err == nil {
				t.Fatal("restore succeeded")
			}
			if got := dirFiles(t, b.dir)[theirs]; got != "another command's" {
				t.Errorf("%s was changed or removed", name)
			}
		})
	}

	t.Run("a key made after its own database", func(t *testing.T) {
		b, restore := setup(t)
		key := filepath.Join(b.dir, "state", masterKeyFile)
		useRestoreSelf(t, func(dst string) error {
			write(t, key)
			return os.WriteFile(dst, []byte("restored"), 0o600)
		})
		if err := restore(nil); err == nil {
			t.Fatal("restore succeeded")
		}
		files := dirFiles(t, b.dir)
		if files[key] != "another command's" {
			t.Error("the other command's key was changed or removed")
		}
		if _, ok := files[filepath.Join(b.dir, "state", stateDB)]; ok {
			t.Error("its own database was left behind")
		}
	})

	t.Run("its own files", func(t *testing.T) {
		b, restore := setup(t)
		useRestoreSelf(t, func(dst string) error { return os.WriteFile(dst, []byte("not a database"), 0o600) })
		if err := restore(nil); err == nil {
			t.Fatal("restore succeeded")
		}
		for p, v := range dirFiles(t, filepath.Join(b.dir, "state")) {
			if v != "dir" {
				t.Errorf("%s was left behind", filepath.Base(p))
			}
		}
	})
}

// A restore's database that lands between init's check and its own is the
// restore's: init refuses and leaves it.
func TestInitLeavesADatabaseMadeMeanwhile(t *testing.T) {
	for _, name := range []string{stateDB, stateDB + "-wal"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			theirs := filepath.Join(dir, "state", name)
			old := initMasterKey
			t.Cleanup(func() { initMasterKey = old })
			initMasterKey = func(path string) (string, error) {
				rec, err := old(path)
				return rec, errors.Join(err, os.WriteFile(theirs, []byte("another command's"), 0o600))
			}
			err := run([]string{"init", "-config", writeConfig(t, dir), "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box")}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), "exists") {
				t.Errorf("init = %v", err)
			}
			files := dirFiles(t, filepath.Join(dir, "state"))
			if files[theirs] != "another command's" {
				t.Errorf("%s was changed or removed", name)
			}
			if len(files) != 2 { // the folder and their file
				t.Errorf("init left files of its own: %d", len(files)-2)
			}
		})
	}
}
