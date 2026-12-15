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

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// openBoxState opens the state init made in stateDir, with its master key.
func openBoxState(t *testing.T, stateDir string) (*store.Store, error) {
	t.Helper()
	master, err := secrets.LoadMasterKey(filepath.Join(stateDir, masterKeyFile))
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

	// An empty file is schema 0: refused too, and serve migrates it.
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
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
