package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// runningServer is a server that started with keys and keeps them, as sheerglassd
// does, while rotate-keys runs beside it: its own store and signed log.
type runningServer struct {
	st  *store.Store
	log *audit.Log
}

func startServer(t *testing.T, state string, keys masterKeys) *runningServer {
	t.Helper()
	st, err := store.OpenCurrent(context.Background(), filepath.Join(state, stateDB), keys.options())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := noteSealingKey(state, keys.current, keys.next); err != nil {
		t.Fatal(err)
	}
	return &runningServer{st, newLog(st, state, keys.current, keys.next)}
}

// moves is what the running server does every 15 minutes while entries come.
func (s *runningServer) moves(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: "default", Actor: "test", Action: "test.entry"}); err != nil {
		t.Fatal(err)
	}
	if err := s.log.MoveKey(ctx); err != nil {
		t.Fatal(err)
	}
}

// stopped is what a test's rotateAt panics with to stop a run in this process.
type stopped struct{}

// runStopped runs rotate-keys --master, which rotateAt stops.
func (b *rotBox) runStopped(t *testing.T) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(stopped); !ok {
				panic(r)
			}
		}
	}()
	said, err := b.rotate(answers(madeUpNextMaster))
	t.Fatalf("not stopped: %v\n%s", err, said)
}

// newKeyAlone checks a start with the new master key alone: audit.key opens,
// and the check of the log finds nothing.
func (b *rotBox) newKeyAlone(t *testing.T, logID string) {
	t.Helper()
	for _, n := range []string{secrets.NextMasterKeyFile, secrets.OldMasterKeyFile} {
		if _, err := os.Stat(filepath.Join(b.state, n)); err == nil {
			t.Fatalf("%s is left", n)
		}
	}
	if err := audit.RewrapKeyFiles(context.Background(), b.st, b.state, madeUpNextMaster); err != nil {
		t.Errorf("a key file doesn't open with the new master key alone: %v", err)
	}
	r := b.auditOf(t)
	if len(r.Problems) != 0 || r.LogID != logID {
		t.Errorf("a start with the new key alone: %+v, log id %s, want %s", r.Problems, r.LogID, logID)
	}
}

// A server that knows both keys, started before the new one took master.key's
// place and never restarted after it (the second restart failed, or a run was
// stopped at "new key in place" and the next one found only the backups left),
// moves its signing key after the rotation ended. A start with the new key
// alone then still opens audit.key, and the check is clean: what such a server
// writes is sealed with the new key.
func TestServerFromBeforeTheRenameMovesItsKeyAfter(t *testing.T) {
	for _, c := range []struct {
		name  string
		bound bool
		stop  string // "" for a whole run
	}{
		{"a whole run", false, ""},
		{"a whole run, bound", true, ""},
		{"only the backups were left", false, "new key in place"},
		{"only the backups were left, bound", true, "credential replaced"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newRotBox(t)
			if c.bound {
				bindRotBox(t, b, filepath.Join(t.TempDir(), "etc"))
			}
			logID := b.auditOf(t).LogID
			b.restarts.onRestart = nil // the server never restarts
			var srv *runningServer
			was := rotateAt
			t.Cleanup(func() { rotateAt = was })
			rotateAt = func(step string) {
				if step == "next written" {
					// The restart that reads both keys.
					srv = startServer(t, b.state, masterKeys{current: b.old, next: madeUpNextMaster})
				}
				if step == c.stop {
					panic(stopped{})
				}
			}
			if c.stop != "" {
				b.runStopped(t)
				rotateAt = func(string) {}
				srv.moves(t) // meanwhile
			}
			if said, err := b.rotate(answers(madeUpNextMaster)); err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			srv.moves(t)
			srv.moves(t)
			b.newKeyAlone(t, logID)
		})
	}
}

// A server that runs with the old key alone (started before the rotation, never
// restarted since) would seal its next signing key under a key that is gone once
// master.key.old.enc goes. So that file stays, and rotate-keys says to restart the
// server and run it again; after that the rotation ends, and the key opens.
func TestOldKeyKeptUntilTheServerRestarts(t *testing.T) {
	b := newRotBox(t)
	logID := b.auditOf(t).LogID
	srv := startServer(t, b.state, masterKeys{current: b.old})
	srv.moves(t) // it holds its key from here on
	b.restarts.onRestart = nil
	said, err := b.rotate(answers(madeUpNextMaster))
	if err == nil || !strings.Contains(err.Error(), "restart the server") {
		t.Fatalf("a server with the old key alone runs: %v\n%s", err, said)
	}
	if _, err := os.Stat(filepath.Join(b.state, secrets.OldMasterKeyFile)); err != nil {
		t.Fatalf("the old key is gone: %v", err)
	}
	// Under the old key, which master.key.old.enc keeps. (Its entries no longer
	// open with the old key alone; its key moves all the same.)
	if err := srv.log.MoveKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	startServer(t, b.state, func() masterKeys {
		keys, err := loadMasters(b.state)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}())
	if said, err := b.rotate("yes\n"); err != nil {
		t.Fatalf("after the restart: %v\n%s", err, said)
	}
	b.newKeyAlone(t, logID)
	// A server that isn't running writes nothing: no restart is needed.
	b2 := newRotBox(t)
	startServer(t, b2.state, masterKeys{current: b2.old})
	b2.restarts.onRestart, b2.restarts.inactive = nil, true
	if said, err := b2.rotate(answers(madeUpNextMaster)); err != nil {
		t.Fatalf("no server running: %v\n%s", err, said)
	}
	if _, err := os.Stat(filepath.Join(b2.state, secrets.OldMasterKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old key is kept: %v", err)
	}
}
