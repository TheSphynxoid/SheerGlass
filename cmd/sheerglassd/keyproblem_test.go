package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// lookOnce starts the server on b's state, makes the upgrade's check of it
// through its API, and stops it again.
func lookOnce(t *testing.T, b *box, addr string, c apiCheck) error {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	var logw syncBuffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, b.cfg, &logw) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("serve: %v\n%s", err, logw.String())
		}
	}()
	testwait.For(t, "the server", func() bool {
		resp, err := http.Get("http://" + addr + "/v1/info")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	_, err := c.Server(context.Background())
	return err
}

// stateCopy is the files of a state folder that a rollback puts back: the
// database and the heads files.
type stateCopy map[string][]byte

var copiedFiles = []string{stateDB, stateDB + "-wal", audit.HeadsFile, audit.NextHeadsFile}

func takeCopy(t *testing.T, dir string) stateCopy {
	t.Helper()
	out := stateCopy{}
	for _, n := range copiedFiles {
		if b, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
			out[n] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	return out
}

func (c stateCopy) putBack(t *testing.T, dir string, names ...string) {
	t.Helper()
	if len(names) == 0 {
		names = copiedFiles
	}
	for _, n := range append(names, stateDB+"-shm") {
		p := filepath.Join(dir, n)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if b, ok := c[n]; ok {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// withLog runs fn on the box's state with the server stopped.
func withLog(t *testing.T, cfg string, fn func(*audit.Log)) {
	t.Helper()
	_, st, log, err := openState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fn(log)
}

func moveKey(t *testing.T, cfg string) {
	t.Helper()
	withLog(t, cfg, func(l *audit.Log) {
		if err := l.MoveKey(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := l.Keep(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// A problem with the signing key, its heads file or a records key never stops
// an upgrade, nor calls a good rollback failed: the upgrade's check of the
// server, and the rollback's own, say it and go on. What only the key explains
// is the per-log state's "unknown"; entries that a newer heads file names after
// a rollback are gone by design.
func TestKeyProblemNeverStopsAnUpgrade(t *testing.T) {
	type when int
	const (
		between when = iota // after the first look, as the new release or the rollback finds it
		before              // before both: the box was so when the upgrade began
	)
	for name, c := range map[string]struct {
		when when
		// checks are the checks made after it: the upgrade's (false) and the
		// rollback's own (true); nil is the upgrade's alone.
		checks []bool
		do     func(t *testing.T, b *box, state string)
		quiet  bool // it is no problem at all
	}{
		"the key lost": {do: func(t *testing.T, b *box, state string) {
			for _, n := range []string{audit.KeyFile, audit.NextKeyFile} {
				if err := os.Remove(filepath.Join(state, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
		}},
		"the key unreadable": {do: func(t *testing.T, b *box, state string) {
			if err := os.WriteFile(filepath.Join(state, audit.KeyFile), []byte("SGAK\x01 not a key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"a key of a later period": {checks: []bool{false, true}, do: func(t *testing.T, b *box, state string) {
			was := takeCopy(t, state)
			moveKey(t, b.cfg)
			was.putBack(t, state)
		}},
		"a later upgrade that fails after the key moved, its heads not kept": {checks: []bool{true}, do: func(t *testing.T, b *box, state string) {
			was := takeCopy(t, state)
			withLog(t, b.cfg, func(l *audit.Log) {
				for range 3 {
					if _, err := l.Append(context.Background(), audit.Entry{OrgID: "default", Actor: "new release", Action: "a"}); err != nil {
						t.Fatal(err)
					}
				}
				if err := l.MoveKey(context.Background()); err != nil {
					t.Fatal(err)
				}
				if err := l.Keep(context.Background()); err != nil {
					t.Fatal(err)
				}
			})
			was.putBack(t, state, stateDB, stateDB+"-wal") // the heads stay the new release's
		}},
		"a key of another database": {do: func(t *testing.T, b *box, state string) {
			// The same box copied, and a new log begun on the copy.
			other := t.TempDir()
			ents, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if e.Type().IsRegular() {
					raw, err := os.ReadFile(filepath.Join(state, e.Name()))
					if errors.Is(err, os.ErrNotExist) {
						continue // SQLite's -shm, gone since the listing: it is made again
					}
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(other, e.Name()), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := os.Remove(filepath.Join(other, audit.KeyFile)); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(other, "sheerglassd.yaml")
			if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:7700\nstate_dir: "+filepath.ToSlash(other)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			withLog(t, cfg, func(l *audit.Log) {
				r, err := l.CheckAll(context.Background(), 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := l.Accept(context.Background(), audit.Acceptance{By: "test", Reason: "another log", Seen: r.Fingerprint()}); err != nil {
					t.Fatal(err)
				}
			})
			raw, err := os.ReadFile(filepath.Join(other, audit.KeyFile))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, audit.KeyFile), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"a stray next key": {quiet: true, do: func(t *testing.T, b *box, state string) {
			was := takeCopy(t, state)
			key, err := os.ReadFile(filepath.Join(state, audit.KeyFile))
			if err != nil {
				t.Fatal(err)
			}
			moveKey(t, b.cfg)
			moved, err := os.ReadFile(filepath.Join(state, audit.KeyFile))
			if err != nil {
				t.Fatal(err)
			}
			was.putBack(t, state)
			if err := os.WriteFile(filepath.Join(state, audit.KeyFile), key, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, audit.NextKeyFile), moved, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"the heads file lost": {do: func(t *testing.T, b *box, state string) {
			for _, n := range []string{audit.HeadsFile, audit.NextHeadsFile} {
				if err := os.Remove(filepath.Join(state, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
		}},
		// A lost records key of the default organisation keeps the server from
		// starting at all (its settings are sealed with it), so the old release
		// fails its own check and nothing is upgraded. What the check of the log
		// meets is an entry that can't be opened.
		"an entry of the default organisation that can't be opened": {do: func(t *testing.T, b *box, state string) {
			db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(state, stateDB)))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if res, err := db.Exec(`UPDATE audit SET data_enc=? WHERE org_id='default' AND seq=(SELECT max(seq) FROM audit WHERE org_id='default')`,
				[]byte("SG\x01 no value that opens, though long enough to pass")); err != nil {
				t.Fatal(err)
			} else if n, _ := res.RowsAffected(); n != 1 {
				t.Fatal("no entry to damage")
			}
		}},
		"restored and not accepted yet": {when: before, do: func(t *testing.T, b *box, state string) {
			was := takeCopy(t, state)
			withLog(t, b.cfg, func(l *audit.Log) {
				for range 3 {
					if _, err := l.Append(context.Background(), audit.Entry{OrgID: "default", Actor: "owner", Action: "a"}); err != nil {
						t.Fatal(err)
					}
				}
				if err := l.Keep(context.Background()); err != nil {
					t.Fatal(err)
				}
			})
			was.putBack(t, state, stateDB, stateDB+"-wal")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b, addr, state := servedBox(t)
			tok, err := os.ReadFile(b.boxToken)
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			judged := &auditBefore{out: &out}
			chk := apiCheck{c: localAPIClient(state, addr, strings.TrimSpace(string(tok))), before: judged}
			if c.when == before {
				c.do(t, b, state)
			}
			if err := lookOnce(t, b, addr, chk); err != nil {
				t.Fatalf("the first look: %v", err)
			}
			if c.when == between && !judged.intact {
				t.Fatalf("the log didn't check out before anything changed: %s", out.String())
			}
			if c.when == between {
				c.do(t, b, state)
			}
			checks := c.checks
			if checks == nil {
				checks = []bool{false}
			}
			for _, rollback := range checks {
				if err := lookOnce(t, b, addr, apiCheck{c: chk.c, before: judged, rollback: rollback}); err != nil {
					t.Errorf("the check (rollback's own: %v) stops: %v", rollback, err)
				}
			}
			if strings.Contains(out.String(), "note:") == c.quiet {
				t.Errorf("nothing was said: %q", out.String())
			}
		})
	}
}
