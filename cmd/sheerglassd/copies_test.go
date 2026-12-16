package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const copyMarker = "marker-in-a-copy"

// leaveCopies puts what a killed backup, rollback and restore leave into state,
// all an hour old, and returns their names.
func leaveCopies(t *testing.T, state string) []string {
	t.Helper()
	names := []string{"self-backup-1234567", ".state.db.restore-7654321", "state.db.restore"}
	if err := os.Mkdir(filepath.Join(state, names[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{names[0] + "/sheerglass-state.db", names[0] + "/recovery-password", names[1], names[2]} {
		p := filepath.Join(state, f)
		if err := os.WriteFile(p, []byte(copyMarker), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return names
}

func wantNoCopy(t *testing.T, state string) {
	t.Helper()
	for p, body := range dirFiles(t, state) {
		if strings.Contains(body, copyMarker) {
			t.Errorf("%s is still there", p)
		}
	}
}

func setPending(t *testing.T, state string) {
	t.Helper()
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := store.Unscoped(st, "as after the migration").ExecContext(context.Background(), `UPDATE at_rest SET scrub='pending', scrubbed_at=0`); err != nil {
		t.Fatal(err)
	}
}

// Each start and the command remove whole copies of the database that something
// killed left beside it; each is named.
func TestOldCopiesOfTheDatabaseGo(t *testing.T) {
	b, _, state := servedBox(t)
	for _, pending := range []bool{true, false} {
		if pending {
			setPending(t, state)
		}
		names := leaveCopies(t, state)
		var logw bytes.Buffer
		s, err := openServer(context.Background(), b.cfg, &logw)
		if err != nil {
			t.Fatal(err)
		}
		if st, err := s.st.ScrubState(context.Background()); err != nil || st.Pending {
			t.Errorf("pending %v: %+v, %v", pending, st, err)
		}
		s.st.Close()
		wantNoCopy(t, state)
		for _, n := range names {
			if !strings.Contains(logw.String(), n) {
				t.Errorf("pending %v: the log doesn't name %s:\n%s", pending, n, logw.String())
			}
		}
	}
	leaveCopies(t, state)
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil || !strings.Contains(out.String(), "no old copy of it is left") {
		t.Errorf("scrub: %v\n%s", err, out.String())
	}
	wantNoCopy(t, state)
}

// What may be in use stays, and then nothing says that everything is clean.
func TestACopyThatStaysKeepsTheScrubPending(t *testing.T) {
	b, _, state := servedBox(t)
	setPending(t, state)
	fresh := filepath.Join(state, ".state.db.restore-42")
	if err := os.WriteFile(fresh, []byte(copyMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	pending := func(want bool) {
		t.Helper()
		st, err := openBoxState(t, state)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if s, err := st.ScrubState(context.Background()); err != nil || s.Pending != want {
			t.Errorf("%+v, %v, want pending %v", s, err, want)
		}
	}
	var logw bytes.Buffer
	s, err := openServer(context.Background(), b.cfg, &logw)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	if !strings.Contains(logw.String(), "ERROR") || !strings.Contains(logw.String(), fresh) {
		t.Errorf("the log: %s", logw.String())
	}
	pending(true)
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err == nil || !strings.Contains(err.Error(), fresh) || strings.Contains(out.String(), "Done") {
		t.Errorf("scrub: %v\n%s", err, out.String())
	}
	pending(true)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(fresh, old, old); err != nil {
		t.Fatal(err)
	}
	if s, err = openServer(context.Background(), b.cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	wantNoCopy(t, state)
	pending(false)
}

// Only those names go, only as what SheerGlass makes them, and nothing that a
// link leads to.
func TestRemoveCopiesKeepsEverythingElse(t *testing.T) {
	state, other := t.TempDir(), t.TempDir()
	write := func(parts ...string) string {
		t.Helper()
		p := filepath.Join(parts...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	later := time.Now().Add(time.Hour)
	var keep []string
	for _, n := range []string{"state.db", "state.db-wal", "state.db.old", "state.db.restore.mine", ".state.db.restore-", ".state.db.restore-x1", "self-backup-", "self-backup-mine/a", "my-self-backup-1",
		"self-backup-1", // a file
		"tls/server.key"} {
		keep = append(keep, write(state, n))
	}
	keep = append(keep, write(other, "target"), write(other, "dir", "file"), write(state, ".state.db.restore-9", "in-a-folder"))
	gone := []string{filepath.Dir(write(state, "self-backup-2", "sheerglass-state.db"))}
	links := os.Symlink(filepath.Join(other, "target"), filepath.Join(state, "state.db.restore")) == nil
	if links {
		for name, to := range map[string]string{"self-backup-3": "dir", "self-backup-2/link": "dir", ".state.db.restore-3": "target"} {
			if err := os.Symlink(filepath.Join(other, to), filepath.Join(state, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := removeCopies(state, later)
	if err != nil || !slices.Equal(got, []string{"self-backup-2"}) {
		t.Errorf("removed %v, %v", got, err)
	}
	for _, p := range keep {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s is gone", p)
		}
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	if !links {
		t.Log("no links here")
	}
}

// The names are those that their makers use.
func TestCopyNamesAreTheirMakers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "upgrade", "files.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"."+filepath.Base(db)+".restore-*"`) {
		t.Error("a rollback gives its copy another name now: rollbackCopyName must follow")
	}
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, "."+stateDB+".restore-*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if n := filepath.Base(f.Name()); !rollbackCopyName.MatchString(n) {
		t.Errorf("%s is not matched", n)
	}
	d, err := os.MkdirTemp(dir, "self-backup-")
	if err != nil || !selfCopyName.MatchString(filepath.Base(d)) {
		t.Errorf("%s is not matched, %v", d, err)
	}
	if restoreCopyName != "state.db.restore" {
		t.Errorf("a restore's is %s", restoreCopyName)
	}
}

func TestStoppingWaitsForTheStateBackup(t *testing.T) {
	clk := clock.NewFake(time.Unix(0, 0))
	done, over := make(chan struct{}), make(chan struct{})
	var logw bytes.Buffer
	go func() { defer close(over); waitForBackup(done, clk, &logw) }()
	clk.BlockUntil(1)
	select {
	case <-over:
		t.Fatal("it didn't wait")
	default:
	}
	close(done)
	<-over
	if logw.Len() > 0 {
		t.Errorf("the log: %s", logw.String())
	}
	go waitForBackup(make(chan struct{}), clk, io.Discard)
	mark := make(chan struct{})
	go func() { defer close(mark); waitForBackup(make(chan struct{}), clk, &logw) }()
	clk.BlockUntil(2)
	clk.Advance(backupStopMax)
	<-mark
	if !strings.Contains(logw.String(), "didn't end") {
		t.Errorf("the log: %s", logw.String())
	}
}
