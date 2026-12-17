package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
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
	for f, body := range map[string]string{names[0] + "/sheerglass-state.db": copyMarker, names[0] + "/recovery-password": copyMarker, names[1]: copyMarker,
		names[2]: partOfDB(copyMarker)} {
		p := filepath.Join(state, f)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return names
}

// partOfDB is the start of a database of 9 pages, with text in it.
func partOfDB(text string) string {
	return "SQLite format 3\x00\x10\x00" + strings.Repeat("\x00", 10) + "\x00\x00\x00\x09" + text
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
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil || !strings.Contains(out.String(), "its folder no copy that SheerGlass left") {
		t.Errorf("scrub: %v\n%s", err, out.String())
	}
	wantNoCopy(t, state)
}

// What may be in use stays, and then nothing says that everything is clean.
func TestACopyThatStaysKeepsTheScrubPending(t *testing.T) {
	b, _, state := servedBox(t)
	setPending(t, state)
	fresh := filepath.Join(state, ".state.db.restore-3735928559")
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

// Only what SheerGlass certainly made goes. Whatever else has such a name stays
// and is told of, and nothing that a link leads to is touched.
func TestRemoveCopiesKeepsEverythingElse(t *testing.T) {
	state, other := t.TempDir(), t.TempDir()
	write := func(body string, parts ...string) string {
		t.Helper()
		p := filepath.Join(parts...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	later := time.Now().Add(time.Hour)
	var keep, doubt []string
	for _, n := range []string{"state.db", "state.db-wal", "state.db.old", "state.db.restore.mine", ".state.db.restore-", ".state.db.restore-x1",
		"self-backup-", "self-backup-mine/sheerglass-state.db", "my-self-backup-3735928559/a", "tls/server.key"} {
		keep = append(keep, write("keep", state, n))
	}
	const n = "self-backup-"
	for _, f := range []string{
		n + "20261216/notes.txt", n + "20261216/state.db", // a date
		n + "20261217/sheerglass-state.db", // with nothing else in it
		n + "1/sheerglass-state.db",
		n + "3735928501/sheerglass-state.db", n + "3735928501/notes.txt", // a name that could be ours
		n + "3735928502/state.db",
		n + "3735928503/sub/sheerglass-state.db",
		n + "3735928504", // a file
		".state.db.restore-3735928505/in-a-folder",
		".state.db.restore-20261216",
		"state.db.restore",
	} {
		keep = append(keep, write("keep", state, f))
		if d, _, _ := strings.Cut(f, "/"); !slices.Contains(doubt, d) {
			doubt = append(doubt, d)
		}
	}
	keep = append(keep, write("keep", other, "target"), write("keep", other, "dir", "sheerglass-state.db"))
	gone := []string{write("x", state, n+"3735928510", "sheerglass-state.db"), write("x", state, ".state.db.restore-3735928511")}
	write("x", state, n+"3735928510", "sheerglass-state.db-journal")
	if err := os.Mkdir(filepath.Join(state, n+"3735928512"), 0o700); err != nil { // stopped before it wrote anything
		t.Fatal(err)
	}
	gone = append(gone, filepath.Join(state, n+"3735928512"))
	if os.Symlink(filepath.Join(other, "target"), filepath.Join(state, ".state.db.restore-3735928520")) == nil {
		doubt = append(doubt, ".state.db.restore-3735928520", n+"3735928521", n+"3735928522")
		write("x", state, n+"3735928522", "sheerglass-state.db-wal")
		for name, to := range map[string]string{n + "3735928521": "dir", n + "3735928522/sheerglass-state.db": "target"} {
			if err := os.Symlink(filepath.Join(other, to), filepath.Join(state, name)); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		t.Log("no links here")
	}
	did, err := removeCopies(state, later)
	if err != nil || len(did.gone) != len(gone) {
		t.Errorf("removed %v, %v", did.gone, err)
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
	if len(did.doubt) != len(doubt) {
		t.Errorf("told of %d, want %d:\n%s", len(did.doubt), len(doubt), strings.Join(did.doubt, "\n"))
	}
	for _, name := range doubt {
		if !slices.ContainsFunc(did.doubt, func(d string) bool { return strings.HasPrefix(d, filepath.Join(state, name)+" was left alone") }) {
			t.Errorf("%s isn't told of", name)
		}
	}
}

// A file that comes into the folder while it is looked at isn't removed unseen.
func TestAFileThatArrivesMeanwhileStays(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "self-backup-3735928510")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sheerglass-state.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(dir, "notes.txt")
	copyLooked = func(string) {
		if err := os.WriteFile(notes, []byte("mine"), 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { copyLooked = func(string) {} })
	did, err := removeCopies(state, time.Now().Add(time.Hour))
	if err != nil || len(did.gone) != 0 || len(did.doubt) != 1 || !strings.Contains(did.doubt[0], dir+" was left alone") {
		t.Errorf("%+v, %v", did, err)
	}
	if got, err := os.ReadFile(notes); err != nil || string(got) != "mine" {
		t.Errorf("the new file: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sheerglass-state.db")); err == nil {
		t.Error("the copy is still there")
	}
}

// A restore that was stopped leaves a part of a database; a whole one of that
// name is somebody's copy.
func TestAWholeDatabaseIsSomebodysCopy(t *testing.T) {
	b, _, state := servedBox(t)
	whole, err := os.ReadFile(filepath.Join(state, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(state, "state.db.restore")
	for size, goes := range map[int]bool{0: true, 10: true, len(whole) / 2: true, len(whole): false} {
		if err := os.WriteFile(p, whole[:size], 0o600); err != nil {
			t.Fatal(err)
		}
		did, err := removeCopies(state, time.Now())
		if _, serr := os.Stat(p); err != nil || (serr != nil) != goes || (len(did.doubt) == 0) != goes {
			t.Errorf("%d of %d bytes: %+v, %v, there %v", size, len(whole), did, err, serr == nil)
		}
	}
	// The command says what it left, and no more than it knows.
	if err := os.WriteFile(p, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil || !strings.Contains(out.String(), p+" was left alone") || !strings.Contains(out.String(), "no copy that SheerGlass left") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// The names are those that their makers use.
func TestCopyNamesAreTheirMakers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "upgrade", "dbbackup.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `restoreCopyName(db)`) {
		t.Error("a rollback gives its copy another name now: upgrade.IsRestoreCopy must follow")
	}
	if form, ours := upgrade.IsRestoreCopy("."+stateDB+".restore-sg-00112233445566ff", stateDB, time.Now()); !form || !ours {
		t.Error("a rollback's copy of today's form is not certainly ours")
	}
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, "."+stateDB+".restore-*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if form, _ := upgrade.IsRestoreCopy(filepath.Base(f.Name()), stateDB, time.Now()); !form {
		t.Errorf("%s is not matched", f.Name())
	}
	if backup.SelfCopyPrefix != "self-backup-" || backup.RestoreTemp(stateDB) != "state.db.restore" {
		t.Errorf("another name: %s, %s", backup.SelfCopyPrefix, backup.RestoreTemp(stateDB))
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

// Without the space for the migration, the copies go before it is refused.
func TestCopiesGoBeforeTheMigrationIsRefused(t *testing.T) {
	b, _, state := servedBox(t)
	names := leaveCopies(t, state)
	old := openStore
	t.Cleanup(func() { openStore = old })
	tries := 0
	openStore = func(ctx context.Context, path string, o store.Options) (*store.Store, error) {
		if tries++; tries == 1 {
			return nil, fmt.Errorf("refused: %w", &store.NoSpaceError{Dir: state, Need: 1})
		}
		wantNoCopy(t, state)
		return old(ctx, path, o)
	}
	var logw bytes.Buffer
	s, err := openServer(context.Background(), b.cfg, &logw)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	if tries != 2 || !strings.Contains(logw.String(), names[0]) {
		t.Errorf("%d tries\n%s", tries, logw.String())
	}
}
