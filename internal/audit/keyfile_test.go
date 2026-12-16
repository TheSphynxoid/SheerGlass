package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// Another process moves the key between the commit of a move and the erasing of
// the old one: the file beside is then the other's, and the only one that fits.
func TestTwoMovesAtOnceKeepTheKey(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	other := b.reopened(t)
	defer func() { afterStep = func(string) error { return nil } }()
	held := true
	afterStep = func(step string) error {
		if step == "committed" && held {
			held = false
			return other.l.MoveKey(context.Background())
		}
		return nil
	}
	must(t, b.l.MoveKey(context.Background()))
	if held {
		t.Fatal("the other move didn't happen in between")
	}
	if n := b.int(t, `SELECT MAX(epoch) FROM audit_epochs`); n != 3 {
		t.Fatalf("period %d, want 3", n)
	}
	for _, c := range []box{b.forgetful(), b, other} {
		c.add(t, "o1", 1)
		c.intact(t, "after both", "o1")
	}
	must(t, b.forgetful().l.MoveKey(context.Background()))
}

// A key file that can't be written to is replaced all the same, and that the
// old key wasn't erased is said.
func TestKeyThatCannotBeErased(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows renames over no read-only file")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes to every file")
	}
	b := newBox(t)
	b.add(t, "o1", 1)
	must(t, os.Chmod(filepath.Join(b.dir, KeyFile), 0o400))
	if err := b.l.MoveKey(context.Background()); !errors.Is(err, ErrNotErased) {
		t.Errorf("MoveKey = %v, want ErrNotErased", err)
	}
	b.move(t) // the new file is the server's own
	b.add(t, "o1", 1)
	b.forgetful().intact(t, "after it", "o1")
}

// A key that doesn't move for two days is reported, and a first key that could
// not be made is tried again.
func TestKeyThatStandsStill(t *testing.T) {
	b := openBox(t, t.TempDir())
	must(t, b.l.Ready(context.Background()))
	insertV3(t, b.st, GenesisHash, 1, "x")
	// Something is in the way: a folder that isn't empty.
	next := filepath.Join(b.dir, NextKeyFile)
	must(t, os.MkdirAll(filepath.Join(next, "x"), 0o700))
	clk := clock.NewFake(time.Unix(0, 0))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.l.KeepMoving(ctx, clk, nil) }()
	wait := func(n int) {
		for range n {
			clk.BlockUntil(1)
			clk.Advance(15 * time.Minute)
		}
		clk.BlockUntil(1)
	}
	stale := func() bool {
		return slices.ContainsFunc(b.checkAll(t).Problems, func(p Problem) bool { return p.Reason == ReasonStale })
	}
	logged(t, func() { wait(191) })
	if stale() {
		t.Error("reported before two days are over")
	}
	logged(t, func() { wait(1) })
	if !stale() {
		t.Error("two days without a key, and the check says nothing")
	}
	must(t, os.RemoveAll(next))
	wait(1)
	if stale() {
		t.Error("still reported after the key was made")
	}
	cancel()
	<-done
	b.intact(t, "the first key, at last", "default")
}

// A new server changes neither the key nor the database's periods for a quarter
// of an hour: until then it can be taken back, with the old database.
func TestAnUpgradeThatIsTakenBack(t *testing.T) {
	ctx := context.Background()
	b := newBox(t)
	b.add(t, "o1", 2)
	b.move(t)
	old := b.copied(t) // the database that the upgrade kept; the key stays in its folder
	n := openBox(t, b.dir)
	must(t, n.l.Ready(ctx))
	n.add(t, "o1", 1)
	raw, err := os.ReadFile(filepath.Join(n.dir, KeyFile))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(old.dir, KeyFile), raw, 0o600))
	back := old.forgetful()
	must(t, back.l.Ready(ctx))
	back.intact(t, "taken back", "o1")

	// The first version with signatures leaves no key either.
	f := openBox(t, t.TempDir())
	insertV3(t, f.st, GenesisHash, 1, "x")
	must(t, f.l.Ready(ctx))
	said := logged(t, func() { f.add(t, "default", 1) })
	if made, err := f.l.signer.Made(); made || err != nil || said != "" {
		t.Errorf("a key was made (%v, %v), or something logged: %q", made, err, said)
	}
	f.intact(t, "not signed yet", "default")
	must(t, f.l.Start(ctx))
	f.add(t, "default", 1)
	f.intact(t, "and signed", "default")
	if r := f.verify(t, "default"); r.OldTo != 2 {
		t.Errorf("%+v", r)
	}
}

// Only a small, regular file is read.
func TestKeyFileIsReadCarefully(t *testing.T) {
	b := newBox(t)
	path := filepath.Join(b.dir, KeyFile)
	raw, err := os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, append(raw, make([]byte, maxKeyFile)...), 0o600))
	if _, err := readKeyFile(path); err == nil {
		t.Error("a large file is read")
	}
	real := filepath.Join(b.dir, "elsewhere")
	must(t, os.WriteFile(real, raw, 0o600))
	must(t, os.Remove(path))
	if err := os.Symlink(real, path); err != nil {
		t.Skip("no links here: ", err)
	}
	if _, err := readKeyFile(path); err == nil || !strings.Contains(err.Error(), "no regular file") {
		t.Errorf("a link is followed: %v", err)
	}
}
