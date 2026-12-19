package upgrade

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// recordingDown is a Checker whose server is down while down is true:
// nothing answers, and nothing is recorded.
type recordingDown struct {
	*fakeCheck
	down bool
}

func (r *recordingDown) Record(ctx context.Context, ev Event) error {
	if r.down {
		return errors.New("connection refused")
	}
	return r.fakeCheck.Record(ctx, ev)
}

func (r *recordingDown) Server(ctx context.Context) (string, error) {
	if r.down {
		return "", errors.New("connection refused")
	}
	return r.fakeCheck.Server(ctx)
}

// The new server fails, the rollback puts every file of the previous
// release back, and then the previous server can't start either (a full
// disk). That is a rollback, said as one, with the start's failure: never
// "the rollback failed too". Its outcome can't be recorded while no server
// answers; the next upgrade records it first.
func TestRolledBackServerThatDoesNotStartIsNoFailedRollback(t *testing.T) {
	b := newBox(t)
	chk := &recordingDown{fakeCheck: b.chk}
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return errors.New("database or disk is full")
		}
		return nil
	}
	b.sd.onStart = func() {
		// Once the new server is started, the disk is full: from then on
		// no server answers, the previous one included.
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			chk.down = true
		}
	}
	u := b.upgrader(true, false)
	u.Check = chk
	err := u.Run(context.Background())
	if err == nil || strings.Contains(err.Error(), "the rollback failed too") || !strings.Contains(err.Error(), "rolled back to the previous release") ||
		!strings.Contains(err.Error(), "has not started") {
		t.Fatalf("err = %v, want a rollback whose server has not started", err)
	}
	if o := u.Outcome(); o.Server != PartRolledBack {
		t.Errorf("outcome %+v, want the server rolled back", o)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("the previous server's binary is not back")
	}
	for _, ev := range b.chk.events {
		if ev.Event != EventStarted {
			t.Errorf("recorded while no server answered: %+v", ev)
		}
	}
	// The disk is freed; systemd starts the previous server. The next
	// upgrade records the outcome before anything else.
	chk.down = false
	b.sd.onStart = nil
	b.chk.server = func() error { return nil }
	time.Sleep(1100 * time.Millisecond) // backup directories are named by the second
	before := len(b.chk.events)
	must(t, u.Run(context.Background()))
	var late *Event
	for i := range b.chk.events[before:] {
		ev := b.chk.events[before+i]
		if ev.Event == EventFailed {
			late = &ev
			break
		}
		if ev.Event == EventStarted {
			break
		}
	}
	if late == nil || late.Server != PartRolledBack || !strings.Contains(late.Error, "has not started") || late.Backup == "" {
		t.Fatalf("events after the disk was freed: %+v, want the failed upgrade's outcome first", b.chk.events[before:])
	}
	// Recorded once: a third upgrade records it no more.
	time.Sleep(1100 * time.Millisecond)
	before = len(b.chk.events)
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF newest server")
	must(t, u.Run(context.Background()))
	for _, ev := range b.chk.events[before:] {
		if ev.Event == EventFailed {
			t.Errorf("recorded again: %+v", ev)
		}
	}
}
