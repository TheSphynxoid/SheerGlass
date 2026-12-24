package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// recordingDown is a Checker whose server is down while down is true:
// nothing answers, and nothing is recorded. While noRecord is true it
// answers and records nothing.
type recordingDown struct {
	*fakeCheck
	down, noRecord bool
}

func (r *recordingDown) Record(ctx context.Context, ev Event) error {
	if r.down || r.noRecord {
		return errors.New("connection refused")
	}
	return r.fakeCheck.Record(ctx, ev)
}

func (r *recordingDown) RecordLate(ctx context.Context, ev Event) error {
	if r.down || r.noRecord {
		return errors.New("connection refused")
	}
	return r.fakeCheck.RecordLate(ctx, ev)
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
		!strings.Contains(err.Error(), "hasn't started or answered its health check yet") {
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
	failedAt := time.Now()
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
	if late == nil || late.Server != PartRolledBack || !strings.Contains(late.Error, "hasn't started") || late.Backup == "" {
		t.Fatalf("events after the disk was freed: %+v, want the failed upgrade's outcome first", b.chk.events[before:])
	}
	// It was recorded as late, with when it happened.
	if len(b.chk.late) != 1 || b.chk.late[0].Event != EventFailed || b.chk.late[0].At.IsZero() || b.chk.late[0].At.After(failedAt) {
		t.Errorf("late records %+v, want the failure, with its time (before %v)", b.chk.late, failedAt)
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

// A rollback asked for later records first what the upgrade it rolls back
// could not, then its own record, each once.
func TestRollbackRecordsWhatTheUpgradeCouldNot(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	chk := &recordingDown{fakeCheck: b.chk}
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.3.1")
	u := b.upgrader(true, false)
	u.Opts.Version = "v0.3.1"
	b.chk.version = "v0.3.1"
	u.Check = chk
	b.sd.onStart = func() { chk.noRecord = true } // the new server takes no record
	must(t, u.Run(context.Background()))
	chk.noRecord = false
	b.sd.onStart = nil
	before := len(b.chk.events)
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	var got []string
	for _, ev := range b.chk.events[before:] {
		got = append(got, ev.Event)
	}
	if strings.Join(got, " ") != EventCompleted+" "+EventRolledBack {
		t.Fatalf("recorded %v, want the upgrade's completion, then the rollback", got)
	}
	m, err := readManifest(rp.Dir)
	must(t, err)
	if len(m.Unrecorded) != 0 {
		t.Errorf("still pending: %+v", m.Unrecorded)
	}
}

// auditless is a Checker that writes no audit log, as the agent's
// self-upgrade's does: it has no RecordLate.
type auditless struct{ c *fakeCheck }

func (a auditless) Server(ctx context.Context) (string, error) { return a.c.Server(ctx) }
func (a auditless) NodeSeenSince(ctx context.Context, n string, t time.Time) error {
	return a.c.NodeSeenSince(ctx, n, t)
}
func (a auditless) Record(context.Context, Event) error { return nil }

// An agent-only upgrade, through a checker that writes no audit log, never
// takes a server upgrade's pending records off its manifest: the next
// server upgrade records them.
func TestAgentOnlyRunLeavesPendingRecords(t *testing.T) {
	b := newBox(t)
	chk := &recordingDown{fakeCheck: b.chk}
	u := b.upgrader(true, false)
	u.Check = chk
	b.sd.onStart = func() { chk.noRecord = true } // the new server takes no record
	must(t, u.Run(context.Background()))
	chk.noRecord = false
	b.sd.onStart = nil
	dir := filepath.Join(b.paths.Backups, b.backups()[0])
	m, err := readManifest(dir)
	must(t, err)
	if len(m.Unrecorded) != 1 || m.Unrecorded[0].Event != EventCompleted {
		t.Fatalf("pending after the server upgrade: %+v", m.Unrecorded)
	}
	time.Sleep(1100 * time.Millisecond)
	write(t, filepath.Join(b.stage, AgentBin), "\x7fELF newer agent")
	a := b.upgrader(false, true)
	a.Check, a.Current = auditless{b.chk}, auditless{b.chk}
	must(t, a.Run(context.Background()))
	if m, err = readManifest(dir); err != nil || len(m.Unrecorded) != 1 {
		t.Fatalf("after the agent's upgrade the pending records are %+v (%v), want the completion kept", m.Unrecorded, err)
	}
	if len(b.chk.late) != 0 {
		t.Errorf("recorded late through a server checker: %+v", b.chk.late)
	}
}

// A manual rollback whose server files are back but whose server hasn't
// started says so in its outcome: rolled_back, so its caller still records
// the rollback.
func TestRollbackOutcomeWhenTheServerDoesNotStart(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	b.sd.fail["start "+units.Server] = errors.New("job failed")
	err = u.Rollback(context.Background(), rp)
	if err == nil || !strings.Contains(err.Error(), "the previous release is back") || !ServerNotStarted(err) {
		t.Fatalf("err = %v (not started: %v)", err, ServerNotStarted(err))
	}
	if o := u.Outcome(); o.Server != PartRolledBack || o.Backup != rp.Dir {
		t.Errorf("outcome %+v, want the server rolled back from %s", o, rp.Dir)
	}
}

// The started record no server took is kept by the manifest the copy aside
// writes at its end, and the log says so, not that it is lost.
func TestStartedRecordKeptByTheCopyAside(t *testing.T) {
	b := newBox(t)
	chk := &recordingDown{fakeCheck: b.chk, noRecord: true}
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Check, u.Current, u.Log = chk, chk, &log
	must(t, u.Run(context.Background()))
	m, err := readManifest(filepath.Join(b.paths.Backups, b.backups()[0]))
	must(t, err)
	if len(m.Unrecorded) == 0 || m.Unrecorded[0].Event != EventStarted {
		t.Fatalf("pending %+v, want the started record first", m.Unrecorded)
	}
	if strings.Contains(log.String(), "nor keep it for later") {
		t.Errorf("the log says a kept record is lost:\n%s", log.String())
	}
	// The manifest keeps it only once the copy aside is complete: a copy
	// that fails takes it away, and the log says so.
	if !strings.Contains(log.String(), "once the copy aside is complete; if the copy fails, only this output keeps it") {
		t.Errorf("the log promises a manifest the copy may never write:\n%s", log.String())
	}
}

// A run killed after it recorded its start (its manifest still open) is
// recorded by the next run as interrupted, once; a run that ended leaves
// nothing open.
func TestInterruptedRunIsRecorded(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	if m.Open {
		t.Fatal("a finished run left its manifest open")
	}
	m.Open, m.Server = true, PartUpgrading // as a kill after the switch leaves it
	must(t, writeManifest(dir, m))
	before := len(b.chk.late)
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	late := b.chk.late[before:]
	if len(late) != 1 || late[0].Event != EventFailed || late[0].Error != interruptedError || late[0].To != "v0.3.0" ||
		late[0].Server != PartUpgrading || late[0].Backup != dir {
		t.Fatalf("late records %+v, want the interrupted run's", late)
	}
	m, err = readManifest(dir)
	must(t, err)
	if m.Open || len(m.Unrecorded) != 0 {
		t.Errorf("manifest after: open %v, pending %+v", m.Open, m.Unrecorded)
	}
	b.upgradeTo("v0.3.2", "\x7fELF v0.3.2")
	if n := len(b.chk.late) - before; n != 1 {
		t.Errorf("%d late records, want the one", n)
	}
}

// refusingLate is a Checker whose server refuses, for good, the late records
// whose error is refuse.
type refusingLate struct {
	*fakeCheck
	refuse string
}

func (r refusingLate) RecordLate(ctx context.Context, ev Event) error {
	if ev.Error == r.refuse {
		return fmt.Errorf("%w: 400 bad request", ErrRecordRefused)
	}
	return r.fakeCheck.RecordLate(ctx, ev)
}

// A pending record the server refuses for good is left to the upgrade's log
// and holds back none after it.
func TestRefusedRecordHoldsNothingBack(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	ds := b.dirs()
	for i, d := range ds {
		m, err := readManifest(d)
		must(t, err)
		m.Unrecorded = []Event{{Event: EventFailed, Error: "too long " + strconv.Itoa(i)}, {Event: EventCompleted, Error: "fine " + strconv.Itoa(i)}}
		must(t, writeManifest(d, m))
	}
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	u.Check = refusingLate{fakeCheck: b.chk, refuse: "too long 0"}
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.3.2")
	before := len(b.chk.late)
	must(t, u.Run(context.Background()))
	var got []string
	for _, ev := range b.chk.late[before:] {
		got = append(got, ev.Error)
	}
	if strings.Join(got, ",") != "fine 0,too long 1,fine 1" {
		t.Errorf("recorded late %q", got)
	}
	if !strings.Contains(log.String(), `refuses the record of upgrade.failed`) || !strings.Contains(log.String(), `"too long 0"`) {
		t.Errorf("the log does not keep the refused record:\n%s", log.String())
	}
	for _, d := range ds {
		if m, err := readManifest(d); err != nil || len(m.Unrecorded) != 0 {
			t.Errorf("%s still pending: %+v (%v)", d, m.Unrecorded, err)
		}
	}
}

// Pruning keeps a backup that holds records no server took yet, however
// old: removing it would lose them.
func TestPruneKeepsPendingRecords(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	oldest := b.dirs()[0]
	m, err := readManifest(oldest)
	must(t, err)
	m.Unrecorded = []Event{{Event: EventCompleted}}
	must(t, writeManifest(oldest, m))
	chk := &recordingDown{fakeCheck: b.chk, noRecord: true} // nothing is taken
	u := b.upgrader(true, false)
	u.Check, u.Current = chk, chk
	u.Opts.Keep = 1
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.3.2")
	must(t, u.Run(context.Background()))
	ds := b.dirs()
	if !slices.Contains(ds, oldest) {
		t.Errorf("backups %v: the one holding a pending record was pruned", ds)
	}
	if len(ds) != 2 {
		t.Errorf("backups %v, want the newest and the one holding a record", ds)
	}
}

// A run killed while it made its backup (the copy of the database, say)
// leaves no backup; the next run records it as interrupted all the same.
func TestKilledDuringTheBackupIsRecorded(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	open := filepath.Join(b.paths.Backups, openRunFile)
	var left []byte
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.3.1")
	u := b.upgrader(true, false)
	u.Opts.Version, b.chk.version = "v0.3.1", "v0.3.1"
	u.at = func(step string) {
		if step == "binaries copied" {
			// What a kill now would leave.
			left, _ = os.ReadFile(open)
		}
	}
	must(t, u.Run(context.Background()))
	if left == nil {
		t.Fatal("nothing told that the run had begun while it made its backup")
	}
	if _, err := os.Stat(open); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a whole run left %s: %v", openRunFile, err)
	}
	// As the kill left it: the next run records it.
	must(t, os.WriteFile(open, left, 0o600))
	time.Sleep(1100 * time.Millisecond)
	before := len(b.chk.late)
	b.upgradeTo("v0.3.2", "\x7fELF v0.3.2")
	late := b.chk.late[before:]
	if len(late) != 1 || late[0].Event != EventFailed || !strings.HasPrefix(late[0].Error, "interrupted:") || late[0].To != "v0.3.1" ||
		late[0].Server != PartUnchanged || late[0].At.IsZero() {
		t.Fatalf("late records %+v, want the run killed during its backup", late)
	}
	if _, err := os.Stat(open); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is left once recorded: %v", openRunFile, err)
	}
}

// Until a run's outcome is recorded, or kept for later, its manifest says
// the run is open: a kill while the outcome is being sent leaves it to the
// next run, never lost.
func TestKilledWhileSendingItsOutcome(t *testing.T) {
	b := newBox(t)
	chk := &openAtRecord{fakeCheck: b.chk, b: b}
	u := b.upgrader(true, false)
	u.Check = chk
	must(t, u.Run(context.Background()))
	if !chk.seen {
		t.Fatal("the outcome was never sent")
	}
	if !chk.open {
		t.Error("while its outcome was sent, the manifest no longer said the run was open")
	}
	m, err := readManifest(b.dirs()[0])
	must(t, err)
	if m.Open {
		t.Error("the run is still open once its outcome was recorded")
	}
}

// openAtRecord is a Checker that reads, when the outcome is sent, whether
// the manifest on disk still says the run is open.
type openAtRecord struct {
	*fakeCheck
	b          *box
	seen, open bool
}

func (o *openAtRecord) Record(ctx context.Context, ev Event) error {
	if ev.Event == EventCompleted {
		o.seen = true
		if m, err := readManifest(ev.Backup); err == nil {
			o.open = m.Open
		}
	}
	return o.fakeCheck.Record(ctx, ev)
}

// A run killed while its start is being recorded has already noted that it
// began: the next run records it.
func TestKilledWhileRecordingItsStart(t *testing.T) {
	b := newBox(t)
	chk := &openAtStart{fakeCheck: b.chk, file: filepath.Join(b.paths.Backups, openRunFile)}
	u := b.upgrader(true, false)
	u.Check = chk
	must(t, u.Run(context.Background()))
	if !chk.seen {
		t.Fatal("the start was never sent")
	}
	if !chk.noted {
		t.Error("while its start was sent, the run had not noted that it began")
	}
}

// openAtStart is a Checker that looks, when the start is sent, whether the
// open-run file is there.
type openAtStart struct {
	*fakeCheck
	file        string
	seen, noted bool
}

func (o *openAtStart) Record(ctx context.Context, ev Event) error {
	if ev.Event == EventStarted {
		o.seen = true
		_, err := os.Stat(o.file)
		o.noted = err == nil
	}
	return o.fakeCheck.Record(ctx, ev)
}
