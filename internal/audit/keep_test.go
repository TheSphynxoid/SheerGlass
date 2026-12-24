package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func (b box) keep(t testing.TB) {
	t.Helper()
	must(t, b.l.Keep(context.Background()))
}

// stopped is the box after a clean stop, qs, and another start.
func (b box) stopped(t testing.TB, qs ...string) box {
	t.Helper()
	b.keep(t)
	must(t, b.st.Close())
	b.sqlOn(t, qs...)
	b = b.reopened(t)
	_ = b.l.Ready(context.Background())
	return b
}

func (b box) reasons(t testing.TB) (out []string) {
	t.Helper()
	for _, p := range b.checkAll(t).Problems {
		out = append(out, p.Reason)
	}
	return out
}

var cutO1 = []string{`DELETE FROM audit WHERE org_id='o1' AND seq>3`, `DELETE FROM audit_heads WHERE org_id='o1' AND epoch=2`}

// The newest entries are cut off with SQL alone, around a restart. Whatever is
// done then, it is found, also later, and nothing is signed over it.
func TestCutAroundARestart(t *testing.T) {
	trigger := `CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 1; END`
	for name, do := range map[string]func(t *testing.T) box{
		"while it is stopped": func(t *testing.T) box { return attacked(t, true).stopped(t, cutO1...) },
		"after the start, before anything is signed or checked": func(t *testing.T) box {
			b := attacked(t, true).stopped(t)
			b.add(t, "o2", 1)
			b.sqlOn(t, cutO1...)
			return b
		},
		"after a crash and the next start": func(t *testing.T) box {
			b := attacked(t, true).forgetful() // the file is from before entry 4
			must(t, b.l.Ready(context.Background()))
			b.sqlOn(t, cutO1...)
			return b
		},
		"noticed, and the entry after it deleted too": func(t *testing.T) box {
			b := attacked(t, true)
			b.keep(t)
			b.sqlOn(t, cutO1...)
			b.add(t, "o1", 1)
			return b.stopped(t, `DELETE FROM audit WHERE org_id='o1' AND seq>3`)
		},
		"noticed, and a crash": func(t *testing.T) box {
			b := attacked(t, true)
			b.sqlOn(t, cutO1...)
			b.add(t, "o1", 1)
			b.keep(t) // what KeepHeads does at once
			b.sqlOn(t, `DELETE FROM audit WHERE org_id='o1' AND seq>3`)
			return b.forgetful()
		},
		// What keeps the server from signing goes, with the unsigned entries.
		"unsigned entries, and a trigger": func(t *testing.T) box {
			b := attacked(t, true, trigger)
			b.add(t, "o1", 2)
			return b.stopped(t, `DROP TRIGGER a`, `DELETE FROM audit WHERE org_id='o1' AND seq>5`)
		},
		"unsigned entries, while it runs": func(t *testing.T) box {
			b := attacked(t, true, trigger)
			b.add(t, "o1", 2)
			b.sqlOn(t, `DROP TRIGGER a`, `DELETE FROM audit WHERE org_id='o1' AND seq>5`)
			return b
		},
		"unsigned entries of a new log": func(t *testing.T) box {
			b := attacked(t, true, trigger)
			b.add(t, "o9", 2)
			return b.stopped(t, `DROP TRIGGER a`, `DELETE FROM audit WHERE org_id='o9'`)
		},
		"a period that isn't there": func(t *testing.T) box {
			b := attacked(t, true, `INSERT INTO audit_epochs SELECT epoch+1, kind, public_key, prev_hash, logs_hash, signature, started_at FROM audit_epochs WHERE epoch=2`)
			b.add(t, "o1", 2)
			return b.stopped(t, `DELETE FROM audit_epochs WHERE epoch=3`, `DELETE FROM audit WHERE org_id='o1' AND seq>5`)
		},
		"a whole log": func(t *testing.T) box {
			b := attacked(t, true)
			b.add(t, "o3", 2)
			return b.stopped(t, `DELETE FROM audit WHERE org_id='o3'`, `DELETE FROM audit_heads WHERE org_id='o3'`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := do(t)
			org := "o1"
			if strings.Contains(name, "new log") {
				org = "o9"
			}
			b.found(t)
			for range 3 { // more entries than were cut off
				b.add(t, org, 1)
				b.add(t, "o2", 1)
				b.found(t)
			}
			_ = b.l.MoveKey(context.Background())
			b.found(t)
			b = b.stopped(t)
			b.add(t, org, 1)
			b.found(t)
			must(t, b.accept(t, "vera", "why"))
			b = b.stopped(t)
			for _, o := range []string{org, "o2", "o3"} {
				b.add(t, o, 1)
			}
			b.move(t)
			b.intact(t, "accepted", org, "o2", "o3")
			b.stopped(t).intact(t, "and started again", org, "o2", "o3")
		})
	}
}

// After a crash or a power cut the file may know less than the database, and
// never more. It is no break.
func TestHeadsFileOlderThanTheDatabase(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 3)
	b.keep(t)
	b.add(t, "o1", 3)
	b.add(t, "o2", 1)
	raw, err := os.ReadFile(filepath.Join(b.dir, HeadsFile))
	must(t, err)
	b.forgetful().intact(t, "after a crash", "o1", "o2")
	// The key moved, and the file wasn't written after it.
	for range 3 {
		b.move(t)
		b.add(t, "o1", 1)
	}
	must(t, os.WriteFile(filepath.Join(b.dir, HeadsFile), raw, 0o600))
	c := b.forgetful()
	c.intact(t, "the file of an earlier period", "o1", "o2")
	c.add(t, "o1", 1)
	c.keep(t)
	c.forgetful().intact(t, "written again", "o1", "o2")
	// Right after the first seal, or an accepted break, the file is still of the
	// run before, or there is none: the run's first one is beside it.
	defer func() { afterStep = func(string) error { return nil } }()
	crash := func(step string) error {
		if step == "heads written" {
			return errors.New("crashed")
		}
		return nil
	}
	must(t, os.Remove(filepath.Join(b.dir, KeyFile)))
	c = b.forgetful()
	afterStep = crash
	must(t, c.accept(t, "vera", "the key was lost"))
	must(t, os.WriteFile(filepath.Join(b.dir, HeadsFile), raw, 0o600))
	b.forgetful().intact(t, "stopped right after a break was accepted", "o1", "o2")
	n := newBox(t)
	if _, err := os.Stat(filepath.Join(n.dir, HeadsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the crash left a file: %v", err)
	}
	n.forgetful().intact(t, "stopped right after the first seal")
	afterStep = func(string) error { return nil }
	b = b.forgetful()
	b.add(t, "o1", 1)
	b.keep(t)
	if _, err := os.Stat(filepath.Join(b.dir, NextHeadsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run's first file is still there: %v", err)
	}
	b.forgetful().intact(t, "written since", "o1", "o2")
}

// Stopped while the file is written, the old one is there.
func TestHeadsFileIsWholeOrOld(t *testing.T) {
	defer func() { afterStep = func(string) error { return nil } }()
	b := newBox(t)
	b.add(t, "o1", 2)
	b.keep(t)
	was, err := os.ReadFile(filepath.Join(b.dir, HeadsFile))
	must(t, err)
	b.add(t, "o1", 2)
	afterStep = func(step string) error {
		if step == "heads written" {
			return errors.New("no space left on device")
		}
		return nil
	}
	if err := b.l.Keep(context.Background()); err == nil {
		t.Error("a write that failed isn't told")
	}
	if now, err := os.ReadFile(filepath.Join(b.dir, HeadsFile)); err != nil || string(now) != string(was) {
		t.Errorf("the old file is gone: %v", err)
	}
	// Nothing waits for it: entries, checks and the key go on.
	logged(t, func() { b.add(t, "o1", 1); b.move(t) })
	b.intact(t, "a full disk", "o1")
	b.forgetful().intact(t, "and a crash", "o1")
	for range maxKeepFails {
		b.l.state.keepFails++
	}
	if !slices.Contains(b.reasons(t), ReasonKept) {
		t.Error("a file that can't be written for a day isn't reported")
	}
	afterStep = func(string) error { return nil }
	b.keep(t) // the memory is still there
	if now, err := os.ReadFile(filepath.Join(b.dir, HeadsFile)); err != nil || string(now) == string(was) {
		t.Errorf("it wasn't written later: %v", err)
	}
	b.intact(t, "space again", "o1")
}

// A file that is gone, damaged or somebody else's is reported until a person
// accepts it, and stops nobody.
func TestHeadsFileGone(t *testing.T) {
	other := newBox(t)
	other.add(t, "o1", 9)
	other.move(t)
	for name, spoil := range map[string]func(path string) error{
		"gone":    os.Remove,
		"empty":   func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"changed": func(p string) error { return edited(p, `"seq":5`, `"seq":4`) },
		"cut short": func(p string) error {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(p, b[:len(b)-20], 0o600)
		},
		"another server's": func(p string) error {
			b, err := os.ReadFile(filepath.Join(other.dir, HeadsFile))
			if err != nil {
				return err
			}
			return os.WriteFile(p, b, 0o600)
		},
		"signed with another key": func(p string) error {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			body, _, _ := strings.Cut(strings.TrimPrefix(string(b), keptMagic), "\n")
			return os.WriteFile(p, fmt.Appendf(nil, "%s%s\n%x %x\n", keptMagic, body, priv.Public(), ed25519.Sign(priv, parts(tagKept, body))), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := attacked(t, true)
			b.keep(t)
			must(t, b.st.Close())
			must(t, spoil(filepath.Join(b.dir, HeadsFile)))
			b = b.reopened(t)
			said := logged(t, func() {
				if err := b.l.Ready(context.Background()); err != nil {
					t.Errorf("Ready: %v", err)
				}
			})
			if !strings.Contains(said, HeadsFile) {
				t.Errorf("the journal says %q", said)
			}
			if got := b.reasons(t); !slices.Equal(got, []string{ReasonKept}) {
				t.Errorf("reported: %q", got)
			}
			b.add(t, "o1", 2)
			b.move(t)
			b = b.stopped(t)
			if got := b.reasons(t); !slices.Equal(got, []string{ReasonKept}) {
				t.Errorf("after the next start: %q", got)
			}
			must(t, b.accept(t, "vera", "the disk was repaired"))
			b.stopped(t).intact(t, "accepted", "o1", "o2")
		})
	}
	// One that can't be read just now is left alone, and is fine later.
	b := attacked(t, true)
	b.keep(t)
	path := filepath.Join(b.dir, HeadsFile)
	must(t, os.Rename(path, path+".real"))
	must(t, os.Mkdir(path, 0o700))
	c := b.forgetful()
	logged(t, func() { c.add(t, "o1", 1) })
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonKept}) {
		t.Errorf("not readable: %q", got)
	}
	if err := c.l.Keep(context.Background()); err == nil || errors.Is(err, errOtherKey) {
		t.Errorf("Keep = %v over a file that can't be read", err)
	}
	must(t, os.Remove(path))
	must(t, os.Rename(path+".real", path))
	c.intact(t, "readable again", "o1", "o2")
}

func edited(path, old, new string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !strings.Contains(string(b), old) {
		return fmt.Errorf("no %s in %s", old, b)
	}
	return os.WriteFile(path, []byte(strings.Replace(string(b), old, new, 1)), 0o600)
}

// An older database under the same key is found. With the file of that time
// beside it, as a rollback has to put it back, it isn't.
func TestHeadsFileAndAnOlderDatabase(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 2)
	b.move(t)
	b.add(t, "o1", 1)
	b.keep(t)
	old := b.copied(t)
	b.add(t, "o1", 2)
	b.keep(t)
	raw, err := os.ReadFile(filepath.Join(b.dir, HeadsFile))
	must(t, err)
	old.intact(t, "with its own file", "o1")
	must(t, os.WriteFile(filepath.Join(old.dir, HeadsFile), raw, 0o600))
	c := old.forgetful()
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonGone}) {
		t.Errorf("an older database: %q", got)
	}
	must(t, c.accept(t, "vera", "rolled back"))
	c.stopped(t).intact(t, "accepted", "o1")
}

// The newest entries written anew, and more of them, all signed with the present
// key: the file still has the hash of what was there.
func TestRewrittenSinceTheFile(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 2)
	b.move(t)
	early := b.copied(t)
	b.add(t, "o1", 3)
	b.keep(t)
	raw, err := os.ReadFile(filepath.Join(b.dir, HeadsFile))
	must(t, err)
	early.add(t, "o1", 5) // the same key
	must(t, os.WriteFile(filepath.Join(early.dir, HeadsFile), raw, 0o600))
	if p := early.forgetful().checkAll(t).Problems; len(p) != 1 || p[0] != (Problem{"o1", 5, 5, ReasonHead}) {
		t.Errorf("reported: %+v", p)
	}
}

// Two processes write to one box, as the server and a command do: neither takes
// out of the file what the other put in.
func TestHeadsFileNeverSaysLess(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	b.keep(t)
	c := b.reopened(t)
	c.add(t, "o1", 4)
	c.add(t, "o3", 1)
	c.keep(t)
	b.add(t, "o2", 1) // b knows nothing of the others
	b.keep(t)
	raw, err := os.ReadFile(filepath.Join(b.dir, HeadsFile))
	must(t, err)
	for _, want := range []string{`{"org":"o1","seq":5,`, `{"org":"o2","seq":1,`, `{"org":"o3","seq":1,`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the file lacks %s: %s", want, raw)
		}
	}
}

// What the file says is on the disk first, or a power cut would look like a cut
// log.
func TestHeadsFileAfterTheDatabase(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	was := b.int(t, `SELECT user_version FROM pragma_user_version`)
	synced := false
	defer func() { afterStep = func(string) error { return nil } }()
	afterStep = func(step string) error {
		if step == "database flushed" {
			synced = true
		}
		if step == "heads written" && !synced {
			t.Error("the file was written before the database was flushed")
		}
		return nil
	}
	b.keep(t)
	if !synced || b.int(t, `SELECT user_version FROM pragma_user_version`) != was {
		t.Errorf("flushed: %v; or the database's own number changed", synced)
	}
}

// The running server writes the file once a minute, if there is anything to say,
// and at once when an entry has no signature.
func TestKeepHeads(t *testing.T) {
	b := newBox(t)
	path := filepath.Join(b.dir, HeadsFile)
	read := func() string { raw, err := os.ReadFile(path); must(t, err); return string(raw) }
	clk := clock.NewFake(time.Unix(0, 0))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.l.KeepHeads(ctx, clk) }()
	minute := func() { clk.BlockUntil(1); clk.Advance(time.Minute); clk.BlockUntil(1) }
	was := read()
	b.add(t, "o1", 3)
	clk.BlockUntil(1)
	clk.Advance(59 * time.Second)
	if read() != was {
		t.Error("written before the minute was over")
	}
	clk.Advance(time.Second)
	clk.BlockUntil(1)
	if now := read(); now == was || !strings.Contains(now, `{"org":"o1","seq":3,`) {
		t.Errorf("after a minute: %s", now)
	}
	must(t, os.Remove(path))
	minute()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("written with nothing new")
	}
	b.exec(t, `CREATE TABLE notes (x)`)
	logged(t, func() { b.add(t, "o1", 1) })
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), `"unsigned":[{"org":"o1","from":4,"to":4}]`) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("an entry without a signature wasn't written down at once")
		}
	}
	cancel()
	<-done
	if b.l.signer == nil || strings.Contains(read(), "galerie") {
		t.Error("the file has more than numbers and hashes")
	}
}

// A server that starts again every 14 minutes still moves its key, and one that
// can't is told of.
func TestServerThatRestartsMovesItsKey(t *testing.T) {
	defer func() { timeNow = time.Now }()
	// The server's loop reads the time while the test moves it.
	var nowNanos atomic.Int64
	nowNanos.Store(time.Now().UnixNano())
	timeNow = func() time.Time { return time.Unix(0, nowNanos.Load()) }
	b := newBox(t)
	b.move(t)
	period := func() int64 { return b.int(t, `SELECT MAX(epoch) FROM audit_epochs`) }
	first := period()
	life := func(c box, long time.Duration) {
		clk := clock.NewFake(timeNow())
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); c.l.KeepMoving(ctx, clk, nil) }()
		c.add(t, "o1", 1)
		for range int(long / time.Minute) {
			clk.BlockUntil(1)
			clk.Advance(time.Minute)
			nowNanos.Add(int64(time.Minute))
		}
		clk.BlockUntil(1)
		cancel()
		<-done
	}
	for range 110 { // 25:40
		life(b.forgetful(), 14*time.Minute)
	}
	if got := period(); got != first+1 {
		t.Errorf("after a day of starts: period %d, want %d", got, first+1)
	}
	b.forgetful().intact(t, "moved", "o1")

	// A shorter life still: it is told of, and not by a server that has just
	// begun.
	nowNanos.Add(int64(49 * time.Hour))
	said := logged(t, func() { life(b.forgetful(), time.Minute) })
	if period() != first+1 || !strings.Contains(said, "has not moved for 4") {
		t.Errorf("period %d; the journal says %q", period(), said)
	}
	c := b.forgetful()
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonStale}) {
		t.Errorf("reported: %q", got)
	}
	c.l.state.starting = true
	c.intact(t, "just started, after two days off", "o1")
	logged(t, func() { life(c, 3*time.Minute) })
	b.forgetful().intact(t, "moved two minutes after a start", "o1")

	// A first key too.
	n := openBox(t, t.TempDir())
	nowNanos.Store(time.Now().Add(26 * time.Hour).UnixNano())
	life(n, 3*time.Minute)
	if n.int(t, `SELECT COUNT(*) FROM audit_epochs`) != 1 {
		t.Error("a database from yesterday got no first key")
	}
}

// What an accepted break removes is kept, and its names can't speak to the
// terminal.
func TestAcceptKeepsTheEvidence(t *testing.T) {
	b := attacked(t, true)
	const trigger = `CREATE TRIGGER innocent AFTER INSERT ON runs BEGIN DELETE FROM audit WHERE actor='mallory'; END`
	evil := "x\x1b[2J\r\nThe audit logs are intact: there is nothing to accept.\u202e"
	long := `CREATE TABLE long (x /* ` + strings.Repeat("a", 3*maxPart) + ` */)`
	b.sqlOn(t, trigger, `CREATE TABLE "`+evil+`" (x)`, long)
	for _, c := range b.checkAll(t).Schema {
		if s := c.String(); strings.ContainsAny(s, "\x1b\r\n\u202e") {
			t.Errorf("shown as it is: %q", s)
		}
	}
	said := logged(t, func() { b.add(t, "o1", 1); b.reopened(t) })
	if strings.ContainsAny(said, "\x1b\r\u202e") {
		t.Errorf("in the journal as it is: %q", said)
	}
	name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint()})
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(b.dir, name))
	must(t, err)
	var file []removed
	must(t, json.Unmarshal(raw, &file))
	es := b.listed(t, platformLog, Filter{Action: AcceptAction})
	if len(es) != 1 || es[0].Data["foreign_file"] != name || es[0].Data["foreign_file_sha256"] != hexSum(raw) {
		t.Fatalf("the entry doesn't name the file: %+v", es)
	}
	entry, err := json.Marshal(es[0].Data["foreign"])
	must(t, err)
	var recorded []removed
	must(t, json.Unmarshal(entry, &recorded))
	for what, rs := range map[string][]removed{"the file": file, "the entry": recorded} {
		if len(rs) != 3 {
			t.Fatalf("%s has %d", what, len(rs))
		}
		for _, r := range rs {
			switch r.Name {
			case "innocent":
				if r.SQL != trigger || r.Hash != hexSum([]byte(trigger)) || r.Table != "runs" {
					t.Errorf("%s: the trigger is %+v", what, r)
				}
			case "long":
				if cut := what == "the entry"; r.Cut != cut || (r.SQL == long) == cut || r.Bytes != len(long) || r.Hash != hexSum([]byte(long)) {
					t.Errorf("%s: %d bytes of %d, %s", what, len(r.SQL), r.Bytes, r.Hash)
				}
			}
		}
	}
	if len(entry) > 10_000 {
		t.Errorf("the entry has %d bytes", len(entry))
	}
	b.intact(t, "accepted", "o1", "o2")

	// Nothing is removed without it, and it isn't left when nothing was removed.
	b = attacked(t, true, trigger)
	defer func() { afterStep = func(string) error { return nil } }()
	afterStep = func(step string) error {
		if step == "period added" {
			return errors.New("stopped")
		}
		return nil
	}
	if name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint()}); err == nil || name != "" {
		t.Errorf("Accept = %q, %v", name, err)
	}
	if left, _ := filepath.Glob(filepath.Join(b.dir, "audit.removed-*")); len(left) != 0 {
		t.Errorf("left: %q", left)
	}
}

// If another SQLite words the tables differently, nothing is signed, but it is
// told as what it is. Anything else in the schema is still what it was.
func TestSchemaInOtherWords(t *testing.T) {
	reword := []string{rewriteSchema, `UPDATE sqlite_schema SET sql=replace(sql, 'CREATE TABLE runs', 'CREATE TABLE "runs"') WHERE name='runs'`, `PRAGMA writable_schema=RESET`}
	b := attacked(t, true)
	b.add(t, "o1", 1) // the schema was found right
	b.keep(t)
	must(t, b.st.Close())
	b.sqlOn(t, reword...)
	c := b.reopened(t)
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonSchema}) {
		t.Errorf("under the same SQLite: %q", got)
	}
	c.l.state.sqlite = "3.40.0" // as an older version of SheerGlass wrote it
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonSchema}) {
		t.Errorf("under another SQLite, with a text that was never found right: %q", got)
	}
	if hint := c.checkAll(t).Hint; !strings.Contains(hint, "can't tell") {
		t.Errorf("the hint says %q", hint)
	}
	text, err := c.st.SchemaText(context.Background())
	must(t, err)
	c.l.state.schemaText = text // the very text that the older version found right
	if got := c.reasons(t); !slices.Equal(got, []string{ReasonWorded}) {
		t.Errorf("under another SQLite: %q", got)
	}
	said := logged(t, func() { c.add(t, "o1", 1) })
	if !strings.Contains(said, "probably a fault of the last update") {
		t.Errorf("the journal says %q", said)
	}
	c.sqlOn(t, `CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 1; END`)
	if got := c.reasons(t); !slices.Contains(got, ReasonSchema) || slices.Contains(got, ReasonWorded) {
		t.Errorf("with a trigger: %q", got)
	}
}

// Before the log is sealed, the time in the database hides nothing less, and
// what was changed before the seal stays hidden after it.
func TestOldReasonsStayHiddenBeforeTheSeal(t *testing.T) {
	ctx := context.Background()
	for name, q := range map[string]string{
		"the time kept in at_rest": `UPDATE at_rest SET old_text_before=0`,
		"the entry's own time":     `UPDATE audit SET at=9000000000000000000 WHERE org_id='default' AND seq=1`,
		"its version":              `UPDATE at_rest SET old_text_before=0; UPDATE audit SET digest_version=4, at=9000000000000000000 WHERE org_id='default' AND seq=1`,
		"its version and hashes":   `UPDATE at_rest SET old_text_before=0; UPDATE audit SET digest_version=4, old_hashes_enc=NULL, hash='` + GenesisHash + `', prev_hash='` + GenesisHash + `' WHERE org_id='default' AND seq=1`,
	} {
		t.Run(name, func(t *testing.T) {
			b := openBox(t, t.TempDir())
			before, err := b.st.OldTextBefore(ctx)
			must(t, err)
			insertWithReason(t, b, before.Add(-time.Hour), `{"error":"pull access denied for private/image"}`)
			_, err = b.l.Append(ctx, Entry{OrgID: "default", Actor: "system", Action: "deploy.failed", Data: map[string]any{"error": "today's"}})
			must(t, err)
			b.sqlOn(t, q)
			for _, when := range []string{"before the seal", "after it"} {
				es := b.listed(t, "default", Filter{})
				if when == "after it" && name == "the time kept in at_rest" {
					continue // the docs say it: what is changed before the first seal is sealed so
				}
				if s := fmt.Sprint(es[0].Data); strings.Contains(s, "private/image") {
					t.Errorf("%s: shown", when)
				}
				if when == "before the seal" {
					if es[1].Data["error"] != "today's" {
						t.Errorf("a new reason is hidden: %v", es[1].Data)
					}
					must(t, b.l.Start(ctx))
				}
			}
		})
	}
}

// A schema's names, printed.
func TestPrinted(t *testing.T) {
	for in, want := range map[string]string{
		"audit_app": "audit_app", "_platform": "_platform", "": `""`, "a b": `"a b"`, "a\x1b[2J": `"a\x1b[2J"`, "\u202e": `"\u202e"`,
		strings.Repeat("a", 90): `"` + strings.Repeat("a", 80) + `"... (90 bytes)`,
	} {
		if got := store.Printed(in); got != want {
			t.Errorf("Printed(%q) = %s, want %s", in, got, want)
		}
	}
}
