package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A table that somebody changed is never called a fault of an update, whenever
// they did it. Only tables that are word for word as they were found right are.
func TestAttackIsNoFaultOfAnUpdate(t *testing.T) {
	reworded := schemaAttacks["a constraint that drops rows without an error"]
	older := func(b box) { // the file is from a release with another SQLite
		b.l.state.mu.Lock()
		defer b.l.state.mu.Unlock()
		b.l.state.sqlite = "3.40.0"
	}
	for name, do := range map[string]func(t *testing.T, b box) box{
		"weeks after the update": func(t *testing.T, b box) box {
			older(b)
			b.add(t, "o1", 1)
			b.checkAll(t) // found right by this release
			b.sqlOn(t, reworded...)
			return b
		},
		"after the update, before any check": func(t *testing.T, b box) box {
			older(b)
			b.sqlOn(t, reworded...)
			return b
		},
		"before the update": func(t *testing.T, b box) box {
			b.keep(t)
			b.sqlOn(t, reworded...)
			b.checkAll(t)
			b = b.reopened(t)
			must(t, b.l.Ready(context.Background()))
			older(b)
			return b
		},
		"while it was stopped for the update": func(t *testing.T, b box) box {
			b = b.stopped(t, reworded...)
			older(b)
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := do(t, attacked(t, true))
			for range 2 {
				r := b.checkAll(t)
				if len(r.Problems) != 1 || r.Problems[0].Reason != ReasonSchema {
					t.Errorf("reported: %+v", r.Problems)
				}
				if strings.Contains(r.Hint, "no attack") || strings.Contains(r.Hint, "needn't") {
					t.Errorf("the hint plays it down: %s", r.Hint)
				}
				b.keep(t)
				b.add(t, "o1", 0)
			}
		})
	}
}

// The evidence is whole, however long it was made, or nothing is removed.
func TestEvidenceIsWholeOrNothingGoes(t *testing.T) {
	ctx := context.Background()
	body := `DELETE FROM audit WHERE actor='mallory'`
	long := `CREATE TRIGGER innocent AFTER INSERT ON runs BEGIN /*` + strings.Repeat(" ", 70<<10) + `*/ ` + body + `; END`
	qs := []string{long}
	for i := range 20 {
		qs = append(qs, fmt.Sprintf(`CREATE INDEX a%03d ON runs(id) WHERE id<>'%s'`, i, strings.Repeat("x", 64<<10)))
	}
	b := attacked(t, true, qs...)
	was := b.checkAll(t)

	defer func(n int) { maxEvidence = n }(maxEvidence)
	maxEvidence = 1 << 20
	a := Acceptance{By: "vera", Reason: "why", Seen: was.Fingerprint()}
	if name, err := b.l.Accept(ctx, a); !errors.Is(err, ErrEvidence) || name != "" {
		t.Fatalf("more than can be kept: Accept = %q, %v", name, err)
	}
	if now := b.checkAll(t); now.Fingerprint() != was.Fingerprint() || len(now.Schema) != len(was.Schema) {
		t.Fatal("something was removed")
	}
	c := b.copied(t)
	a.WithoutText = true
	name, err := c.l.Accept(ctx, Acceptance{By: "vera", Reason: "why", Seen: c.checkAll(t).Fingerprint(), WithoutText: true})
	must(t, err)
	if d := c.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data; d["foreign_incomplete"] != true || d["foreign_file"] != name {
		t.Errorf("the entry doesn't say that the file is incomplete: %v", d["foreign_incomplete"])
	}

	maxEvidence = 64 << 20
	a.WithoutText = false
	name, err = b.l.Accept(ctx, a)
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(b.dir, name))
	must(t, err)
	var file []removed
	must(t, json.Unmarshal(raw, &file))
	if len(file) != len(qs) {
		t.Fatalf("%d of %d are in the file", len(file), len(qs))
	}
	for _, r := range file {
		if r.Hash != hexSum([]byte(r.SQL)) || r.Name == "innocent" && r.SQL != long {
			t.Errorf("%s is not whole", r.Name)
		}
	}
	if d := b.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data; d["foreign_incomplete"] != nil {
		t.Error("a whole file is called incomplete")
	}
	b.intact(t, "accepted", "o1", "o2")

	// A disk that can't take it.
	b = attacked(t, true, `CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 1; END`)
	defer func() { afterStep = func(string) error { return nil } }()
	afterStep = func(step string) error {
		if step == "evidence" {
			return errors.New("no space left on device")
		}
		return nil
	}
	if _, err := b.l.Accept(ctx, Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint()}); !errors.Is(err, ErrEvidence) {
		t.Errorf("a full disk: %v", err)
	}
	if len(b.checkAll(t).Schema) != 1 {
		t.Error("removed all the same")
	}
	if _, err := b.l.Accept(ctx, Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint(), WithoutText: true}); err != nil {
		t.Errorf("with the flag: %v", err)
	}
	if d := b.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data; d["foreign_incomplete"] != true || d["foreign_file"] != nil {
		t.Errorf("without any file: %v", d)
	}
}

// What comes while a person's yes is carried out isn't removed with the rest.
func TestAcceptTakesOnlyWhatWasShown(t *testing.T) {
	for name, add := range map[string]string{
		"a trigger":    `CREATE TRIGGER late AFTER INSERT ON runs BEGIN SELECT 2; END`,
		"another text": `DROP TRIGGER a; CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 2; END`,
	} {
		t.Run(name, func(t *testing.T) {
			b := attacked(t, true, `CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 1; END`)
			seen := b.checkAll(t).Fingerprint()
			defer func() { afterStep = func(string) error { return nil } }()
			afterStep = func(step string) error {
				if step == "evidence" {
					b.sqlOn(t, add)
				}
				return nil
			}
			name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: seen})
			if !errors.Is(err, ErrOtherProblems) || name != "" {
				t.Fatalf("Accept = %q, %v", name, err)
			}
			if r := b.checkAll(t); len(r.Breaks) != 0 || len(r.Schema) == 0 {
				t.Errorf("after it: %+v", r)
			}
			if left, _ := filepath.Glob(filepath.Join(b.dir, "audit.removed-*")); len(left) != 0 {
				t.Errorf("left: %q", left)
			}
		})
	}
}

// Also in the first period of a run, a heads file that is gone, empty, cut off or
// another server's is reported.
func TestHeadsFileGoneInTheFirstPeriod(t *testing.T) {
	other := newBox(t)
	other.add(t, "o1", 1)
	other.keep(t)
	foreign, err := os.ReadFile(filepath.Join(other.dir, HeadsFile))
	must(t, err)
	for name, spoil := range map[string]func(path string) error{
		"gone":             os.Remove,
		"empty":            func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"cut off":          func(p string) error { return os.Truncate(p, 60) },
		"another server's": func(p string) error { return os.WriteFile(p, foreign, 0o600) },
	} {
		for _, run := range []string{"the first run", "an accepted break"} {
			t.Run(run+", "+name, func(t *testing.T) {
				b := newBox(t)
				if run != "the first run" {
					b.exec(t, `CREATE VIEW v AS SELECT 1`)
					must(t, b.accept(t, "vera", "why"))
				}
				b.add(t, "o9", 2)
				b.keep(t)
				must(t, b.st.Close())
				b.sqlOn(t, `DELETE FROM audit WHERE org_id='o9'`, `DELETE FROM audit_heads WHERE org_id='o9'`)
				must(t, spoil(filepath.Join(b.dir, HeadsFile)))
				b = b.reopened(t)
				if got := b.reasons(t); !slices.Contains(got, ReasonKept) {
					t.Errorf("reported: %q", got)
				}
			})
		}
	}
	// Where there really is none yet: a new box, and one from before the log was
	// signed.
	b := openBox(t, t.TempDir())
	b.add(t, "o1", 2)
	b.reopened(t).intact(t, "never signed", "o1")
	must(t, b.l.Start(context.Background()))
	b.reopened(t).intact(t, "just signed", "o1")
}

// A clock that jumped is no reason to accept anything.
func TestClockJumps(t *testing.T) {
	defer func(f func() time.Time) { timeNow = f }(timeNow)
	real := time.Now()
	at := func(d time.Duration) { timeNow = func() time.Time { return real.Add(d) } }
	b := newBox(t)
	b.add(t, "o1", 1)
	b.move(t)
	at(72 * time.Hour)
	b.intact(t, "three days ahead", "o1")
	timeNow = func() time.Time { return time.Unix(3600, 0) }
	b.add(t, "o1", 1)
	b.move(t)
	at(0)
	b.intact(t, "moved in 1970", "o1")

	// Another process can't know: it says that the clock may be it, and accepts
	// nothing.
	c := b.forgetful()
	r := c.checkAll(t)
	if len(r.Problems) != 1 || r.Problems[0].Reason != ReasonStale || !strings.Contains(r.Hint, "clock") {
		t.Errorf("reported: %+v, %q", r.Problems, r.Hint)
	}
	if _, err := c.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: r.Fingerprint()}); !errors.Is(err, ErrStandsStill) {
		t.Errorf("Accept = %v", err)
	}
	said := logged(t, func() { c.l.firstWait(context.Background()) })
	if !strings.Contains(said, "clock") {
		t.Errorf("the journal says %q", said)
	}
}

// Nothing in the file makes a terminal do anything, and it can be turned back
// exactly.
func TestEvidenceSpeaksToNoTerminal(t *testing.T) {
	evil := "x\x1b[2J\u009b2J\u202e\x7f\u00ad\U000e0001\r\n\ta"
	b := attacked(t, true)
	b.exec(t, `CREATE TABLE "`+evil+`" (x)`)
	bad := "CREATE VIEW v AS SELECT '\xff\x9b'"
	b.exec(t, bad)
	name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint()})
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(b.dir, name))
	must(t, err)
	entry, err := json.Marshal(b.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data)
	must(t, err)
	for what, s := range map[string]string{"the file": string(raw), "the entry": string(entry)} {
		for _, r := range s {
			if r != '\n' && !strconv.IsPrint(r) || r == '\ufffd' {
				t.Errorf("%s has %U", what, r)
			}
		}
	}
	var file []removed
	must(t, json.Unmarshal(raw, &file))
	for _, r := range file {
		switch r.Type {
		case "table":
			if r.Name != evil || !strings.Contains(r.SQL, evil) {
				t.Errorf("turned back: %q", r.Name)
			}
		case "view":
			if got, err := base64.StdEncoding.DecodeString(r.SQL64); err != nil || string(got) != bad {
				t.Errorf("turned back: %q, %v", got, err)
			}
		}
	}
}

// Without its key the server can't keep anything, and says so.
func TestKeepWithoutAKey(t *testing.T) {
	b := attacked(t, true)
	b.keep(t)
	must(t, os.Rename(filepath.Join(b.dir, KeyFile), filepath.Join(b.dir, "elsewhere")))
	b = b.forgetful()
	b.add(t, "o1", 2)
	if err := b.l.Keep(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("Keep = %v", err)
	}
	must(t, os.Rename(filepath.Join(b.dir, "elsewhere"), filepath.Join(b.dir, KeyFile)))
	b.keep(t) // it was not forgotten
	b = b.stopped(t, `DELETE FROM audit WHERE org_id='o1' AND seq>5`)
	b.found(t)

	// Before the first signature there is nothing to keep.
	n := openBox(t, t.TempDir())
	n.add(t, "o1", 1)
	n.keep(t)
}

// Without the whole text, what acts is kept whole first, and of the rest the
// beginning and the end of each text, where a body hides behind blanks.
func TestWithoutTextKeepsWhatActs(t *testing.T) {
	body := `DELETE FROM audit WHERE actor='mallory'`
	long := `CREATE TRIGGER innocent AFTER INSERT ON runs BEGIN /*` + strings.Repeat(" ", 70<<10) + `*/ ` + body + `; END`
	var qs []string
	for i := range 20 {
		qs = append(qs, fmt.Sprintf(`CREATE INDEX a%03d ON runs(id) WHERE id<>'%s' AND id<>'end%03d'`, i, strings.Repeat("x", 64<<10), i))
	}
	b := attacked(t, true, append(qs, long)...)
	defer func(n int) { maxEvidence = n }(maxEvidence)
	maxEvidence = 1 << 20
	name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint(), WithoutText: true})
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(b.dir, name))
	must(t, err)
	var file []removed
	must(t, json.Unmarshal(raw, &file))
	if len(file) != 21 || file[0].Name != "innocent" || file[0].SQL != long || file[0].Cut {
		t.Fatalf("the trigger isn't first and whole: %d, %q, %v", len(file), file[0].Name, file[0].Cut)
	}
	for _, r := range file[1:] {
		end := "end" + strings.TrimPrefix(r.Name, "a")
		if !r.Cut || !strings.HasPrefix(r.SQL, "CREATE INDEX "+r.Name) || !strings.Contains(r.End, end) || len(r.SQL)+len(r.End) > maxPart {
			t.Errorf("%s: cut %v, %d and %d bytes", r.Name, r.Cut, len(r.SQL), len(r.End))
		}
	}
	entry, err := json.Marshal(b.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data["foreign"])
	must(t, err)
	var recorded []removed
	must(t, json.Unmarshal(entry, &recorded))
	if len(recorded) == 0 || recorded[0].Name != "innocent" || !strings.Contains(recorded[0].End, body) {
		t.Errorf("the entry doesn't have the trigger's body: %.300s", entry)
	}
}

// A leftover first file of a run hides no damage, and one that can't be removed
// is said.
func TestLeftoverNextHidesNothing(t *testing.T) {
	for name, c := range map[string]struct {
		move  bool
		spoil func(path string) error
	}{
		"a damaged file in the run's first period": {false, func(p string) error { return os.Truncate(p, 60) }},
		"a missing file after the first period":    {true, os.Remove},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			b.add(t, "o1", 2)
			b.exec(t, `CREATE VIEW v AS SELECT 1`)
			var next []byte
			defer func() { afterStep = func(string) error { return nil } }()
			afterStep = func(step string) error {
				if step == "heads written" && next == nil {
					next, _ = os.ReadFile(filepath.Join(b.dir, NextHeadsFile))
				}
				return nil
			}
			must(t, b.accept(t, "vera", "why"))
			afterStep = func(string) error { return nil }
			if next == nil {
				t.Fatal("no first file")
			}
			if c.move {
				b.move(t)
			}
			b.keep(t)
			must(t, b.st.Close())
			must(t, c.spoil(filepath.Join(b.dir, HeadsFile)))
			must(t, os.WriteFile(filepath.Join(b.dir, NextHeadsFile), next, 0o600))
			if got := b.reopened(t).reasons(t); !slices.Contains(got, ReasonKept) {
				t.Errorf("reported: %q", got)
			}
		})
	}
	b := newBox(t)
	b.exec(t, `CREATE VIEW v AS SELECT 1`)
	must(t, b.accept(t, "vera", "why"))
	must(t, os.MkdirAll(filepath.Join(b.dir, NextHeadsFile, "x"), 0o700))
	b.add(t, "o1", 1)
	if err := b.l.Keep(context.Background()); err == nil {
		t.Error("a first file that can't be removed is no error")
	}
}

// Decoys that act too can't push the real trigger out: each one keeps its
// beginning and end before any is kept whole, and the shortest comes first in
// the entry.
func TestDecoysDontPushOutTheTrigger(t *testing.T) {
	body := `DELETE FROM audit WHERE actor='mallory'`
	real := `CREATE TRIGGER zz_real AFTER INSERT ON runs BEGIN ` + body + `; END`
	var qs []string
	for i := range 20 {
		qs = append(qs, fmt.Sprintf(`CREATE TRIGGER a%03d AFTER INSERT ON runs BEGIN SELECT '%s'; SELECT 'end%03d'; END`, i, strings.Repeat("x", 600<<10), i))
	}
	b := attacked(t, true, append(qs, real)...)
	defer func(n int) { maxEvidence = n }(maxEvidence)
	maxEvidence = 1 << 20
	name, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: b.checkAll(t).Fingerprint(), WithoutText: true})
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(b.dir, name))
	must(t, err)
	var file []removed
	must(t, json.Unmarshal(raw, &file))
	for _, r := range file {
		switch {
		case r.Name == "zz_real" && r.SQL != real:
			t.Errorf("the real trigger isn't whole: %q", r.SQL)
		case r.Name != "zz_real" && !strings.Contains(r.SQL+r.End, "end"+strings.TrimPrefix(r.Name, "a")):
			t.Errorf("%s has no end", r.Name)
		}
	}
	entry, err := json.Marshal(b.listed(t, platformLog, Filter{Action: AcceptAction})[0].Data["foreign"])
	must(t, err)
	var recorded []removed
	must(t, json.Unmarshal(entry, &recorded))
	if len(recorded) == 0 || recorded[0].Name != "zz_real" || !strings.Contains(recorded[0].SQL, body) {
		t.Errorf("the entry doesn't begin with the real trigger: %.300s", entry)
	}
}
