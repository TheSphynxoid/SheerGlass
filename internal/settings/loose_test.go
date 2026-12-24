package settings

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Values a release before v0.20.0 stored: a field's name in another case, a
// key given twice, and a target's repo given twice in two cases.
const (
	looseSizes   = `{"small":{"CPUs":1,"memory_mb":512,"memory_mb":768},"large":{"cpus":4,"memory_mb":4096}}`
	looseTargets = `[{"name":"offsite","repo":"rest:https://u:first-pw@a.example.test/r","REPO":"rest:https://u:second-pw@b.example.test/r","password_secret":"OFFSITE_PW","offbox":true}]`
)

func putLoose(t *testing.T, f storeFixture, sc *store.Scoped) {
	t.Helper()
	ctx := context.Background()
	if err := sc.Tx(ctx, func(in *store.Scoped) error {
		if err := putRow(ctx, in, "sizes", looseSizes, 1, "old"); err != nil {
			return err
		}
		return putRow(ctx, in, "backup.targets", looseTargets, 1, "old")
	}); err != nil {
		t.Fatal(err)
	}
}

// A stored value that a save now refuses for its form is read, as the
// release that stored it read it (a field's name in any case, the last of a
// repeated key), and named in the snapshot's Loose. Every reader reads that
// one value: the snapshot, the rows, the masked view and the move of the
// repository passwords. Saved again, even as it reads, it is written anew and
// no longer loose.
func TestStoredLooseValueIsRead(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	putLoose(t, f, sc)

	snap, rows, err := f.s.Load(ctx, sc)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Equal(snap.Loose, []string{"backup.targets", "sizes"}) {
		t.Errorf("Loose = %v", snap.Loose)
	}
	if s := snap.Sizes["small"]; s.CPUs != 1 || s.MemoryMB != 768 {
		t.Errorf("small = %+v, want the last memory_mb and CPUs as cpus", s)
	}
	if ts := snap.Backup.Targets; len(ts) != 1 || !strings.Contains(ts[0].Repo, "second-pw@b.") {
		t.Fatalf("targets = %+v, want the last repo", ts)
	}
	for k, gone := range map[string]string{"sizes": `"CPUs"`, "backup.targets": `"REPO"`} {
		if v := string(rows[k].Value); strings.Contains(v, gone) || strings.Count(v, `"memory_mb"`) > 2 {
			t.Errorf("%s: the row as read is %s", k, v)
		}
	}
	if shown := string(Mask("backup.targets", rows["backup.targets"].Value)); strings.Contains(shown, "first-pw") || strings.Contains(shown, "second-pw") {
		t.Errorf("a password is shown: %s", shown)
	}

	if moved, err := f.s.MoveRepoPasswords(ctx, sc); err != nil || !moved {
		t.Fatalf("MoveRepoPasswords = %v, %v", moved, err)
	}
	if raw := f.rawTargets(t); strings.Contains(raw, "-pw@") || strings.Contains(raw, "a.example.test") {
		t.Errorf("the row after the move: %s", raw)
	}
	after, err := f.s.Snapshot(ctx, sc)
	if err != nil || after.Backup.Targets[0].Repo != snap.Backup.Targets[0].Repo {
		t.Fatalf("after the move: %+v, %v", after, err)
	}

	same, _ := json.Marshal(snap.Sizes)
	if _, changes, err := f.s.Commit(ctx, "owner", sc, map[string]json.RawMessage{"sizes": same}); err != nil || len(changes) != 1 {
		t.Fatalf("saving sizes again: %v, %v", changes, err)
	}
	snap, _, err = f.s.Load(ctx, sc)
	if err != nil || len(snap.Loose) != 0 {
		t.Errorf("after saving again: Loose = %v, %v", snap.Loose, err)
	}
}

// A save of the form that a stored loose value has is refused: only what was
// stored before is read loosely.
func TestLooseFormRefusedInASave(t *testing.T) {
	f := newStoreFixture(t)
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"),
		map[string]json.RawMessage{"sizes": json.RawMessage(looseSizes)})
	if err == nil {
		t.Fatal("a save of a key in another case and a key given twice was taken")
	}
}

// Every setting's value, written anew from its type, is read again strictly
// as it was: a loose value comes out in the form a save takes.
func TestStoredFormRoundTrips(t *testing.T) {
	for _, e := range registry {
		if e.Secret || e.stored == nil {
			continue
		}
		def := e.defaultJSON()
		v, err := e.parse(def)
		if err != nil {
			continue // a required setting without a default
		}
		out, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s: %v", e.Key, err)
			continue
		}
		if again, err := e.parse(json.RawMessage(out)); err != nil {
			t.Errorf("%s: written anew as %s, it reads %v", e.Key, out, err)
		} else if back, _ := json.Marshal(again); string(back) != string(out) {
			t.Errorf("%s: %s reads back as %s", e.Key, out, back)
		}
	}
}

// A backup schedule that a release before v0.20.0 saved and that never fires
// (the 30th of February) is read as stored, used and named in Loose with its
// reason; the other settings are read beside it, and a save of another key
// keeps it. A save of such a schedule is refused.
func TestStoredScheduleThatNeverFiresIsRead(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	if err := sc.Tx(ctx, func(in *store.Scoped) error {
		return putRow(ctx, in, "backup.schedule", `"0 3 30 2 *"`, 1, "old")
	}); err != nil {
		t.Fatal(err)
	}
	snap, _, err := f.s.Load(ctx, sc)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if snap.Backup.Schedule != "0 3 30 2 *" || !slices.Equal(snap.Loose, []string{"backup.schedule"}) {
		t.Errorf("schedule %q, Loose %v", snap.Backup.Schedule, snap.Loose)
	}
	if why := LooseWhy("backup.schedule"); !strings.Contains(why, "never fires") {
		t.Errorf("LooseWhy = %q", why)
	}
	if _, _, err := f.s.Commit(ctx, "owner", sc, map[string]json.RawMessage{"backup.self_target": json.RawMessage(`""`)}); err != nil {
		t.Fatalf("a save of another key of the group: %v", err)
	}
	if snap, _, err := f.s.Load(ctx, sc); err != nil || snap.Backup.Schedule != "0 3 30 2 *" {
		t.Errorf("after that save: %+v, %v", snap, err)
	}
	for _, s := range []string{`"0 3 30 2 *"`, `"0 3 29 2 *"`} {
		if _, _, err := f.s.Commit(ctx, "owner", sc, map[string]json.RawMessage{"backup.schedule": json.RawMessage(s)}); err == nil {
			t.Errorf("a save of %s was taken", s)
		}
	}
	for _, s := range []string{`"not cron"`, `""`} {
		if err := sc.Tx(ctx, func(in *store.Scoped) error { return putRow(ctx, in, "backup.schedule", s, 2, "old") }); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.s.Load(ctx, sc); err == nil {
			t.Errorf("a stored %s is read", s)
		}
	}
}

// A stored target whose repo a save would read as holding a password with a
// / (a port, then an @ in its path) is read as stored also beside a target
// whose password is in the vault: whatever else is in the row, a stored
// setting is read leniently.
func TestStoredPortAndAtReadBesideAPasswordInTheVault(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	const v0191 = `[{"name":"offsite","repo":"rest:https://u:the-pw@a.example.test/r","password_secret":"OFFSITE_PW","offbox":true},` +
		`{"name":"lan","repo":"rest:http://backup.lan:8000/alice@example.com/sg","password_secret":"LAN_PW"}]`
	if err := sc.Tx(ctx, func(in *store.Scoped) error { return putRow(ctx, in, "backup.targets", v0191, 1, "old") }); err != nil {
		t.Fatal(err)
	}
	if moved, err := f.s.MoveRepoPasswords(ctx, sc); err != nil || !moved {
		t.Fatalf("MoveRepoPasswords = %v, %v", moved, err)
	}
	if raw := f.rawTargets(t); strings.Contains(raw, "the-pw") || !strings.Contains(raw, repoPasswordField) {
		t.Fatalf("the row after the move: %s", raw)
	}
	snap, _, err := f.s.Load(ctx, sc)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ts := snap.Backup.Targets
	if len(ts) != 2 || ts[0].Repo != "rest:https://u:the-pw@a.example.test/r" || ts[1].Repo != "rest:http://backup.lan:8000/alice@example.com/sg" {
		t.Errorf("targets = %+v", ts)
	}
	if !slices.Equal(snap.Loose, []string{"backup.targets"}) {
		t.Errorf("Loose = %v", snap.Loose)
	}
}
