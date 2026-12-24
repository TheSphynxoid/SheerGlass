package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// everyValue opens every value of every encrypted column, by its place, with
// a store of its own keys: one that saw no key before.
func everyValue(t *testing.T, path string, o Options) map[string]string {
	t.Helper()
	s, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out := map[string]string{}
	ctx := context.Background()
	for _, c := range SealedColumns {
		rows, err := s.columnRows(ctx, c, nil, 0, -1)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.v.IsZero() {
				continue
			}
			b, err := s.unseal(ctx, c.Table, c.New, r.org, r.key, r.v)
			if err != nil {
				t.Fatalf("%s.%s of %v (organisation %q) doesn't open: %v", c.Table, c.New, r.key, r.org, err)
			}
			out[fmt.Sprintf("%s.%s/%s/%q", c.Table, c.New, r.org, r.key)] = string(b)
		}
	}
	return out
}

// keyIDs is every data key's id, and whether it is active.
func keyIDs(t *testing.T, s *Store) map[string]bool {
	t.Helper()
	rows, err := s.db.Query(`SELECT id, active FROM data_keys`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		var active bool
		if err := rows.Scan(&id, &active); err != nil {
			t.Fatal(err)
		}
		out[id] = active
	}
	return out
}

// usedKeys is the ids every value names.
func usedKeys(t *testing.T, s *Store) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, c := range SealedColumns {
		rows, err := s.columnRows(context.Background(), c, nil, 0, -1)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if id, ok := r.v.KeyID(); ok {
				out[id.String()] = true
			}
		}
	}
	return out
}

func hashKeyID(t *testing.T, s *Store) string {
	t.Helper()
	var id string
	if err := s.db.QueryRow(`SELECT id FROM data_keys WHERE purpose='hash'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Stopped after every step, every value opens, a second run finishes, and a
// rotated key is deleted only once no value names it.
func TestRotateInterruptedAnywhere(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	path := s.path
	want := everyValue(t, path, fixtureOptions)
	if len(want) < len(SealedColumns)-4 {
		t.Fatalf("the fixture has only %d values", len(want))
	}
	before := keyIDs(t, s)
	hash := hashKeyID(t, s)
	if started, err := s.StartRotation(ctx); err != nil || !started {
		t.Fatalf("start: %v, %v", started, err)
	}
	s.Close()
	// Another start while it is unfinished makes no new keys.
	again, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	keys := keyIDs(t, again)
	if started, err := again.StartRotation(ctx); err != nil || started {
		t.Fatalf("a second start: %v, %v", started, err)
	}
	if !maps.Equal(keyIDs(t, again), keys) {
		t.Fatal("a second start changed the keys")
	}
	again.Close()
	for step := 0; ; step++ {
		if step > 10*len(want) {
			t.Fatal("the rotation never finishes")
		}
		// Each step in a process of its own, which then stops.
		p, err := Open(path, fixtureOptions)
		if err != nil {
			t.Fatal(err)
		}
		left, err := p.RotateStep(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		ids, used := keyIDs(t, p), usedKeys(t, p)
		for id := range used {
			if _, ok := ids[id]; !ok {
				t.Fatalf("step %d: a value names the key %s, which was deleted", step, id)
			}
		}
		p.Close()
		if got := everyValue(t, path, fixtureOptions); !maps.Equal(got, want) {
			t.Fatalf("step %d: the values changed", step)
		}
		if left == 0 {
			break
		}
	}
	p, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	after := keyIDs(t, p)
	for id, active := range after {
		if !active {
			t.Errorf("the rotated key %s is still there", id)
		}
	}
	for id := range before {
		if _, ok := after[id]; ok && id != hash {
			t.Errorf("the old key %s is still there", id)
		}
	}
	if hashKeyID(t, p) != hash {
		t.Error("the hash key was rotated")
	}
	if len(after) != len(before) {
		t.Errorf("%d keys after, %d before", len(after), len(before))
	}
	if st, err := p.RotationState(ctx); err != nil || st.Rotated != 0 {
		t.Errorf("state %+v, %v", st, err)
	}
}

// A value that doesn't open keeps its key, and the rotation says so instead
// of going round for ever.
func TestRotateKeepsTheKeyOfADamagedValue(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	if _, err := s.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `UPDATE overrides SET value_enc=`+flipLast("value_enc"))
	var stuck error
	for i := 0; i < 1000; i++ {
		left, err := s.RotateStep(ctx, 50)
		if err != nil {
			stuck = err
			if left == 0 {
				t.Error("stuck, but nothing left")
			}
			break
		}
		if left == 0 {
			t.Fatal("finished with a value that doesn't open")
		}
	}
	if !errors.Is(stuck, ErrRotationStuck) {
		t.Fatalf("err = %v", stuck)
	}
	ids := keyIDs(t, s)
	for id := range usedKeys(t, s) {
		if _, ok := ids[id]; !ok {
			t.Errorf("the key %s of a value was deleted", id)
		}
	}
}

// The hash key stays, and with it every keyed hash; no assignment's
// generation or content changes.
func TestRotateKeepsHashes(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	hashKey, err := s.HashKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h := hashKey.Hash("place", "text")
	type assignment struct {
		body string
		gen  int64
	}
	read := func(s *Store) map[string]assignment {
		out := map[string]assignment{}
		rows, err := s.db.Query(`SELECT node_id FROM assignments`)
		if err != nil {
			t.Fatal(err)
		}
		var nodes []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			nodes = append(nodes, n)
		}
		rows.Close()
		for _, n := range nodes {
			b, g, err := s.Assignment(ctx, n)
			if err != nil {
				t.Fatal(err)
			}
			out[n] = assignment{string(b), g}
		}
		return out
	}
	before := read(s)
	if len(before) == 0 {
		t.Fatal("no assignment in the fixture")
	}
	if _, err := s.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := s.RotateStep(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}
	p, err := Open(s.path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	k, err := p.HashKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if k.Hash("place", "text") != h {
		t.Error("a keyed hash changed")
	}
	if after := read(p); !maps.Equal(after, before) {
		t.Errorf("assignments changed:\n%v\n%v", before, after)
	}
}

// A second process rotates while the server writes: nothing is lost, and no
// step does more than its batch in its transaction.
func TestRotateWhileServing(t *testing.T) {
	ctx := context.Background()
	server := openFixture(t)
	rot, err := Open(server.path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer rot.Close()
	if _, err := rot.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var stop atomic.Bool
	var written atomic.Int64
	errc := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := scopeAll(server, "default")
		// At least 20 writes, and at most 200: the rotation must finish while
		// they come, and a slow machine must not make the writer outrun it.
		for i := 0; i < 200 && (!stop.Load() || i < 20); i++ {
			if _, err := sc.PutSpec(ctx, "shop", fmt.Appendf(nil, "name: shop\n# written %d\n", i)); err != nil {
				errc <- err
				return
			}
			if err := sc.PutOverride(ctx, "shop", fmt.Sprintf("p%d", i), fmt.Sprintf("v%d", i), "o"); err != nil {
				errc <- err
				return
			}
			written.Add(1)
		}
	}()
	steps := 0
	for {
		var n int64
		before := usedRotated(t, rot)
		left, err := rot.RotateStep(ctx, 5)
		if err != nil {
			t.Fatal(err)
		}
		if n = before - usedRotated(t, rot); n > 5 {
			t.Fatalf("a step sealed %d values again, more than its batch", n)
		}
		steps++
		if left == 0 {
			break
		}
	}
	stop.Store(true)
	wg.Wait()
	select {
	case err := <-errc:
		t.Fatal(err)
	default:
	}
	got := everyValue(t, server.path, fixtureOptions)
	sc := scopeAll(server, "default")
	ovs, err := sc.Overrides(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]string{}
	for _, o := range ovs {
		have[o.Path] = o.Value
	}
	for i := range int(written.Load()) {
		if have[fmt.Sprintf("p%d", i)] != fmt.Sprintf("v%d", i) {
			t.Fatalf("the override written as %d is lost", i)
		}
	}
	if len(got) == 0 || steps < 2 {
		t.Errorf("%d values, %d steps", len(got), steps)
	}
	if n := usedRotated(t, rot); n != 0 {
		t.Errorf("%d values still under a rotated key", n)
	}
}

// usedRotated counts the values under a rotated key.
func usedRotated(t *testing.T, s *Store) int64 {
	t.Helper()
	ids, err := s.rotatedKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) == 0 {
		return 0
	}
	n, err := s.underRotated(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A value read outside a transaction, whose key a rotation in another process
// then deleted, still opens: it is read again.
func TestReaderMeetsADeletedKey(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	var v atrest.Sealed
	var app, path string
	if err := s.db.QueryRow(`SELECT app, path, value_enc FROM overrides WHERE org_id='default' LIMIT 1`).Scan(&app, &path, &v); err != nil {
		t.Fatal(err)
	}
	want, err := s.unseal(ctx, "overrides", "value_enc", "default", []string{app, path}, v)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(s.path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := other.RotateStep(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}
	reader, err := Open(s.path, fixtureOptions) // has seen no key
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := reader.unseal(ctx, "overrides", "value_enc", "default", []string{app, path}, v)
	if err != nil || string(got) != string(want) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
}

// RewrapKeys wraps every key with the next master key in one go, and can be
// run again; then the next key alone opens the database, and the old alone
// doesn't.
func TestRewrapKeys(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	want := everyValue(t, s.path, fixtureOptions)
	next := make([]byte, atrest.KeySize)
	for i := range next {
		next[i] = byte(100 + i)
	}
	for range 2 {
		if err := s.RewrapKeys(ctx, next); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := s.KeysWrappedBy(ctx, next); err != nil || !ok {
		t.Fatalf("wrapped by next: %v, %v", ok, err)
	}
	if got := everyValue(t, s.path, Options{Master: next}); !maps.Equal(got, want) {
		t.Error("the values changed")
	}
	if got := everyValue(t, s.path, Options{Master: fixtureOptions.Master, MasterNext: next}); !maps.Equal(got, want) {
		t.Error("with both keys, the values changed")
	}
	if _, err := Open(s.path, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
		t.Errorf("the old key alone: %v", err)
	}
	// A key that neither opens fails it, and changes nothing.
	other := make([]byte, atrest.KeySize)
	o, err := Open(s.path, Options{Master: next})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	o.ring.masters = o.ring.masters[:0]
	if err := o.RewrapKeys(ctx, other); err == nil {
		t.Error("rewrapped keys it can't open")
	}
	if ok, err := s.KeysWrappedBy(ctx, next); err != nil || !ok {
		t.Errorf("a failed rewrap changed keys: %v, %v", ok, err)
	}
}

// A value written under a rotated key behind the pass (none should be) keeps
// that key until it is sealed again: the full look before a key is deleted
// finds it.
func TestRotateFindsAValueBehindThePass(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	want := everyValue(t, s.path, fixtureOptions)
	if _, err := s.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	var rawID, app, path string
	if err := s.db.QueryRow(`SELECT id FROM data_keys WHERE org_id='default' AND purpose='records' AND active=0`).Scan(&rawID); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT app, path FROM overrides WHERE org_id='default' LIMIT 1`).Scan(&app, &path); err != nil {
		t.Fatal(err)
	}
	id, err := atrest.ParseKeyID(rawID)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.keyByID(ctx, id, "default", purposeRecords)
	if err != nil {
		t.Fatal(err)
	}
	// The whole pass in one step: every value is sealed again.
	if left, err := s.RotateStep(ctx, 1<<20); err != nil || left == 0 {
		t.Fatalf("left %d, %v", left, err)
	}
	v, err := old.Seal(atrest.Place{Table: "overrides", Column: "value_enc", Org: "default", Row: []string{app, path}},
		[]byte(want[fmt.Sprintf("overrides.value_enc/default/%q", []string{app, path})]))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `UPDATE overrides SET value_enc=? WHERE org_id='default' AND app=? AND path=?`, v, app, path)
	for i := 0; ; i++ {
		if i > 100 {
			t.Fatal("never finishes")
		}
		left, err := s.RotateStep(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		ids := keyIDs(t, s)
		for id := range usedKeys(t, s) {
			if _, ok := ids[id]; !ok {
				t.Fatalf("the key %s of a value was deleted", id)
			}
		}
		if left == 0 {
			break
		}
	}
	if got := everyValue(t, s.path, fixtureOptions); !maps.Equal(got, want) {
		t.Error("the values changed")
	}
}

// A backup's database from before a rotation of the master key is made to open
// with the present key: one of 0024 by its data keys, an older one by its
// vault keys.
func TestRewrapDatabase(t *testing.T) {
	ctx := context.Background()
	next := make([]byte, atrest.KeySize)
	for i := range next {
		next[i] = byte(200 - i)
	}
	t.Run("encrypted", func(t *testing.T) {
		s := openFixture(t)
		want := everyValue(t, s.path, fixtureOptions)
		s.Close()
		for range 2 {
			if err := RewrapDatabase(ctx, s.path, fixtureOptions.Master, next); err != nil {
				t.Fatal(err)
			}
		}
		if got := everyValue(t, s.path, Options{Master: next}); !maps.Equal(got, want) {
			t.Error("the values changed")
		}
		if err := CheckKey(ctx, s.path, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
			t.Errorf("the old key: %v", err)
		}
		other := make([]byte, atrest.KeySize)
		if err := RewrapDatabase(ctx, s.path, other, fixtureOptions.Master); !errors.Is(err, ErrWrongMasterKey) {
			t.Errorf("with a key that isn't its own: %v", err)
		}
		if err := CheckKey(ctx, s.path, Options{Master: next}); err != nil {
			t.Errorf("a failed rewrap changed it: %v", err)
		}
	})
	t.Run("before 0024", func(t *testing.T) {
		p := fixtureCopy(t, "v0_17_4")
		if err := RewrapDatabase(ctx, p, fixtureOptions.Master, next); err != nil {
			t.Fatal(err)
		}
		if err := CheckKey(ctx, p, Options{Master: next}); err != nil {
			t.Fatal(err)
		}
		if err := CheckKey(ctx, p, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
			t.Errorf("the old key: %v", err)
		}
		s, err := Open(p, Options{Master: next}) // and it migrates
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		if len(everyValue(t, p, Options{Master: next})) == 0 {
			t.Error("no value")
		}
	})
}
