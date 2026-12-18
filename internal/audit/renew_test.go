package audit

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A rotation of the master key replaces the hash key, which salts every entry:
// entries from before keep the salt of the old key, which the store keeps, and
// those after get the new one's. The log checks out across it, in this process
// and in another that knew only the old key (a server running while rotate-keys
// wrote), and a proof gives each entry the salt it was written with.
func TestRenewedHashKeyKeepsTheLogIntact(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := storetest.Open(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	l := New(st)
	for range 3 {
		add(t, l, "default", "spec.put")
	}
	// The server: the same database, opened before the rotation, with both
	// master keys, as rotate-keys restarts it.
	next := bytes.Repeat([]byte{9}, 32)
	server, err := store.Open(path, store.Options{Master: storetest.Master, MasterNext: next})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	before, err := l.salt(ctx, "default", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RenewKeys(ctx, next); err != nil {
		t.Fatal(err)
	}
	after, err := l.salt(ctx, "default", 4)
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatal("the salt of a new entry is still the old hash key's")
	}
	for range 2 {
		add(t, l, "default", "deploy.start")
	}
	for name, log := range map[string]*Log{"this process": l, "a process that knew only the old key": New(server)} {
		if bad, err := firstBad(log, ctx, every(log.st, "default")); bad != 0 || err != nil {
			t.Errorf("%s: first bad entry %d, %v", name, bad, err)
		}
	}
	p, err := l.Proof(ctx, every(st, "default"), 0, 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) != 5 {
		t.Fatalf("%d links", len(p.Links))
	}
	for _, k := range p.Links {
		if err := k.Check("default"); err != nil {
			t.Errorf("entry %d: %v", k.Seq, err)
		}
	}
}

// A server that runs while rotate-keys renews the hash key reads the hash keys
// again on its once-a-minute tick: no new entry gets the old key's salt more
// than a minute after the renewal, and the tick goes on.
func TestServerTakesTheRenewedHashKeyWithinAMinute(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := storetest.Open(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	l := New(st)
	for range 3 {
		add(t, l, "default", "spec.put")
	}
	next := bytes.Repeat([]byte{9}, 32)
	server, err := store.Open(path, store.Options{Master: storetest.Master, MasterNext: next})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	clk := clock.NewFake(time.Unix(0, 0))
	fctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); server.FollowHashKeys(fctx, clk, io.Discard) }()
	t.Cleanup(func() { stop(); <-done }) // before the server is closed
	ls := New(server)
	before, err := ls.salt(ctx, "default", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RenewKeys(ctx, next); err != nil {
		t.Fatal(err)
	}
	want, err := l.salt(ctx, "default", 4)
	if err != nil {
		t.Fatal(err)
	}
	if want == before {
		t.Fatal("the renewal kept the hash key")
	}
	for range 2 {
		clk.BlockUntil(1)
		mark := clk.Mark()
		clk.Advance(time.Minute)
		testwait.For(t, "the server's next salt to be the new hash key's", func() bool {
			s, err := ls.salt(ctx, "default", 4)
			return err == nil && s == want
		})
		clk.BlockUntilNew(mark, 1) // the tick goes on
	}
}
