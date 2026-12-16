package api

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// withoutKey is a copy of b whose key of org for purpose isn't in the database,
// after a start, and back, which puts it there again.
func withoutKey(t *testing.T, b *columnBox, org, purpose string) (c *columnBox, back func()) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	if err := b.st.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	q := func(f *fixture, sql string) {
		t.Helper()
		res, err := store.Unscoped(f.st, "lose a key for a while").ExecContext(ctx, sql, org, purpose)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%d keys of %q for %s", n, org, purpose)
		}
	}
	before := b.reopened(t, path)
	q(before, `UPDATE data_keys SET id='x'||id WHERE org_id=? AND purpose=?`)
	if err := before.st.Close(); err != nil {
		t.Fatal(err)
	}
	f := b.reopened(t, path)
	return &columnBox{fixture: f, acme: b.acme, apps: b.apps}, func() {
		q(f, `UPDATE data_keys SET id=substr(id,2) WHERE org_id=? AND purpose=?`)
	}
}

// What can't be opened because its key isn't there at the moment is not given
// up: it goes on once the key is back.
func TestMissingKeyGivesNothingUp(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	acme := src.acme.ID

	t.Run("channel", func(t *testing.T) {
		b, back := withoutKey(t, src, acme, "vault")
		svc, now := b.srv.Service(), time.Now()
		sent := 0
		svc.deliver.beforeSend = func() { sent++; panic("a test sends nothing") }
		if _, err := store.Unscoped(b.st, "one delivery").ExecContext(ctx, `UPDATE notify_deliveries SET attempts=0, next_at=0, created_at=?, state='pending' WHERE org_id=?`, now.UnixNano(), acme); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Unscoped(b.st, "only acme's").ExecContext(ctx, `UPDATE notify_deliveries SET state='sent' WHERE org_id<>?`, acme); err != nil {
			t.Fatal(err)
		}
		if err := svc.NotifyDeliver(ctx, now); err != nil {
			t.Errorf("the pass: %v", err)
		}
		cs, err := allApps(b.st, acme).NotifyChannels(ctx, false)
		if err != nil || len(cs) != 1 || !cs[0].Enabled {
			t.Errorf("the channel: %+v, %v, want it on", cs, err)
		}
		if ds, err := allApps(b.st, acme).DueDeliveries(ctx, now, false, 10); err != nil || len(ds) != 0 {
			t.Errorf("it is due again at once: %+v, %v", ds, err)
		}
		back()
		sent = 0
		if err := svc.NotifyDeliver(ctx, now.Add(retryDelay(1))); err != nil || sent != 1 {
			t.Errorf("with the key back: sent %d, %v", sent, err)
		}
	})

	t.Run("queued run and import", func(t *testing.T) {
		b, back := withoutKey(t, src, acme, "records")
		id, im := "rn-queued-"+acme, "im-queued-"+acme
		has := func() (run, imp bool) {
			runs, err := b.node.NodeRuns(ctx, b.nodeID, 10)
			if err != nil {
				t.Fatal(err)
			}
			reqs, err := b.node.BackupRequests(ctx, b.nodeID)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(runs.Runs, func(r NodeRun) bool { return r.ID == id }), slices.ContainsFunc(reqs, func(r BackupRequest) bool { return r.ID == im })
		}
		if run, imp := has(); run || imp {
			t.Errorf("handed out without their key: run %v, import %v", run, imp)
		}
		back()
		if run, imp := has(); !run || !imp {
			t.Errorf("with the key back: run %v, import %v, want both", run, imp)
		}
	})

	t.Run("held request", func(t *testing.T) {
		b, back := withoutKey(t, src, acme, "records")
		a := OwnerActor(acme, SourceUI)
		a.Account = "a"
		if err := b.srv.Service().decide(ctx, a, "h-"+acme, "approved", "approval.approve", ticketFor, nil); err == nil {
			t.Error("approved unread")
		}
		back()
		hs, err := allApps(b.st, acme).Holds(ctx, "")
		if err != nil || len(hs) != 1 || hs[0].State != "pending" || hs[0].Damaged {
			t.Errorf("with the key back: %+v, %v", hs, err)
		}
	})
}
