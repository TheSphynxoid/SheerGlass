package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRecordUpgradeIsAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, rec := range []UpgradeRecord{
		{Event: "started", Node: "box1", From: "v0.2.1", To: "v0.3.0", Server: "upgrading", Agent: "upgrading", Backup: "/root/sheerglass-backups/20261203T150000Z"},
		{Event: "failed", Node: "box1", From: "v0.2.1", To: "v0.3.0", Server: "upgraded", Agent: "rolled_back", Error: strings.Repeat("x", 5000)},
	} {
		if err := f.owner.RecordUpgrade(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	started := auditActions(t, f, "upgrade.started")
	failed := auditActions(t, f, "upgrade.failed")
	if len(started) != 1 || len(failed) != 1 {
		t.Fatalf("started %v, failed %v", started, failed)
	}
	if e := started[0]; e.Target != "box1" || e.Data["from"] != "v0.2.1" || e.Data["to"] != "v0.3.0" || e.Data["backup"] == nil || e.Source != "cli" {
		t.Fatalf("started = %+v", e)
	}
	if e := failed[0]; e.Data["agent"] != "rolled_back" || len(e.Data["error"].(string)) > maxUpgradeError+len("…") {
		t.Fatalf("failed = %+v", e)
	}
	r, err := f.owner.Audit(ctx, true)
	if err != nil || r.Verified == nil || !*r.Verified {
		t.Fatalf("chain: %v %+v", err, r)
	}
}

func TestRecordUpgradeRefusesBadRecords(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, rec := range []UpgradeRecord{
		{Event: "exploded"},
		{Event: "started", Server: "fine"},
		{Event: "started", From: "v1\nforged line"},
		{Event: "started", Node: strings.Repeat("n", 300)},
	} {
		if err := f.owner.RecordUpgrade(ctx, rec); err == nil {
			t.Errorf("%+v accepted", rec)
		}
	}
	if n := len(auditActions(t, f, "upgrade.started")); n != 0 {
		t.Fatalf("%d bad records written", n)
	}
}

// A record sent later than it happened says so, with when it happened.
func TestLateUpgradeRecordSaysWhen(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 0, 21, 0, 0, time.UTC)
	if err := f.owner.RecordUpgrade(ctx, UpgradeRecord{Event: "failed", Node: "box1", Server: "rolled_back", Agent: "unchanged",
		RecordedLate: true, HappenedAt: at}); err != nil {
		t.Fatal(err)
	}
	es := auditActions(t, f, "upgrade.failed")
	if len(es) != 1 || es[0].Data["recorded_late"] != true || es[0].Data["happened_at"] != "2026-12-19T00:21:00Z" {
		t.Fatalf("entries %+v, want the late record with its time", es)
	}
}
