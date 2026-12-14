package backup

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A tick runs queued backups first, then every due database dump before
// any due volume (whatever the order of the jobs), and queued full checks
// and imports last, after the scheduled work.
func TestTickRunsDumpsBeforeVolumesAndLongRequestsLast(t *testing.T) {
	h := newHarness(t)
	liveVolume(t, h.root, 3)
	h.r.out["dump"] = dumpBytes
	h.r.out["ls"] = `{"struct_type":"snapshot","id":"abc"}` + "\n"
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)} // a Saturday
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{volJob(), pgJob()}) // the volume listed first
	h.s.Tick(ctx)

	h.s.Request(Request{ID: "full", App: "galerie", Resource: "media", Kind: KindCheckFull})
	h.s.Request(Request{ID: "now", App: "galerie", Resource: "media", Kind: KindBackup})
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(ctx)

	type step struct{ id, resource, kind string }
	var got []step
	for _, r := range h.reported() {
		got = append(got, step{r.RequestID, r.Resource, r.Kind})
	}
	want := []step{
		{"now", "media", KindBackup},     // queued backup
		{"", "db", KindBackup},           // due dump before the due volume
		{"", "media", KindBackup},        // due volume
		{"full", "media", KindCheckFull}, // queued full check last
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ran %+v, want %+v", got, want)
	}
}
