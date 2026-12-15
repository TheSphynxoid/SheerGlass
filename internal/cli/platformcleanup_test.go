package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// platform cleanup lists each node's runs and what they removed;
// platform cleanup run queues a request for the node, which the listing
// then counts as pending.
func TestPlatformCleanupCommand(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	if err := st.UpsertNode(ctx, store.Node{ID: "n-box", Name: "box"}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	if err := st.PutCleanupRun(ctx, "n-box", model.CleanupResult{RunID: "run-1", OK: true, FreedBytes: 2 << 20,
		Removed: []model.RemovedImage{{Ref: "registry.example.net/shop/web:v1", ID: "sha256:aa", SizeBytes: 2 << 20}},
		Started: at, Finished: at}); err != nil {
		t.Fatal(err)
	}
	if code := h.run("platform", "cleanup", "run", "box"); code != 0 {
		t.Fatalf("platform cleanup run: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "cleanup of box requested (cr-") {
		t.Errorf("platform cleanup run = %q", h.stdout)
	}
	if pending, err := st.PendingCleanupRequests(ctx, "n-box"); err != nil || len(pending) != 1 {
		t.Errorf("pending = %v %v", pending, err)
	}
	h.stdout.Reset()
	if code := h.run("platform", "cleanup"); code != 0 {
		t.Fatalf("platform cleanup: exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if strings.Join(strings.Fields(lines[0]), " ") != "NODE PENDING LAST RUN RESULT FREED" ||
		!strings.HasPrefix(strings.Join(strings.Fields(lines[1]), " "), "box 1 ") ||
		!strings.Contains(out, "removed registry.example.net/shop/web:v1") {
		t.Errorf("platform cleanup = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "cleanup", "--json"); code != 0 {
		t.Fatalf("platform cleanup --json: exit %d: %s", code, h.stderr)
	}
	var views []api.NodeCleanupView
	if err := json.Unmarshal(h.stdout.Bytes(), &views); err != nil {
		t.Fatalf("platform cleanup --json: %v: %s", err, h.stdout)
	}
	if len(views) != 1 || views[0].Node != "box" || views[0].Pending != 1 || len(views[0].Runs) != 1 || views[0].Runs[0].FreedBytes != 2<<20 {
		t.Errorf("platform cleanup --json = %+v", views)
	}
	if code := h.run("platform", "cleanup", "run"); code == 0 {
		t.Error("platform cleanup run with no node succeeded")
	}
	if code := h.run("platform", "cleanup", "run", "nowhere"); code == 0 {
		t.Error("platform cleanup run of no such node succeeded")
	}
}
