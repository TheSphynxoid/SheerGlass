package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// The platform's Cleanup page lists each node's runs with what they
// removed and the space freed; its Clean up now button queues a request
// for the node, which the page then shows as waiting.
func TestPlatformCleanupPage(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-1", OK: true, FreedBytes: 3 << 20,
		Removed: []model.RemovedImage{{Ref: "registry.example.net/shop/web:v1", ID: "sha256:aa", SizeBytes: 3 << 20}},
		Started: at, Finished: at}); err != nil {
		t.Fatal(err)
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-2", Error: "engine\nunreachable",
		Started: at.Add(time.Hour), Finished: at.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	page := body(t, f.get(t, f.client, "/platform/cleanup", nil))
	for _, want := range []string{`action="/platform/cleanup/box"`, "Clean up now", "registry.example.net/shop/web:v1",
		"failed: Docker gave a reason that SheerGlass does not recognise."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q: %.4000s", want, page)
		}
	}
	if strings.Contains(page, "No cleanup has run") {
		t.Errorf("the page says no cleanup ran: %.3000s", page)
	}
	if res := f.post(t, "/platform/cleanup/box", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("clean up now: %d", res.StatusCode)
	}
	pending, err := f.st.PendingCleanupRequests(ctx, f.nodeID)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %v %v", pending, err)
	}
	page = body(t, f.get(t, f.client, "/platform/cleanup", nil))
	if !strings.Contains(page, "1 clean-up-now request(s) waiting") {
		t.Errorf("the page does not show the request: %.4000s", page)
	}
	if res := f.post(t, "/platform/cleanup/no-such-node", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("clean up a node that does not exist: %d, want 404", res.StatusCode)
	}
}
