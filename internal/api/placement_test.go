package api

import (
	"context"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node that joins with a name sorting before the app's node takes
// nothing: the redeploy keeps the app where it runs, and its runs and jobs
// still start (they resolve placement anew and are refused if it moved).
func TestNewNodeSortingFirstTakesNoRunningApp(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.st.UpsertNode(ctx, store.Node{ID: "n-new", Name: "abox", Arch: "amd64", Location: "datacenter"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, "n-new", org, "test", time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := f.owner.StartRun(ctx, "galerie", migrateReq()); err != nil {
		t.Fatalf("run after the node joined: %v", err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatalf("redeploy after the node joined: %v", err)
	}
	rows, err := appFragments(ctx, allApps(f.st, org), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].node != f.nodeID {
		var on []string
		for _, r := range rows {
			on = append(on, r.node)
		}
		t.Fatalf("galerie is on %v, want only %s", on, f.nodeID)
	}
}
