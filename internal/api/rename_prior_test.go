package api

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// renameFixture is a rolling node's stored assignment of web (depending
// on db) and db under their legacy names, and the same two composed again
// under their prefixed names, each with its legacy name as PriorName. web
// is stored stamped (U1) with a prior hash: built before U1. db is stored
// unstamped (BuildVersion 0, the legacy config hash): stored before the
// node rolled.
func renameFixture(t *testing.T) (stored, renamed model.Assignment) {
	t.Helper()
	base := func(name, svc string, deps ...string) model.Container {
		return model.Container{
			Name: name, Image: "nginx:1.27", Env: map[string]string{"A": "1"}, Networks: []string{"sg-galerie-default"},
			Aliases: []string{svc}, DependsOn: deps, Labels: map[string]string{
				resolve.LabelManaged: "true", resolve.LabelApp: "galerie", resolve.LabelService: svc,
				resolve.LabelDeployment: "dep-1",
			},
		}
	}
	legacy := func(c model.Container) model.Container {
		c.Labels = maps.Clone(c.Labels)
		if err := resolve.SetConfigHash(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Stored: web stamped over its legacy hash, db not stamped.
	web := legacy(base("sg-galerie-web", "web", "sg-galerie-db"))
	if _, err := resolve.StampBuild(&web, &model.Container{Name: web.Name, ConfigHash: web.ConfigHash},
		func(string, atrest.OldHash) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if web.PriorHash == "" {
		t.Fatal("fixture: web has no prior hash")
	}
	db := legacy(base("sg-galerie-db", "db"))
	stored = model.Assignment{Generation: 3, Containers: []model.Container{web, db}}

	nweb := legacy(base("sg-k3f9q2-galerie-web", "web", "sg-k3f9q2-galerie-db"))
	nweb.PriorName = "sg-galerie-web"
	ndb := legacy(base("sg-k3f9q2-galerie-db", "db"))
	ndb.PriorName = "sg-galerie-db"
	renamed = model.Assignment{Generation: 4, Containers: []model.Container{nweb, ndb}}
	return stored, renamed
}

// TestFinishAssignmentKeepsPriorHashAcrossRename: a container being
// renamed takes its prior hash from the stored container of its
// PriorName, so the agent renames it rather than recreating it, both for
// one stamped before (U1) and for one stored before the node rolled
// (BuildVersion 0, a legacy hash over its old names).
func TestFinishAssignmentKeepsPriorHashAcrossRename(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	stored, renamed := renameFixture(t)
	body, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	node := f.st.ForNode(f.nodeID)
	if _, err := node.PutAssignment(ctx, body); err != nil {
		t.Fatal(err)
	}
	if err := finishAssignment(hashesOf(t, f.st, f.nodeID), true, true, &renamed); err != nil {
		t.Fatal(err)
	}
	web, db := renamed.Containers[0], renamed.Containers[1]
	if web.PriorHash != stored.Containers[0].PriorHash {
		t.Errorf("web prior hash %q, stored %q: the rename would recreate it", web.PriorHash, stored.Containers[0].PriorHash)
	}
	if db.PriorHash != stored.Containers[1].ConfigHash {
		t.Errorf("db prior hash %q, its legacy hash %q: the rename would recreate it", db.PriorHash, stored.Containers[1].ConfigHash)
	}
	for _, c := range renamed.Containers {
		d, err := resolve.DeployHash(c)
		if err != nil {
			t.Fatal(err)
		}
		// web's is the stored one; db's, stored as a legacy hash, isn't known.
		if c.ConfigHash != d || c.BuildVersion != 1 {
			t.Errorf("%s: config hash %q (deploy %q), build %d", c.Name, c.ConfigHash, d, c.BuildVersion)
		}
		if c.Labels[resolve.LabelDeployment] != "dep-1" {
			t.Errorf("%s: deployment label %q", c.Name, c.Labels[resolve.LabelDeployment])
		}
	}

	// A changed container is not given the prior hash: it is recreated.
	_, changed := renameFixture(t)
	changed.Containers[1].Env = map[string]string{"A": "2"}
	if err := resolve.SetConfigHash(&changed.Containers[1]); err != nil {
		t.Fatal(err)
	}
	if err := finishAssignment(hashesOf(t, f.st, f.nodeID), true, true, &changed); err != nil {
		t.Fatal(err)
	}
	if h := changed.Containers[1].PriorHash; h != "" {
		t.Errorf("changed db carries prior hash %q", h)
	}
}

// TestDiffAssignmentsRenameIsNoChange: a container renamed with nothing
// else changed is neither started, recreated nor removed.
func TestDiffAssignmentsRenameIsNoChange(t *testing.T) {
	stored, renamed := renameFixture(t)
	for i := range renamed.Containers {
		renamed.Containers[i].ConfigHash = stored.Containers[i].ConfigHash
	}
	e, err := diffAssignments("n1", &stored, &renamed)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Started)+len(e.Recreated)+len(e.Removed) != 0 {
		t.Errorf("rename reported as started %v, recreated %v, removed %v", e.Started, e.Recreated, e.Removed)
	}
	renamed.Containers[0].PriorName = ""
	e, err = diffAssignments("n1", &stored, &renamed)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Started) != 1 || len(e.Removed) != 1 {
		t.Errorf("without PriorName: started %v, removed %v; want web's new and old names", e.Started, e.Removed)
	}
}
