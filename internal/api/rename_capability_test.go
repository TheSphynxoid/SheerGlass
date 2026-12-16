package api

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// pollCaps polls the node's assignment after generation after with the
// seal capability, the rolling one, and, when rename, the rename one.
func (f *fixture) pollCaps(t *testing.T, after int64, rename bool) (int, *model.Assignment, string) {
	t.Helper()
	path := "/v1/nodes/" + f.nodeID + "/assignment?after=" + strconv.FormatInt(after, 10) + "&" + rollingCapability + "=1"
	if rename {
		path += "&" + renameCapability + "=1"
	}
	code, body := f.nodeCall(t, http.MethodGet, path, true)
	if code != http.StatusOK {
		return code, nil, body
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	return code, &a, body
}

// renameInFragment rewrites app's stored fragment on the fixture's node
// as the rename pass (Task 9) does: container from takes name to, with
// from as its PriorName.
func renameInFragment(t *testing.T, f *fixture, app, from, to string) {
	t.Helper()
	ctx := context.Background()
	var raw string
	if err := storetest.Read(t, f.st).QueryRowContext(ctx, `SELECT fragment FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`, org, app, f.nodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var frag model.Assignment
	if err := json.Unmarshal([]byte(raw), &frag); err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range frag.Containers {
		if frag.Containers[i].Name == from {
			frag.Containers[i].Name, frag.Containers[i].PriorName, found = to, from, true
		}
	}
	if !found {
		t.Fatalf("no container %s in %s's fragment", from, app)
	}
	b, err := json.Marshal(frag)
	if err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=? AND node_id=?`, string(b), org, app, f.nodeID); err != nil {
		t.Fatal(err)
	}
}

// An agent that has not said rename=1 (an older one would create the new
// name, then remove the running container as stale) is never sent a
// rename: its assignment keeps the old name, with no PriorName and the
// hashes it had, so nothing is recreated. Once its poll says rename=1 the
// node is recomposed (audited once) and the rename goes out; a poll that
// no longer says so takes it back, and so does a poll that finds the flag
// off while the stored assignment still carries a rename.
func TestNoRenameSentWithoutCapability(t *testing.T) {
	f, k, g := rollingFixture(t)
	ctx := context.Background()
	before := openedCopy(t, rollOn(t, f, g), k)
	g++
	old := objName(t, f.st, org, "a", "web")
	web0, ok := container(before, old)
	if !ok {
		t.Fatalf("no %s in %v", old, containerNames(before))
	}
	const next = "sg-zz9zz9-a-web"
	renameInFragment(t, f, "a", old, next)

	keptOld := func(what string, a *model.Assignment) {
		t.Helper()
		if _, ok := container(a, next); ok {
			t.Fatalf("%s: the node is sent the new name %s", what, next)
		}
		web, ok := container(a, old)
		if !ok {
			t.Fatalf("%s: no %s in %v", what, old, containerNames(a))
		}
		if web.PriorName != "" {
			t.Errorf("%s: %s carries prior name %q", what, old, web.PriorName)
		}
		if web.ConfigHash != web0.ConfigHash || web.PriorHash != web0.PriorHash || web.BuildVersion != web0.BuildVersion {
			t.Errorf("%s: web hash %q prior %q build %d, was %q %q %d: it would be recreated", what,
				web.ConfigHash, web.PriorHash, web.BuildVersion, web0.ConfigHash, web0.PriorHash, web0.BuildVersion)
		}
	}

	// Composed for a node without the capability: what it was, so no new
	// generation is even stored.
	if _, err := f.srv.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, sg := f.storedBody(t); sg != g {
		t.Fatalf("stored generation %d after recompose, want %d: the assignment changed", sg, g)
	}
	keptOld("without rename=1", openedCopy(t, storedPlain(t, f), k))
	code, a, body := f.pollCaps(t, g, false)
	if code != http.StatusNoContent {
		t.Fatalf("poll without rename=1: %d %s, want nothing new", code, body)
	}
	if n := f.platformCount(t, "node.renames"); n != 0 {
		t.Fatalf("%d node.renames entries before any poll said rename=1", n)
	}

	// The agent says rename=1: recomposed, the rename goes out.
	code, a, body = f.pollCaps(t, g, true)
	if code != http.StatusOK || a.Generation != g+1 {
		t.Fatalf("rename poll: %d %s (generation want %d)", code, body, g+1)
	}
	g = a.Generation
	web, ok := container(openedCopy(t, a, k), next)
	if !ok || web.PriorName != old {
		t.Fatalf("with rename=1: %s prior %q, want present with prior %s", next, web.PriorName, old)
	}
	if web.PriorHash != web0.PriorHash {
		t.Errorf("renamed web prior hash %q, was %q", web.PriorHash, web0.PriorHash)
	}
	if code, _, body := f.pollCaps(t, g, true); code != http.StatusNoContent {
		t.Fatalf("second rename poll: %d %s", code, body)
	}
	if n := f.platformCount(t, "node.renames"); n != 1 {
		t.Fatalf("%d node.renames entries, want 1", n)
	}
	e, _ := findEntry(f.platformActions(t), "node.renames")
	if e.Data["on"] != true || e.Target != f.nodeID {
		t.Errorf("entry: target %q data %v", e.Target, e.Data)
	}

	// The agent no longer says so (rolled back): the rename is taken back.
	code, a, body = f.pollCaps(t, g, false)
	if code != http.StatusOK {
		t.Fatalf("poll without rename=1: %d %s", code, body)
	}
	g = a.Generation
	keptOld("after rename=1 was dropped", openedCopy(t, a, k))

	// The flag off while the stored assignment carries a rename (a
	// recompose lost): the next poll recomposes it all the same.
	if code, _, body := f.pollCaps(t, g, true); code != http.StatusOK {
		t.Fatalf("rename poll again: %d %s", code, body)
	}
	g++
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, false); err != nil {
		t.Fatal(err)
	}
	code, a, body = f.pollCaps(t, g, false)
	if code != http.StatusOK {
		t.Fatalf("poll with a stale rename: %d %s", code, body)
	}
	keptOld("stale rename", openedCopy(t, a, k))
}

// keepOldNames undoes every pending rename of an assignment: the old
// names come back, dependencies and backup jobs name them, and each
// container's config hash is its legacy one over its old names, the hash
// it was deployed with.
func TestKeepOldNamesUndoesRenames(t *testing.T) {
	stored, renamed := renameFixture(t)
	renamed.Backups = []model.BackupJob{{Org: org, App: "galerie", Resource: "db", Container: "sg-k3f9q2-galerie-db"}}
	if err := keepOldNames(&renamed); err != nil {
		t.Fatal(err)
	}
	for i, c := range renamed.Containers {
		s := stored.Containers[i]
		if c.Name != s.Name || c.PriorName != "" {
			t.Errorf("container %d: name %q prior %q, want %q and none", i, c.Name, c.PriorName, s.Name)
		}
		want := s
		want.Labels = maps.Clone(s.Labels)
		want.BuildVersion, want.PriorHash = 0, ""
		delete(want.Labels, resolve.LabelBuildVersion)
		if err := resolve.SetConfigHash(&want); err != nil {
			t.Fatal(err)
		}
		if c.ConfigHash != want.ConfigHash || c.Labels[resolve.LabelConfigHash] != want.ConfigHash {
			t.Errorf("%s: config hash %q (label %q), want the legacy %q", c.Name, c.ConfigHash, c.Labels[resolve.LabelConfigHash], want.ConfigHash)
		}
	}
	if d := renamed.Containers[0].DependsOn; len(d) != 1 || d[0] != "sg-galerie-db" {
		t.Errorf("web depends on %v, want [sg-galerie-db]", d)
	}
	if c := renamed.Backups[0].Container; c != "sg-galerie-db" {
		t.Errorf("backup job container %q, want sg-galerie-db", c)
	}
	// Nothing to undo: nothing changes.
	again := renamed
	again.Containers = slices.Clone(renamed.Containers)
	if err := keepOldNames(&again); err != nil {
		t.Fatal(err)
	}
	for i := range again.Containers {
		if again.Containers[i].Name != renamed.Containers[i].Name || again.Containers[i].ConfigHash != renamed.Containers[i].ConfigHash {
			t.Errorf("a second pass changed %s", renamed.Containers[i].Name)
		}
	}
}

// A node that neither rolls nor renames (an agent before U1) is composed
// with the old names and the legacy hashes it runs its containers with.
func TestNoRenameNoRollKeepsLegacyHashes(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	stored, renamed := renameFixture(t)
	body, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.PutAssignment(ctx, f.nodeID, body); err != nil {
		t.Fatal(err)
	}
	if err := finishAssignment(hashesOf(t, f.st, f.nodeID), false, false, &renamed); err != nil {
		t.Fatal(err)
	}
	// web was stored stamped: its legacy hash is its prior hash; db's is
	// its config hash.
	want := []string{stored.Containers[0].PriorHash, stored.Containers[1].ConfigHash}
	for i, c := range renamed.Containers {
		if c.Name != stored.Containers[i].Name || c.PriorName != "" || c.BuildVersion != 0 || c.PriorHash != "" {
			t.Errorf("container %d: name %q prior %q build %d prior hash %q", i, c.Name, c.PriorName, c.BuildVersion, c.PriorHash)
		}
		if c.ConfigHash != want[i] {
			t.Errorf("%s: config hash %q, want the legacy %q: it would be recreated", c.Name, c.ConfigHash, want[i])
		}
	}
}

// On the ingress node, a node without rename=1 keeps an exposed service's
// container under its old name, so its Caddy route dials the old name and
// nothing in its assignment names the new one; once the agent says
// rename=1 the route dials the new name.
func TestNoRenameRouteDialsTheKeptName(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	f.keyNode(t)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	old := objName(t, f.st, org, "shop", "web")
	const next = "sg-zz9zz9-shop-web"
	renameInFragment(t, f, "shop", old, next)
	if _, err := f.srv.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	code, a, body := f.pollCaps(t, 0, false)
	if code != http.StatusOK {
		t.Fatalf("poll without rename=1: %d %s", code, body)
	}
	if strings.Contains(body, next) {
		t.Fatalf("the assignment of a node without rename=1 names %s", next)
	}
	if _, conf := caddyJSON(t, a); !strings.Contains(conf, `"dial": "`+old+`:8080"`) {
		t.Fatalf("caddy does not dial %s:8080: %s", old, conf)
	}
	if _, ok := container(a, old); !ok {
		t.Fatalf("no %s in %v", old, containerNames(a))
	}

	code, a, body = f.pollCaps(t, a.Generation, true)
	if code != http.StatusOK {
		t.Fatalf("rename poll: %d %s", code, body)
	}
	if _, conf := caddyJSON(t, a); !strings.Contains(conf, `"dial": "`+next+`:8080"`) {
		t.Fatalf("with rename=1 caddy does not dial %s:8080: %s", next, conf)
	}
}
