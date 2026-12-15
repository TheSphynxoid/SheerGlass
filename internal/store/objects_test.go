package store

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRecordObjectsRefusesTakenName: a name another organisation's object
// holds is refused, naming only the name; one (kind, ref) recorded twice is
// one row.
func TestRecordObjectsRefusesTakenName(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		if _, err := scopeAll(s, o).EnsureApp(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
	}
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	web := Object{Kind: "container", Ref: "web", Name: "sg-p1-shop-web"}
	if err := o1.RecordObjects(ctx, "shop", []Object{web, web}); err != nil {
		t.Fatal(err)
	}
	if err := o1.RecordObjects(ctx, "shop", []Object{web}); err != nil {
		t.Fatalf("recording the same object again: %v", err)
	}
	got, err := o1.Objects(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Object{{App: "shop", Kind: "container", Ref: "web", Name: "sg-p1-shop-web"}}; !slices.Equal(got, want) {
		t.Errorf("Objects = %v, want %v", got, want)
	}
	err = o2.RecordObjects(ctx, "shop", []Object{{Kind: "volume", Ref: "data", Name: "sg-p2-shop-data"}, {Kind: "container", Ref: "web", Name: "sg-p1-shop-web"}})
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("o2 records o1's name: %v, want ErrNameTaken", err)
	}
	if strings.Contains(err.Error(), "o1") {
		t.Errorf("the refusal names the other organisation: %v", err)
	}
	if got, err := o2.Objects(ctx, "shop"); err != nil || len(got) != 0 {
		t.Errorf("o2's objects after a refused record = %v, %v; want none (all or nothing)", got, err)
	}
	// The same name as another kind is another object.
	if err := o2.RecordObjects(ctx, "shop", []Object{{Kind: "volume", Ref: "web", Name: "sg-p1-shop-web"}}); err != nil {
		t.Errorf("a volume named as a container: %v", err)
	}
	if err := o1.RecordObjects(ctx, "ghost", []Object{web}); !errors.Is(err, ErrNotFound) {
		t.Errorf("recording for an app that does not exist: %v, want ErrNotFound", err)
	}
	if mode, err := o1.AppNames(ctx, "shop"); err != nil || mode != NamesPrefixed {
		t.Errorf("AppNames(shop) = %q, %v; want prefixed", mode, err)
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE apps SET names='legacy' WHERE org_id='o1' AND name='shop'`); err != nil {
		t.Fatal(err)
	}
	if mode, err := o1.AppNames(ctx, "shop"); err != nil || mode != NamesLegacy {
		t.Errorf("AppNames(shop) = %q, %v; want legacy", mode, err)
	}
}

// TestObjectOwners: a node handle finds who holds a name among its
// granted organisations' objects, by name or pending rename, and no
// other organisation's.
func TestObjectOwners(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		if _, err := scopeAll(s, o).EnsureApp(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
		if err := scopeAll(s, o).RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "web", Name: "sg-" + o + "-shop-web"},
			{Kind: "network", Ref: "web", Name: "sg-" + o + "-shop-web"}, {Kind: "volume", Ref: "files", Name: "sg-" + o + "-shop-files"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE objects SET next_name='sg-o1-shop-web2' WHERE org_id='o1' AND kind='container'`); err != nil {
		t.Fatal(err)
	}
	for _, g := range []struct{ node, org string }{{"n1", "o1"}, {"n2", "o1"}, {"n2", "o2"}} {
		if err := s.UpsertNode(ctx, Node{ID: g.node, Name: g.node}); err != nil {
			t.Fatal(err)
		}
		if err := s.GrantNode(ctx, g.node, g.org, "test", time.Unix(0, 1)); err != nil {
			t.Fatal(err)
		}
	}
	ask := []string{"sg-o1-shop-web", "sg-o1-shop-web2", "sg-o2-shop-web", "sg-none", "sg-o1-shop-files"}
	got, err := s.ForNode("n1").ObjectOwners(ctx, "container", ask)
	want := map[string]ObjectOwner{
		"sg-o1-shop-web":  {Org: "o1", App: "shop"},
		"sg-o1-shop-web2": {Org: "o1", App: "shop"},
	}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("n1: %v, %v; want %v", got, err, want)
	}
	got, err = s.ForNode("n1").ObjectOwners(ctx, "volume", ask)
	if files := (map[string]ObjectOwner{"sg-o1-shop-files": {Org: "o1", App: "shop"}}); err != nil || !maps.Equal(got, files) {
		t.Errorf("n1's volumes: %v, %v; want %v", got, err, files)
	}
	got, err = s.ForNode("n2").ObjectOwners(ctx, "container", ask)
	want["sg-o2-shop-web"] = ObjectOwner{Org: "o2", App: "shop"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("n2: %v, %v; want %v", got, err, want)
	}
}

// TestNextNamesAreTaken: a rename's target is one object's box-wide. A
// target another organisation's object holds, as its name or as its own
// pending target, is refused naming only the ref, and so is recording a
// name that is another object's pending target.
func TestNextNamesAreTaken(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		if _, err := scopeAll(s, o).EnsureApp(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
	}
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	if err := o1.RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "web", Name: "sg-shop-web"},
		{Kind: "container", Ref: "api", Name: "sg-shop-api"}}); err != nil {
		t.Fatal(err)
	}
	if err := o2.RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "web", Name: "sg-p2-shop-web"}}); err != nil {
		t.Fatal(err)
	}
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"web": "sg-p1-shop-web"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, ref, name string }{
		{"another organisation's name", "api", "sg-p2-shop-web"},
		{"another object's pending target", "api", "sg-p1-shop-web"},
		{"another object's name in the app", "api", "sg-shop-web"},
	} {
		err := o1.SetNextNames(ctx, "shop", map[string]string{c.ref: c.name})
		if !errors.Is(err, ErrNameTaken) {
			t.Errorf("%s: %v, want ErrNameTaken", c.what, err)
			continue
		}
		if strings.Contains(err.Error(), c.name) || strings.Contains(err.Error(), "o2") {
			t.Errorf("%s: the refusal names the holder: %v", c.what, err)
		}
	}
	// Its own target again, and a ref it has no container of.
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"web": "sg-p1-shop-web"}); err != nil {
		t.Errorf("setting the same target again: %v", err)
	}
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"ghost": "sg-p1-shop-ghost"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a ref with no container: %v, want ErrNotFound", err)
	}
	// A deploy recording o1's pending target as o2's new name is refused.
	err := o2.RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "worker", Name: "sg-p1-shop-web"}})
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("recording another object's pending target: %v, want ErrNameTaken", err)
	}
	if strings.Contains(err.Error(), "sg-p1-shop-web") {
		t.Errorf("the refusal names the name: %v", err)
	}
	got, err := o1.Objects(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []Object{{App: "shop", Kind: "container", Ref: "api", Name: "sg-shop-api"},
		{App: "shop", Kind: "container", Ref: "web", Name: "sg-shop-web", NextName: "sg-p1-shop-web"}}
	if !slices.Equal(got, want) {
		t.Errorf("Objects = %v, want %v", got, want)
	}
	// Cleared, the target is free again.
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"web": ""}); err != nil {
		t.Fatal(err)
	}
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"api": "sg-p1-shop-web"}); err != nil {
		t.Errorf("a cleared target: %v", err)
	}
}

// TestConfirmNamesOnlyPresent: only a pending rename whose target the node
// observed is recorded; the others keep their name and target.
func TestConfirmNamesOnlyPresent(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.EnsureOrg(ctx, "o1"); err != nil {
		t.Fatal(err)
	}
	o1 := scopeAll(s, "o1")
	if _, err := o1.EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if err := o1.RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "web", Name: "sg-shop-web"},
		{Kind: "container", Ref: "worker", Name: "sg-shop-worker"}, {Kind: "volume", Ref: "data", Name: "sg-shop-data"}}); err != nil {
		t.Fatal(err)
	}
	if err := o1.SetNextNames(ctx, "shop", map[string]string{"web": "sg-p1-shop-web", "worker": "sg-p1-shop-worker"}); err != nil {
		t.Fatal(err)
	}
	got, err := o1.ConfirmNames(ctx, "shop", []string{"sg-p1-shop-web", "sg-shop-worker", "sg-shop-data"})
	if err != nil || !slices.Equal(got, []string{"sg-p1-shop-web"}) {
		t.Fatalf("ConfirmNames = %v, %v; want web's alone", got, err)
	}
	objs, err := o1.Objects(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []Object{{App: "shop", Kind: "container", Ref: "web", Name: "sg-p1-shop-web"},
		{App: "shop", Kind: "container", Ref: "worker", Name: "sg-shop-worker", NextName: "sg-p1-shop-worker"},
		{App: "shop", Kind: "volume", Ref: "data", Name: "sg-shop-data"}}
	if !slices.Equal(objs, want) {
		t.Errorf("Objects = %v, want %v", objs, want)
	}
	if got, err := o1.ConfirmNames(ctx, "ghost", []string{"sg-p1-shop-worker"}); err != nil || len(got) != 0 {
		t.Errorf("ConfirmNames of an app that does not exist = %v, %v", got, err)
	}
	if err := o1.SetAppNames(ctx, "shop", "other"); err == nil {
		t.Error("SetAppNames took a state that is neither legacy nor prefixed")
	}
	if err := o1.SetRenameGen(ctx, "ghost", 3); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetRenameGen of an app that does not exist: %v", err)
	}
	if err := o1.SetRenameGen(ctx, "shop", -3); err != nil {
		t.Fatal(err)
	}
	if g, err := o1.RenameGen(ctx, "shop"); err != nil || g != -3 {
		t.Errorf("RenameGen = %d, %v", g, err)
	}
	if err := o1.SetAppNames(ctx, "shop", NamesLegacy); err != nil {
		t.Fatal(err)
	}
	if apps, err := o1.LegacyApps(ctx); err != nil || !slices.Equal(apps, []string{"shop"}) {
		t.Errorf("LegacyApps = %v, %v", apps, err)
	}
}
