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
		if err := scopeAll(s, o).RecordObjects(ctx, "shop", []Object{{Kind: "container", Ref: "web", Name: "sg-" + o + "-shop-web"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE objects SET next_name='sg-o1-shop-web2' WHERE org_id='o1'`); err != nil {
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
	ask := []string{"sg-o1-shop-web", "sg-o1-shop-web2", "sg-o2-shop-web", "sg-none"}
	got, err := s.ForNode("n1").ObjectOwners(ctx, ask)
	want := map[string]ObjectOwner{
		"sg-o1-shop-web":  {Org: "o1", App: "shop", Kind: "container"},
		"sg-o1-shop-web2": {Org: "o1", App: "shop", Kind: "container"},
	}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("n1: %v, %v; want %v", got, err, want)
	}
	got, err = s.ForNode("n2").ObjectOwners(ctx, ask)
	want["sg-o2-shop-web"] = ObjectOwner{Org: "o2", App: "shop", Kind: "container"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("n2: %v, %v; want %v", got, err, want)
	}
}
