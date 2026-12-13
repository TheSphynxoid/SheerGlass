package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A host covers itself; a subtree also every name under it, never a name
// that merely ends with the same letters. Case and a trailing dot are
// ignored on both sides.
func TestHostCovers(t *testing.T) {
	exact := HostAssignment{Host: "perline.example.net"}
	sub := HostAssignment{Host: "apps.example.net", Subtree: true}
	for _, c := range []struct {
		h    HostAssignment
		host string
		want bool
	}{
		{exact, "perline.example.net", true},
		{exact, "Perline.Example.NET.", true},
		{exact, "a.perline.example.net", false},
		{exact, "example.net", false},
		{sub, "a.apps.example.net", true},
		{sub, "b.a.apps.example.net", true},
		{sub, "apps.example.net", true},
		{sub, "A.Apps.Example.net.", true},
		{sub, "xapps.example.net", false},
		{sub, "example.net", false},
		{HostAssignment{Host: "Apps.Example.net.", Subtree: true}, "a.apps.example.net", true},
	} {
		if got := HostCovers(c.h, c.host); got != c.want {
			t.Errorf("HostCovers(%+v, %q) = %v, want %v", c.h, c.host, got, c.want)
		}
	}
}

// Put stores the canonical host, replaces the same organisation's
// assignment and refuses another organisation's (ErrHostHeld, the
// assignment left as it was); HostHolder finds the assignment covering a
// host, the nearest first; Delete ends one, ErrNotFound for none.
func TestHostAssignmentStoreOps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Unix(0, 7)
	if err := s.PutHostAssignment(ctx, HostAssignment{Host: "Perline.Example.net.", Org: "o1", CreatedAt: at, CreatedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutHostAssignment(ctx, HostAssignment{Host: "perline.example.net", Subtree: true, Org: "o1", CreatedAt: at, CreatedBy: "op2"}); err != nil {
		t.Fatalf("the same host to the same organisation again: %v", err)
	}
	err := s.PutHostAssignment(ctx, HostAssignment{Host: "PERLINE.example.net", Org: "o2", CreatedAt: at, CreatedBy: "op"})
	if !errors.Is(err, ErrHostHeld) {
		t.Fatalf("the host to another organisation = %v, want ErrHostHeld", err)
	}
	if err := s.PutHostAssignment(ctx, HostAssignment{Host: "apps.example.net", Subtree: true, Org: "o2", CreatedAt: at, CreatedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutHostAssignment(ctx, HostAssignment{Host: "deep.apps.example.net", Subtree: true, Org: "o2", CreatedAt: at, CreatedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.HostAssignments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 3 || hs[0].Host != "apps.example.net" || hs[1].Host != "deep.apps.example.net" ||
		hs[2].Host != "perline.example.net" || !hs[2].Subtree || hs[2].Org != "o1" || !hs[2].CreatedAt.Equal(at) || hs[2].CreatedBy != "op2" {
		t.Errorf("HostAssignments = %+v", hs)
	}

	for _, c := range []struct {
		host, want string
	}{
		{"perline.example.net", "perline.example.net"},
		{"x.Perline.example.net.", "perline.example.net"},
		{"a.apps.example.net", "apps.example.net"},
		{"apps.example.net", "apps.example.net"},
		{"x.deep.apps.example.net", "deep.apps.example.net"},
		{"xapps.example.net", ""},
		{"example.net", ""},
	} {
		h, ok, err := s.HostHolder(ctx, c.host)
		if err != nil {
			t.Fatal(err)
		}
		if got := map[bool]string{true: h.Host}[ok]; got != c.want {
			t.Errorf("HostHolder(%q) = %q (%v), want %q", c.host, h.Host, ok, c.want)
		}
	}

	if err := s.DeleteHostAssignment(ctx, "Deep.Apps.example.net."); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHostAssignment(ctx, "deep.apps.example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting it again = %v, want ErrNotFound", err)
	}
	if h, ok, _ := s.HostHolder(ctx, "x.deep.apps.example.net"); !ok || h.Host != "apps.example.net" {
		t.Errorf("after the delete, HostHolder = %+v %v; want apps.example.net", h, ok)
	}
}
