package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestStoreScope: a principal's store scope is Apps for the permission; no
// app at all is ErrNoAccess, never a scope over every app.
func TestStoreScope(t *testing.T) {
	ctx := context.Background()
	az := Builtin()
	appB := func(r RoleID, app string) Binding {
		return Binding{Role: r, Scope: BindingScope{Kind: ScopeApp, App: app}}
	}
	orgB := func(r RoleID) Binding { return Binding{Role: r, Scope: BindingScope{Kind: ScopeOrg}} }

	for _, c := range []struct {
		name string
		p    Principal
		perm Permission
		ok   bool
	}{
		{"org owner", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}}, Deploy, true},
		{"app deployer", Principal{Org: "o", Bindings: []Binding{appB(Deployer, "a2"), appB(Viewer, "a1")}}, Deploy, true},
		{"viewer may not deploy", Principal{Org: "o", Bindings: []Binding{orgB(Viewer)}}, Deploy, false},
		{"limit to no app", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Limits: []Limit{{Perms: SetOf(All()...), Apps: []string{}}}}, AppRead, false},
		{"no organisation", Principal{Bindings: []Binding{orgB(Owner)}}, AppRead, false},
	} {
		sc, err := StoreScope(ctx, az, c.p, c.perm)
		if !c.ok {
			if !errors.Is(err, ErrNoAccess) {
				t.Errorf("%s: err = %v, want ErrNoAccess", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := az.Apps(ctx, c.p, c.perm, c.p.Org)
		var st *store.Store // For does not touch the store
		h := st.For(sc)
		got := h.AppSet()
		if h.Org() != c.p.Org || got.All != want.All || !slices.Equal(got.IDs, want.IDs) {
			t.Errorf("%s: scope = %q %+v, want %q %+v", c.name, h.Org(), got, c.p.Org, want)
		}
	}
}

// TestStoreBuiltinRolesAgree keeps the store's copy of the built-in role
// ids and scope kinds (it cannot import authz) the same as authz's, both
// ways.
func TestStoreBuiltinRolesAgree(t *testing.T) {
	var ours []string
	for id := range builtinRoles {
		ours = append(ours, string(id))
	}
	theirs := store.BuiltinRoleIDs()
	slices.Sort(ours)
	slices.Sort(theirs)
	if !slices.Equal(ours, theirs) {
		t.Errorf("built-in roles: authz %v, store %v", ours, theirs)
	}
	for _, id := range append(theirs, "", "Owner", "operator", "custom") {
		if _, ok := BuiltinRole(RoleID(id)); store.IsBuiltinRole(id) != ok {
			t.Errorf("store and authz disagree on role %q", id)
		}
	}
	if store.ScopeKindOrg != string(ScopeOrg) || store.ScopeKindApp != string(ScopeApp) {
		t.Error("store's scope kinds differ from authz's")
	}
}
