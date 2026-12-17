package store

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

// dropWorld is two organisations (d and acme), each with the apps galerie
// and shop, and the same access in both: people bound to the organisation
// and to the apps, tokens, agent grants (with their agent tokens, refresh
// tokens and codes), invites, OAuth codes and holds limited to galerie, to
// galerie and shop, to shop, or to no app in particular.
type dropWorld struct {
	s   *Store
	ids map[string]string // "<org>/<app>" -> id
	at  time.Time
}

func newDropWorld(t *testing.T) dropWorld {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	w := dropWorld{s: s, ids: map[string]string{}, at: time.Unix(0, 1_000_000)}
	far := time.Now().Add(time.Hour)
	for _, o := range []string{"d", "acme"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		sc := everyApp(s, o)
		for _, name := range []string{"galerie", "shop"} {
			a, err := sc.EnsureApp(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			w.ids[o+"/"+name] = a.ID
		}
		gal, shop := w.ids[o+"/galerie"], w.ids[o+"/shop"]
		org := func(role string) RoleBinding { return RoleBinding{RoleID: role, ScopeKind: ScopeKindOrg} }
		app := func(role, id string) RoleBinding {
			return RoleBinding{RoleID: role, ScopeKind: ScopeKindApp, ScopeID: id}
		}
		for acc, bs := range map[string][]RoleBinding{
			"owner": {org("owner")},
			"dee":   {app("deployer", gal)},
			"eve":   {org("viewer"), app("deployer", gal)},
			"fay":   {app("deployer", gal), app("viewer", shop)},
			"gus":   {app("viewer", gal), app("deployer", gal)},
		} {
			if err := sc.SetBindings(ctx, acc, bs); err != nil {
				t.Fatal(err)
			}
		}
		for _, tok := range []APIToken{
			{ID: o + "-tok-galerie", Name: "ci-deploy", Apps: []string{gal}},
			{ID: o + "-tok-both", Name: "both", Apps: []string{gal, shop}},
			{ID: o + "-tok-shop", Name: "shop-only", Apps: []string{shop}},
			{ID: o + "-tok-every", Name: "every"},
			{ID: o + "-tok-none", Name: "none", Apps: []string{}},
		} {
			tok.Hash, tok.OrgID, tok.AccountID, tok.Kind, tok.Scopes = "h-"+tok.ID, o, "owner", "integration", []string{"read"}
			if _, err := sc.PutAPIToken(ctx, tok); err != nil {
				t.Fatal(err)
			}
		}
		for _, g := range []AgentGrant{
			{ID: o + "-grant-galerie", Apps: []string{gal}},
			{ID: o + "-grant-both", Apps: []string{shop, gal}},
			{ID: o + "-grant-every"},
		} {
			g.OrgID, g.AccountID, g.ClientID, g.Scopes, g.ExpiresAt = o, "eve", "client-"+g.ID, []string{"read"}, far
			if err := sc.PutGrant(ctx, g); err != nil {
				t.Fatal(err)
			}
			if _, err := sc.PutAPIToken(ctx, APIToken{ID: g.ID + "-agent", Hash: "h-" + g.ID + "-agent", AccountID: "eve",
				Kind: "agent", Name: "agent:" + g.ClientID, Scopes: []string{"read"}, GrantID: g.ID, ExpiresAt: far}); err != nil {
				t.Fatal(err)
			}
			if err := s.PutRefresh(ctx, "r-"+g.ID, g.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.PutCode(ctx, OAuthCode{Hash: "c-" + g.ID, Kind: "code", ClientID: g.ClientID, OrgID: o, AccountID: "eve",
				State: "approved", GrantID: g.ID, ExpiresAt: far, Apps: g.Apps}); err != nil {
				t.Fatal(err)
			}
		}
		for name, apps := range map[string][]string{"galerie": {gal}, "both": {gal, shop}, "shop": {shop}, "every": nil} {
			if err := sc.PutInvite(ctx, Invite{Hash: "i-" + o + "-" + name, Role: "viewer", CreatedBy: "owner", Apps: apps, ExpiresAt: far}); err != nil {
				t.Fatal(err)
			}
			// A consent under way: no grant yet.
			if err := s.PutCode(ctx, OAuthCode{Hash: "pc-" + o + "-" + name, Kind: "device", ClientID: "c", OrgID: o, AccountID: "eve",
				State: "approved", ExpiresAt: far, Apps: apps}); err != nil {
				t.Fatal(err)
			}
		}
		for id, h := range map[string]struct{ app, state, grant string }{
			"pending": {gal, "pending", "every"}, "approved": {gal, "approved", "every"}, "used": {gal, "used", "every"},
			"of-grant": {gal, "pending", "galerie"}, "shop": {shop, "pending", "every"},
		} {
			hold := ApprovalHold{ID: o + "-hold-" + id, OrgID: o, GrantID: o + "-grant-" + h.grant, AccountID: "eve", Method: "M",
				RequestHash: "x", State: h.state, CreatedAt: w.at, ExpiresAt: far, AppID: h.app}
			if h.state != "pending" {
				hold.DecidedAt = w.at
			}
			if err := putHold(s, ctx, hold); err != nil {
				t.Fatal(err)
			}
		}
	}
	return w
}

// access is everything of an organisation the drop may touch, as rows.
type access struct {
	Bindings map[string][]RoleBinding // account -> bindings
	Members  []string
	Tokens   map[string][]string // id -> app limit (nil: every app)
	Grants   map[string][]string
	Invites  []string
	Codes    []string
	Refresh  []string
	Holds    map[string]string // id -> state
}

func (w dropWorld) access(t *testing.T, org string) access {
	t.Helper()
	ctx := context.Background()
	sc := everyApp(w.s, org)
	a := access{Bindings: map[string][]RoleBinding{}, Tokens: map[string][]string{}, Grants: map[string][]string{}, Holds: map[string]string{}}
	ms, err := sc.Members(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		a.Members = append(a.Members, m.AccountID)
		bs, err := sc.Bindings(ctx, m.AccountID)
		if err != nil {
			t.Fatal(err)
		}
		for i := range bs {
			bs[i].CreatedAt = time.Time{}
		}
		a.Bindings[m.AccountID] = bs
	}
	toks, err := sc.APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range toks {
		a.Tokens[tok.ID] = tok.Apps
	}
	gs, err := sc.Grants(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		a.Grants[g.ID] = g.Apps
	}
	strs := func(q string) []string {
		rows, err := w.s.q.QueryContext(ctx, q, org)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		slices.Sort(out)
		return out
	}
	a.Invites = strs(`SELECT hash FROM invites WHERE org_id=?`)
	a.Codes = strs(`SELECT hash FROM oauth_codes WHERE org_id=?`)
	a.Refresh = strs(`SELECT hash FROM refresh_tokens WHERE grant_id IN (SELECT id FROM agent_grants WHERE org_id=?)`)
	hs, err := sc.Holds(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		a.Holds[h.ID] = h.State
	}
	return a
}

func TestMoveDropsSourceAppBindings(t *testing.T) {
	w := newDropWorld(t)
	ctx := context.Background()
	gal, shop := w.ids["d/galerie"], w.ids["d/shop"]
	d, err := everyApp(w.s, "d").DropAppAccess(ctx, gal, w.at)
	if err != nil {
		t.Fatal(err)
	}
	wantBindings := []DroppedBinding{{"dee", "deployer"}, {"eve", "deployer"}, {"fay", "deployer"}, {"gus", "deployer"}, {"gus", "viewer"}}
	if !reflect.DeepEqual(d.Bindings, wantBindings) {
		t.Errorf("dropped bindings %v, want %v", d.Bindings, wantBindings)
	}
	// dee and gus held galerie alone; eve keeps the organisation, fay shop.
	if want := []string{"dee", "gus"}; !reflect.DeepEqual(d.Orphans, want) {
		t.Errorf("orphans %v, want %v", d.Orphans, want)
	}
	after := w.access(t, "d")
	want := map[string][]RoleBinding{
		"owner": {{OrgID: "d", PrincipalKind: PrincipalAccount, PrincipalID: "owner", RoleID: "owner", ScopeKind: ScopeKindOrg}},
		"eve":   {{OrgID: "d", PrincipalKind: PrincipalAccount, PrincipalID: "eve", RoleID: "viewer", ScopeKind: ScopeKindOrg}},
		"fay":   {{OrgID: "d", PrincipalKind: PrincipalAccount, PrincipalID: "fay", RoleID: "viewer", ScopeKind: ScopeKindApp, ScopeID: shop}},
		"dee":   nil,
		"gus":   nil,
	}
	if !reflect.DeepEqual(after.Bindings, want) {
		t.Errorf("bindings after the drop %+v, want %+v", after.Bindings, want)
	}
	// The orphans stay members: the caller removes them (removeMember).
	if want := []string{"dee", "eve", "fay", "gus", "owner"}; !reflect.DeepEqual(after.Members, want) {
		t.Errorf("members after the drop %v, want %v", after.Members, want)
	}
}

// TestMoveNeverWidensALimit is Review Focus 2: a token, agent grant,
// invite or code whose app limit holds the moved app is gone, whatever
// else the limit held; nothing is left with a narrower (or empty) limit.
func TestMoveNeverWidensALimit(t *testing.T) {
	w := newDropWorld(t)
	ctx := context.Background()
	gal := w.ids["d/galerie"]
	before := w.access(t, "d")
	d, err := everyApp(w.s, "d").DropAppAccess(ctx, gal, w.at)
	if err != nil {
		t.Fatal(err)
	}
	after := w.access(t, "d")

	wantTokens := map[string]string{"d-tok-galerie": "ci-deploy", "d-tok-both": "both"}
	if !reflect.DeepEqual(d.Tokens, wantTokens) {
		t.Errorf("dropped tokens %v, want %v", d.Tokens, wantTokens)
	}
	if want := []string{"d-grant-both", "d-grant-galerie"}; !reflect.DeepEqual(d.Grants, want) {
		t.Errorf("dropped grants %v, want %v", d.Grants, want)
	}
	// The grants' agent tokens carry no limit of their own: listed with
	// their grants, so a plan over Dropped names every token that goes.
	shop := []string{w.ids["d/shop"]}
	if want := map[string][]string{"d-tok-both": shop, "d-grant-both": shop, inviteRef("i-d-both"): shop}; !reflect.DeepEqual(d.Also, want) {
		t.Errorf("what is dropped also serves %v, want %v", d.Also, want)
	}
	if want := []string{"d-grant-both-agent", "d-grant-galerie-agent"}; !reflect.DeepEqual(d.GrantTokens, want) {
		t.Errorf("dropped grant tokens %v, want %v", d.GrantTokens, want)
	}
	if want := []string{inviteRef("i-d-both"), inviteRef("i-d-galerie")}; !sameSet(d.Invites, want) || !slices.IsSorted(d.Invites) {
		t.Errorf("dropped invites %v, want %v sorted", d.Invites, want)
	}
	for _, ref := range d.Invites {
		if ref == "i-d-both" || ref == "i-d-galerie" {
			t.Errorf("an invite's hash is listed: %q", ref)
		}
	}

	// Gone: the limits that held galerie, and what each grant issued.
	for _, id := range []string{"d-tok-galerie", "d-tok-both", "d-grant-galerie-agent", "d-grant-both-agent"} {
		if _, ok := after.Tokens[id]; ok {
			t.Errorf("token %s survived the drop", id)
		}
	}
	for _, id := range []string{"d-grant-galerie", "d-grant-both"} {
		if _, ok := after.Grants[id]; ok {
			t.Errorf("grant %s survived the drop", id)
		}
	}
	wantInvites := []string{"i-d-every", "i-d-shop"}
	if !reflect.DeepEqual(after.Invites, wantInvites) {
		t.Errorf("invites after the drop %v, want %v", after.Invites, wantInvites)
	}
	wantCodes := []string{"c-d-grant-every", "pc-d-every", "pc-d-shop"}
	if !reflect.DeepEqual(after.Codes, wantCodes) {
		t.Errorf("codes after the drop %v, want %v", after.Codes, wantCodes)
	}
	if want := []string{"r-d-grant-every"}; !reflect.DeepEqual(after.Refresh, want) {
		t.Errorf("refresh tokens after the drop %v, want %v", after.Refresh, want)
	}

	// Kept, each exactly as it was: no limit was narrowed or emptied, so no
	// token or grant reaches more apps than before, and none reaches the
	// moved app.
	for _, kept := range []struct {
		what   string
		before map[string][]string
		after  map[string][]string
	}{{"token", before.Tokens, after.Tokens}, {"grant", before.Grants, after.Grants}} {
		for id, apps := range kept.after {
			was, ok := kept.before[id]
			if !ok {
				t.Errorf("%s %s appeared", kept.what, id)
				continue
			}
			if !reflect.DeepEqual(apps, was) || (apps == nil) != (was == nil) {
				t.Errorf("%s %s's limit went from %#v to %#v", kept.what, id, was, apps)
			}
			if slices.Contains(apps, gal) {
				t.Errorf("%s %s still names the moved app", kept.what, id)
			}
		}
	}
	for _, id := range []string{"d-tok-shop", "d-tok-every", "d-tok-none", "d-grant-every-agent"} {
		if _, ok := after.Tokens[id]; !ok {
			t.Errorf("token %s was dropped, and its limit never held the moved app", id)
		}
	}
	if _, ok := after.Grants["d-grant-every"]; !ok {
		t.Error("the grant on every app was dropped")
	}
	if got := after.Tokens["d-tok-none"]; got == nil || len(got) != 0 {
		t.Errorf("the token limited to no app now reads %#v", got)
	}

	// Holds: the moved app's pending and approved ones expired (one of a
	// dropped grant, too); a used one and another app's are untouched.
	if d.Holds != 3 {
		t.Errorf("expired %d holds, want 3", d.Holds)
	}
	wantHolds := map[string]string{"d-hold-pending": "expired", "d-hold-approved": "expired", "d-hold-of-grant": "expired",
		"d-hold-used": "used", "d-hold-shop": "pending"}
	if !reflect.DeepEqual(after.Holds, wantHolds) {
		t.Errorf("holds after the drop %v, want %v", after.Holds, wantHolds)
	}
	h, err := w.s.Hold(ctx, "d-hold-of-grant")
	if err != nil {
		t.Fatal(err)
	}
	if !h.DecidedAt.Equal(w.at) {
		t.Errorf("the dropped grant's pending hold expired at %v, want %v (ExpireAppHolds)", h.DecidedAt, w.at)
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func TestAppAccessMatchesDrop(t *testing.T) {
	w := newDropWorld(t)
	ctx := context.Background()
	gal := w.ids["d/galerie"]
	sc := everyApp(w.s, "d")
	before := w.access(t, "d")
	planned, err := sc.AppAccess(ctx, gal)
	if err != nil {
		t.Fatal(err)
	}
	again, err := sc.AppAccess(ctx, gal)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(planned, again) {
		t.Errorf("AppAccess is not stable: %+v then %+v", planned, again)
	}
	if !reflect.DeepEqual(w.access(t, "d"), before) {
		t.Fatal("AppAccess changed the organisation's access")
	}

	// In the caller's transaction: nothing of it is committed when the
	// caller fails after it.
	errAfter := errors.New("the caller fails after the drop")
	err = w.s.Tx(ctx, func(tx *Store) error {
		d, err := sc.In(tx).DropAppAccess(ctx, gal, w.at)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(d, planned) {
			t.Errorf("the drop in a transaction did %+v, the plan said %+v", d, planned)
		}
		return errAfter
	})
	if !errors.Is(err, errAfter) {
		t.Fatalf("transaction: %v", err)
	}
	if !reflect.DeepEqual(w.access(t, "d"), before) {
		t.Fatal("a drop in a rolled-back transaction left changes")
	}

	dropped, err := sc.DropAppAccess(ctx, gal, w.at)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dropped, planned) {
		t.Errorf("DropAppAccess did %+v, AppAccess said %+v", dropped, planned)
	}
	// Dropped twice: nothing left to drop but the orphans' membership,
	// which the caller removes.
	left, err := sc.AppAccess(ctx, gal)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(left, Dropped{}) {
		t.Errorf("after the drop, AppAccess still finds %+v", left)
	}
}

func TestDropsStayInOrg(t *testing.T) {
	w := newDropWorld(t)
	ctx := context.Background()
	acme := w.access(t, "acme")
	shopOnly := w.s.For(NewScope("d", AppSet{IDs: []string{w.ids["d/shop"]}}))
	galOnly := w.s.For(NewScope("d", AppSet{IDs: []string{w.ids["d/galerie"]}}))
	for what, call := range map[string]func() (Dropped, error){
		"acme's galerie, dropped": func() (Dropped, error) { return everyApp(w.s, "d").DropAppAccess(ctx, w.ids["acme/galerie"], w.at) },
		"acme's galerie, read":    func() (Dropped, error) { return everyApp(w.s, "d").AppAccess(ctx, w.ids["acme/galerie"]) },
		"no app":                  func() (Dropped, error) { return everyApp(w.s, "d").DropAppAccess(ctx, "", w.at) },
		"an unknown app":          func() (Dropped, error) { return everyApp(w.s, "d").AppAccess(ctx, "nope") },
	} {
		if d, err := call(); !errors.Is(err, ErrNotFound) || !reflect.DeepEqual(d, Dropped{}) {
			t.Errorf("%s: %+v, %v; want not found", what, d, err)
		}
	}
	// A handle on some apps does not drop the organisation's access.
	for what, call := range map[string]func() (Dropped, error){
		"a handle on shop":    func() (Dropped, error) { return shopOnly.DropAppAccess(ctx, w.ids["d/galerie"], w.at) },
		"a handle on galerie": func() (Dropped, error) { return galOnly.DropAppAccess(ctx, w.ids["d/galerie"], w.at) },
		"a read on galerie":   func() (Dropped, error) { return galOnly.AppAccess(ctx, w.ids["d/galerie"]) },
	} {
		if d, err := call(); !errors.Is(err, ErrOutOfScope) || !reflect.DeepEqual(d, Dropped{}) {
			t.Errorf("%s: %+v, %v; want out of scope", what, d, err)
		}
	}
	if _, err := everyApp(w.s, "d").DropAppAccess(ctx, w.ids["d/galerie"], w.at); err != nil {
		t.Fatal(err)
	}
	if got := w.access(t, "acme"); !reflect.DeepEqual(got, acme) {
		t.Errorf("acme's access changed:\nbefore %+v\nafter  %+v", acme, got)
	}
}
