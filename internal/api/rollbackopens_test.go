package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A rollback to the database from before the upgrade serves to everybody
// what a list closes now: RollbackOpens names each such service by its
// organisation, app, service and domain, and nothing of its list; with no
// list now it names nothing; a list the old database has too is no opening;
// an app that can't be read in either database is an error naming it.
func TestRollbackOpensNamesWhatAListClosesNow(t *testing.T) {
	ctx := context.Background()
	b := newReleaseBox(t, "v0_20_5") // now: the box upgraded from v0.20.5
	back, _, _ := openRelease(t, "v0_20_5", nil)
	b.start(t)
	owner := OwnerActor(org, SourceCLI)
	const shop = "shop.example.test"
	opens := func(what string) []Opening {
		t.Helper()
		got, err := RollbackOpens(ctx, b.st, back)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return got
	}
	if got := opens("no list"); len(got) != 0 {
		t.Errorf("no list now, yet it opens %+v", got)
	}

	// A list in the file, deployed after the upgrade.
	if _, err := b.svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: ipsSpec("shop", shop)}); err != nil {
		t.Fatal(err)
	}
	got := opens("a list in the file")
	if len(got) != 1 || got[0].App != "shop" || got[0].Service != "web" || got[0].Domain != shop || got[0].Org == "" {
		t.Fatalf("a list deployed after the upgrade: opens %+v, want shop's web", got)
	}
	if s := fmt.Sprintf("%+v", got); strings.Contains(s, "203.0.113") || strings.Contains(s, "GATE") {
		t.Errorf("an opening names its list: %s", s)
	}

	// A list set without a commit (an override) counts the same.
	if _, err := b.svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: exposedSpec("shop", shop)}); err != nil {
		t.Fatal(err)
	}
	deployDone(t, b.st, org, "shop")
	if got := opens("the list taken away"); len(got) != 0 {
		t.Errorf("no list now, yet it opens %+v", got)
	}
	if _, err := b.svc.SetAccess(ctx, owner, "shop", "web", listOf(AccessEntry{IPs: []string{"203.0.113.0/24"}})); err != nil {
		t.Fatal(err)
	}
	if got := opens("an override"); len(got) != 1 || got[0].Service != "web" {
		t.Errorf("a list set in the dashboard: opens %+v, want shop's web", got)
	}

	// A token's list: what is named holds neither its name, its header nor
	// its value.
	const value = "tok-value-7f3a9c1e"
	if _, err := b.svc.SetSecret(ctx, owner, "shop", "GATEKEY", value); err != nil {
		t.Fatal(err)
	}
	// Stored as the dashboard stores it: the fixture's node can't check
	// tokens, so SetAccess would refuse.
	tokenList := accessValue{allow: []spec.AllowEntry{{Token: "GATEKEY", Header: "X-Gate-Hdr"}}}.encode()
	if err := b.st.For(store.NewScope(org, store.AppSet{All: true})).PutOverride(ctx, "shop", accessPath("web"), tokenList, "test"); err != nil {
		t.Fatal(err)
	}
	got = opens("a token")
	if len(got) != 1 || got[0].Service != "web" {
		t.Errorf("a token's list: opens %+v, want shop's web", got)
	}
	for _, s := range []string{value, "GATEKEY", "X-Gate-Hdr", "203.0.113"} {
		if strings.Contains(fmt.Sprintf("%+v", got), s) {
			t.Errorf("an opening holds %q: %+v", s, got)
		}
	}

	// An app the old database can't apply: what it would serve can't be told.
	if err := back.For(store.NewScope(org, store.AppSet{All: true})).PutOverride(ctx, "shop", "ghost.expose.domain", "ghost.example.test", "test"); err != nil {
		t.Fatal(err)
	}
	_, err := RollbackOpens(ctx, b.st, back)
	if !errors.Is(err, errRollbackUndecided) || !strings.Contains(err.Error(), "app shop") || !strings.Contains(err.Error(), "puts back") {
		t.Errorf("an app the old database can't apply: %v, want undecided, naming shop and the old database", err)
	}
}
