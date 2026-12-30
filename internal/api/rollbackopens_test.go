package api

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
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
	if !errors.Is(err, errRollbackUndecided) || !strings.Contains(err.Error(), `app "shop"`) || !strings.Contains(err.Error(), "puts back") {
		t.Errorf("an app the old database can't apply: %v, want undecided, naming shop and the old database", err)
	}
}

// An app moved since the upgrade keeps its id, not its organisation: its
// list is named, with the app as it is now and as the database put back has
// it. A domain another app serves openly in the database put back is named
// too, with that app.
func TestRollbackOpensFollowsAMovedAppAndADomain(t *testing.T) {
	ctx := context.Background()
	r := newMoveRig(t, nil)
	backPath := filepath.Join(t.TempDir(), "back.db")
	if err := r.st.Backup(ctx, backPath); err != nil {
		t.Fatal(err)
	}
	back, err := store.Open(backPath, store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	r.move(t, "perline")
	listed := accessValue{allow: []spec.AllowEntry{{IPs: []string{"203.0.113.0/24"}}}}.encode()
	if err := allApps(r.st, r.acme.ID).PutOverride(ctx, "perline", accessPath("caddy"), listed, "test"); err != nil {
		t.Fatal(err)
	}
	got, err := RollbackOpens(ctx, r.st, back)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Org != "acme" || got[0].App != "perline" || got[0].Service != "caddy" ||
		got[0].ThenOrg == "acme" || got[0].ThenApp != "galerie" || got[0].ThenDomain != "galerie.example.net" {
		t.Fatalf("a moved app: opens %+v, want acme's perline, galerie of the default organisation then", got)
	}

	// The same domain, served by another app now: the one the database put
	// back serves it openly.
	if err := allApps(r.st, r.acme.ID).PutOverride(ctx, "perline", "caddy.expose.domain", "moved.example.net", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Deploy(ctx, OwnerActor(r.acme.ID, SourceCLI), "shop", DeployRequest{Spec: ipsSpec("shop", "galerie.example.net")}); err != nil {
		t.Fatal(err)
	}
	got, err = RollbackOpens(ctx, r.st, back)
	if err != nil {
		t.Fatal(err)
	}
	var shop *Opening
	for i := range got {
		if got[i].App == "shop" {
			shop = &got[i]
		}
	}
	if shop == nil || shop.ThenApp != "galerie" || shop.ThenDomain != "galerie.example.net" {
		t.Errorf("a domain galerie served before: opens %+v, want shop's web, galerie's then", got)
	}
}

// What the database put back serves nowhere: a service (or route) served
// now whose app the old database lacks, and whose domain it serves nothing
// on, is named as stopped, with or without a list; one it serves is not.
func TestRollbackStopsNamesWhatIsNoLongerServed(t *testing.T) {
	ctx := context.Background()
	b := newReleaseBox(t, "v0_20_5")
	back, _, _ := openRelease(t, "v0_20_5", nil)
	b.start(t)
	owner := OwnerActor(org, SourceCLI)
	if _, err := b.svc.Deploy(ctx, owner, "office", DeployRequest{Spec: exposedSpec("office", "office.example.test")}); err != nil {
		t.Fatal(err)
	}
	look, err := RollbackCompare(ctx, b.st, back)
	if err != nil {
		t.Fatal(err)
	}
	if len(look.Stops) != 1 || look.Stops[0].App != "office" || look.Stops[0].Service != "web" || look.Stops[0].Domain != "office.example.test" || look.Stops[0].Org == "" {
		t.Fatalf("an app made since the upgrade: stops %+v, want office's web", look.Stops)
	}
	if len(look.Opens) != 0 {
		t.Errorf("an app with no list opens %+v", look.Opens)
	}
	// A list on it is no opening (nothing serves it after), and it is still
	// stopped.
	if _, err := b.svc.Deploy(ctx, owner, "office", DeployRequest{Spec: ipsSpec("office", "office.example.test")}); err != nil {
		t.Fatal(err)
	}
	if look, err = RollbackCompare(ctx, b.st, back); err != nil || len(look.Opens) != 0 || len(look.Stops) != 1 {
		t.Errorf("with a list: %+v, %v", look, err)
	}
}

// A domain changed since the upgrade stops being served, though the database
// put back has its service: the old domain is served instead.
func TestRollbackStopsNamesAMovedDomain(t *testing.T) {
	ctx := context.Background()
	r := newMoveRig(t, nil)
	backPath := filepath.Join(t.TempDir(), "back.db")
	if err := r.st.Backup(ctx, backPath); err != nil {
		t.Fatal(err)
	}
	back, err := store.Open(backPath, store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	before, err := RollbackCompare(ctx, r.st, back)
	if err != nil || len(before.Stops) != 0 {
		t.Fatalf("nothing changed: %+v, %v", before.Stops, err)
	}
	r.move(t, "perline")
	if err := allApps(r.st, r.acme.ID).PutOverride(ctx, "perline", "caddy.expose.domain", "moved.example.net", "test"); err != nil {
		t.Fatal(err)
	}
	look, err := RollbackCompare(ctx, r.st, back)
	if err != nil {
		t.Fatal(err)
	}
	if len(look.Stops) != 1 || look.Stops[0].App != "perline" || look.Stops[0].Service != "caddy" || look.Stops[0].Domain != "moved.example.net" {
		t.Errorf("a moved domain: stops %+v, want perline's caddy on moved.example.net", look.Stops)
	}
}
