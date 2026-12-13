package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// hostsOf is every assigned host, by host.
func hostsOf(t *testing.T, f *fixture) []store.HostAssignment {
	t.Helper()
	hs, err := f.st.HostAssignments(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

// assignOp assigns host to org as the default organisation's operator.
func assignOp(f *fixture, host, org string, subtree bool) error {
	_, err := f.srv.Service().AssignHost(context.Background(), grantOp(), host, HostAssignRequest{Org: org, Subtree: subtree})
	return err
}

// The three routes are an operator's: an owner without the flag is
// refused, an operator is admitted, an agent never (even an operator's).
func TestAssignHostOperatorOnly(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	ctx := context.Background()
	if _, err := f.st.CreateOrg(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	full := []string{"read", "deploy", "write", "secrets", "admin"}
	owner := putMember(t, f.st, org, "olga", RoleOwner, false)
	ownerTok := putToken(t, f.st, org, owner.ID, kindPersonal, "laptop", full, time.Time{})
	op := putMember(t, f.st, org, "opal", RoleOwner, true)
	opTok := putToken(t, f.st, org, op.ID, kindPersonal, "laptop", full, time.Time{})
	opAgent := putAgent(t, f.st, org, op.ID, full, time.Time{})
	routes := []struct{ method, path, body string }{
		{http.MethodGet, "/v1/platform/hosts", ""},
		{http.MethodPut, "/v1/platform/hosts/perline.example.net", `{"org":"acme"}`},
		{http.MethodDelete, "/v1/platform/hosts/perline.example.net", ""},
	}
	for _, tok := range []string{ownerTok, opAgent.Token} {
		for _, r := range routes {
			if code := nodeCall(t, f, r.method, r.path, tok, r.body, nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Errorf("%s %s by a non-operator or an agent = %d, want refused", r.method, r.path, code)
			}
		}
	}
	if hs := hostsOf(t, f); len(hs) != 0 {
		t.Fatalf("a refused caller assigned %+v", hs)
	}
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusNoContent} {
		r := routes[i]
		if code := nodeCall(t, f, r.method, r.path, opTok, r.body, nil); code != want {
			t.Errorf("%s %s by an operator = %d, want %d", r.method, r.path, code, want)
		}
		if i == 1 {
			if hs := hostsOf(t, f); len(hs) != 1 || hs[0].Host != "perline.example.net" {
				t.Errorf("after the operator's assign: %+v", hs)
			}
		}
	}
	if hs := hostsOf(t, f); len(hs) != 0 {
		t.Errorf("the operator's unassign left %+v", hs)
	}

	// The service refuses an agent holding the operator flag outright.
	a := operatorOf(org)
	a.GrantID = "g-agent"
	_, err := f.srv.Service().AssignHost(ctx, a, "perline.example.net", HostAssignRequest{Org: "acme"})
	wantKind(t, "an operator's agent assigns", err, KindForbidden)
	if err.Error() != "forbidden: agents cannot assign hostnames; ask the person to do it" {
		t.Errorf("refusal %q", err)
	}
	wantKind(t, "an operator's agent unassigns", f.srv.Service().UnassignHost(ctx, a, "perline.example.net"), KindForbidden)
}

// Every refusal of an assignment, text exact; nothing is stored or
// audited by one. The same host to the same organisation again updates
// its subtree.
func TestAssignHostChecks(t *testing.T) {
	ctx := context.Background()

	// Cloudflare off in the default organisation.
	off := newFixture(t, time.Second)
	if _, err := off.st.CreateOrg(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	err := assignOp(off, "perline.example.net", "acme", false)
	wantKind(t, "Cloudflare off", err, KindInvalid)
	if want := "Cloudflare is off on this box (the default organisation's cloudflare.enabled): a host is assigned only in a zone the box manages"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}

	f, acme := twoOrgs(t, true)
	beta, err := f.st.CreateOrg(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	before := hostsOf(t, f)
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	for _, c := range []struct {
		what, host, org string
		subtree         bool
		kind            Kind
		want            string
	}{
		{"not a hostname", "*.example.net", "acme", false, KindInvalid,
			`"*.example.net" is not a hostname such as app.example.com (no wildcard, scheme, port or path; --subtree assigns the names under it)`},
		{"no managed zone", "perline.elsewhere.org", "acme", false, KindInvalid,
			"perline.elsewhere.org is in no zone the box manages (the default organisation's cloudflare.zones)"},
		{"unknown organisation", "perline.example.net", "nobody", false, KindNotFound, `organisation "nobody" not found`},
		{"the default organisation", "perline.example.net", "default", false, KindInvalid,
			"default is the default organisation: it serves the box's zones without an assignment"},
		{"served by the default organisation", "Galerie.Example.net.", "acme", false, KindConflict,
			"galerie.example.net is served by the default organisation's app galerie; change its domain first"},
		{"a subtree over a served host", "galerie.example.net", "acme", true, KindConflict,
			"galerie.example.net is served by the default organisation's app galerie; change its domain first"},
	} {
		err := assignOp(f, c.host, c.org, c.subtree)
		wantKind(t, c.what, err, c.kind)
		if err.Error() != c.want {
			t.Errorf("%s: refusal %q, want %q", c.what, err, c.want)
		}
	}

	// Overlaps, whichever organisation holds the other.
	if err := assignOp(f, "perline.example.net", "acme", false); err != nil {
		t.Fatal(err)
	}
	if err := assignOp(f, "x.apps.example.net", "acme", false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, host, org string
		subtree         bool
		want            string
	}{
		{"the same host to beta", "PERLINE.example.net", "beta", false, "perline.example.net is assigned to acme; unassign it first"},
		{"a subtree over acme's host, to beta", "apps.example.net", "beta", true,
			"apps.example.net overlaps x.apps.example.net, assigned to acme; unassign it first"},
		{"a subtree over its own host, to acme", "apps.example.net", "acme", true,
			"apps.example.net overlaps x.apps.example.net, assigned to acme; unassign it first"},
	} {
		err := assignOp(f, c.host, c.org, c.subtree)
		wantKind(t, c.what, err, KindConflict)
		if err.Error() != c.want {
			t.Errorf("%s: refusal %q, want %q", c.what, err, c.want)
		}
	}
	// acme again, now a subtree: idempotent, its subtree updated; then a
	// host under it is refused to beta.
	out, err := f.srv.Service().AssignHost(ctx, grantOp(), "perline.example.net", HostAssignRequest{Org: "acme", Subtree: true})
	if err != nil {
		t.Fatalf("acme again: %v", err)
	}
	if out.Host != "perline.example.net" || !out.Subtree || out.Org != "acme" || out.InUse {
		t.Errorf("acme again = %+v", out)
	}
	err = assignOp(f, "a.perline.example.net", "beta", false)
	wantKind(t, "a host under acme's subtree, to beta", err, KindConflict)
	if want := "a.perline.example.net overlaps perline.example.net (and every name under it), assigned to acme; unassign it first"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	hs := hostsOf(t, f)
	if len(hs) != len(before)+2 {
		t.Fatalf("assignments %+v; want acme's two besides %+v", hs, before)
	}
	for _, h := range hs {
		if h.Org != acme.ID {
			t.Errorf("%s assigned to %s", h.Host, h.Org)
		}
		if h.Host == "perline.example.net" && !h.Subtree {
			t.Error("acme's second assignment did not update its subtree")
		}
	}
	if n := len(platformEntries(t, f, "host.assign")); n != 3 {
		t.Errorf("platform log holds %d host.assign, want 3 (refusals are not audited)", n)
	}
	if es := auditEntries(t, f, beta.ID, "host.assign"); len(es) != 0 {
		t.Errorf("beta's log holds %+v", es)
	}

	// The public entry's hostname, as itself or under a subtree.
	p := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = newFakeCloudflare()
		o.Settings["public.hostname"] = "sg.example.com"
	})
	if _, err := p.st.CreateOrg(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host    string
		subtree bool
		kind    Kind
		want    string
	}{
		{"sg.example.com", false, KindConflict, "sg.example.com is the public entry's hostname (public.hostname): the box serves it"},
		{"sg.example.com", true, KindConflict, "sg.example.com is the public entry's hostname (public.hostname): the box serves it"},
		// A zone is never assigned (ruling T12-1), the public entry's or not.
		{"example.com", true, KindInvalid, "example.com is a zone the box manages, not a host in it: assign a host under it (a subtree with --subtree)"},
	} {
		err := assignOp(p, c.host, "acme", c.subtree)
		wantKind(t, "the public hostname "+c.host, err, c.kind)
		if err.Error() != c.want {
			t.Errorf("refusal %q, want %q", err, c.want)
		}
	}
	if hs := hostsOf(t, p); len(hs) != 0 {
		t.Errorf("refused assignments stored: %+v", hs)
	}
}

// An assignment is in the platform log naming host, subtree and
// organisation, and in the organisation's log naming the host alone; the
// default organisation's and beta's logs hold none.
func TestAssignAuditedInBothLogs(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	beta, err := f.st.CreateOrg(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := assignOp(f, "apps.example.net", "acme", true); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Service().UnassignHost(ctx, grantOp(), "apps.example.net"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"host.assign", "host.unassign"} {
		es := platformEntries(t, f, action)
		if len(es) != 1 || es[0].Target != "apps.example.net" || es[0].Data["host"] != "apps.example.net" ||
			es[0].Data["subtree"] != true || es[0].Data["org"] != "acme" {
			t.Errorf("platform log %s = %+v; want one, {host: apps.example.net, subtree: true, org: acme}", action, es)
		}
		own := auditEntries(t, f, acme.ID, action)
		if len(own) != 1 || own[0].Data["host"] != "apps.example.net" || own[0].Data["subtree"] != true || len(own[0].Data) != 2 {
			t.Errorf("acme's log %s = %+v; want one, {host: apps.example.net, subtree: true}", action, own)
		}
		for _, o := range []string{org, beta.ID} {
			if es := auditEntries(t, f, o, action); len(es) != 0 {
				t.Errorf("%s's log holds %s: %+v", o, action, es)
			}
		}
	}
}

// An unassign is refused while acme's app serves the host (by its stored
// spec, its fragment on the node), naming the app to the operator; once
// the app serves another host it goes through. An unknown host is
// KindNotFound.
func TestUnassignRefusedWhileUsed(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	if err := assignOp(f, "perline.example.net", "acme", false); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme.ID, "perline", exposedSpec("perline", "perline.example.net"), nil)
	if fs, err := appFragments(ctx, allApps(f.st, acme.ID), "perline"); err != nil || len(fs) == 0 {
		t.Fatalf("acme's perline fragments %+v, %v; want one", fs, err)
	}

	hs, err := svc.PlatformHosts(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	var listed *PlatformHost
	for i := range hs {
		if hs[i].Host == "perline.example.net" {
			listed = &hs[i]
		}
	}
	if listed == nil || listed.Org != "acme" || !listed.InUse || listed.CreatedBy != grantOp().Name {
		t.Errorf("platform hosts = %+v; want perline.example.net, acme's, in use", hs)
	}
	if n := len(platformEntries(t, f, "platform.hosts")); n != 1 {
		t.Errorf("platform.hosts audited %d times, want once", n)
	}

	err = svc.UnassignHost(ctx, grantOp(), "Perline.example.net.")
	wantKind(t, "unassign while acme serves it", err, KindConflict)
	if want := "acme still serves perline.example.net with its app perline; it must change its domain first"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if len(hostsOf(t, f)) == 0 || len(platformEntries(t, f, "host.unassign")) != 0 {
		t.Fatal("the refused unassign took the host or was audited")
	}

	deployAs(t, f, acme.ID, "perline", exposedSpec("perline", "perline.acme.test"), nil)
	if err := svc.UnassignHost(ctx, grantOp(), "perline.example.net"); err != nil {
		t.Fatalf("unassign once acme serves another host: %v", err)
	}
	for _, h := range hostsOf(t, f) {
		if h.Host == "perline.example.net" {
			t.Error("the host is still assigned")
		}
	}
	err = svc.UnassignHost(ctx, grantOp(), "perline.example.net")
	wantKind(t, "unassign again", err, KindNotFound)
	if want := `host "perline.example.net" is not assigned`; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if !strings.Contains(err.Error(), "perline.example.net") {
		t.Error("the refusal does not name the host")
	}
}

// M1: an assignment whose organisation is gone (deleted as it was
// assigned, by an older server or a race) is unassigned by host: the row
// goes, recorded in the platform log, rather than failing as an internal
// error that only SQL could clear.
func TestUnassignHostOfAGoneOrganisation(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	ctx := context.Background()
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "gone.example.com", Org: "o-gone",
		CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Service().UnassignHost(ctx, grantOp(), "gone.example.com"); err != nil {
		t.Fatalf("unassign of a gone organisation's host: %v", err)
	}
	if hs := hostsOf(t, f); len(hs) != 0 {
		t.Errorf("assignments left %+v", hs)
	}
	if es := platformEntries(t, f, "host.unassign"); len(es) != 1 || es[0].Target != "gone.example.com" {
		t.Errorf("platform host.unassign entries %+v", es)
	}
}
