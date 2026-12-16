package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Assigned hosts in deploys, DNS and the UI (A2b Task 13): a host an
// operator assigned to an organisation is published with the box's
// Cloudflare, tunnel and Caddy; the default organisation cannot change it
// while the assignment stands; the organisation never sees the box's
// credentials.

const (
	perlineHost = "perline.example.net"              // in the box's zone example.net
	boxAccount  = "c0ffeec0ffeec0ffeec0ffeec0ffee00" // the box's account id, a canary
	boxCFToken  = "cf-b0x-t0ken-canary"              // the box's API token, a canary
)

// assignedBox is the public-entry fixture's box (the default
// organisation's Cloudflare on, a fake client, the public listener) with
// acme granted the box node and perline.example.net assigned to it by an
// operator; acme's own Cloudflare is off.
func assignedBox(t *testing.T) (*fixture, *fakeCloudflare, store.Org) {
	t.Helper()
	ctx := context.Background()
	f, cf, _ := publicEntryFixture(t)
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": boxCFToken}, false)
	mustSaveSettings(t, f, map[string]any{"cloudflare.account_id": boxAccount}, false)
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := assignOp(f, perlineHost, "acme", false); err != nil {
		t.Fatal(err)
	}
	return f, cf, acme
}

// cfState is what the fake Cloudflare holds, copied.
func cfState(cf *fakeCloudflare) (ensured []string, routes []string, cnames map[string]string, deleted []string, reads int) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	cnames = map[string]string{}
	for k, v := range cf.cnames {
		cnames[k] = v
	}
	return slices.Clone(cf.ensured), slices.Clone(cf.ingress["tun-sheerglass-box"]), cnames, slices.Clone(cf.deleted), cf.reads
}

// logOf is org's audit log, every entry.
func logOf(t *testing.T, f *fixture, orgID string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, orgID), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// Review Focus 5: while perline.example.net is assigned to acme (and
// acme's app serves it), the default organisation cannot change its
// record: a dns delete of it, a deploy or domain set onto it, a zones save
// dropping its zone, a public hostname on it. Its own deploys and its
// public-entry save never rewrite the record, and the tunnel's routes keep
// the host. No refusal names acme.
func TestAssignedHostReadOnlyForDefaultOrg(t *testing.T) {
	f, cf, acme := assignedBox(t)
	ctx := context.Background()
	svc := f.srv.Service()
	d := operatorOf(org)
	deployAs(t, f, acme.ID, "perline", exposedSpec("perline", perlineHost), nil)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	if _, routes, _, _, _ := cfState(cf); !slices.Contains(routes, perlineHost) {
		t.Fatalf("acme's deploy did not route %s: %v", perlineHost, routes)
	}
	cf.mu.Lock()
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "rec-perline", ZoneID: zoneIDGalerie, Name: perlineHost, Type: "CNAME", Content: tunnelCNAME, Managed: true, Comment: ingress.ManagedComment}}}
	cf.ensured = nil
	cf.mu.Unlock()

	var refusals []error
	// dns delete of its record.
	err := svc.DeleteDNS(ctx, d, zoneIDGalerie, "rec-perline")
	wantBoundary(t, "d deletes the assigned record", err,
		"the record of perline.example.net belongs to a host an operator assigned to another organisation; it cannot be changed here", "acme", "perline ")
	refusals = append(refusals, err)
	// A deploy, and a domain set, onto it (any spelling).
	const onto = "domain perline.example.net is assigned to another organisation by an operator"
	for _, h := range []string{perlineHost, "Perline.Example.NET."} {
		_, err = svc.Deploy(ctx, d, "blog", DeployRequest{Spec: exposedSpec("blog", h)})
		wantBoundary(t, "d deploys onto "+h, err, onto, "acme")
		refusals = append(refusals, err)
		_, err = svc.PlanDomainChange(ctx, OwnerActor(org, "test"), "shop", "web", h)
		wantBoundary(t, "d plans a domain set onto "+h, err, onto, "acme")
		_, err = svc.SetDomain(ctx, d, "shop", "web", h, false)
		wantBoundary(t, "d sets a domain onto "+h, err, onto, "acme")
		refusals = append(refusals, err)
	}
	wantNothingStored(t, f, org, "blog")
	// A zones save without example.net, dry run or not.
	for _, dry := range []bool{true, false} {
		err = saveAs(t, f, d, map[string]any{"cloudflare.zones": []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}}}, dry)
		wantBoundary(t, "d drops example.net", err,
			"zone example.net holds hosts an operator assigned to other organisations; an operator unassigns them first (sheerglass platform hosts unassign)", "acme")
		refusals = append(refusals, err)
	}
	// The public hostname on it.
	err = saveAs(t, f, d, map[string]any{"public.mode": "tunnel", "public.hostname": perlineHost}, false)
	wantBoundary(t, "d's public hostname on it", err, "public.hostname: "+onto, "acme")
	refusals = append(refusals, err)
	for _, err := range refusals {
		if b, _ := json.Marshal(err); strings.Contains(string(b), "acme") || strings.Contains(err.Error(), "acme") {
			t.Errorf("refusal names acme: %v", err)
		}
	}
	ensured, _, _, deleted, _ := cfState(cf)
	if len(deleted) != 0 || len(ensured) != 0 {
		t.Errorf("refusals reached Cloudflare: deleted %v, ensured %v", deleted, ensured)
	}

	// d's own deploys and its public-entry save keep the host in the
	// tunnel's routes and never write its record.
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop2.example.test"), nil)
	ensured, routes, _, _, _ := cfState(cf)
	if slices.Contains(ensured, perlineHost) {
		t.Errorf("d's deploys wrote %s's record: %v", perlineHost, ensured)
	}
	if !slices.Contains(routes, perlineHost) || !slices.Contains(routes, "galerie.example.net") || !slices.Contains(routes, "shop2.example.test") ||
		slices.Contains(routes, "shop.example.test") {
		t.Errorf("the tunnel's routes after d's deploys = %v", routes)
	}
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	ensured, routes, _, _, _ = cfState(cf)
	if slices.Contains(ensured, perlineHost) || !slices.Contains(ensured, publicHost) {
		t.Errorf("the public-entry save wrote %v", ensured)
	}
	if want := []string{"galerie.example.net", perlineHost, publicHost, "shop2.example.test"}; !slices.Equal(routes, want) {
		t.Errorf("the tunnel's routes after the public-entry save = %v, want %v", routes, want)
	}

	// Once the operator unassigns it (acme moved off first), d may delete
	// the record.
	if err := assignOp(f, "other.example.net", "acme", false); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme.ID, "perline", exposedSpec("perline", "other.example.net"), nil)
	if err := svc.UnassignHost(ctx, grantOp(), perlineHost); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteDNS(ctx, d, zoneIDGalerie, "rec-perline"); err != nil {
		t.Errorf("d deletes the record once unassigned: %v", err)
	}
}

// The default organisation's deploy checks assignments in its transaction:
// an assignment committed after its checks refuses it there.
func TestDefaultOrgDeployOrderedAgainstAssign(t *testing.T) {
	f, _, _ := assignedBox(t)
	ctx := context.Background()
	svc := f.srv.Service()
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		if err := assignOp(f, "race.example.net", "acme", false); err != nil {
			t.Error(err)
		}
	}
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "blog", DeployRequest{Spec: exposedSpec("blog", "race.example.net")})
	svc.beforeDeployTx.Store(nil)
	wantBoundary(t, "d's deploy after the assignment", err, "domain race.example.net is assigned to another organisation by an operator", "acme")
	wantNothingStored(t, f, org, "blog")
}

// acme's app on its assigned host (acme's Cloudflare off): the box's
// client writes the CNAME in the box's zone to the box's tunnel, the box
// tunnel's routes list it, the one sg-caddy routes it; dns.change is in
// acme's log (with its app and deployment) and in the default
// organisation's (assigned, naming neither acme nor its app). A domain set
// onto another assigned host moves the route.
func TestAssignedHostPublishedWithBoxCredentials(t *testing.T) {
	f, cf, acme := assignedBox(t)
	ctx := context.Background()
	res := deployAs(t, f, acme.ID, "perline", exposedSpec("perline", perlineHost), nil)
	if len(res.Warnings) != 0 {
		t.Errorf("acme's deploy warns %q", res.Warnings)
	}
	cf.mu.Lock()
	target, zone := cf.cnames[perlineHost], cf.cnameZone[perlineHost]
	cf.mu.Unlock()
	if target != tunnelCNAME || zone != zoneIDGalerie {
		t.Errorf("the record of %s points at %q in zone %q, want %q in %q", perlineHost, target, zone, tunnelCNAME, zoneIDGalerie)
	}
	if _, routes, _, _, _ := cfState(cf); !slices.Equal(routes, []string{perlineHost}) {
		t.Errorf("the box tunnel's routes = %v", routes)
	}
	a, _ := storedAssignment(t, f)
	n := 0
	for _, c := range a.Containers {
		if c.Name == ingress.CaddyName {
			n++
		}
	}
	if _, conf := caddyJSON(t, a); n != 1 || !strings.Contains(conf, `"`+perlineHost+`"`) {
		t.Errorf("%d sg-caddy; its config routes %s: %v", n, perlineHost, strings.Contains(conf, perlineHost))
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), ingress.PlatformApp, ingress.TunnelTokenSecret); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme's vault holds a tunnel token: %v", err)
	}

	own := auditEntries(t, f, acme.ID, "dns.change")
	if len(own) != 1 || own[0].Data["host"] != perlineHost || own[0].Data["app"] != "perline" ||
		own[0].Data["deployment"] != res.DeploymentID || own[0].Data["outcome"] != "done" {
		t.Errorf("acme's dns.change = %+v", own)
	}
	var box []audit.Entry
	for _, e := range auditEntries(t, f, org, "dns.change") {
		if e.Target == perlineHost {
			box = append(box, e)
		}
	}
	if len(box) != 1 || box[0].Data["assigned"] != true || box[0].Data["outcome"] != "done" || box[0].Data["action"] != "ensure" {
		t.Errorf("d's dns.change of the assigned host = %+v", box)
	}
	for _, e := range box {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "acme") || strings.Contains(string(b), acme.ID) || e.Data["app"] != nil || e.Data["deployment"] != nil || e.App != "" {
			t.Errorf("d's entry names acme or its app: %s", b)
		}
	}

	// A domain set onto a second assigned host.
	if err := assignOp(f, "p2.example.net", "acme", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().SetDomain(ctx, OwnerActor(acme.ID, SourceCLI), "perline", "web", "p2.example.net", true); err != nil {
		t.Fatal(err)
	}
	if _, routes, cnames, deleted, _ := cfState(cf); !slices.Equal(routes, []string{"p2.example.net"}) || cnames["p2.example.net"] != tunnelCNAME || len(deleted) != 0 {
		t.Errorf("after the domain set: routes %v, cnames %v, deleted %v", routes, cnames, deleted)
	}
}

// acme never reads the box's Cloudflare token, its account id or its zone
// ids: not in its DNS, Settings, Status or deploy responses (failures at
// Cloudflare included), nor in its log. Its DNS view lists its assigned
// hosts from the store, without a Cloudflare call.
func TestAssignedOrgNeverSeesBoxCredentials(t *testing.T) {
	f, cf, acme := assignedBox(t)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(acme.ID, SourceCLI)
	canaries := []string{boxAccount, boxCFToken, zoneIDGalerie, tunnelToken}
	check := func(what string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range canaries {
			if strings.Contains(string(b), c) {
				t.Errorf("%s holds the box's %q: %s", what, c, b)
			}
		}
	}

	// A record that fails, and a tunnel that fails, with errors naming the
	// account and the zone (as Cloudflare's do).
	cf.mu.Lock()
	cf.dns[perlineHost] = fmt.Errorf("cloudflare: PUT /zones/%s/dns_records (account %s): HTTP 500", zoneIDGalerie, boxAccount)
	cf.mu.Unlock()
	res := deployAs(t, f, acme.ID, "perline", exposedSpec("perline", perlineHost), nil)
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "dns "+perlineHost) {
		t.Errorf("acme's deploy warns %q, want one for the record", res.Warnings)
	}
	check("acme's deploy response", res)
	cf.mu.Lock()
	cf.tunnelErr = fmt.Errorf("cloudflare: GET /accounts/%s/cfd_tunnel: HTTP 500", boxAccount)
	cf.mu.Unlock()
	res = deployAs(t, f, acme.ID, "perline", exposedSpec("perline", perlineHost), nil)
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "tunnel could not be ensured") {
		t.Errorf("acme's deploy warns %q, want the tunnel's", res.Warnings)
	}
	check("acme's deploy response", res)
	dep, err := svc.Deployment(ctx, owner, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	check("acme's deployment", dep)
	// The default organisation's log has the detail.
	if b, _ := json.Marshal(logOf(t, f, org)); !strings.Contains(string(b), boxAccount) {
		t.Error("the default organisation's log lacks the failures' detail")
	}

	_, _, _, _, before := cfState(cf)
	v, err := svc.DNS(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !v.BoxPublished || !slices.Equal(v.AssignedHosts, []AssignedHost{{Host: perlineHost, InUse: true}}) || len(v.Records) != 0 || len(v.Routes) != 0 {
		t.Errorf("acme's DNS view = %+v", v)
	}
	if _, _, _, _, after := cfState(cf); after != before {
		t.Errorf("acme's DNS view called Cloudflare %d times", after-before)
	}
	check("acme's DNS view", v)
	st, err := svc.Settings(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	check("acme's settings", st)
	status, err := svc.Status(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	check("acme's status", status)
	check("acme's log", logOf(t, f, acme.ID))
}

// Ruling T12-1: a zone is never assigned, as a host or as a subtree, nor a
// subtree holding a zone; a host or subtree under it is.
func TestAssignHostRefusesZoneApex(t *testing.T) {
	f, _, _ := assignedBox(t)
	if err := saveAs(t, f, operatorOf(org), map[string]any{"cloudflare.zones": []config.ZoneConf{
		{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"},
		{ID: "77777777777777777777777777777777", Name: "deep.apps.example.test"}}}, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host    string
		subtree bool
		want    string
	}{
		{"example.net", false, "example.net is a zone the box manages, not a host in it: assign a host under it (a subtree with --subtree)"},
		{"Example.NET.", true, "example.net is a zone the box manages, not a host in it: assign a host under it (a subtree with --subtree)"},
		{"apps.example.test", true, "the subtree apps.example.test holds the zone deep.apps.example.test the box manages: assign a host under the zone (a subtree with --subtree)"},
	} {
		err := assignOp(f, c.host, "acme", c.subtree)
		wantKind(t, c.host, err, KindInvalid)
		if err.Error() != c.want {
			t.Errorf("%s: refusal %q, want %q", c.host, err, c.want)
		}
	}
	for _, ok := range []struct {
		host    string
		subtree bool
	}{{"apps.example.net", true}, {"one.example.test", false}, {"apps.example.test", false}} {
		if err := assignOp(f, ok.host, "acme", ok.subtree); err != nil {
			t.Errorf("%s (subtree %v): %v", ok.host, ok.subtree, err)
		}
	}
}

// M3: the public hostname's record is written by a deploy, and removed by
// a public-entry save that withdraws it, under tunnelMu, so the two
// happen in order: a deploy that read the hostname before the save never
// writes its record after the save removed it.
func TestPublicRecordWrittenUnderTheTunnelLock(t *testing.T) {
	f, cf, _ := assignedBox(t)
	svc := f.srv.Service()
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	held := map[string][]bool{} // what -> whether tunnelMu was held, per call
	check := func(what string) func(string) {
		return func(host string) {
			if host != publicHost {
				return
			}
			free := svc.tunnelMu.TryLock()
			if free {
				svc.tunnelMu.Unlock()
			}
			mu.Lock()
			held[what] = append(held[what], !free)
			mu.Unlock()
		}
	}
	cf.mu.Lock()
	cf.onEnsure, cf.onHostRecords = check("ensure"), check("remove")
	cf.mu.Unlock()
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "off"}, false); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, what := range []string{"ensure", "remove"} {
		if len(held[what]) == 0 || slices.Contains(held[what], false) {
			t.Errorf("%s of the public hostname's record under tunnelMu: %v, want every call", what, held[what])
		}
	}
}

// Review fix (Task 13, Important 1): the public entry's hostname in the
// tunnel's routes is read when the routes are written, after the deploy's
// commit, never from the tunnel prepared before it. A public-entry save
// landing between a deploy's commit and its publish is kept; a hostname
// it withdrew is not routed again, nor its record written again.
func TestDeployPublishKeepsALaterPublicEntry(t *testing.T) {
	f, cf, acme := assignedBox(t)
	svc := f.srv.Service()
	const moved = "sg2.example.net"
	ensuredSince := func(n int) []string {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		return slices.Clone(cf.ensured[n:])
	}
	at := func() int {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		return len(cf.ensured)
	}

	// The public entry turned on during a deploy, the default
	// organisation's and acme's.
	for _, c := range []struct {
		who, app, host string
		mode           string
	}{{org, "shop", "shop.example.test", "tunnel"}, {acme.ID, "perline", perlineHost, "off"}} {
		hook := func() {
			svc.afterDeployCommit.Store(nil)
			if _, err := saveSettings(t, f, map[string]any{"public.mode": c.mode, "public.hostname": publicHost}, false); err != nil {
				t.Error(err)
			}
		}
		if c.mode == "off" {
			// acme's case: the entry is on before, turned off during it.
			if _, err := enablePublic(t, f, "tunnel"); err != nil {
				t.Fatal(err)
			}
		}
		n := at()
		svc.afterDeployCommit.Store(&hook)
		deployAs(t, f, c.who, c.app, exposedSpec(c.app, c.host), nil)
		svc.afterDeployCommit.Store(nil)
		_, routes, _, _, _ := cfState(cf)
		if on := c.mode == "tunnel"; slices.Contains(routes, publicHost) != on {
			t.Errorf("%s's deploy with the entry turned %s meanwhile: routes %v", c.app, c.mode, routes)
		}
		if c.mode == "off" && slices.Contains(ensuredSince(n), publicHost) {
			t.Errorf("acme's deploy wrote the withdrawn public hostname's record: %v", ensuredSince(n))
		}
	}

	// The hostname moved during the default organisation's deploy: the new
	// one routed, the old one neither routed nor written again.
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	var n int
	hook := func() {
		svc.afterDeployCommit.Store(nil)
		if _, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel", "public.hostname": moved}, false); err != nil {
			t.Error(err)
		}
		n = at()
	}
	svc.afterDeployCommit.Store(&hook)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop3.example.test"), nil)
	svc.afterDeployCommit.Store(nil)
	_, routes, _, _, _ := cfState(cf)
	if want := []string{perlineHost, moved, "shop3.example.test"}; !slices.Equal(routes, want) {
		t.Errorf("routes after the move = %v, want %v", routes, want)
	}
	if got := ensuredSince(n); slices.Contains(got, publicHost) || !slices.Contains(got, moved) {
		t.Errorf("the deploy after the move ensured %v", got)
	}
}
