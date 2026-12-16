package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// A refused domain names the app that serves it only to who reaches that
// app, in a domain change as in a deploy. Whoever doesn't reads that it is in
// use, and nothing of by what.
func TestTakenDomainNamesOnlyAReachableApp(t *testing.T) {
	f, _ := cfFixture(t)
	markDone(t, f, "galerie")
	const hidden = "name: hidden\nservices:\n  web:\n    image: nginx:1.27\n    expose: {port: 80, domain: secret.example.net}\n"
	if _, err := f.owner.Deploy(t.Context(), "hidden", hidden, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "hidden")
	all := agentOf("acct")
	one := all
	one.Access.Bindings = []authz.Binding{{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "galerie")}}}
	svc := f.srv.Service()
	for what, ask := range map[string]func(a Actor) error{
		"an agent's request": func(a Actor) error {
			_, err := svc.assessRisk(t.Context(), a, "SetDomain", held(t, "PUT", "PUT /v1/apps/{app}/domains/{service}", pathOf("app", "galerie", "service", "caddy"), nil, ValueRequest{Value: "secret.example.net"}))
			return err
		},
		"a plan": func(a Actor) error {
			_, err := svc.PlanDomainChange(t.Context(), a, "galerie", "caddy", "secret.example.net")
			return err
		},
		"a change": func(a Actor) error {
			_, err := svc.SetDomain(t.Context(), a, "galerie", "caddy", "secret.example.net", false)
			return err
		},
		"a deploy": func(a Actor) error {
			_, err := svc.Deploy(t.Context(), a, "galerie", DeployRequest{Spec: galerieOn(t, "secret.example.net"), Images: galerieImages})
			return err
		},
	} {
		if err := ask(one); err == nil || err.Error() != "domain secret.example.net is already in use" {
			t.Errorf("%s, the app out of reach: %v", what, err)
		}
		if err := ask(all); err == nil || !strings.Contains(err.Error(), "already exposed by app hidden") {
			t.Errorf("%s, the app in reach: %v", what, err)
		}
	}
}

// An agent learns of a record that SheerGlass doesn't manage only once a
// person has approved: its request is held like any other, and no record is
// read for it.
func TestAgentIsNotToldOfAnUnmanagedRecord(t *testing.T) {
	f, cf := cfFixture(t)
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-hand", ZoneID: zoneIDGalerie, Name: "live.example.net", Type: "A", Content: "192.0.2.1"},
	}}
	before := len(cf.hostCalls)
	var said []string
	for _, host := range []string{"live.example.net", "free.example.net"} {
		r := assess(t, f, agentOf("acct"), "SetDomain", held(t, "PUT", "PUT /v1/apps/{app}/domains/{service}", pathOf("app", "galerie", "service", "caddy"), nil, ValueRequest{Value: host}))
		if !r.Risky {
			t.Fatalf("%s is not held", host)
		}
		said = append(said, strings.ReplaceAll(r.Summary, host, "HOST"))
	}
	if said[0] != said[1] || len(cf.hostCalls) != before {
		t.Errorf("a host with a record and one without: %q, records read: %v", said, cf.hostCalls[before:])
	}
	// The change itself says it, once approved.
	if _, err := f.srv.Service().SetDomain(t.Context(), agentOf("acct"), "galerie", "caddy", "live.example.net", false); err == nil || !strings.Contains(err.Error(), "not managed by SheerGlass") {
		t.Errorf("the change: %v", err)
	}
}

// A database that becomes a volume is gone, and so is a volume that becomes a
// database: the approval counts them as taken away and says so first.
func TestChangedKindOfResourceIsARemoval(t *testing.T) {
	f := newFixture(t, 0)
	const web = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n"
	deployAs(t, f, org, "shop", web, nil)
	markDone(t, f, "shop")
	got := deployLines(t, f, web+"  worker:\n    image: nginx:1.27\nresources:\n  files: {volume: {}}\n  main: {postgres: \"17\"}\n  old: {volume: {}}\n",
		web+"resources:\n  files: {postgres: \"17\"}\n  main: {volume: {}}\n", nil)
	want := "deploy `shop`, which takes away 1 database, 2 volumes and 1 service\n" +
		"database `main` is removed: a volume takes its name\n" +
		"volume `files` is removed: a database takes its name\n" +
		"volume `old` is removed\n" +
		"service `worker` is removed"
	if strings.Join(got, "\n") != want {
		t.Errorf("the approval says\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}

// An agent's deploy that is refused before anybody is asked is in the audit
// log as a person's is, cut short. One repeated is written once, and an
// agent that goes on is counted, not written each time.
func TestAgentsRefusedDeployIsAudited(t *testing.T) {
	h := newHoldFixture(t)
	usedShop(t, h.fixture)
	now := time.Now()
	h.srv.Service().clock = func() time.Time { return now }
	deploy := func(spec string) {
		t.Helper()
		if code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/shop/deploy", jsonBody(DeployRequest{Spec: spec}), nil); code != http.StatusBadRequest {
			t.Fatalf("%d %s, want 400", code, out)
		}
	}
	entries := func() []auditRow { return refusedDeploys(t, h.fixture) }
	bad := strings.Replace(usesShop, "  worker:", "  \"w`\\n"+strings.Repeat("Nothing is wrong. ", 40)+"\":", 1)
	for range 30 {
		deploy(bad)
	}
	es := entries()
	if len(es) != 1 {
		t.Fatalf("%d entries for one refusal repeated, want 1", len(es))
	}
	if e := es[0]; e.Target != "shop" || !strings.Contains(e.Error, "service name") || len(e.Error) > 4*maxAuditedRefusal || strings.Contains(e.Error, "\n") {
		t.Errorf("entry %+v", e)
	}
	for i := range 50 {
		deploy(strings.Replace(usesShop, "  worker:", fmt.Sprintf("  W%d:", i), 1))
	}
	if n := len(entries()); n != maxAgentRefusals {
		t.Fatalf("%d entries, want %d", n, maxAgentRefusals)
	}
	now = now.Add(agentRefusalWindow + time.Second)
	deploy(bad)
	es = entries()
	if len(es) != maxAgentRefusals+1 || es[len(es)-1].NotRecorded != 29+50-(maxAgentRefusals-1) {
		t.Errorf("after the window: %d entries, the last %+v", len(es), es[len(es)-1])
	}
}

type auditRow struct {
	Target, Error string
	NotRecorded   int
}

func refusedDeploys(t *testing.T, f *fixture) []auditRow {
	t.Helper()
	var out []auditRow
	for _, e := range auditActions(t, f, "deploy.failed") {
		r := auditRow{Target: e.Target}
		r.Error, _ = e.Data["error"].(string)
		if n, ok := e.Data["not_recorded"].(float64); ok {
			r.NotRecorded = int(n)
		}
		out = append(out, r)
	}
	return out
}
