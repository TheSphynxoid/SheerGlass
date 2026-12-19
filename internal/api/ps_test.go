package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func psContainers(rows []PSRow) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Container)
	}
	return out
}

// TestPSOnlyScopedApps: on a node two organisations share, each reads its
// own containers, and an app-scoped member only its app's; an app outside
// scope answers as one that does not exist.
func TestPSOnlyScopedApps(t *testing.T) {
	f, acme := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, acme.ID, "files", strings.Replace(shopDataSpec, "name: shop", "name: files", 1), nil)
	reportAll(t, f, "sg-stray-web")
	dOwner, aOwner := OwnerActor(org, SourceCLI), OwnerActor(acme.ID, SourceCLI)
	aShop := objName(t, f.st, acme.ID, "shop", "web")
	aFiles := objName(t, f.st, acme.ID, "files", "web")

	rows, err := svc.PS(ctx, dOwner, PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(psContainers(rows), "sg-shop-web") {
		t.Errorf("the default organisation's ps %v lacks sg-shop-web", psContainers(rows))
	}
	for _, r := range rows {
		if strings.Contains(r.Container, aShop) || r.Container == aFiles || r.Container == "sg-stray-web" || r.App == "files" {
			t.Errorf("the default organisation's ps shows %+v", r)
		}
		if r.Org != "" {
			t.Errorf("plain ps carries the organisation: %+v", r)
		}
	}

	rows, err = svc.PS(ctx, aOwner, PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if got := psContainers(rows); !slices.Equal(got, []string{aFiles, aShop}) && !slices.Equal(got, []string{aShop, aFiles}) {
		t.Errorf("acme's ps %v, want its two containers alone", got)
	}
	if rows[0].Node != "box" || rows[0].State != StateRunning || rows[0].Service != "web" {
		t.Errorf("acme's row %+v", rows[0])
	}
	if rows, err = svc.PS(ctx, aOwner, PSFilter{App: "shop"}); err != nil || len(rows) != 1 || rows[0].Container != aShop {
		t.Errorf("ps --app shop = %+v, %v", rows, err)
	}
	if rows, err = svc.PS(ctx, aOwner, PSFilter{Node: "box"}); err != nil || len(rows) != 2 {
		t.Errorf("ps --node box = %+v, %v", rows, err)
	}
	if _, err = svc.PS(ctx, aOwner, PSFilter{Node: "nope"}); kindOf(err) != KindNotFound {
		t.Errorf("ps --node nope: %v, want not found", err)
	}

	registerFar(t, f, acme.ID) // acme's node holding none of dee's apps
	dee := memberActor(t, f.st, acme.ID, "dee", RoleDeployer)
	dee.Access.Bindings = []authz.Binding{{Role: RoleDeployer,
		Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, acme.ID, "shop")}}}
	if rows, err = svc.PS(ctx, dee, PSFilter{}); err != nil || !slices.Equal(psContainers(rows), []string{aShop}) {
		t.Errorf("dee's ps %v, %v, want %s alone", psContainers(rows), err, aShop)
	}
	if _, err := svc.PS(ctx, dee, PSFilter{Node: "far"}); kindOf(err) != KindNotFound {
		t.Errorf("dee asking for a node holding none of its apps: %v, want not found", err)
	}
	if rows, err = svc.PS(ctx, dee, PSFilter{Node: "box"}); err != nil || len(rows) != 1 {
		t.Errorf("dee ps --node box = %+v, %v", rows, err)
	}
	_, outside := svc.PS(ctx, dee, PSFilter{App: "files"})
	_, missing := svc.PS(ctx, dee, PSFilter{App: "nonesuch"})
	if kindOf(outside) != KindNotFound || kindOf(missing) != KindNotFound ||
		strings.ReplaceAll(outside.Error(), "files", "x") != strings.ReplaceAll(missing.Error(), "nonesuch", "x") {
		t.Errorf("ps --app of an app outside scope %v, of a missing one %v: want the same answer", outside, missing)
	}
}

// TestPSJSONHasOnlyTableFields: a row's JSON is the table's fields, and
// the organisation only with all-orgs.
func TestPSJSONHasOnlyTableFields(t *testing.T) {
	f, _ := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	reportAll(t, f)
	keys := func(rows []PSRow) []string {
		b, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		var ms []map[string]any
		if err := json.Unmarshal(b, &ms); err != nil || len(ms) == 0 {
			t.Fatalf("rows %s: %v", b, err)
		}
		var ks []string
		for k := range ms[0] {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return ks
	}
	rows, err := svc.PS(ctx, OwnerActor(org, SourceCLI), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := keys(rows), []string{"app", "container", "digest", "node", "report_age", "service", "state", "up"}; !slices.Equal(got, want) {
		t.Errorf("ps keys %v, want %v", got, want)
	}
	all, err := svc.PlatformPS(ctx, grantOp(), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := keys(all), []string{"app", "container", "digest", "node", "org", "report_age", "service", "state", "up"}; !slices.Equal(got, want) {
		t.Errorf("all-orgs keys %v, want %v", got, want)
	}
}

// TestPSAllOrgsOperatorOnlyAndAudited: --all-orgs is refused to anyone
// without the operator flag and, for an operator, lists every
// organisation's containers and is one entry of the platform log.
func TestPSAllOrgsOperatorOnlyAndAudited(t *testing.T) {
	f, acme := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	reportAll(t, f, "sg-stray-web")
	if _, err := svc.PlatformPS(ctx, adminOf(acme.ID), PSFilter{}); kindOf(err) != KindForbidden {
		t.Errorf("PlatformPS by a non-operator = %v, want forbidden", err)
	}
	if es := auditEntries(t, f, platformOrg, "ps.all_orgs"); len(es) != 0 {
		t.Errorf("a refused call left %d ps.all_orgs entries", len(es))
	}
	rows, err := svc.PlatformPS(ctx, grantOp(), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byOrg := map[string][]string{}
	for _, r := range rows {
		byOrg[r.Org] = append(byOrg[r.Org], r.Container)
	}
	if !slices.Contains(byOrg[org], "sg-shop-web") || !slices.Contains(byOrg[acme.Slug], objName(t, f.st, acme.ID, "shop", "web")) {
		t.Errorf("all-orgs rows by organisation %v", byOrg)
	}
	for _, r := range rows {
		if r.Container == "sg-stray-web" {
			t.Errorf("all-orgs shows an unmanaged container: %+v", r)
		}
	}
	if es := auditEntries(t, f, platformOrg, "ps.all_orgs"); len(es) != 1 {
		t.Errorf("the platform log holds %d ps.all_orgs entries, want 1", len(es))
	}
	if rows, err = svc.PlatformPS(ctx, grantOp(), PSFilter{Node: "box", App: "shop"}); err != nil || len(rows) != 2 {
		t.Errorf("all-orgs --app shop --node box = %+v, %v", rows, err)
	}
}

// M4: a non-operator's GET /v1/platform/ps is refused by the route and
// leaves exactly one entry, auth.refuse naming the route, in the caller's
// own log; the platform log is not written.
func TestPlatformPSRouteRefusalAuditedOnce(t *testing.T) {
	f, acme := sharedShops(t)
	owner := putMember(t, f.st, acme.ID, "olga", RoleOwner, false)
	tok := putToken(t, f.st, acme.ID, owner.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	before := len(auditEntriesAll(t, f, acme.ID))
	platformBefore := len(auditEntriesAll(t, f, platformOrg))
	if code := nodeCall(t, f, http.MethodGet, "/v1/platform/ps", tok, "", nil); code != http.StatusForbidden {
		t.Fatalf("GET /v1/platform/ps by an owner = %d, want 403", code)
	}
	es := auditEntriesAll(t, f, acme.ID)[before:]
	if len(es) != 1 || es[0].Action != "auth.refuse" || es[0].Target != "GET /v1/platform/ps" {
		t.Errorf("the refusal left %+v in the caller's log, want one auth.refuse of the route", es)
	}
	if n := len(auditEntriesAll(t, f, platformOrg)); n != platformBefore {
		t.Errorf("the refusal wrote %d platform entries", n-platformBefore)
	}
}

// TestPSSkipsUnmanaged: a reported container no organisation records and
// the box does not name is in nobody's ps.
func TestPSSkipsUnmanaged(t *testing.T) {
	f, acme := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	reportAll(t, f, "sg-stray-web", "unrelated")
	all, err := svc.PlatformPS(ctx, grantOp(), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if r.Container == "sg-stray-web" || r.Container == "unrelated" {
			t.Errorf("shown: %+v", r)
		}
	}
	for _, a := range []Actor{OwnerActor(org, SourceCLI), OwnerActor(acme.ID, SourceCLI)} {
		rows, err := svc.PS(ctx, a, PSFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.Container == "sg-stray-web" || r.Container == "unrelated" {
				t.Errorf("%s sees %+v", a.Org, r)
			}
		}
	}
}

// TestPSUpAndReportAge: a running container shows its uptime to the
// second, others none, and the report's age shows.
func TestPSUpAndReportAge(t *testing.T) {
	f, _ := sharedShops(t)
	ctx := context.Background()
	a, gen := nodeAssignment(t, f, f.nodeID)
	rep := Report{Generation: gen}
	for _, c := range a.Containers {
		cs := ContainerState{Name: c.Name, State: StateRunning, StartedAt: time.Now().Add(-90*time.Minute - 400*time.Millisecond)}
		if c.Name != "sg-shop-web" {
			cs = ContainerState{Name: c.Name, State: "exited"}
		}
		rep.Containers = append(rep.Containers, cs)
	}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	rows, err := f.srv.Service().PS(ctx, OwnerActor(org, SourceCLI), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Container == "sg-shop-web" {
			if !strings.HasPrefix(r.Up, "1h30m") || strings.Contains(r.Up, ".") {
				t.Errorf("up = %q, want about 1h30m to the second", r.Up)
			}
		} else if r.Up != "" {
			t.Errorf("%s is %s and up %q", r.Container, r.State, r.Up)
		}
		if r.ReportAge == "" {
			t.Errorf("%s has no report age", r.Container)
		}
	}
}

// A container of an app that the node's assignment no longer names (an old
// copy on a former node, which the agent removes) is no row of ps: it has
// no service.
func TestPSListsNoContainerWithoutAService(t *testing.T) {
	f, _ := sharedShops(t)
	ctx := context.Background()
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at)
		VALUES('default', 'id-d-shop', 'container', 'old', 'sg-shop-old', 'migration', 1)`); err != nil {
		t.Fatal(err)
	}
	reportAll(t, f, "sg-shop-old")
	rows, err := f.srv.Service().PS(ctx, OwnerActor(org, SourceCLI), PSFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(psContainers(rows), "sg-shop-old") {
		t.Errorf("ps lists the old copy: %+v", rows)
	}
	if !slices.Contains(psContainers(rows), "sg-shop-web") {
		t.Errorf("ps %v lacks sg-shop-web", psContainers(rows))
	}
}
