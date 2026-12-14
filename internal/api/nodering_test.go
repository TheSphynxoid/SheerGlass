package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The node ring without an organisation (A2b): a node token carries its
// node alone, and every node route takes the organisation from what it acts
// on.

// A node shared by two organisations on one registry host, each with its
// own pull token, is handed for an image the login of the organisation
// whose apps on the node use it, never the other's, and none for an image
// neither uses.
func TestRegistryLoginOfTheImagesOrg(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	const (
		defaultToken = "default-pull-token-canary"
		acmeToken    = "acme-pull-token-canary"
		defaultImg   = "ghcr.io/example/site:1"
		acmeImg      = "ghcr.io/acme/site:1"
	)
	if err := saveAs(t, f, operatorOf(org), map[string]any{"registry.pull_token": defaultToken}, false); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(acme.ID), map[string]any{"registry.pull_token": acmeToken}, false); err != nil {
		t.Fatal(err)
	}
	spec := func(app, image string) string {
		return "name: " + app + "\nservices:\n  web:\n    image: " + image + "\n"
	}
	deployAs(t, f, org, "site", spec("site", defaultImg), nil)
	deployAs(t, f, acme.ID, "shop", spec("shop", acmeImg), nil)

	for img, o := range map[string]string{defaultImg: org, acmeImg: acme.ID} {
		want := map[string]string{org: defaultToken, acme.ID: acmeToken}[o]
		l, err := loginFor(ctx, f.node, f.nodeID, img, o)
		if err != nil || l == nil || l.Host != "ghcr.io" || l.Password != want {
			t.Errorf("%s: login %+v %v, want the token %s", img, l, err, want)
		}
	}
	// An image on the registry host that neither organisation runs on the
	// node: no login (it was the node's one organisation's before A2b).
	for _, img := range []string{"ghcr.io/example/other:1", "ghcr.io/acme/site:2", "ghcr.io/third/x:1"} {
		for _, o := range []string{org, acme.ID, ""} {
			if l, err := loginFor(ctx, f.node, f.nodeID, img, o); err != nil || l != nil {
				t.Errorf("%s for %q: login %+v %v, want none", img, o, l, err)
			}
		}
	}
	// The box's platform containers are the default organisation's: a
	// Caddy image of its own, on its registry, is pulled with its login.
	const caddyImg = "ghcr.io/example/caddy-cloudflare:2"
	if err := saveAs(t, f, operatorOf(org), map[string]any{"ingress.caddy_image": caddyImg}, false); err != nil {
		t.Fatal(err)
	}
	if l, err := loginFor(ctx, f.node, f.nodeID, caddyImg, ""); err != nil || l == nil || l.Password != defaultToken {
		t.Errorf("the box's Caddy image: login %+v %v, want the default organisation's", l, err)
	}
	// A node acme is not granted to is never handed acme's login, even
	// for acme's image.
	far, farID := registerNodeNamed(t, f, "far")
	if l, err := loginFor(ctx, far, farID, acmeImg, acme.ID); err != nil || l != nil {
		t.Errorf("a node of the default organisation alone: login %+v %v, want none", l, err)
	}
	for _, o := range []string{org, acme.ID, platformOrg} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if s := e.Action + e.Target + toJSON(t, e.Data); strings.Contains(s, defaultToken) || strings.Contains(s, acmeToken) {
				t.Errorf("a pull token in %s's audit entry %s", o, e.Action)
			}
		}
	}
}

// A node's events name containers of any organisation it serves: they go
// to the platform log, never to an organisation's own. Its report still
// settles each organisation's deployments in that organisation.
func TestNodeEventsGoToThePlatformLog(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	a, gen := nodeAssignment(t, f, f.nodeID)
	var states []ContainerState
	for _, c := range a.Containers {
		states = append(states, ContainerState{Name: c.Name, State: StateRunning, Health: HealthOK})
	}
	aShop := objName(t, f.st, acme.ID, "shop", "web")
	dShop := objName(t, f.st, org, "shop", "web")
	events := []Event{
		{At: time.Now(), Kind: "restart", Message: "restarted " + aShop},
		{At: time.Now(), Kind: "restart", Message: "restarted " + dShop},
	}
	// Its volumes' use goes to the organisation whose volume each is; one
	// no organisation of the node recorded is dropped.
	media, files := objName(t, f.st, org, "galerie", "media"), objName(t, f.st, acme.ID, "shop", "files")
	vols := []VolumeUsage{{Name: media, UsedBytes: 10, CapBytes: 100}, {Name: files, UsedBytes: 20, CapBytes: 100}, {Name: "sg-nobody-x-y", UsedBytes: 30}}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: gen, Containers: states, Events: events, Volumes: vols}); err != nil {
		t.Fatal(err)
	}
	usage := strings.TrimSpace(dumpRows(t, store.Unscoped(f.st, "test"), `SELECT org_id, name, used_bytes FROM volume_usage ORDER BY used_bytes`))
	if want := org + "|" + media + "|10\n" + acme.ID + "|" + files + "|20"; usage != want {
		t.Errorf("volume usage:\n%s\nwant\n%s", usage, want)
	}
	for _, o := range []string{org, acme.ID} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.Action == "node.event" {
				t.Errorf("node.event in %s's log: %+v", o, e)
			}
			if o == org && strings.Contains(toJSON(t, e.Data), aShop) {
				t.Errorf("the default organisation's %s names acme's container %s", e.Action, aShop)
			}
		}
	}
	if n := f.platformCount(t, "node.event"); n != len(events) {
		t.Errorf("%d node.event entries in the platform log, want %d", n, len(events))
	}
	// The report settled each organisation's deployment, audited in its
	// own log.
	for _, o := range []string{org, acme.ID} {
		deps, err := allApps(f.st, o).Deployments(ctx, "shop")
		if err != nil || len(deps) == 0 || deps[0].State != DeployDone {
			t.Errorf("%s's shop deployment: %+v %v, want done", o, deps, err)
		}
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{Action: "deploy.done"})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range es {
			if e.Target == "shop" && e.Actor == "node:box" {
				found = true
			}
		}
		if !found {
			t.Errorf("no deploy.done of shop by the node in %s's log", o)
		}
	}
}

// A backup result from an agent older than A2b names no organisation: on a
// node of one organisation it is that organisation's; on a node several
// share, which one it is cannot be told, and it is refused (as a job the
// node does not hold) and nothing is stored. One naming an organisation is
// recorded there when that organisation's job is the node's, and refused as
// an unknown job otherwise.
func TestOlderAgentBackupResult(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	runs := func(o string) int {
		var n int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE org_id=?`, o).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	res := BackupResult{App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()}
	if err := f.node.BackupResult(ctx, f.nodeID, res); err != nil {
		t.Fatalf("an older agent's result on a node of one organisation: %v", err)
	}
	if n := runs(org); n != 1 {
		t.Fatalf("%d runs stored, want 1", n)
	}

	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	// acme's galerie, with a db, on the same node: the result could be of
	// either organisation's job.
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme.ID, "galerie", acmeGalerieSpec, nil)
	if a, _ := nodeAssignment(t, f, f.nodeID); !slices.ContainsFunc(a.Backups, func(j model.BackupJob) bool {
		return j.Org == acme.ID && j.App == "galerie" && j.Resource == "db"
	}) {
		t.Fatalf("acme's galerie/db job is not on the node: %+v", a.Backups)
	}
	err = f.node.BackupResult(ctx, f.nodeID, res)
	wantStatus(t, err, http.StatusBadRequest)
	if err == nil || !strings.Contains(err.Error(), "this node has no backup job for galerie/db") {
		t.Errorf("an older agent's result on a shared node: %v, want the unknown job's refusal", err)
	}
	if n, m := runs(org), runs(acme.ID); n != 1 || m != 0 {
		t.Errorf("runs after the refused result: %d of the default organisation, %d of acme; want 1, 0", n, m)
	}

	// Naming its organisation, it is recorded there; naming one whose job
	// the node does not hold, it is refused the same way, naming no
	// organisation.
	named := res
	named.Org = org
	if err := f.node.BackupResult(ctx, f.nodeID, named); err != nil {
		t.Errorf("a result naming its organisation: %v", err)
	}
	named.Org = acme.ID
	if err := f.node.BackupResult(ctx, f.nodeID, named); err != nil {
		t.Errorf("a result naming acme: %v", err)
	}
	if n, m := runs(org), runs(acme.ID); n != 2 || m != 1 {
		t.Errorf("runs: %d of the default organisation, %d of acme; want 2, 1", n, m)
	}
	// One naming an organisation whose job the node does not hold: refused
	// as an unknown job, naming no organisation.
	third, err := f.st.CreateOrg(ctx, "third", "Third")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{third.ID, "no-such-org"} {
		named.Org = o
		err = f.node.BackupResult(ctx, f.nodeID, named)
		wantStatus(t, err, http.StatusBadRequest)
		if err == nil || strings.Contains(err.Error(), o) || !strings.Contains(err.Error(), "this node has no backup job for galerie/db") {
			t.Errorf("a result naming %s: %v", o, err)
		}
	}
	if n, m := runs(org), runs(acme.ID); n != 2 || m != 1 {
		t.Errorf("runs: %d of the default organisation, %d of acme; want 2, 1", n, m)
	}
}

// nodeOrg (a node's one organisation, A2b Task 1's stopgap) is gone: no
// node route may take the organisation from the node.
func TestNoNodeOrgHelper(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "nodeOrg" {
				t.Errorf("%s: func nodeOrg is back", fset.Position(fn.Pos()))
			}
		}
	}
}

// loginFor is a node's registry login for image on behalf of org.
func loginFor(ctx context.Context, c *Client, nodeID, image, org string) (*model.RegistryAuth, error) {
	l, _, err := c.RegistryLogin(ctx, nodeID, image, org)
	return l, err
}
