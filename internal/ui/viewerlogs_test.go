package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A viewer reads no app logs: the main sidebar offers no Logs, an app's own
// offers Metrics (CPU and memory, no log lines), and a log stream or the Logs
// page answers as for any missing permission. A deployer keeps them.
func TestViewerSeesNoLogs(t *testing.T) {
	f := newSecretsFixture(t)
	vera := f.signInAs(t, f.account(t, "vera", api.RoleViewer))
	if b := f.pageText(t, vera, "/"); strings.Contains(b, `href="/logs"`) {
		t.Error("the sidebar offers a viewer Logs")
	}
	b := f.pageText(t, vera, "/apps/galerie")
	if !strings.Contains(b, `href="/apps/galerie/logs"`) || !strings.Contains(b, ">Metrics<") || strings.Contains(b, "Logs and metrics") {
		t.Error("the app's sidebar offers a viewer no Metrics, or its logs")
	}
	if b := f.pageText(t, vera, "/apps/galerie/logs"); !strings.Contains(b, `id="metrics-h"`) || strings.Contains(b, `id="logs-h"`) || strings.Contains(b, "logs/stream") {
		t.Error("a viewer's Metrics section is not the chart alone")
	}
	// What any page needing a permission the session lacks answers.
	want := f.get(t, vera, "/apps/galerie/remove", nil).StatusCode
	for _, path := range []string{"/logs", "/logs/stream?app=galerie&since=1h", "/apps/galerie/logs/stream?service=api&since=1h"} {
		res := f.get(t, vera, path, nil)
		b := body(t, res)
		if res.StatusCode != http.StatusForbidden || res.StatusCode != want || !strings.Contains(b, "logs.read") {
			t.Errorf("%s = %d %.120s (a missing permission elsewhere: %d)", path, res.StatusCode, b, want)
		}
	}
	dee := f.signInAs(t, f.account(t, "dee", api.RoleDeployer))
	if b := f.pageText(t, dee, "/apps/galerie/logs"); !strings.Contains(b, `id="logs-h"`) || !strings.Contains(f.pageText(t, dee, "/apps/galerie"), "Logs and metrics") {
		t.Error("a deployer is not offered the app's logs")
	}
}

// Who reads the logs of one app only (a viewer of the organisation and a
// deployer of zine) is offered Logs, and /logs opens that app, not the first
// by name.
func TestLogsPageOpensAnAppWhoseLogsAreRead(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, err := f.svc.Deploy(ctx, owner, "zine", api.DeployRequest{Spec: oldNameSpec("zine")}); err != nil {
		t.Fatal(err)
	}
	markDeployed(t, f, "zine")
	mia := f.account(t, "mia", api.RoleViewer)
	all := allApps(f.st, fixtureOrg)
	zine, err := all.AppIDByName(ctx, "zine")
	if err != nil {
		t.Fatal(err)
	}
	if err := all.SetBindings(ctx, mia.ID, []store.RoleBinding{{RoleID: string(api.RoleViewer), ScopeKind: store.ScopeKindOrg},
		{RoleID: string(api.RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: zine}}); err != nil {
		t.Fatal(err)
	}
	c := f.signInAs(t, mia)
	if b := f.pageText(t, c, "/"); !strings.Contains(b, `href="/logs"`) {
		t.Error("the sidebar offers no Logs to who reads zine's")
	}
	b := f.pageText(t, c, "/logs")
	if !strings.Contains(b, "app=zine") || strings.Contains(b, "app=galerie") {
		t.Errorf("/logs opens another app: %.300s", b[strings.Index(b, "<main"):])
	}
}
