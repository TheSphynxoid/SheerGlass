package api

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A viewer reads no app logs, also through a token made before v0.19.0
// with the read scope, and on one app as well as on the organisation: an
// app's output can carry its secrets. The token itself still works for the
// rest. A deployer keeps them.
func TestViewerReadsNoLogs(t *testing.T) {
	f := newFixture(t, time.Second)
	deployPlain(t, f, "shop")
	vera := putMember(t, f.st, org, "vera", RoleViewer, false)
	dee := putMember(t, f.st, org, "dee", RoleDeployer, false)
	tokens := map[string]string{
		"a viewer's":    putToken(t, f.st, org, vera.ID, kindPersonal, "laptop", []string{"read"}, time.Time{}),
		"an app viewer": appViewerToken(t, f),
	}
	for who, tok := range tokens {
		if code := refusedOrWaits(t, f, "/v1/apps/shop/logs?service=web&tail=1", tok); code != http.StatusForbidden {
			t.Errorf("%s: logs = %d", who, code)
		}
		if code := refusedOrWaits(t, f, "/v1/runs/r-1/output", tok); code != http.StatusForbidden {
			t.Errorf("%s: a run's output = %d", who, code)
		}
		if code, b := getAs(t, f, "/v1/apps/shop", tok); code != http.StatusOK {
			t.Errorf("%s: the app = %d %s", who, code, b)
		}
	}
	if allows(testAccess(org, vera.ID, RoleViewer), org, authz.LogsRead) {
		t.Error("the viewer role holds logs.read")
	}
	// A deployer's read token keeps them.
	deeTok := testAccess(org, dee.ID, RoleDeployer)
	deeTok.Limits = []authz.Limit{{Perms: authz.ScopeSet([]string{"read"}, false)}}
	if !allows(deeTok, org, authz.LogsRead) {
		t.Error("a deployer's read token lost logs.read")
	}
}

// appViewerToken is the token of a viewer of shop alone.
func appViewerToken(t *testing.T, f *fixture) string {
	t.Helper()
	ida := putMember(t, f.st, org, "ida", RoleViewer, false)
	if err := allApps(f.st, org).SetBindings(t.Context(), ida.ID, []store.RoleBinding{{RoleID: string(RoleViewer),
		ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, "shop")}}); err != nil {
		t.Fatal(err)
	}
	return putToken(t, f.st, org, ida.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
}

// refusedOrWaits is the status of GET path, once it is answered: a read
// that was let through waits for the node, and testwait fails it then.
func refusedOrWaits(t *testing.T, f *fixture, path, tok string) int {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	var code atomic.Int32
	go func() {
		if res, err := http.DefaultClient.Do(req); err == nil {
			code.Store(int32(res.StatusCode))
			res.Body.Close()
		}
	}()
	testwait.For(t, "the answer to "+path, func() bool { return code.Load() != 0 })
	return int(code.Load())
}
