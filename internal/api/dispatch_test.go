package api

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// A request the proposal worker sends through dispatchAs is the one the
// agent would send over HTTP: the same handler, and the same audit entry.
func TestDispatchAsSameAsHTTP(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	if code, out := approved(t, d.f, d.agent.Token, "POST", "/v1/apps/galerie/jobs/nightly/run", `{}`); code >= 300 {
		t.Fatalf("over HTTP = %d %s", code, out)
	}
	g, err := d.f.st.Grant(ctx, d.agent.GrantID)
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.accessPrincipal(ctx, g, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rt, ok := routeOf("POST /v1/apps/{app}/jobs/{job}/run")
	if !ok {
		t.Fatal("no RunJob route")
	}
	disp := svc.dispatcher()
	if disp == nil {
		t.Fatal("no dispatcher")
	}
	code, body := disp.dispatchAs(ctx, p, rt, HeldRequest{Method: "POST", Pattern: rt.pattern,
		Path: map[string]string{"app": "galerie", "job": "nightly"}, Body: json.RawMessage(`{}`)})
	if code >= 300 {
		t.Fatalf("dispatchAs = %d %s", code, body)
	}
	var runs []audit.Entry
	for _, e := range auditEntriesAll(t, d.f, org) {
		if e.Action == "run.started" {
			runs = append(runs, e)
		}
	}
	if len(runs) != 2 {
		t.Fatalf("run.started entries = %d, want 2", len(runs))
	}
	a, b := runs[0], runs[1]
	if a.Actor != b.Actor || a.Source != b.Source || a.Target != b.Target || a.App != b.App {
		t.Errorf("entries differ:\n%+v\n%+v", a, b)
	}
	keys := func(e audit.Entry) []string {
		var k []string
		for key := range e.Data {
			k = append(k, key)
		}
		slices.Sort(k)
		return k
	}
	if !slices.Equal(keys(a), keys(b)) {
		t.Errorf("data keys differ: %v and %v", keys(a), keys(b))
	}
	for _, k := range []string{"grant", "client_id", "agent_label", "mode"} {
		if a.Data[k] != b.Data[k] {
			t.Errorf("%s: %v and %v", k, a.Data[k], b.Data[k])
		}
	}
}
