package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// routeFor is routeTable's route of pattern.
func routeFor(t *testing.T, pattern string) route {
	t.Helper()
	for _, rt := range routeTable {
		if rt.pattern == pattern {
			return rt
		}
	}
	t.Fatalf("no route %s", pattern)
	return route{}
}

// rowCounts counts the rows of every table but the ones a held request
// writes (the hold, its audit entry) or touches in passing (a token's
// last use).
func rowCounts(t *testing.T, st *store.Store) map[string]int {
	t.Helper()
	ctx := context.Background()
	db := store.Unscoped(st, "test")
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	rows.Close()
	out := map[string]int{}
	for _, n := range names {
		switch n {
		case "approval_holds", "audit", "audit_heads", "login_attempts":
			continue
		}
		var c int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+n+`"`).Scan(&c); err != nil {
			t.Fatal(err)
		}
		out[n] = c
	}
	return out
}

// carefulAgent is a galerie with a job, and dana's agent in careful mode.
func carefulAgent(t *testing.T) (*fixture, agentCred) {
	t.Helper()
	f := jobsGalerie(t, hourlyJob)
	f.srv.Service() // the service exists
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	return f, putAgent(t, f.st, org, dana.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
}

func wantHeld(t *testing.T, what string, code int, body string) heldBody {
	t.Helper()
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(body), &hb) != nil || hb.Error != "approval_required" || hb.ApprovalID == "" {
		t.Fatalf("%s = %d %s, want 403 approval_required", what, code, body)
	}
	return hb
}

func TestCarefulHoldsEveryWrite(t *testing.T) {
	f, c := carefulAgent(t)
	before := rowCounts(t, f.st)
	for _, w := range []struct{ method, path, body string }{
		{"POST", "/v1/apps/galerie/jobs/nightly/run", ""},
		{"POST", "/v1/backups/run", `{"app":"galerie","resource":"db"}`},
		{"POST", "/v1/backups/check", `{"app":"galerie","resource":"db"}`},
		{"POST", "/v1/runs/run-nope/stop", ""},
		{"PUT", "/v1/apps/plain/env/web.WARN_DAYS", `{"value":"45"}`},
		{"POST", "/v1/apps/galerie/redeploy", `{}`},
	} {
		code, _, body := f.call(t, c.Token, w.method, w.path, w.body, nil)
		wantHeld(t, w.method+" "+w.path, code, body)
	}
	after := rowCounts(t, f.st)
	for n, v := range before {
		if after[n] != v {
			t.Errorf("table %s: %d rows, then %d", n, v, after[n])
		}
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/apps/galerie", ""},
		{"GET", "/v1/apps/galerie/runs", ""}, // logs read the same way (TestGateReads), but wait on a node here
		{"POST", "/v1/apps/galerie/redeploy?dry_run=true", `{}`},
	} {
		code, _, body := f.call(t, c.Token, r.method, r.path, r.body, nil)
		if code == http.StatusForbidden || code >= 500 {
			t.Errorf("%s %s = %d %s, want it to run", r.method, r.path, code, body)
		}
	}
}

func TestCarefulHoldSummary(t *testing.T) {
	f, c := carefulAgent(t)
	ctx := context.Background()
	for _, w := range []struct{ method, path, body, summary string }{
		{"POST", "/v1/apps/galerie/jobs/nightly/run", "", "run job nightly on galerie (careful mode: every write waits for the person)"},
		{"POST", "/v1/backups/check", `{"app":"galerie","resource":"db"}`,
			"queue a check of a resource's backups (full: a full check) (careful mode: every write waits for the person)"},
	} {
		code, _, body := f.call(t, c.Token, w.method, w.path, w.body, nil)
		hb := wantHeld(t, w.path, code, body)
		h, err := f.st.Hold(ctx, hb.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		if h.Summary != w.summary {
			t.Errorf("%s: summary %q, want %q", w.path, h.Summary, w.summary)
		}
	}
}

func TestCarefulTicketRuns(t *testing.T) {
	f, c := carefulAgent(t)
	const path = "/v1/apps/galerie/jobs/nightly/run"
	code, _, body := f.call(t, c.Token, "POST", path, "", nil)
	hb := wantHeld(t, "run", code, body)
	if err := allApps(f.st, org).DecideHold(context.Background(), hb.ApprovalID, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	code, _, body = f.call(t, c.Token, "POST", path, "", map[string]string{"Approval": hb.ApprovalID})
	if code >= 300 {
		t.Fatalf("with the ticket = %d %s", code, body)
	}
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs = %d, want 1", len(rs))
	}
	code, _, body = f.call(t, c.Token, "POST", path, "", map[string]string{"Approval": hb.ApprovalID})
	if code != http.StatusForbidden || !strings.Contains(body, CodeApprovalRefused) {
		t.Fatalf("the ticket again = %d %s, want it refused", code, body)
	}
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs = %d, want 1", len(rs))
	}
}

func TestGateOrderNeverForAgentsFirst(t *testing.T) {
	f := newFixture(t, time.Second)
	calls := 0
	orig := RiskRules["CreateToken"]
	RiskRules["CreateToken"] = func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
		calls++
		return orig(ctx, s, a, req)
	}
	t.Cleanup(func() { RiskRules["CreateToken"] = orig })
	rt := routeFor(t, "POST /v1/tokens")
	dec, err := f.srv.Service().agentGate(context.Background(), agentActor(), rt, HeldRequest{Method: "POST", Pattern: rt.pattern, Body: []byte(`{}`)}, doorHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Verdict != gateRefuse || calls != 0 {
		t.Fatalf("verdict %v after %d rule calls, want gateRefuse after none", dec.Verdict, calls)
	}
	if !strings.Contains(dec.Reason, "agents cannot create tokens") {
		t.Errorf("reason %q", dec.Reason)
	}
}

func TestGateProposalDoorWaits(t *testing.T) {
	f, _ := carefulAgent(t)
	rt := routeFor(t, "POST /v1/apps/{app}/jobs/{job}/run")
	req := HeldRequest{Method: "POST", Pattern: rt.pattern, Path: map[string]string{"app": "galerie", "job": "nightly"}, Query: url.Values{}}
	svc := f.srv.Service()
	for door, want := range map[gateDoor]gateVerdict{doorProposal: gateWait, doorHTTP: gateHold, doorMCP: gateHold} {
		dec, err := svc.agentGate(context.Background(), agentActor(), rt, req, door)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Verdict != want {
			t.Errorf("%s: verdict %v, want %v", door, dec.Verdict, want)
		}
	}
	// A read runs on every door.
	rd := routeFor(t, "GET /v1/apps/{app}")
	dec, err := svc.agentGate(context.Background(), agentActor(), rd, HeldRequest{Method: "GET", Pattern: rd.pattern, Path: map[string]string{"app": "galerie"}}, doorProposal)
	if err != nil || dec.Verdict != gateRun || !dec.Reads {
		t.Fatalf("read: %+v %v", dec, err)
	}
	// A person is not judged here.
	person := agentActor()
	person.GrantID = ""
	if _, err := svc.agentGate(context.Background(), person, rt, req, doorHTTP); err == nil {
		t.Fatal("a person was judged by the agent gate")
	}
}

func TestUnknownModeIsCareful(t *testing.T) {
	for _, mode := range []string{"", "bogus"} {
		f, c := carefulAgent(t)
		if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE agent_access SET mode=? WHERE id=?`, mode, c.GrantID); err != nil {
			t.Fatal(err)
		}
		code, _, body := f.call(t, c.Token, "POST", "/v1/apps/galerie/jobs/nightly/run", "", nil)
		wantHeld(t, "mode "+mode, code, body)
		rt := routeFor(t, "POST /v1/apps/{app}/jobs/{job}/run")
		a := agentActor()
		a.AgentMode = mode
		dec, err := f.srv.Service().agentGate(context.Background(), a, rt,
			HeldRequest{Method: "POST", Pattern: rt.pattern, Path: map[string]string{"app": "galerie", "job": "nightly"}}, doorHTTP)
		if err != nil || dec.Verdict != gateHold {
			t.Fatalf("mode %q: %+v %v", mode, dec, err)
		}
	}
}

func TestGateReads(t *testing.T) {
	for _, c := range []struct {
		pattern string
		query   string
		want    bool
	}{
		{"GET /v1/apps/{app}", "", true},
		{"GET /v1/apps/{app}/logs", "", true},
		{"POST /v1/apps/{app}/redeploy", "", false},
		{"POST /v1/apps/{app}/redeploy", "dry_run=true", true},
		{"POST /v1/apps/{app}/redeploy", "dry_run=1", false},
		{"POST /v1/apps/{app}/jobs/{job}/run", "dry_run=true", false}, // no dry_run on this route
	} {
		rt := routeFor(t, c.pattern)
		q, _ := url.ParseQuery(c.query)
		if got := gateReads(rt, HeldRequest{Pattern: rt.pattern, Query: q}); got != c.want {
			t.Errorf("%s?%s: reads %v, want %v", c.pattern, c.query, got, c.want)
		}
	}
}

// A careful hold of a write no rule found risky still masks every value
// that may be secret: a hold keeps nothing the person types once.
func TestCarefulHoldNeverKeepsASecret(t *testing.T) {
	f, c := carefulAgent(t)
	for _, w := range []struct{ method, path, body, secret string }{
		{"PUT", "/v1/apps/galerie/secrets/BRAND_NEW", `{"value":"sv-one-4471"}`, "sv-one-4471"},
		{"POST", "/v1/apps/galerie/runs", `{"service":"web","env":{"TOKEN":"sv-two-4471"}}`, "sv-two-4471"},
		{"PUT", "/v1/settings", `{"values":{"no.such.key":"sv-three-4471"}}`, "sv-three-4471"},
	} {
		code, _, body := f.call(t, c.Token, w.method, w.path, w.body, nil)
		if strings.Contains(body, w.secret) {
			t.Errorf("%s %s answer carries the value: %s", w.method, w.path, body)
		}
		if code != http.StatusForbidden {
			continue // refused by the call itself: nothing held
		}
		hb := wantHeld(t, w.method+" "+w.path, code, body)
		stored, err := f.st.Hold(context.Background(), hb.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(stored.MaskedRequest), w.secret) || strings.Contains(stored.Summary, w.secret) {
			t.Errorf("%s %s: hold keeps the value: %s", w.method, w.path, stored.MaskedRequest)
		}
	}
}

// A request the call refuses whatever is decided runs to that refusal in
// careful mode: a fill-in request with a body is a 400, and nothing is held.
func TestCarefulRunsARefusedRequest(t *testing.T) {
	f, c := carefulAgent(t)
	code, _, body := f.call(t, c.Token, "POST", "/v1/apps/galerie/secrets/SOME/fill", `{"value":"sv-fill-4471"}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("fill with a body = %d %s, want 400", code, body)
	}
	hs, err := allApps(f.st, org).Holds(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 0 {
		t.Errorf("holds = %d, want none", len(hs))
	}
}

// approved makes an agent's write as careful mode lets it run: held,
// approved by the person, then made again with its ticket.
func approved(t *testing.T, f *fixture, token, method, path, body string) (int, string) {
	t.Helper()
	code, _, out := f.call(t, token, method, path, body, nil)
	hb := wantHeld(t, method+" "+path, code, out)
	if err := allApps(f.st, org).DecideHold(context.Background(), hb.ApprovalID, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	code, _, out = f.call(t, token, method, path, body, map[string]string{"Approval": hb.ApprovalID})
	return code, out
}

// The never-for-agents methods Task 5 adds are refused at every door: the
// HTTP route answers 403 agent_refused and holds nothing, and the
// proposal door answers gateRefuse.
func TestNeverForAgentsAtEveryDoor(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings["public.hostname"] = "sg.example.com" })
	owner := putMember(t, f.st, org, "olga", RoleOwner, false)
	c := putAgent(t, f.st, org, owner.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	for _, w := range []struct{ method, path, pattern string }{
		{"POST", "/v1/apps/galerie/secrets/SESSION_SECRET/reveal", "POST /v1/apps/{app}/secrets/{name}/reveal"},
		{"GET", "/v1/apps/galerie/volumes/data/files?path=/", "GET /v1/apps/{app}/volumes/{volume}/files"},
		{"DELETE", "/v1/org", "DELETE /v1/org"},
		{"DELETE", "/v1/dns/zone/rec", "DELETE /v1/dns/{zone}/{id}"},
	} {
		code, _, body := f.call(t, c.Token, w.method, w.path, "", nil)
		if code != http.StatusForbidden || !strings.Contains(body, CodeAgentRefused) {
			t.Errorf("%s %s = %d %s, want 403 %s", w.method, w.path, code, body, CodeAgentRefused)
		}
		rt := routeFor(t, w.pattern)
		dec, err := f.srv.Service().agentGate(context.Background(), agentActor(), rt, HeldRequest{Method: w.method, Pattern: w.pattern}, doorProposal)
		if err != nil || dec.Verdict != gateRefuse {
			t.Errorf("%s through the proposal door = %v, %v; want gateRefuse", w.pattern, dec.Verdict, err)
		}
	}
	if hs, _ := allApps(f.st, org).Holds(context.Background(), ""); len(hs) != 0 {
		t.Errorf("holds = %d, want none", len(hs))
	}
}

// The refusal of a secret value or a copy out is worded exactly.
func TestRevealRefusalText(t *testing.T) {
	const want = "forbidden: agents cannot read secret values or copy files out; ask the person, or pipe the secret"
	for _, m := range []string{"RevealSecret", "CopyOut"} {
		if err := refuseAgent(agentActor(), m); err == nil || err.Error() != want {
			t.Errorf("%s refusal = %v, want %q", m, err, want)
		}
	}
}
