package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An agent reads its own access; a person's or an integration's
// credential has none.
func TestAgentSelfOwnAccessOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	dee := putMember(t, f.st, org, "dee", RoleDeployer, false)
	agent := putAgent(t, f.st, org, dee.ID, []string{"read", "deploy"}, time.Time{})
	if err := allApps(f.st, org).SetGrantMode(ctx, agent.GrantID, store.ModeAuto, []string{"restart"}); err != nil {
		t.Fatal(err)
	}
	code, _, body := f.call(t, agent.Token, "GET", "/v1/agent", "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/agent = %d %s", code, body)
	}
	var v AgentSelfView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	if v.GrantID != agent.GrantID || v.Client != "Claude Code" || v.Label != "Claude Code" || v.Mode != store.ModeAuto ||
		strings.Join(v.AutoActions, ",") != "restart" || strings.Join(v.Scopes, ",") != "read,deploy" || v.ExpiresAt.IsZero() || v.Org == "" {
		t.Errorf("agent view = %+v", v)
	}
	if strings.Contains(body, agent.Token) {
		t.Error("the view carries the token")
	}
	const want = "forbidden: only an agent has agent access; this credential is a person's or an integration's"
	personal := putToken(t, f.st, org, dee.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	if code, _, body := f.call(t, personal, "GET", "/v1/agent", "", nil); code != 403 || !strings.Contains(body, want) {
		t.Errorf("a personal token: %d %s", code, body)
	}
	integ := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read"}, time.Time{})
	if code, _, body := f.call(t, integ, "GET", "/v1/agent", "", nil); code != 403 || !strings.Contains(body, want) {
		t.Errorf("an integration token: %d %s", code, body)
	}
}

// SetGrantMode lowers only: auto to careful, or dropping entries held.
func TestSetGrantModeLowersOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	agent := putAgent(t, f.st, org, dee.Account, []string{"deploy"}, time.Time{})
	all := allApps(f.st, org)
	if err := all.SetGrantMode(ctx, agent.GrantID, store.ModeAuto, []string{"restart", "rollback"}); err != nil {
		t.Fatal(err)
	}
	const raise = "asking for more is a new consent: run sheerglass login --agent again, or approve the agent's next request"
	refused := func(what string, req GrantModeRequest) {
		t.Helper()
		_, err := svc.SetGrantMode(ctx, dee, agent.GrantID, req)
		if kindOf(err) != KindInvalid || err.Error() != raise {
			t.Errorf("%s: %v, want %q", what, err, raise)
		}
	}
	refused("dropping an entry not held", GrantModeRequest{DropAuto: []string{"job_rerun"}})
	refused("an unknown mode", GrantModeRequest{Mode: "wild"})
	if _, err := svc.SetGrantMode(ctx, dee, agent.GrantID, GrantModeRequest{}); kindOf(err) != KindInvalid {
		t.Errorf("nothing asked: %v, want refused", err)
	}
	v, err := svc.SetGrantMode(ctx, dee, agent.GrantID, GrantModeRequest{DropAuto: []string{"rollback"}})
	if err != nil || v.Mode != store.ModeAuto || strings.Join(v.AutoActions, ",") != "restart" {
		t.Fatalf("dropping rollback = %+v %v", v, err)
	}
	v, err = svc.SetGrantMode(ctx, dee, agent.GrantID, GrantModeRequest{Mode: store.ModeCareful})
	if err != nil || v.Mode != store.ModeCareful || len(v.AutoActions) != 0 || v.SetByUpgrade {
		t.Fatalf("auto to careful = %+v %v", v, err)
	}
	refused("careful to auto", GrantModeRequest{Mode: store.ModeAuto})
	// Careful again is no change, and accepted.
	if _, err := svc.SetGrantMode(ctx, dee, agent.GrantID, GrantModeRequest{Mode: store.ModeCareful}); err != nil {
		t.Errorf("careful to careful: %v", err)
	}
	es := auditEntries(t, f, org, "agent.mode_lowered")
	if len(es) < 2 || es[len(es)-1].Data["to"] != store.ModeCareful {
		t.Fatalf("agent.mode_lowered = %+v", es)
	}
	var dropped bool
	for _, e := range es {
		if fmtJSON(e.Data["dropped"]) == `["rollback"]` && e.Data["from"] == store.ModeAuto && e.Data["to"] == store.ModeAuto {
			dropped = true
		}
	}
	if !dropped {
		t.Errorf("no entry names the dropped rollback: %+v", es)
	}
	// The agent's next request sees the lower mode at once.
	if g, err := f.st.Grant(ctx, agent.GrantID); err != nil || g.Mode != store.ModeCareful {
		t.Errorf("stored mode = %q %v", g.Mode, err)
	}
}

// fmtJSON is v as JSON, for comparing audit data.
func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// Another person's access is not found to a deployer (as an unknown id
// is); an owner, who holds tokens.manage, may lower it.
func TestSetGrantModeOthersNeedTokensManage(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	eli := memberActor(t, f.st, org, "eli", RoleDeployer)
	agent := putAgent(t, f.st, org, dee.Account, []string{"deploy"}, time.Time{})
	if err := allApps(f.st, org).SetGrantMode(ctx, agent.GrantID, store.ModeAuto, []string{"restart"}); err != nil {
		t.Fatal(err)
	}
	careful := GrantModeRequest{Mode: store.ModeCareful}
	_, other := svc.SetGrantMode(ctx, eli, agent.GrantID, careful)
	_, unknown := svc.SetGrantMode(ctx, eli, "nosuch", careful)
	if kindOf(other) != KindNotFound || kindOf(unknown) != KindNotFound ||
		strings.ReplaceAll(other.Error(), agent.GrantID, "X") != strings.ReplaceAll(unknown.Error(), "nosuch", "X") {
		t.Errorf("eli on dee's access = %v; on an unknown id = %v", other, unknown)
	}
	if g, _ := f.st.Grant(ctx, agent.GrantID); g.Mode != store.ModeAuto {
		t.Errorf("a refused lowering changed the mode to %q", g.Mode)
	}
	if v, err := svc.SetGrantMode(ctx, olive, agent.GrantID, careful); err != nil || v.Mode != store.ModeCareful {
		t.Errorf("olive lowers dee's access = %+v %v", v, err)
	}
	// Another organisation's id is not found either.
	if _, err := svc.SetGrantMode(ctx, Actor{Org: "other", Name: "olive", Account: olive.Account, Access: testAccess("other", olive.Account, RoleOwner)},
		agent.GrantID, careful); kindOf(err) == 0 {
		t.Error("another organisation lowered the access")
	}
}
