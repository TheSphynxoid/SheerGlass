package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The env an agent sets for a run is shown to the person who decides, as
// code, and kept in the audit log only by its names and a keyed fingerprint of
// each value: whoever reads the log (a viewer too) reads no value, whether the
// run is denied, approved and used, or never decided.
func TestAgentRunEnvAuditedByFingerprint(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	ag := putAgent(t, f.st, org, p.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, p.ID); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: p.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, p.ID, RoleAdmin)}
	const value = "canary-Zx81-value"
	ask := func(env string) string {
		t.Helper()
		body := `{"service":"api","command":["rake","db:migrate"],"env":{"TOKEN":"` + env + `"}}`
		code, _, out := f.call(t, ag.Token, "POST", "/v1/apps/galerie/runs", body, nil)
		var hb heldBody
		if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
			t.Fatalf("run with env = %d %s", code, out)
		}
		return hb.ApprovalID
	}
	denied := ask(value)
	hold, err := f.st.Hold(ctx, denied)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hold.Summary, "`TOKEN` = `"+value+"`") {
		t.Errorf("the person is not shown the value: %q", hold.Summary)
	}
	if err := f.srv.Service().DenyHold(ctx, person, "sh", denied); err != nil {
		t.Fatal(err)
	}
	used := ask(value)
	if err := allApps(f.st, org).DecideHold(ctx, used, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	body := `{"service":"api","command":["rake","db:migrate"],"env":{"TOKEN":"` + value + `"}}`
	f.call(t, ag.Token, "POST", "/v1/apps/galerie/runs", body, map[string]string{"Approval": used})
	other := ask("another-value")

	fps := map[string]string{}
	for _, e := range f.auditActions(t) {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), value) || strings.Contains(string(raw), "another-value") {
			t.Errorf("entry %s carries an env value: %s", e.Action, raw)
		}
		if !strings.HasPrefix(e.Action, "approval.") {
			continue
		}
		sum, _ := e.Data["summary"].(string)
		if !strings.Contains(sum, "`TOKEN`") {
			t.Errorf("entry %s doesn't name the variable: %q", e.Action, sum)
		}
		fps[e.Action+" "+e.Target] = sum
	}
	for _, k := range []string{"approval.held " + denied, "approval.deny " + denied, "approval.held " + used, "approval.used " + used, "approval.held " + other} {
		if _, ok := fps[k]; !ok {
			t.Errorf("no entry %s: %v", k, fps)
		}
	}
	if fps["approval.held "+denied] != fps["approval.used "+used] {
		t.Errorf("one value, two fingerprints: %q, %q", fps["approval.held "+denied], fps["approval.used "+used])
	}
	if fps["approval.held "+denied] == fps["approval.held "+other] {
		t.Errorf("two values, one fingerprint: %q", fps["approval.held "+other])
	}
}
