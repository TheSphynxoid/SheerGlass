package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An agent's query is shown whole to the person who decides, and kept in the
// audit log only by the SQL's keyed fingerprint, the one db.query holds:
// whoever reads the log (a viewer too) reads no SQL, whether the query is
// denied, approved and used, or never decided.
func TestAgentQueryAuditedByFingerprint(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	ag := putAgent(t, f.st, org, p.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: p.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, p.ID, RoleAdmin)}
	const sql = "select * from users where email = 'canary-Q7@example.net'"
	body := func(q string) string { b, _ := json.Marshal(DBQueryRequest{SQL: q}); return string(b) }
	ask := func(q string) string {
		t.Helper()
		code, _, out := f.call(t, ag.Token, "POST", "/v1/apps/galerie/db/query", body(q), nil)
		var hb heldBody
		if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
			t.Fatalf("query = %d %s", code, out)
		}
		return hb.ApprovalID
	}
	denied := ask(sql)
	if hold, err := f.st.Hold(ctx, denied); err != nil || !strings.Contains(hold.Summary, sql) {
		t.Errorf("the person is not shown the SQL: %q, %v", hold.Summary, err)
	}
	if err := f.srv.Service().DenyHold(ctx, person, "sh", denied); err != nil {
		t.Fatal(err)
	}
	used := ask(sql)
	if err := f.srv.Service().ApproveHold(ctx, person, "sh", used); err != nil {
		t.Fatal(err)
	}
	if code, _, out := f.call(t, ag.Token, "POST", "/v1/apps/galerie/db/query", body(sql), map[string]string{"Approval": used}); code != 200 {
		t.Fatalf("the approved query = %d %s", code, out)
	}
	other := ask("select 'another-canary'")

	sums := map[string]string{}
	sqlFP := ""
	for _, e := range f.auditActions(t) {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "canary") {
			t.Errorf("entry %s carries the SQL: %s", e.Action, raw)
		}
		if e.Action == "db.query" {
			sqlFP, _ = e.Data["sql_fp"].(string)
		}
		if strings.HasPrefix(e.Action, "approval.") && e.Action != "approval.reauth" {
			sums[e.Action+" "+e.Target], _ = e.Data["summary"].(string)
		}
	}
	for _, k := range []string{"approval.held " + denied, "approval.deny " + denied, "approval.held " + used, "approval.approve " + used,
		"approval.used " + used, "approval.held " + other} {
		if s, ok := sums[k]; !ok || !strings.Contains(s, "fingerprint") {
			t.Errorf("entry %s: %q, want the SQL's fingerprint (%v)", k, s, ok)
		}
	}
	if sqlFP == "" || !strings.Contains(sums["approval.used "+used], sqlFP[strings.LastIndexByte(sqlFP, '.')+1:][:16]) {
		t.Errorf("the hold's fingerprint is not db.query's %q: %q", sqlFP, sums["approval.used "+used])
	}
	if sums["approval.held "+denied] == sums["approval.held "+other] {
		t.Errorf("two queries, one fingerprint: %q", sums["approval.held "+other])
	}
}

// psql runs the SQL as SQL: a backslash command at its start, after spaces or
// a comment, or on a line of its own, is refused before anything is held.
func TestQueryRefusesMetaCommands(t *testing.T) {
	for _, q := range []string{`\! id`, `\o /tmp/x`, "  \\! id", "-- note\n\\! id", "/* x */ \\o f", "select 1;\n\\! id", "select 1;\n   \\o /tmp/out\nselect 2"} {
		if err := checkQuery(DBQueryRequest{SQL: q}); kindOf(err) != KindInvalid {
			t.Errorf("%q = %v, want refused", q, err)
		}
	}
	for _, q := range []string{"select 1", "select E'a\\\\b'", "select '\\o' as x", "-- note\nselect 1"} {
		if err := checkQuery(DBQueryRequest{SQL: q}); err != nil {
			t.Errorf("%q = %v, want accepted", q, err)
		}
	}
}
