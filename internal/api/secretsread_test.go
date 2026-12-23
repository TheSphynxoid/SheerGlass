package api

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A web session reads a secret's value, all of them, or a database only
// within SecretsProofFor of proving its person (its sign-in or a code since);
// a token is not asked. The proof lapses, and a change of the password ends
// it.
func TestSecretsNeedARecentProof(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	const value = "pr00f-v4lue"
	if err := w.f.vault.Set(ctx, allApps(w.f.st, org), "galerie", "API_KEY", value, "owner"); err != nil {
		t.Fatal(err)
	}
	ui := w.actorUI
	reads := func() []error {
		_, e1 := w.svc.RevealSecret(ctx, ui, "galerie", "API_KEY")
		_, e2 := w.svc.ExportSecrets(ctx, ui, "galerie")
		return []error{e1, e2}
	}
	refused := func(when string) {
		t.Helper()
		for i, err := range reads() {
			if !errors.Is(err, ErrProofNeeded) {
				t.Errorf("%s: read %d = %v, want the proof asked for", when, i, err)
			}
		}
	}
	admitted := func(when string) {
		t.Helper()
		for i, err := range reads() {
			if err != nil {
				t.Errorf("%s: read %d = %v, want it admitted", when, i, err)
			}
		}
	}
	refused("a session that never proved its person")
	if v, err := w.svc.RevealSecret(ctx, w.actorA, "galerie", "API_KEY"); err != nil || v != value {
		t.Errorf("a token's reveal = %q, %v", v, err)
	}
	if err := w.svc.Reauthenticate(ctx, ui, ui.SessionHash, w.code()); err != nil {
		t.Fatal(err)
	}
	admitted("just after a code")
	w.clock.Add(SecretsProofFor - time.Minute)
	admitted("within the window")
	w.clock.Add(2 * time.Minute)
	refused("past the window")

	if err := w.svc.Reauthenticate(ctx, ui, ui.SessionHash, w.code()); err != nil {
		t.Fatal(err)
	}
	admitted("after another code")
	if _, err := w.change(ui, danaPassword, w.code(), "Tr0ub4dor&3-the-next-one"); err != nil {
		t.Fatal(err)
	}
	refused("after a change of the password")

	// A session the sign-in made is proved at once; one a switch of
	// organisation made is not.
	now := w.clock.Now()
	if err := w.f.st.PutSession(ctx, org, w.id, "signed-in", now, now.Add(-time.Hour), now.Add(-time.Hour), true); err != nil {
		t.Fatal(err)
	}
	if err := w.f.st.PutSession(ctx, org, w.id, "switched", now, now.Add(-time.Hour), now.Add(-time.Hour), false); err != nil {
		t.Fatal(err)
	}
	ui.SessionHash = "signed-in"
	admitted("a session made by a sign-in")
	ui.SessionHash = "switched"
	refused("a session made by a switch of organisation")
	ui.SessionHash = "no-such-session"
	if _, err := w.svc.RevealSecret(ctx, ui, "galerie", "API_KEY"); kindOf(err) != KindForbidden {
		t.Errorf("an ended session's reveal = %v, want forbidden", err)
	}
}

// An export is every secret of the app as a .env file; the audit log names
// them and holds no value, and neither does the log.
func TestExportSecretsNamesOnly(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := deployedGalerie(t)
	ctx := context.Background()
	const odd = "a b\"c$d`e\\f\ng"
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "ODD_ONE", odd, "owner"); err != nil {
		t.Fatal(err)
	}
	out, err := f.owner.ExportSecrets(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Names, "ODD_ONE") || !slices.IsSorted(out.Names) {
		t.Errorf("names %q", out.Names)
	}
	if !strings.Contains(out.Env, "ODD_ONE=\"a b\\\"c\\$d\\`e\\\\f\\ng\"\n") {
		t.Errorf("the .env file does not hold the odd value quoted:\n%s", out.Env)
	}
	e, ok := findEntry(f.auditActions(t), "secrets.export")
	if !ok || e.Target != "galerie" || toJSON(t, e.Data["names"]) != toJSON(t, out.Names) {
		t.Errorf("secrets.export entry %+v", e)
	}
	for _, e := range f.auditActions(t) {
		if s := toJSON(t, e); strings.Contains(s, "a b") || strings.Contains(s, sessionSecret) {
			t.Errorf("a value is in the entry %s", e.Action)
		}
	}
	if strings.Contains(logs.String(), "a b") || strings.Contains(logs.String(), sessionSecret) {
		t.Error("a value is in the log")
	}
}

func TestEnvFile(t *testing.T) {
	got := EnvFile(map[string]string{"B": "plain-1.2:x@y/z", "A": "", "C": "with space", "D": "tab\there\r"})
	want := "A=\"\"\nB=plain-1.2:x@y/z\nC=\"with space\"\nD=\"tab\\there\\r\"\n"
	if got != want {
		t.Errorf("EnvFile = %q, want %q", got, want)
	}
}

// A query is a run of psql in the resource's own image beside a service that
// uses it, as the app's database user, with its password a secret of the
// run and the SQL an argument; read-only unless asked. db.query holds the
// SQL's fingerprint, never its text.
func TestDBQueryIsARunOfPsql(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	const sql = "select count(*) from photos where owner = 'marker-sql-71'"
	info, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: sql})
	if err != nil {
		t.Fatal(err)
	}
	if info.Service != "api" || info.Image != "postgres:17-alpine" || !slices.Equal(info.SecretNames, []string{"DB_PASSWORD"}) {
		t.Errorf("run %+v", info)
	}
	if n := len(info.Command); n == 0 || info.Command[n-1] != sql || strings.Contains(strings.Join(info.Command[:n-1], " "), "marker-sql") {
		t.Errorf("command %q: the SQL is not its own last argument", info.Command)
	}
	row, err := allApps(f.st, org).Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.PendingEnv["PGOPTIONS"] != readOnlyOptions || row.PendingEnv["PGHOST"] != "db" || row.PendingEnv["PGUSER"] != "galerie" || row.PendingEnv["PGDATABASE"] != "galerie" {
		t.Errorf("env %v", row.PendingEnv)
	}
	e, ok := findEntry(f.auditActions(t), "db.query")
	if !ok || e.Target != "galerie/db" || e.Data["write"] != false || e.Data["sql_fp"] == "" {
		t.Errorf("db.query entry %+v", e)
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(toJSON(t, e), "marker-sql") {
			t.Errorf("the SQL is in the entry %s", e.Action)
		}
	}
	noRunSecretsIn(t, f, info)

	info, err = f.owner.DBQuery(ctx, "galerie", DBQueryRequest{Resource: "db", SQL: "delete from photos", Write: true})
	if err != nil {
		t.Fatal(err)
	}
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.PendingEnv["PGOPTIONS"] != "" {
		t.Errorf("a query that may write is read-only: %v", row.PendingEnv)
	}
	for _, c := range []struct {
		req    DBQueryRequest
		status int
	}{
		{DBQueryRequest{SQL: " "}, 400},
		{DBQueryRequest{Resource: "media", SQL: "select 1"}, 404},
		{DBQueryRequest{Resource: "nope", SQL: "select 1"}, 404},
		{DBQueryRequest{SQL: strings.Repeat("x", maxQuerySQL+1)}, 400},
	} {
		var e *Error
		if _, err := f.owner.DBQuery(ctx, "galerie", c.req); !errors.As(err, &e) || e.Status != c.status {
			t.Errorf("query %.40q of %q = %v, want %d", c.req.SQL, c.req.Resource, err, c.status)
		}
	}
}

// Querying needs secrets.read on the app, beside what a run needs.
func TestDBQueryNeedsSecretsRead(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	dep := putMember(t, f.st, org, "dep", RoleDeployer, false)
	a := Actor{Org: org, Name: "dep", Account: dep.ID, Access: testAccess(org, dep.ID, RoleDeployer)}
	if _, err := f.srv.Service().DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "select 1"}); err == nil || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's query = %v, want secrets.read asked for", err)
	}
	if _, err := f.srv.Service().ExportSecrets(ctx, a, "galerie"); err == nil || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's export = %v, want secrets.read asked for", err)
	}
}
