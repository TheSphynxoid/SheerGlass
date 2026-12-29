package api

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// readerOf is the read-only role and its vault name of galerie's db in f's
// organisation o.
func readerOf(t *testing.T, f *fixture, o, app string) (role, vaultName string) {
	t.Helper()
	id, err := allApps(f.st, o).AppData(context.Background(), app)
	if err != nil || id.Name == "" {
		t.Fatalf("data identity of %s: %+v %v", app, id, err)
	}
	return names.DBReader(id.Org, id.Name), postgres.ReaderSecret(id, "db")
}

// A deployer holds db.read and no secrets.read: its query runs, as the
// database's read-only role, in a run that carries no secret of the service
// and mounts nothing; the role's password waits sealed with the run's env and
// is kept in the vault's pseudo-app, never in an answer, the audit log or
// the app's secrets. The deployer reads the run and its output, and may not
// write.
func TestDBReadQueryRunsAsTheReader(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	a := memberActor(t, f.st, org, "dep", RoleDeployer)
	const sql = "select count(*) from photos -- marker-sql-81"
	info, err := svc.DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: sql})
	if err != nil {
		t.Fatal(err)
	}
	role, vaultName := readerOf(t, f, org, "galerie")
	pw, err := f.vault.Resolve(ctx, allApps(f.st, org), postgres.ReaderApp, vaultName)
	if err != nil || pw == "" {
		t.Fatalf("the role's password in the vault: %v", err)
	}
	row, err := allApps(f.st, org).Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	env := row.PendingEnv
	if env["PGUSER"] != role || env[queryOwnerEnv] != "galerie" || env[queryReaderEnv] != pw || env[querySQLEnv] != sql {
		t.Errorf("env names %v: PGUSER %q, owner %q", slices.Sorted(mapKeys(env)), env["PGUSER"], env[queryOwnerEnv])
	}
	if setup := env[querySetupEnv]; !strings.Contains(setup, `"`+role+`"`) || !strings.Contains(setup, "SCRAM-SHA-256$4096:") || strings.Contains(setup, pw) {
		t.Errorf("the setup does not set the role's verifier, or carries its password")
	}
	// A role that is no superuser may not set the log settings: the role
	// carries them (set by the setup), its session only its time.
	if opts := env["PGOPTIONS"]; strings.Contains(opts, "log_") || !strings.Contains(opts, "statement_timeout=") {
		t.Errorf("the reader's PGOPTIONS %q", opts)
	}
	if !strings.Contains(env[queryOwnerOptionsEnv], "log_statement=none") {
		t.Errorf("the setup's session logs its statements: %q", env[queryOwnerOptionsEnv])
	}
	if !slices.Equal(info.SecretNames, []string{"DB_PASSWORD"}) || !slices.Contains(info.EnvNames, queryReaderEnv) {
		t.Errorf("run %+v", info)
	}
	cmd := strings.Join(info.Command, " ")
	if strings.Contains(cmd, pw) || strings.Contains(cmd, "marker-sql") || !strings.Contains(cmd, `"$`+querySQLEnv+`"`) {
		t.Errorf("command %q", cmd)
	}

	// The node gets psql beside the database and nothing of the service:
	// none of its env (its secrets), none of its mounts.
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 {
		t.Fatalf("node runs %+v, %v", nr, err)
	}
	c := nr.Runs[0].Container
	for _, k := range []string{"SESSION_SECRET", "DATABASE_URL", "STORAGE_ROOT"} {
		if _, ok := c.Env[k]; ok {
			t.Errorf("the query's container carries the service's %s", k)
		}
	}
	if len(c.Mounts) != 0 || len(nr.Runs[0].Volumes) != 0 || len(nr.Runs[0].Networks) == 0 {
		t.Errorf("the query's container mounts %v, volumes %v, networks %v", c.Mounts, nr.Runs[0].Volumes, nr.Runs[0].Networks)
	}
	if c.Env["PGUSER"] != role || c.Env[queryReaderEnv] != pw || c.Env["DB_PASSWORD"] != dbPassword {
		t.Errorf("the container's PGUSER %q", c.Env["PGUSER"])
	}

	// db.read reads what the query shows; it may not write.
	got, err := svc.RunInfo(ctx, a, info.ID)
	if err != nil || got.QueryFingerprint == "" || len(got.Command) == 0 {
		t.Errorf("the deployer's view of its query %+v, %v", got, err)
	}
	if _, err := svc.RunOutput(ctx, a, info.ID, 0, 0); err != nil {
		t.Errorf("the deployer's read of its query's output = %v", err)
	}
	_, err = svc.DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "delete from photos", Write: true})
	wantForbidden(t, "a deployer's write", err, "secrets.read")

	// A second query keeps the role's password, with a fresh verifier.
	again, err := svc.DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	row2, _ := allApps(f.st, org).Run(ctx, again.ID)
	if row2.PendingEnv[queryReaderEnv] != pw || row2.PendingEnv[querySetupEnv] == env[querySetupEnv] {
		t.Error("the second query has another password, or the same verifier's salt")
	}

	// The password is SheerGlass's: no list or export of the app's secrets
	// names it, and nothing shown or audited carries it.
	owner := memberActor(t, f.st, org, "ann", RoleOwner)
	list, err := svc.ListSecrets(ctx, owner, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	exp, err := svc.ExportSecrets(ctx, owner, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, e := range f.auditActions(t) {
		texts = append(texts, e.Action+" "+e.Target+" "+toJSON(t, e.Data))
	}
	for _, v := range []any{list, exp, info, got, again} {
		texts = append(texts, toJSON(t, v))
	}
	for _, s := range texts {
		if strings.Contains(s, pw) || strings.Contains(s, "marker-sql") {
			t.Errorf("the role's password or the SQL in %s", s)
		}
	}
	for _, s := range texts[len(texts)-5 : len(texts)-3] {
		if strings.Contains(s, vaultName) || strings.Contains(s, postgres.ReaderApp) {
			t.Errorf("the app's secrets name the role's password: %s", s)
		}
	}
}

func mapKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// A viewer holds no db.read: its query is refused, naming it, and so is its
// read of a query's output.
func TestDBReadViewerRefused(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	v := memberActor(t, f.st, org, "vic", RoleViewer)
	_, err := svc.DBQuery(ctx, v, "galerie", DBQueryRequest{SQL: "select 1"})
	wantForbidden(t, "a viewer's query", err, "db.read")
	info, err := svc.DBQuery(ctx, memberActor(t, f.st, org, "dep", RoleDeployer), "galerie", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunOutput(ctx, v, info.ID, 0, 0); kindOf(err) != KindForbidden {
		t.Errorf("a viewer's read of a query's output = %v, want refused", err)
	}
	if got, err := svc.RunInfo(ctx, v, info.ID); err != nil || len(got.Command) != 0 || got.QueryFingerprint != "" {
		t.Errorf("a viewer's view of a query %+v, %v", got, err)
	}
}

// A read-only query's output is db.read's; a query that may write is
// secrets.read's, as before: a deployer sees that it ran, not what it
// showed.
func TestDBWriteQueryOutputNeedsSecretsRead(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	info, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: "update photos set x = 1", Write: true})
	if err != nil {
		t.Fatal(err)
	}
	row, _ := allApps(f.st, org).Run(ctx, info.ID)
	if row.PendingEnv["PGUSER"] != "galerie" || row.PendingEnv[queryReaderEnv] != "" {
		t.Errorf("a query that may write runs as %q", row.PendingEnv["PGUSER"])
	}
	dep := memberActor(t, f.st, org, "dep", RoleDeployer)
	if _, err := svc.RunOutput(ctx, dep, info.ID, 0, 0); kindOf(err) != KindForbidden || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's read of a write query's output = %v, want secrets.read asked for", err)
	}
	if got, err := svc.RunInfo(ctx, dep, info.ID); err != nil || len(got.Command) != 0 || got.QueryFingerprint != "" {
		t.Errorf("a deployer's view of a write query %+v, %v", got, err)
	}
}

// postgres 13 has no way to make the role safely here: a query with only
// db.read is refused with one sentence; whoever holds secrets.read queries
// as before, as the owner, read-only by default.
func TestDBReadOldPostgres(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", strings.Replace(galerieSpec(t), `postgres: "17"`, `postgres: "13"`, 1), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	_, err := svc.DBQuery(ctx, memberActor(t, f.st, org, "dep", RoleDeployer), "galerie", DBQueryRequest{SQL: "select 1"})
	wantForbidden(t, "a deployer's query of postgres 13", err, "this database runs postgres 13; a query with only db.read needs postgres 14 or newer")
	info, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	row, _ := allApps(f.st, org).Run(ctx, info.ID)
	if row.PendingEnv["PGUSER"] != "galerie" || !strings.Contains(row.PendingEnv["PGOPTIONS"], readOnlyOptions) || row.PendingEnv[queryReaderEnv] != "" {
		t.Errorf("the owner's query of postgres 13: PGUSER %q", row.PendingEnv["PGUSER"])
	}
}

// A deployer's agent given the db.read scope: its query is held whatever it
// asks, and once approved runs as the read-only role, whose output it reads.
// It reveals and exports no secret, and a query that may write is refused at
// once: it needs secrets.read.
func TestDBReadAgentScope(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	p := putMember(t, f.st, org, "dana", RoleDeployer, false)
	ag := putAgent(t, f.st, org, p.ID, []string{"db.read"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: p.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, p.ID, RoleDeployer)}
	body := func(q DBQueryRequest) string { b, _ := json.Marshal(q); return string(b) }
	read := body(DBQueryRequest{SQL: "select count(*) from photos"})
	code, _, out := f.call(t, ag.Token, "POST", "/v1/apps/galerie/db/query", read, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("the agent's query = %d %s, want held", code, out)
	}
	if err := f.srv.Service().ApproveHold(ctx, person, "sh", hb.ApprovalID); err != nil {
		t.Fatal(err)
	}
	code, _, out = f.call(t, ag.Token, "POST", "/v1/apps/galerie/db/query", read, map[string]string{"Approval": hb.ApprovalID})
	var info RunInfo
	if code != http.StatusOK || json.Unmarshal([]byte(out), &info) != nil {
		t.Fatalf("the approved query = %d %s", code, out)
	}
	role, _ := readerOf(t, f, org, "galerie")
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.PendingEnv["PGUSER"] != role {
		t.Errorf("the agent's query runs as %q, want %q", row.PendingEnv["PGUSER"], role)
	}
	if code, _, out := f.call(t, ag.Token, "GET", "/v1/runs/"+info.ID+"/output", "", nil); code != http.StatusOK {
		t.Errorf("the agent's read of its query's output = %d %s", code, out)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/v1/apps/galerie/secrets/DB_PASSWORD/reveal"},
		{"POST", "/v1/apps/galerie/secrets/export"},
	} {
		code, _, out := f.call(t, ag.Token, c.method, c.path, "{}", nil)
		if code != http.StatusForbidden || strings.Contains(out, "approval_id") || strings.Contains(out, dbPassword) {
			t.Errorf("the agent's %s %s = %d %s, want refused", c.method, c.path, code, out)
		}
	}
	code, _, out = f.call(t, ag.Token, "POST", "/v1/apps/galerie/db/query", body(DBQueryRequest{SQL: "delete from photos", Write: true}), nil)
	if code != http.StatusForbidden || strings.Contains(out, "approval_id") || !strings.Contains(out, "secrets.read") {
		t.Errorf("the agent's write = %d %s, want refused at once, naming secrets.read", code, out)
	}
}

// A query after a rename runs as the role made before it, with its
// password: both are the data identity's, which a rename keeps.
func TestDBReadSameRoleAfterRename(t *testing.T) {
	f := galerieToRename(t, true, nil)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	role, _ := readerOf(t, f, org, "galerie")
	id, _ := allApps(f.st, org).AppData(ctx, "galerie")
	pw, err := svc.readerPassword(ctx, org, id, "db")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	after, err := svc.DBQuery(ctx, memberActor(t, f.st, org, "dep", RoleDeployer), "perline", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := allApps(f.st, org).Run(ctx, after.ID)
	if a.PendingEnv["PGUSER"] != role || a.PendingEnv[queryReaderEnv] != pw {
		t.Errorf("after the rename the query runs as %q, want %q, or with another password", a.PendingEnv["PGUSER"], role)
	}
}

// A query after a move into another organisation runs as the same role,
// with the same password: the data identity stays, and so do the role's
// name and its password, which moves into the new organisation's vault and
// leaves none behind.
func TestDBReadSameRoleAfterMove(t *testing.T) {
	r := newMoveRig(t, func(c *moveRigConf) {
		c.rolling = true
		c.fixture = func(o *fixtureConf) { o.Options.Data = postgres.New(fixedPassword{}, postgres.Options{}) }
	})
	ctx := context.Background()
	if err := r.vault.Set(ctx, allApps(r.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	role, vaultName := readerOf(t, r.fixture, org, "galerie")
	id, _ := allApps(r.st, org).AppData(ctx, "galerie")
	pw, err := r.svc.readerPassword(ctx, org, id, "db")
	if err != nil {
		t.Fatal(err)
	}
	r.move(t, "perline")
	if _, err := r.vault.Resolve(ctx, allApps(r.st, org), postgres.ReaderApp, vaultName); err == nil {
		t.Error("the role's password is left in the organisation the app left")
	}
	if got, err := r.vault.Resolve(ctx, allApps(r.st, r.acme.ID), postgres.ReaderApp, vaultName); err != nil || got != pw {
		t.Errorf("the role's password in the app's new organisation: %v", err)
	}
	deployAs(t, r.fixture, r.acme.ID, "perline", strings.Replace(galerieOffboxSpec(t), "name: galerie", "name: perline", 1), moveImages)
	markDoneIn(t, r.fixture, r.acme.ID, "perline")
	if moved, _ := readerOf(t, r.fixture, r.acme.ID, "perline"); moved != role {
		t.Errorf("the role after the move %q, before %q", moved, role)
	}
	info, err := r.svc.DBQuery(ctx, memberActor(t, r.st, r.acme.ID, "dov", RoleDeployer), "perline", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	if row, _ := allApps(r.st, r.acme.ID).Run(ctx, info.ID); row.PendingEnv["PGUSER"] != role || row.PendingEnv[queryReaderEnv] != pw {
		t.Errorf("the query after the move runs as %q, want %q, or with another password", row.PendingEnv["PGUSER"], role)
	}
}

// The role's password is set and read by SheerGlass alone: every secrets
// route refuses its vault name, under the app, the pseudo-app, the
// platform's and the backups', and a pipe from it, and the vault keeps it.
func TestDBReaderSecretRefusedByEverySecretsRoute(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().DBQuery(ctx, memberActor(t, f.st, org, "dep", RoleDeployer), "galerie", DBQueryRequest{SQL: "select 1"}); err != nil {
		t.Fatal(err)
	}
	_, name := readerOf(t, f, org, "galerie")
	was, err := f.vault.Resolve(ctx, allApps(f.st, org), postgres.ReaderApp, name)
	if err != nil {
		t.Fatal(err)
	}
	tok := f.owner.Token
	put := `{"value":"0ther-value"}`
	pipe := `{"from":"` + postgres.ReaderApp + `/` + name + `"}`
	for _, app := range []string{"galerie", postgres.ReaderApp} {
		for _, c := range []struct{ method, path, body string }{
			{"PUT", "/v1/apps/" + app + "/secrets/" + name, put},
			{"GET", "/v1/apps/" + app + "/secrets/" + name + "/delete", ""},
			{"DELETE", "/v1/apps/" + app + "/secrets/" + name, ""},
			{"POST", "/v1/apps/" + app + "/secrets/" + name + "/reveal", "{}"},
			{"POST", "/v1/apps/" + app + "/secrets/" + name + "/fill", "{}"},
			{"POST", "/v1/apps/" + app + "/secrets/export", "{}"},
		} {
			code, _, out := f.call(t, tok, c.method, c.path, c.body, nil)
			if c.path == "/v1/apps/galerie/secrets/export" {
				if code != http.StatusOK || strings.Contains(out, was) || strings.Contains(out, name) {
					t.Errorf("%s %s = %d: the export carries the role's password", c.method, c.path, code)
				}
				continue
			}
			if code/100 != 4 || strings.Contains(out, was) {
				t.Errorf("%s %s = %d %s, want refused", c.method, c.path, code, out)
			}
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/v1/apps/galerie/secrets/COPY", pipe},
		{"PUT", "/v1/platform/secrets/" + name, put},
		{"GET", "/v1/platform/secrets/" + name + "/delete", ""},
		{"DELETE", "/v1/platform/secrets/" + name, ""},
		{"PUT", "/v1/backups/secrets/" + name, put},
		{"GET", "/v1/backups/secrets/" + name + "/delete", ""},
		{"DELETE", "/v1/backups/secrets/" + name, ""},
		{"PUT", "/v1/backups/secrets/COPY", pipe},
	} {
		if code, _, out := f.call(t, tok, c.method, c.path, c.body, nil); code/100 != 4 || strings.Contains(out, was) {
			t.Errorf("%s %s = %d %s, want refused", c.method, c.path, code, out)
		}
	}
	if got, err := f.vault.Resolve(ctx, allApps(f.st, org), postgres.ReaderApp, name); err != nil || got != was {
		t.Errorf("the role's password changed in the vault: %v", err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), "galerie", "COPY"); err == nil {
		t.Error("a pipe copied the role's password into an app's secret")
	}
}

// A token of the db.read scope alone (v0.20.6, the owner's ruling) reads
// the app's database through its read-only role, and follows its own query:
// the run, its SQL and its output. It reads nothing else of the app's
// output: not its logs, not another run's, not an owner's query's.
func TestDBReadTokenReadsItsQueryNotTheLogs(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	dep := putMember(t, f.st, org, "dep", RoleDeployer, false)
	tok := putToken(t, f.st, org, dep.ID, kindPersonal, "laptop", []string{"db.read"}, time.Time{})
	if code, _, out := f.call(t, tok, "GET", "/v1/apps/galerie/logs", "", nil); code != http.StatusForbidden {
		t.Errorf("the db.read token's read of the app's logs = %d %s, want refused", code, out)
	}
	code, _, out := f.call(t, tok, "POST", "/v1/apps/galerie/db/query", `{"sql":"select 1 -- marker-sql-17"}`, nil)
	var info RunInfo
	if code != http.StatusOK || json.Unmarshal([]byte(out), &info) != nil {
		t.Fatalf("the db.read token's query = %d %s", code, out)
	}
	role, _ := readerOf(t, f, org, "galerie")
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.PendingEnv["PGUSER"] != role {
		t.Errorf("the db.read token's query runs as %q, want %q", row.PendingEnv["PGUSER"], role)
	}
	code, _, out = f.call(t, tok, "GET", "/v1/runs/"+info.ID, "", nil)
	var got RunInfo
	if code != http.StatusOK || json.Unmarshal([]byte(out), &got) != nil || got.QueryFingerprint == "" || !strings.Contains(strings.Join(got.Command, " "), querySQLEnv) {
		t.Errorf("the db.read token's view of its query = %d %s", code, out)
	}
	if code, _, out := f.call(t, tok, "GET", "/v1/runs/"+info.ID+"/output", "", nil); code != http.StatusOK {
		t.Errorf("the db.read token's read of its query's output = %d %s", code, out)
	}
	other, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	owners, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: "select 2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{other.ID, owners.ID} {
		if code, _, out := f.call(t, tok, "GET", "/v1/runs/"+id+"/output", "", nil); code != http.StatusForbidden {
			t.Errorf("the db.read token's read of run %s's output = %d %s, want refused", id, code, out)
		}
	}
}

// A token of read and secrets could not query in v0.20.5 (the query needed
// deploy too), and it still can't: it is refused before anything runs, and
// nothing is audited as a query.
func TestDBReadSecretsTokenRefusedAsBefore(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	ann := putMember(t, f.st, org, "ann", RoleOwner, false)
	tok := putToken(t, f.st, org, ann.ID, kindPersonal, "ci", []string{"read", "secrets"}, time.Time{})
	code, _, out := f.call(t, tok, "POST", "/v1/apps/galerie/db/query", `{"sql":"select 1"}`, nil)
	if code != http.StatusForbidden || strings.Contains(out, "approval_id") {
		t.Errorf("the read,secrets token's query = %d %s, want refused", code, out)
	}
	if runs, err := allApps(f.st, org).Runs(ctx, "galerie", "", 0); err != nil || len(runs) != 0 {
		t.Errorf("runs after the refusal %d, %v", len(runs), err)
	}
	for _, e := range f.auditActions(t) {
		if e.Action == "db.query" {
			t.Errorf("a refused query audited: %+v", e)
		}
	}
}

// Whoever holds secrets.read queries as in v0.20.5 (the owner's ruling for
// a patch): as the database's owner, read-only by default, on every
// postgres. No read-only role is made for it, and its run's output is
// secrets.read's.
func TestDBQueryWithSecretsReadKeepsTheOwnersPath(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	_, vaultName := readerOf(t, f, org, "galerie")
	for _, a := range []Actor{memberActor(t, f.st, org, "ann", RoleOwner), memberActor(t, f.st, org, "ada", RoleAdmin)} {
		info, err := svc.DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "select 1"})
		if err != nil {
			t.Fatal(err)
		}
		row, _ := allApps(f.st, org).Run(ctx, info.ID)
		env := row.PendingEnv
		if env["PGUSER"] != "galerie" || !strings.Contains(env["PGOPTIONS"], readOnlyOptions) || env[queryReaderEnv] != "" || env[querySetupEnv] != "" {
			t.Errorf("%s's read-only query runs as %q with %v", a.Name, env["PGUSER"], slices.Sorted(mapKeys(env)))
		}
		if info.QueryNeeds != string(authz.SecretsRead) {
			t.Errorf("%s's query's output needs %q", a.Name, info.QueryNeeds)
		}
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), postgres.ReaderApp, vaultName); err == nil {
		t.Error("a read-only role's password was made for whoever holds secrets.read")
	}
}

// How a held query runs is told in the audit log from the rule's words
// before the SQL, never from the SQL: SQL that says it runs as the
// read-only role does not make an owner's query read so.
func TestAuditedQueryWordsNotFromTheSQL(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	sql := "select 1 -- " + readerWords
	body := DBQueryRequest{SQL: sql}
	doc, _ := json.Marshal(map[string]any{"path": map[string]string{"app": "galerie"}, "body": body})
	for _, reader := range []bool{false, true} {
		h := store.ApprovalHold{OrgID: org, Method: "DBQuery", MaskedRequest: doc,
			Summary: holdSummary(Risk{Summary: querySummary("galerie", body, reader, codeUpTo(sql, maxCodeImage))})}
		got, err := f.srv.Service().auditedQuery(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, readerWords) != reader {
			t.Errorf("held as the read-only role's %v, audited as %q", reader, got)
		}
	}
}

// The setup bounds what a read-only session can hold: a superuser's
// temp_file_limit on the role (which it may not lift), idle sessions ended,
// a search path without $user, its own statements resolved in pg_catalog
// alone; and it ends the role's leftover sessions first, but only when no
// other read-only query of the app is under way, whose session it would end.
func TestDBReaderSetupBounds(t *testing.T) {
	v, err := postgres.SCRAMVerifier("pw")
	if err != nil {
		t.Fatal(err)
	}
	for _, end := range []bool{true, false} {
		setup, err := readerSetup("sg_read_x", v, end)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"SET LOCAL search_path = pg_catalog, pg_temp", `ALTER ROLE "sg_read_x" SET temp_file_limit = `,
			`ALTER ROLE "sg_read_x" SET idle_session_timeout = `, `ALTER ROLE "sg_read_x" SET search_path = pg_catalog, public`,
			"unique_violation", setupDefinerMarker, setupUntrustedMarker, setupWritableMarker, setupCreateMarker,
			setupOwnsMarker, setupEventMarker, setupExtensionMarker, `DROP OWNED BY "sg_read_x"`, "lo_unlink", "pg_event_trigger", "pg_extension"} {
			if !strings.Contains(setup, w) {
				t.Errorf("the setup lacks %q", w)
			}
		}
		// The role's sessions are ended as the role itself, so postgres
		// refuses to end anyone else's, on a fresh view of the sessions;
		// DROP OWNED, which rewrites every table's grants, runs only when
		// the role owns something.
		for _, w := range []string{`SET LOCAL ROLE "sg_read_x"`, "RESET ROLE", "pg_stat_clear_snapshot()"} {
			if strings.Contains(setup, w) != end {
				t.Errorf("ending leftovers %v, the setup has %q %v", end, w, !end)
			}
		}
		if i, j := strings.Index(setup, "REVOKE %I FROM"), strings.Index(setup, `SET LOCAL ROLE "sg_read_x"`); end && (i < 0 || j < i) {
			t.Error("the setup takes the role before its memberships are revoked")
		}
		if !regexp.MustCompile(`THEN\s+DROP OWNED BY "sg_read_x";\s+END IF;`).MatchString(setup) {
			t.Error("the setup drops what the role owns whether or not it owns anything")
		}
		// What the role owns is never handed to the owner: a temporary view
		// of the role's, the owner's, would read and write as a superuser.
		if strings.Contains(setup, "REASSIGN") {
			t.Error("the setup hands what the role owns to another role")
		}
		if got := strings.Contains(setup, "pg_terminate_backend"); got != end {
			t.Errorf("the setup ends the role's sessions = %v, want %v", got, end)
		}
	}
	// The run ends the sessions of its own container when psql ends, for
	// whatever reason, as the owner; a setup that lost a race is tried again.
	script := readerScript("DB_PASSWORD")
	for _, w := range []string{"trap ", `"$` + queryEndEnv + `"`, "wait ", "tries"} {
		if !strings.Contains(script, w) {
			t.Errorf("the run's script lacks %q", w)
		}
	}
	if end := readerEnd("sg_read_x"); !strings.Contains(end, "inet_client_addr()") || !strings.Contains(end, "pg_terminate_backend") || !strings.Contains(end, "lo_unlink") {
		t.Errorf("the run's end %q", end)
	}
	for _, end := range []string{readerEnd("sg_read_x"), readerEndAll("sg_read_x")} {
		if !strings.HasPrefix(end, `SET ROLE "sg_read_x"; `) {
			t.Errorf("the end %q does not end the sessions as the role", end)
		}
	}
	if end := readerEndAll("sg_read_x"); !strings.Contains(end, "pg_terminate_backend") || !strings.Contains(end, "lo_unlink") {
		t.Errorf("the end run's SQL %q", end)
	}
	// The extensions whose functions the role may reach are postgres's own
	// (contrib), until a resource runs an image that carries others.
	for _, e := range []string{"postgis", "postgis_raster", "vector"} {
		if slices.Contains(shippedExtensions, e) {
			t.Errorf("%s is among the extensions the setup lets be", e)
		}
	}
}

// A token of db.read and secrets without deploy (a scope combination
// v0.20.5 did not have) queries as the read-only role, not as the owner:
// the owner's path needs secrets.read and deploy, as v0.20.5's query did.
// Its write is refused.
func TestDBReadSecretsWithoutDeployRunsAsTheReader(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	ann := putMember(t, f.st, org, "ann", RoleOwner, false)
	for _, scopes := range [][]string{{"db.read", "secrets"}, {"read", "secrets", "db.read"}} {
		tok := putToken(t, f.st, org, ann.ID, kindPersonal, "ci", scopes, time.Time{})
		code, _, out := f.call(t, tok, "POST", "/v1/apps/galerie/db/query", `{"sql":"select 1"}`, nil)
		var info RunInfo
		if code != http.StatusOK || json.Unmarshal([]byte(out), &info) != nil {
			t.Fatalf("%v: the query = %d %s", scopes, code, out)
		}
		role, _ := readerOf(t, f, org, "galerie")
		if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.PendingEnv["PGUSER"] != role || row.PendingEnv[queryReaderEnv] == "" {
			t.Errorf("%v: the query runs as %q, want the read-only role", scopes, row.PendingEnv["PGUSER"])
		}
		code, _, out = f.call(t, tok, "POST", "/v1/apps/galerie/db/query", `{"sql":"delete from photos","write":true}`, nil)
		if code != http.StatusForbidden || !strings.Contains(out, "deploy") {
			t.Errorf("%v: the write = %d %s, want refused, naming deploy", scopes, code, out)
		}
	}
}

// A second read-only query while the first is under way leaves the first's
// session be: its setup ends no session.
func TestDBReaderSetupSparesARunningQuery(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	dep := memberActor(t, f.st, org, "dep", RoleDeployer)
	svc := f.srv.Service()
	first, err := svc.DBQuery(ctx, dep, "galerie", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.DBQuery(ctx, dep, "galerie", DBQueryRequest{SQL: "select 2"})
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := allApps(f.st, org).Run(ctx, first.ID)
	r2, _ := allApps(f.st, org).Run(ctx, second.ID)
	if !strings.Contains(r1.PendingEnv[querySetupEnv], "pg_terminate_backend") || strings.Contains(r2.PendingEnv[querySetupEnv], "pg_terminate_backend") {
		t.Error("the first setup ends no leftover session, or the second ends the first's")
	}
	if r1.PendingEnv[queryEndEnv] != readerEnd(r1.PendingEnv["PGUSER"]) {
		t.Errorf("the run's end SQL %q", r1.PendingEnv[queryEndEnv])
	}
}

// A read-only query's run that the server stops, or that times out, may
// leave its session behind (its container killed before its end
// ran): a short run then ends every session of the role, as the owner. It
// prints nothing, raises nothing when it fails, starts no other, and is
// audited by names alone. A query that ended by itself, or one run as the
// owner, gets none.
func TestDBReaderSessionsEndedAfterAStop(t *testing.T) {
	for _, state := range []string{store.RunStopped, store.RunTimedOut, store.RunSucceeded} {
		t.Run(state, func(t *testing.T) {
			f := runnableGalerie(t)
			ctx := context.Background()
			if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
				t.Fatal(err)
			}
			dep := memberActor(t, f.st, org, "dep", RoleDeployer)
			info, err := f.srv.Service().DBQuery(ctx, dep, "galerie", DBQueryRequest{SQL: "select pg_sleep(100) -- marker-sql-33"})
			if err != nil {
				t.Fatal(err)
			}
			role := readerRole(t, f, info.ID)
			finishJobRun(t, f, info.ID, state, nil)
			runs, err := allApps(f.st, org).Runs(ctx, "galerie", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			if state == store.RunSucceeded {
				if len(runs) != 1 {
					t.Errorf("a query that ended by itself started %d runs more", len(runs)-1)
				}
				return
			}
			if len(runs) != 2 {
				t.Fatalf("runs after the query was %s: %d, want the query and its end", state, len(runs))
			}
			end := runs[0]
			if end.ID == info.ID {
				end = runs[1]
			}
			nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
			if err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != end.ID {
				t.Fatalf("node runs %+v, %v", nr, err)
			}
			c := nr.Runs[0].Container
			if c.Env["PGUSER"] != "galerie" || c.Env["DB_PASSWORD"] != dbPassword || c.Env[querySQLEnv] != readerEndAll(role) ||
				c.Env[queryReaderEnv] != "" || end.Actor != "sheerglass" || end.QueryFP == "" {
				t.Errorf("the end run: actor %q, PGUSER %q, SQL %q", end.Actor, c.Env["PGUSER"], c.Env[querySQLEnv])
			}
			if cmd := strings.Join(c.Cmd, " "); !strings.Contains(cmd, ">/dev/null 2>&1") {
				t.Errorf("the end run prints what psql says: %q", cmd)
			}
			e, ok := findEntry(f.auditActions(t), queryEndAction)
			if !ok || e.Target != "galerie/db" || e.Data["run"] != info.ID || e.Data["role"] != role || e.Actor != "sheerglass" {
				t.Errorf("the end's entry %+v", e)
			}
			for _, e := range f.auditActions(t) {
				if s := toJSON(t, e); strings.Contains(s, dbPassword) || strings.Contains(s, "marker-sql") {
					t.Errorf("the entry %s carries the password or the SQL", e.Action)
				}
			}
			// Its own failure is quiet: nothing raised, no other end.
			if err := f.node.RunStarted(ctx, f.nodeID, end.ID); err != nil {
				t.Fatal(err)
			}
			if err := f.node.FinishRun(ctx, f.nodeID, end.ID, RunFinish{State: store.RunTimedOut}); err != nil {
				t.Fatal(err)
			}
			if runs, _ := allApps(f.st, org).Runs(ctx, "galerie", "", 0); len(runs) != 2 {
				t.Errorf("the end's own time-out started %d runs more", len(runs)-2)
			}
			if evs := notifyEventsOf(t, f); len(evs) != 0 {
				t.Errorf("events raised: %v", evs)
			}
		})
	}
	// Run as the owner (secrets.read), the session is the owner's: no end.
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	info, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: "select 1"})
	if err != nil {
		t.Fatal(err)
	}
	finishJobRun(t, f, info.ID, store.RunStopped, nil)
	if runs, _ := allApps(f.st, org).Runs(ctx, "galerie", "", 0); len(runs) != 1 {
		t.Errorf("an owner's stopped query started %d runs more", len(runs)-1)
	}
}

// readerRole is the role read-only query run id runs as.
func readerRole(t *testing.T, f *fixture, id string) string {
	t.Helper()
	r, err := allApps(f.st, org).Run(context.Background(), id)
	if err != nil || r.PendingEnv["PGUSER"] == "" {
		t.Fatalf("run %s: %v", id, err)
	}
	return r.PendingEnv["PGUSER"]
}

// notifyEventsOf is what was raised in f's organisation, by kind.
func notifyEventsOf(t *testing.T, f *fixture) []string {
	t.Helper()
	rows, err := store.Unscoped(f.st, "test").QueryContext(context.Background(), `SELECT kind FROM notify_events WHERE org_id=?`, org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}
