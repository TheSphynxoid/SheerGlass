package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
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
	if strings.Contains(strings.Join(info.Command, " "), "marker-sql") || !strings.Contains(strings.Join(info.Command, " "), `"$`+querySQLEnv+`"`) {
		t.Errorf("command %q: the SQL is in it, or not read from its variable", info.Command)
	}
	row, err := allApps(f.st, org).Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Read-only, on postgres 17: as the read-only role, which the owner
	// makes ready first (TestDBReadQueryRunsAsTheReader).
	if !strings.Contains(row.PendingEnv["PGOPTIONS"], readOnlyOptions) || row.PendingEnv["PGHOST"] != "db" || !strings.HasPrefix(row.PendingEnv["PGUSER"], "sg_read_galerie_") ||
		row.PendingEnv[queryOwnerEnv] != "galerie" || row.PendingEnv["PGDATABASE"] != "galerie" || row.PendingEnv[querySQLEnv] != sql {
		t.Errorf("env %v", row.PendingEnv)
	}
	e, ok := findEntry(f.auditActions(t), "db.query")
	if !ok || e.Target != "galerie/db" || e.Data["write"] != false || e.Data["sql_fp"] == "" || row.QueryFP != e.Data["sql_fp"] || info.QueryFingerprint != row.QueryFP {
		t.Errorf("db.query entry %+v, record's fingerprint %q, answer's %q", e, row.QueryFP, info.QueryFingerprint)
	}
	// The node gets the SQL with the run's env; the record then holds only
	// the fingerprint.
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 || nr.Runs[0].Container.Env[querySQLEnv] != sql {
		t.Fatalf("node runs %+v, %v", nr, err)
	}
	if row, _ = allApps(f.st, org).Run(ctx, info.ID); len(row.PendingEnv) != 0 || strings.Contains(toJSON(t, row), "marker-sql") {
		t.Errorf("after the fetch the record still holds the SQL: %+v", row)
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
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); strings.Contains(row.PendingEnv["PGOPTIONS"], readOnlyOptions) || row.PendingEnv["PGUSER"] != "galerie" {
		t.Errorf("a query that may write is read-only, or not the owner's: %v", row.PendingEnv)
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

// A query that may write needs secrets.read on the app, beside db.read and
// what a run needs; a read-only one needs db.read alone (TestDBReadQueryRunsAsTheReader).
func TestDBQueryWriteNeedsSecretsRead(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	dep := putMember(t, f.st, org, "dep", RoleDeployer, false)
	a := Actor{Org: org, Name: "dep", Account: dep.ID, Access: testAccess(org, dep.ID, RoleDeployer)}
	if _, err := f.srv.Service().DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "select 1", Write: true}); err == nil || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's query that may write = %v, want secrets.read asked for", err)
	}
	if _, err := f.srv.Service().ExportSecrets(ctx, a, "galerie"); err == nil || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's export = %v, want secrets.read asked for", err)
	}
}

// A query's output is the database's content: of one that may write, run
// as the owner, a deployer without secrets.read sees that the run exists and
// its state, not its output, command or fingerprint; whoever holds
// secrets.read sees the fingerprint, never the SQL.
func TestDBQueryOutputNeedsSecretsRead(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	const sql = "select secret_column from t -- marker-sql-72"
	info, err := f.owner.DBQuery(ctx, "galerie", DBQueryRequest{SQL: sql, Write: true})
	if err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	dep := putMember(t, f.st, org, "dep", RoleDeployer, false)
	a := Actor{Org: org, Name: "dep", Account: dep.ID, Access: testAccess(org, dep.ID, RoleDeployer)}
	got, err := svc.RunInfo(ctx, a, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Query || got.State != store.RunQueued || got.QueryFingerprint != "" || len(got.Command) != 0 || got.OutputLen != 0 {
		t.Errorf("a deployer's view of the query %+v", got)
	}
	list, err := svc.Runs(ctx, a, "galerie", "")
	if err != nil || len(list) != 1 || list[0].QueryFingerprint != "" || len(list[0].Command) != 0 {
		t.Errorf("a deployer's list %+v, %v", list, err)
	}
	if _, err := svc.RunOutput(ctx, a, info.ID, 0, 0); kindOf(err) != KindForbidden || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's read of the output = %v, want secrets.read asked for", err)
	}
	own, err := f.owner.Run(ctx, info.ID)
	if err != nil || own.QueryFingerprint == "" || !own.Query {
		t.Errorf("the owner's view %+v, %v", own, err)
	}
	for _, v := range []any{got, list, own, info} {
		if strings.Contains(toJSON(t, v), "marker-sql") {
			t.Errorf("the SQL is shown: %s", toJSON(t, v))
		}
	}
}

// Every way a web session reaches a secret's value asks for the proof: a run
// given secrets, the output of a run that needs secrets.read, a copy out of
// a volume, and making a token, an agent's access, an invite or a role that
// would read the values on its own. What leads to none does not, and a token
// is never asked.
func TestEveryWayToASecretNeedsTheProof(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	if _, err := w.f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, w.f, "galerie")
	if err := w.f.vault.Set(ctx, allApps(w.f.st, org), "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	memberActor(t, w.f.st, org, "milo", RoleViewer)
	if err := w.f.st.PutOAuthClient(ctx, store.OAuthClient{ID: "mcp-client", Name: "An MCP client",
		RedirectURIs: []string{"http://127.0.0.1/cb"}}); err != nil {
		t.Fatal(err)
	}
	devices := 0
	ui := w.actorUI
	ui.Access = testAccess(org, w.id, RoleOwner)
	run := RunRequest{Service: "api", Command: []string{"printenv", "EXTRA"}, Secrets: []string{"EXTRA"}}
	paths := map[string]func(Actor) error{
		"a run given secrets": func(a Actor) error { _, err := w.svc.StartRun(ctx, a, "galerie", run); return err },
		"a run given none, of a service whose env holds secrets": func(a Actor) error {
			r := run
			r.Secrets = nil
			_, err := w.svc.StartRun(ctx, a, "galerie", r)
			return err
		},
		"a token with the secrets scope": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "s", Scopes: []Scope{ScopeSecrets}})
			return err
		},
		"a token with the admin scope": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "ad", Scopes: []Scope{ScopeRead, ScopeAdmin}})
			return err
		},
		"a token with the write scope, which gets a webhook's signing secret": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "w", Scopes: []Scope{ScopeRead, ScopeWrite}})
			return err
		},
		"an integration token with the write scope": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "ci-w", Scopes: []Scope{ScopeWrite}, Integration: true})
			return err
		},
		"an integration token with the secrets scope": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "ci-s", Scopes: []Scope{ScopeSecrets}, Integration: true})
			return err
		},
		"an invite as owner": func(a Actor) error { _, err := w.svc.CreateInvite(ctx, a, InviteRequest{Role: RoleOwner}); return err },
		"an invite as admin": func(a Actor) error { _, err := w.svc.CreateInvite(ctx, a, InviteRequest{Role: RoleAdmin}); return err },
		"a role that reads secrets": func(a Actor) error {
			_, err := w.svc.SetMemberAccess(ctx, a, "milo", AccessRequest{Role: RoleAdmin})
			return err
		},
		"an agent's access with the secrets scope": func(a Actor) error {
			devices++
			user := fmt.Sprintf("BCDFGHJ%c", 'K'+rune(devices%10))
			if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: fmt.Sprintf("dev-%d", devices), Kind: "device", UserCodeHash: userCodeHash(user),
				ClientID: "mcp-client", Scopes: []string{"secrets"}, State: "pending", ExpiresAt: w.clock.Now().Add(deviceTTL)}); err != nil {
				t.Fatal(err)
			}
			pub := WithClientAddr(WithPublic(ctx), netip.MustParseAddr("203.0.113.9"))
			return w.svc.ConsentDevice(pub, a, user, Consent{Org: org, Scopes: []Scope{ScopeSecrets}, Lifetime: 8 * time.Hour, Approve: true})
		},
		"an agent's access by the authorisation flow": func(a Actor) error {
			req := AuthorizeRequest{Issuer: testIssuer, ResponseType: "code", ClientID: "mcp-client", RedirectURI: "http://127.0.0.1/cb",
				Scope: "secrets", State: "st", CodeChallenge: s256(testVerifier), CodeChallengeMethod: "S256"}
			_, err := w.svc.ConsentCode(ctx, a, req, Consent{Org: org, Scopes: []Scope{ScopeSecrets}, Lifetime: 8 * time.Hour, Approve: true})
			return err
		},
	}
	free := map[string]func(Actor) error{
		"a run given none, of a service whose env holds none": func(a Actor) error {
			_, err := w.svc.StartRun(ctx, a, "galerie", RunRequest{Service: "web", Command: []string{"printenv"}})
			return err
		},
		"a read token": func(a Actor) error {
			_, err := w.svc.CreateToken(ctx, a, TokenRequest{Name: "r", Scopes: []Scope{ScopeRead, ScopeDeploy}})
			return err
		},
		"an invite as deployer": func(a Actor) error {
			_, err := w.svc.CreateInvite(ctx, a, InviteRequest{Role: RoleDeployer})
			return err
		},
		"a role that reads none": func(a Actor) error {
			_, err := w.svc.SetMemberAccess(ctx, a, "milo", AccessRequest{Role: RoleDeployer})
			return err
		},
	}
	for what, do := range paths {
		if err := do(ui); !errors.Is(err, ErrProofNeeded) {
			t.Errorf("%s from an unproved session = %v, want the proof asked for", what, err)
		}
	}
	for what, do := range free {
		if err := do(ui); err != nil {
			t.Errorf("%s from an unproved session = %v, want it done", what, err)
		}
	}
	var buf bytes.Buffer
	if err := w.svc.CopyOut(ctx, ui, "galerie", "uploads", ".", 0, &buf, func(string) {}); !errors.Is(err, ErrProofNeeded) {
		t.Errorf("a copy out of a volume from an unproved session = %v, want the proof asked for", err)
	}

	// Proved, the same go through; a token is never asked.
	if err := w.svc.Reauthenticate(ctx, ui, ui.SessionHash, w.code()); err != nil {
		t.Fatal(err)
	}
	for what, do := range paths {
		if err := do(ui); errors.Is(err, ErrProofNeeded) {
			t.Errorf("%s from a proved session = %v", what, err)
		}
	}
	info, err := w.svc.StartRun(ctx, ui, "galerie", run)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.RunOutput(ctx, ui, info.ID, 0, 0); err != nil {
		t.Errorf("the run's output from a proved session = %v", err)
	}
	w.clock.Add(SecretsProofFor + time.Minute)
	if _, err := w.svc.RunOutput(ctx, ui, info.ID, 0, 0); !errors.Is(err, ErrProofNeeded) {
		t.Errorf("the output of a run given secrets, past the proof = %v, want the proof asked for", err)
	}
	if _, err := w.svc.RunOutput(ctx, w.actorA, info.ID, 0, 0); err != nil {
		t.Errorf("the output by a token = %v", err)
	}
	if _, err := w.svc.StartRun(ctx, w.actorA, "galerie", run); err != nil {
		t.Errorf("a run given secrets by a token = %v", err)
	}
	if _, err := w.svc.CreateToken(ctx, w.actorA, TokenRequest{Name: "s2", Scopes: []Scope{ScopeSecrets}}); err != nil {
		t.Errorf("a secrets token made by a token = %v", err)
	}
}

// A query's session logs no statement text, and its statements end with the
// run's time: what the server logs of it, and what it runs after the run was
// stopped or timed out, is none of the SQL.
func TestDBQuerySessionOptions(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		req  DBQueryRequest
		want []string
		not  []string
	}{
		{DBQueryRequest{SQL: "select 1"}, []string{readOnlyOptions, "-c statement_timeout=3570000", "-c idle_in_transaction_session_timeout=3570000"}, nil},
		{DBQueryRequest{SQL: "select 1", Write: true, Timeout: "20s"}, []string{"-c statement_timeout=18000", "-c idle_in_transaction_session_timeout=18000"}, []string{readOnlyOptions}},
	} {
		info, err := f.owner.DBQuery(ctx, "galerie", c.req)
		if err != nil {
			t.Fatal(err)
		}
		row, err := allApps(f.st, org).Run(ctx, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		// A read-only query runs as the read-only role, which may not set
		// the log settings: the owner's session that makes it ready sets
		// them on itself, and on the role.
		opts, quiet := row.PendingEnv["PGOPTIONS"], row.PendingEnv["PGOPTIONS"]
		if !c.req.Write {
			quiet = row.PendingEnv[queryOwnerOptionsEnv]
		}
		for _, w := range append(c.want, "-c client_connection_check_interval=1000") {
			if !strings.Contains(opts, w) {
				t.Errorf("%+v: PGOPTIONS %q lack %q", c.req, opts, w)
			}
		}
		for _, w := range []string{"-c log_statement=none", "-c log_min_error_statement=panic", "-c log_min_messages=panic",
			"-c log_min_duration_statement=-1", "-c statement_timeout="} {
			if !strings.Contains(quiet, w) {
				t.Errorf("%+v: the owner's PGOPTIONS %q lack %q", c.req, quiet, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(opts, n) {
				t.Errorf("%+v: PGOPTIONS %q hold %q", c.req, opts, n)
			}
		}
	}
	if got := queryOptions(false, time.Minute, "13"); strings.Contains(got, "client_connection_check_interval") {
		t.Errorf("postgres 13 knows no client_connection_check_interval, yet %q", got)
	}
}

// The operator's and an owner's paths to a credential ask a web session for
// the proof as well: a join token (a plain one and a replacement), an
// operator invite, making an operator, granting a node, approving a node's
// key, a webhook's signing secret (new or replaced) and a backup destination
// of the settings. Taking the flag away, and a settings preview, do not.
func TestCredentialMakersNeedTheProof(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	if err := w.f.st.SetAccountOperator(ctx, w.id, true); err != nil {
		t.Fatal(err)
	}
	memberActor(t, w.f.st, org, "milo", RoleViewer)
	ui := w.actorUI
	ui.Access, ui.Operator = testAccess(org, w.id, RoleOwner), true
	target, _ := json.Marshal([]map[string]any{{"name": "elsewhere", "repo": "/srv/elsewhere", "password_secret": "ELSEWHERE_PW"}})
	paths := map[string]func(Actor) error{
		"a join token":               func(a Actor) error { _, err := w.svc.MintJoinToken(ctx, a, ""); return err },
		"a join token that replaces": func(a Actor) error { _, err := w.svc.MintJoinToken(ctx, a, "no-such-node"); return err },
		"an operator invite":         func(a Actor) error { _, err := w.svc.CreatePlatformInvite(ctx, a, "a reason"); return err },
		"making an operator":         func(a Actor) error { return w.svc.SetOperator(ctx, a, "milo", true, "a reason") },
		"granting a node":            func(a Actor) error { _, err := w.svc.GrantNode(ctx, a, "no-such-node", org); return err },
		"resetting an authenticator": func(a Actor) error { return w.svc.ResetTOTP(ctx, a, "milo", "a reason") },
		"unlocking an account":       func(a Actor) error { return w.svc.UnlockAccount(ctx, a, "milo", "a reason") },
		"approving a node's key":     func(a Actor) error { return w.svc.ApproveNodeKey(ctx, a, "no-such-node", "k1") },
		"a webhook": func(a Actor) error {
			_, err := w.svc.CreateChannel(ctx, a, ChannelRequest{Name: "hook", Service: "webhook", URL: "https://hooks.example.net/x"})
			return err
		},
		"a webhook's new secret": func(a Actor) error { _, err := w.svc.RotateWebhookSecret(ctx, a, "no-such-channel"); return err },
		"a new backup target": func(a Actor) error {
			_, err := w.svc.SaveSettings(ctx, a, SettingsRequest{Values: map[string]json.RawMessage{"backup.targets": target}}, false)
			return err
		},
		"another control plane target": func(a Actor) error {
			_, err := w.svc.SaveSettings(ctx, a, SettingsRequest{Values: map[string]json.RawMessage{"backup.self_target": json.RawMessage(`"elsewhere"`)}}, false)
			return err
		},
	}
	for what, do := range paths {
		if err := do(ui); !errors.Is(err, ErrProofNeeded) {
			t.Errorf("%s from an unproved session = %v, want the proof asked for", what, err)
		}
	}
	if err := w.svc.SetOperator(ctx, ui, "milo", false, "a reason"); errors.Is(err, ErrProofNeeded) {
		t.Errorf("taking the flag away asked for the proof")
	}
	if _, err := w.svc.SaveSettings(ctx, ui, SettingsRequest{Values: map[string]json.RawMessage{"backup.targets": target}}, true); errors.Is(err, ErrProofNeeded) {
		t.Errorf("a settings preview asked for the proof")
	}
	// The platform pages' code needs no membership, but an operator.
	notOp := ui
	notOp.Operator = false
	if err := w.svc.ProveOperator(ctx, notOp, ui.SessionHash, "123456"); kindOf(err) != KindForbidden {
		t.Errorf("a non-operator's ProveOperator = %v, want forbidden", err)
	}
	if err := w.svc.ProveOperator(ctx, ui, ui.SessionHash, w.code()); err != nil {
		t.Fatal(err)
	}
	for what, do := range paths {
		if err := do(ui); errors.Is(err, ErrProofNeeded) {
			t.Errorf("%s from a proved session = %v", what, err)
		}
	}
	tok := w.actorA
	tok.Operator = true
	if _, err := w.svc.MintJoinToken(ctx, tok, ""); err != nil {
		t.Errorf("a join token by a token = %v", err)
	}
}
