package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// migrationN1 is the number of the migration that moves agent grants into
// agent_access (N1_agent_access.sql; renumber with the file).
const migrationN1 = 23

// legacyAgentCheck is how v0.17.3, the release before agent_access, finds
// the grant of an agent token: copied from its agentPrincipal
// (internal/api/auth.go) and Store.Grant (internal/store/oauth.go) at
// v0.17.3. What it reads after the grant (the scopes, the account, the
// membership) is in tables N1 leaves as they were, so the grant lookup
// and its identity and expiry checks decide. It reports whether that
// release would admit the token.
func legacyAgentCheck(t *testing.T, st *store.Store, token string) bool {
	t.Helper()
	ctx := context.Background()
	tok, err := st.APIToken(ctx, hashToken(token))
	if err != nil {
		t.Fatalf("token lookup: %v", err)
	}
	now := time.Now()
	if tok.Kind != kindAgent || tok.AccountID == "" || tok.OrgID == "" || tok.GrantID == "" || tok.ExpiresAt.IsZero() ||
		!tok.ExpiresAt.After(now) {
		return false
	}
	// v0.17.3 store.Grant: SELECT `+grantCols+` FROM agent_grants WHERE id=?
	var id, orgID, account, client, scopes, apps string
	var created, expires, used int64
	err = store.Unscoped(st, "test: the v0.17.3 grant lookup").QueryRowContext(ctx,
		`SELECT id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps FROM agent_grants WHERE id=?`, tok.GrantID).
		Scan(&id, &orgID, &account, &client, &scopes, &created, &expires, &used, &apps)
	if errors.Is(err, sql.ErrNoRows) {
		return false // errNoToken
	}
	if err != nil {
		t.Fatalf("v0.17.3 grant lookup: %v", err)
	}
	// v0.17.3 agentPrincipal: the grant must be the token's own and unexpired.
	return account == tok.AccountID && orgID == tok.OrgID && time.Unix(0, expires).After(now)
}

// dbPath is the file st's database lives in.
func dbPath(t *testing.T, st *store.Store) string {
	t.Helper()
	var seq int
	var name, file string
	if err := store.Unscoped(st, "test: the database's file").QueryRowContext(context.Background(),
		`SELECT seq,name,file FROM pragma_database_list WHERE name='main'`).Scan(&seq, &name, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// rewindN1 puts st's database back as the release before N1 left it: the
// grants in agent_grants, no agent_access, oauth_codes without label, mode
// and auto_actions, no sheerglass-token client, and N1 not recorded as
// applied. remigrate then runs N1 itself over it.
func rewindN1(t *testing.T, st *store.Store) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps)
			SELECT id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps FROM agent_access`,
		`DROP TABLE agent_access`,
		`ALTER TABLE oauth_codes DROP COLUMN label`,
		`ALTER TABLE oauth_codes DROP COLUMN mode`,
		`ALTER TABLE oauth_codes DROP COLUMN auto_actions`,
		`DELETE FROM oauth_clients WHERE id='sheerglass-token'`,
		`DELETE FROM schema_migrations WHERE version=?`,
	} {
		var args []any
		if q == `DELETE FROM schema_migrations WHERE version=?` {
			args = []any{migrationN1}
		}
		if _, err := store.Unscoped(st, "test: the database before N1").ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// remigrate opens st's database again, which applies N1.
func remigrate(t *testing.T, st *store.Store) {
	t.Helper()
	again, err := store.Open(dbPath(t, st))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	again.Close()
}

func agentGrantRows(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := store.Unscoped(st, "test: count the frozen table").QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM agent_grants`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAgentRollbackFailsClosed: after N1, the release before it refuses
// every agent token (its grant is gone from agent_grants) while this
// release admits it and refreshes it; and no flow of this release writes
// agent_grants again.
func TestAgentRollbackFailsClosed(t *testing.T) {
	ctx := context.Background()
	e := newOAuthEnv(t)
	st := e.f.st
	ids := scopeApps(t, st, "galerie", "shop")
	person := putMember(t, st, org, "dana", RoleOwner, false)
	type grant struct {
		scopes []string
		apps   []string // nil: every app
	}
	grants := []grant{
		{[]string{"read"}, nil},
		{[]string{"read", "deploy"}, []string{ids["galerie"]}},
		{[]string{"read", "write", "secrets"}, nil},
		{[]string{"builds", "deploy"}, []string{ids["galerie"], ids["shop"]}},
		{[]string{"admin"}, []string{}},
	}
	var creds []agentCred
	for _, g := range grants {
		c := putAgent(t, st, org, person.ID, g.scopes, time.Time{})
		if g.apps != nil {
			b, _ := json.Marshal(g.apps)
			if _, err := store.Unscoped(st, "test: limit the grant to apps").ExecContext(ctx,
				`UPDATE agent_access SET apps=? WHERE id=?`, string(b), c.GrantID); err != nil {
				t.Fatal(err)
			}
		}
		creds = append(creds, c)
	}
	rewindN1(t, st)
	for i, c := range creds {
		if !legacyAgentCheck(t, st, c.Token) {
			t.Fatalf("grant %d: the release before N1 refuses its own token", i)
		}
	}
	remigrate(t, st)
	if n := agentGrantRows(t, st); n != 0 {
		t.Fatalf("agent_grants keeps %d rows after N1", n)
	}
	for i, c := range creds {
		if legacyAgentCheck(t, st, c.Token) {
			t.Errorf("grant %d: the release before N1 still admits its token", i)
		}
		tok, err := st.APIToken(ctx, hashToken(c.Token))
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.svc.tokenPrincipal(ctx, tok, time.Now())
		if err != nil || p.grantID != c.GrantID || !p.access.Agent {
			t.Errorf("grant %d: this release's principal = %+v, %v", i, p, err)
		}
		r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"sgr_" + c.GrantID},
			"client_id": {"client-1"}})
		if r.status != http.StatusOK || r.str("access_token") == "" {
			t.Errorf("grant %d: refresh = %d %s", i, r.status, r.raw)
		}
	}

	// Every flow that writes access leaves agent_grants empty.
	check := func(what string) {
		t.Helper()
		if n := agentGrantRows(t, st); n != 0 {
			t.Errorf("after %s: agent_grants has %d rows", what, n)
		}
	}
	device := e.deviceTokens(t, person.ID, "read", "deploy")
	check("device consent")
	client := e.register(t, "Galerie helper", "http://127.0.0.1:7777/cb")
	code := e.putCode(t, client, "http://127.0.0.1:7777/cb", s256(testVerifier), "", person.ID)
	if r := e.redeem(t, client, code, testVerifier, "http://127.0.0.1:7777/cb", ""); r.status != http.StatusOK {
		t.Fatalf("code consent: %d %s", r.status, r.raw)
	}
	check("code consent")
	if r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {device.str("refresh_token")},
		"client_id": {cliClientID}}); r.status != http.StatusOK {
		t.Fatalf("refresh: %d %s", r.status, r.raw)
	}
	check("refresh")
	if err := allApps(st, org).SetGrantMode(ctx, creds[0].GrantID, store.ModeAuto, []string{"restart"}); err != nil {
		t.Fatal(err)
	}
	check("SetGrantMode")
	owner0 := Actor{Org: org, Name: "dana", Account: person.ID, Access: testAccess(org, person.ID, RoleOwner)}
	if _, err := e.svc.SetGrantMode(ctx, owner0, creds[0].GrantID, GrantModeRequest{Mode: store.ModeCareful}); err != nil {
		t.Fatal(err)
	}
	check("lowering the mode")
	owner := Actor{Org: org, Name: "dana", Account: person.ID, Access: testAccess(org, person.ID, RoleOwner)}
	if err := e.svc.RevokeGrant(ctx, owner, creds[1].GrantID); err != nil {
		t.Fatal(err)
	}
	check("revoke")
	e.clk.Add(48 * time.Hour)
	if err := e.svc.SweepOAuth(ctx); err != nil {
		t.Fatal(err)
	}
	check("sweep")
}

// TestGrantsMadeDuringRollbackRefused: a grant a release before N1 makes
// (after a rollback) lives only in agent_grants, so after re-upgrading
// its token is refused; the person consents again.
func TestGrantsMadeDuringRollbackRefused(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	person := putMember(t, f.st, org, "dana", RoleOwner, false)
	exp := time.Now().Add(time.Hour).UnixNano()
	if _, err := store.Unscoped(f.st, "test: a grant made by v0.17.3").ExecContext(ctx,
		`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps)
		 VALUES('g-old',?,?,'sheerglass-cli','read',1,?,0,'')`, org, person.ID, exp); err != nil {
		t.Fatal(err)
	}
	const tok = "sga_made-by-an-older-release"
	if _, err := allApps(f.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: person.ID, Kind: kindAgent,
		Name: "agent", Scopes: []string{"read"}, GrantID: "g-old", ExpiresAt: time.Unix(0, exp).UTC()}); err != nil {
		t.Fatal(err)
	}
	if !legacyAgentCheck(t, f.st, tok) {
		t.Fatal("the older release refuses its own grant")
	}
	stored, err := f.st.APIToken(ctx, hashToken(tok))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().tokenPrincipal(ctx, stored, time.Now()); err == nil {
		t.Error("a grant made in agent_grants after N1 is admitted")
	}
	if code, _, body := f.call(t, tok, "GET", "/v1/apps", "", nil); code != http.StatusUnauthorized {
		t.Errorf("GET /v1/apps with it = %d %s", code, body)
	}
}

// TestPendingHoldsSurviveUpgrade: a hold made before N1 can still be
// approved after it, and its ticket used.
func TestPendingHoldsSurviveUpgrade(t *testing.T) {
	h := newHoldFixture(t)
	h.putSecret(t, "api", "KEY", pipeValue)
	const path, body = "/v1/apps/web/secrets/KEY", `{"from":"api/KEY"}`
	id := h.heldID(t, "PUT", path, body)
	rewindN1(t, h.st)
	remigrate(t, h.st)
	h.approve(t, id)
	if code, _, out := h.call(t, h.agent.Token, "PUT", path, body, map[string]string{"Approval": id}); code/100 != 2 {
		t.Fatalf("with the ticket after N1 = %d %s", code, out)
	}
	if hold, _ := h.st.Hold(context.Background(), id); hold.State != "used" {
		t.Errorf("hold state = %s", hold.State)
	}
}
