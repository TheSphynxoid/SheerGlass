package api

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// newBoxToken mints a box token for org and returns it.
func newBoxToken(t *testing.T, f *fixture) string {
	t.Helper()
	var tok string
	if err := CreateBoxToken(context.Background(), f.st, f.log, org, func(s string) error { tok = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if tok == "" {
		t.Fatal("no box token staged")
	}
	return tok
}

// auditText is every audit entry's action, target and data, for checks
// that a secret never reached the log.
func auditText(t *testing.T, st *store.Store) string {
	t.Helper()
	var s string
	if err := storetest.Read(t, st).QueryRowContext(context.Background(),
		`SELECT COALESCE(group_concat(actor||' '||action||' '||target||' '||data, char(10)), '') FROM audit`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// A box token reaches exactly the routes the root upgrade path calls; every
// other route that takes a token answers 403, decided before any handler.
func TestBoxTokenReachesOnlyUpgradeRoutes(t *testing.T) {
	f := newFixture(t, time.Second)
	tok := newBoxToken(t, f)
	want := []string{"GET /v1/info", "GET /v1/status", "GET /v1/audit/verify", "POST /v1/upgrades"}
	if !slices.Equal(boxRoutes, want) {
		t.Errorf("boxRoutes = %v, want %v", boxRoutes, want)
	}
	for _, rt := range routeTable {
		if rt.access.kind != byPerm && rt.access.kind != byOperator {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		for {
			i := strings.Index(path, "{")
			if i < 0 {
				break
			}
			j := strings.Index(path, "}")
			path = path[:i] + "x" + path[j+1:]
		}
		body := io.Reader(nil)
		if method != http.MethodGet {
			body = strings.NewReader(`{"event":"started","server":"upgrading","agent":"unchanged"}`)
		}
		req, err := http.NewRequest(method, f.http.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		allowed := slices.Contains(want, rt.pattern)
		switch {
		case allowed && (res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized):
			t.Errorf("%s with the box token: %d %s, want it served", rt.pattern, res.StatusCode, raw)
		case !allowed && res.StatusCode != http.StatusForbidden:
			t.Errorf("%s with the box token: %d %s, want 403", rt.pattern, res.StatusCode, raw)
		}
		if strings.Contains(string(raw), tok) {
			t.Errorf("%s answer carries the box token", rt.pattern)
		}
	}
	// The upgrade path's own calls work, and are audited as the box.
	c := NewClient(f.http.URL, tok)
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Errorf("info: %v", err)
	}
	if _, err := c.Status(ctx); err != nil {
		t.Errorf("status: %v", err)
	}
	if v, err := c.VerifyAudit(ctx); err != nil || !v.Verified {
		t.Errorf("verify: %+v %v", v, err)
	}
	if err := c.RecordUpgrade(ctx, UpgradeRecord{Event: "completed", From: "v1.0.0", To: "v1.0.1", Server: "upgraded", Agent: "unchanged"}); err != nil {
		t.Errorf("record upgrade: %v", err)
	}
	es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{Action: "upgrade.completed"})
	if err != nil || len(es) == 0 || es[len(es)-1].Actor != actorBox {
		t.Errorf("upgrade record = %+v, %v", es, err)
	}
	if strings.Contains(auditText(t, f.st), tok) {
		t.Error("the audit log carries the box token")
	}
}

// The box token is no sign-in: Authenticate (the UI's) refuses it.
func TestBoxTokenIsNotASignIn(t *testing.T) {
	f := newFixture(t, time.Second)
	tok := newBoxToken(t, f)
	if a, err := f.srv.Service().Authenticate(context.Background(), tok); err == nil {
		t.Errorf("Authenticate accepted the box token: %+v", a)
	}
}

// A new box token replaces the old one, and org token listings neither
// show nor revoke it.
func TestBoxTokenReplacedAndHidden(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	first := newBoxToken(t, f)
	second := newBoxToken(t, f)
	if ok, err := BoxTokenWorks(ctx, f.st, first); err != nil || ok {
		t.Errorf("replaced box token works: %v %v", ok, err)
	}
	if ok, err := BoxTokenWorks(ctx, f.st, second); err != nil || !ok {
		t.Errorf("new box token: %v %v", ok, err)
	}
	if ok, err := BoxTokenWorks(ctx, f.st, "not-a-token"); err != nil || ok {
		t.Errorf("unknown token: %v %v", ok, err)
	}
	// The legacy owner token is not a box token.
	if ok, err := BoxTokenWorks(ctx, f.st, f.owner.Token); err != nil || ok {
		t.Errorf("owner token counts as the box token: %v %v", ok, err)
	}
	svc := f.srv.Service()
	ts, err := svc.Tokens(ctx, OwnerActor(org, audit.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, tv := range ts {
		if tv.Kind == kindBox {
			t.Errorf("Tokens lists the box token: %+v", tv)
		}
	}
	all, err := allApps(f.st, org).APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range all {
		if st.Kind == kindBox {
			if err := svc.RevokeToken(ctx, OwnerActor(org, audit.SourceCLI), st.ID); err == nil {
				t.Error("RevokeToken revoked the box token")
			}
		}
	}
	if ok, _ := BoxTokenWorks(ctx, f.st, second); !ok {
		t.Error("box token gone")
	}
	text := auditText(t, f.st)
	if strings.Contains(text, first) || strings.Contains(text, second) {
		t.Error("the audit log carries a box token")
	}
	if !strings.Contains(text, "token.box.create") {
		t.Errorf("no token.box.create entry:\n%s", text)
	}
}

// The init invite makes an operator who owns the default organisation.
func TestInitInviteMakesOperatorOwner(t *testing.T) {
	f, _ := signInFixture(t)
	ctx := context.Background()
	code, err := CreateInitInvite(ctx, f.st, f.log, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if o, err := f.st.Org(ctx, "fresh"); err != nil || o.ID != "fresh" {
		t.Fatalf("org = %+v, %v", o, err)
	}
	id, uri, err := f.srv.Service().AcceptInvite(ctx, code, "opal", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if uri == "" {
		t.Error("no TOTP URI")
	}
	acc, err := f.st.Account(ctx, id)
	if err != nil || !acc.Operator {
		t.Fatalf("account = %+v, %v", acc, err)
	}
	if got := bindingsIn(t, f.st, "fresh", id); !slices.Equal(got, []string{"owner@org"}) {
		t.Errorf("member = %v", got)
	}
	if strings.Contains(auditText(t, f.st), code) {
		t.Error("the audit log carries the invite code")
	}
}

// ClaimOwner makes the operator account, owner of the org, and links the
// legacy owner tokens to it.
func TestClaimOwnerLinksTheLegacyToken(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res, err := ClaimOwner(ctx, f.st, f.log, f.vault, org, "opal", danaPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.Linked != 1 || res.TOTPURI == "" {
		t.Errorf("result = %+v", res)
	}
	acc, err := f.st.AccountByName(ctx, "opal")
	if err != nil || !acc.Operator || acc.TOTP != totpPending || acc.ID != res.AccountID {
		t.Fatalf("account = %+v, %v", acc, err)
	}
	if got := bindingsIn(t, f.st, org, acc.ID); !slices.Equal(got, []string{"owner@org"}) {
		t.Errorf("member = %v", got)
	}
	seed, err := f.srv.Service().totpSecret(ctx, acc.ID)
	if err != nil || string(seed) != string(uriSecret(t, res.TOTPURI)) {
		t.Errorf("vault seed does not match the URI (%v)", err)
	}
	a, err := f.srv.Service().Authenticate(ctx, f.owner.Token)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "opal" || a.Account != acc.ID || orgSet(a.Access, org) != roleSet(RoleOwner) || !a.Operator {
		t.Errorf("owner token now acts as %+v", a)
	}
	es, err := f.log.List(ctx, allApps(f.st, platformOrg), audit.Filter{Action: "account.claim"})
	if err != nil || len(es) != 1 || es[0].Target != "opal" {
		t.Errorf("platform audit = %+v, %v", es, err)
	}
	if text := auditText(t, f.st); strings.Contains(text, danaPassword) || strings.Contains(text, acc.Password) {
		t.Error("the audit log carries the password or its hash")
	}
}

// ClaimOwner refuses while an operator account exists, a second claim
// included, and refuses bad names and passwords before anything changes.
func TestClaimOwnerRefusals(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := ClaimOwner(ctx, f.st, f.log, f.vault, org, "owner", danaPassword); err == nil {
		t.Error("reserved name accepted")
	}
	if _, err := ClaimOwner(ctx, f.st, f.log, f.vault, org, "opal", "short"); err == nil {
		t.Error("short password accepted")
	}
	if _, err := ClaimOwner(ctx, f.st, f.log, f.vault, org, "opal", danaPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := ClaimOwner(ctx, f.st, f.log, f.vault, org, "pearl", danaPassword); err == nil {
		t.Error("second claim accepted")
	}
	if _, err := f.st.AccountByName(ctx, "pearl"); err == nil {
		t.Error("refused claim left an account")
	}
}

// RevokeLegacyOwnerTokens deletes the legacy owner tokens, linked or not,
// and leaves the box token.
func TestRevokeLegacyOwnerTokens(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	box := newBoxToken(t, f)
	n, err := RevokeLegacyOwnerTokens(ctx, f.st, f.log)
	if err != nil || n != 1 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, f.owner.Token); err == nil {
		t.Error("revoked owner token still works")
	}
	if ok, _ := BoxTokenWorks(ctx, f.st, box); !ok {
		t.Error("box token revoked too")
	}
	es, err := f.log.List(ctx, allApps(f.st, platformOrg), audit.Filter{Action: "token.legacy.revoke"})
	if err != nil || len(es) != 1 {
		t.Errorf("platform audit = %+v, %v", es, err)
	}
}
