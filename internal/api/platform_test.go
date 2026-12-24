package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const reason = "ticket 42: lost phone"

// platformEntries is the platform log's entries with action.
func platformEntries(t *testing.T, f *fixture, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, platformOrg), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// operatorAccount creates an operator account name with confirmed TOTP,
// a member of no organisation (a platform invite), and returns its id and
// TOTP secret.
func operatorAccount(t *testing.T, f *fixture, clock *testClock, name string) (string, []byte) {
	t.Helper()
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := svc.CreatePlatformInvite(ctx, OwnerActor(org, audit.SourceCLI), "r")
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := svc.AcceptInvite(ctx, code, name, danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, uri)
	if err := svc.confirmTOTP(ctx, id, totpAt(secret, clock.Now())); err != nil {
		t.Fatal(err)
	}
	clock.Add(30 * time.Second)
	return id, secret
}

// memberOnlyCalls calls every member-only method as a.
func memberOnlyCalls(svc *Service, a Actor) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"Audit":          func(ctx context.Context) error { _, err := svc.Audit(ctx, a, AuditQuery{}); return err },
		"ApproveNodeKey": func(ctx context.Context) error { return svc.ApproveNodeKey(ctx, a, "box", "k") },
		"AuditProof":     func(ctx context.Context) error { _, err := svc.AuditProof(ctx, a, 0, true); return err },
		"CopyOut": func(ctx context.Context) error {
			return svc.CopyOut(ctx, a, "galerie", "data", "/", 0, io.Discard, func(string) {})
		},
		"Env":         func(ctx context.Context) error { _, err := svc.Env(ctx, a, "galerie"); return err },
		"ListSecrets": func(ctx context.Context) error { _, err := svc.ListSecrets(ctx, a, "galerie"); return err },
		"Logs": func(ctx context.Context) error {
			rc, err := svc.Logs(ctx, a, "galerie", "", time.Hour, false)
			if rc != nil {
				rc.Close()
			}
			return err
		},
		"PlanRemoveApp": func(ctx context.Context) error { _, err := svc.PlanRemoveApp(ctx, a, "galerie"); return err },
		"PlanDeleteSecret": func(ctx context.Context) error {
			_, err := svc.PlanDeleteSecret(ctx, a, "galerie", "SESSION_SECRET")
			return err
		},
		"PlanDeleteBackupSecret": func(ctx context.Context) error {
			_, err := svc.PlanDeleteBackupSecret(ctx, a, "B2_RESTIC_PASSWORD")
			return err
		},
		"ExportSecrets": func(ctx context.Context) error {
			_, err := svc.ExportSecrets(ctx, a, "galerie")
			return err
		},
		"DBQuery": func(ctx context.Context) error {
			_, err := svc.DBQuery(ctx, a, "galerie", DBQueryRequest{SQL: "select 1"})
			return err
		},
		"RevealSecret": func(ctx context.Context) error {
			_, err := svc.RevealSecret(ctx, a, "galerie", "SESSION_SECRET")
			return err
		},
		"RunOutput": func(ctx context.Context) error { _, err := svc.RunOutput(ctx, a, "r1", 0, 0); return err },
		"Settings":  func(ctx context.Context) error { _, err := svc.Settings(ctx, a); return err },
		"Setting":   func(ctx context.Context) error { _, err := svc.Setting(ctx, a, "domain"); return err },
	}
}

// An operator that is not a member of the org is refused every member-only
// method with 403, and so is an actor of no org; each refusal of the
// operator is recorded in the platform log with the org and the method.
// Made a member, the same account is not refused.
func TestOperatorNonMemberCannotReadContent(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	id, _ := operatorAccount(t, f, clock, "opal")
	op := Actor{Org: org, Name: "opal", Account: id, Access: testAccess(org, id, RoleOwner), Operator: true, Source: audit.SourceCLI}
	calls := memberOnlyCalls(svc, op)
	if got, want := slices.Sorted(maps.Keys(calls)), slices.Sorted(maps.Keys(memberOnly)); !slices.Equal(got, want) {
		t.Fatalf("the table covers %v, memberOnly is %v", got, want)
	}
	for name, call := range calls {
		if err := call(ctx); kindOf(err) != KindForbidden {
			t.Errorf("non-member operator %s: err = %v, want KindForbidden", name, err)
		}
	}
	es := platformEntries(t, f, "operator.refuse")
	if len(es) != len(calls) {
		t.Errorf("platform log has %d operator.refuse entries, want %d", len(es), len(calls))
	}
	for _, e := range es {
		if e.Actor != "opal" || e.Target != org || e.Data["method"] == "" {
			t.Errorf("operator.refuse entry = %+v", e)
		}
	}
	for name, call := range memberOnlyCalls(svc, Actor{Org: "", Name: "opal", Account: id, Operator: true}) {
		if err := call(ctx); kindOf(err) != KindForbidden {
			t.Errorf("org-less %s: err = %v, want KindForbidden", name, err)
		}
	}
	// A member, the operator reads.
	if err := allApps(f.st, org).SetMember(ctx, id, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Env(ctx, op, "galerie"); err != nil {
		t.Errorf("member operator Env: %v", err)
	}
	if _, err := svc.Settings(ctx, op); err != nil {
		t.Errorf("member operator Settings: %v", err)
	}
}

// signInPlatform signs name in over HTTP and returns the response.
func signInOver(t *testing.T, f *fixture, path string, body SignInBody) (int, SignInResponse) {
	t.Helper()
	code, raw := signInHTTP(t, f, path, body)
	var res SignInResponse
	if code == http.StatusOK {
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
	}
	return code, res
}

// An operator of no organisation signs in to a platform token: org ”,
// the operator flag only, twelve hours. It reaches the platform routes and is
// refused every route that acts on an organisation.
func TestOperatorWithoutOrgsGetsAPlatformToken(t *testing.T) {
	f, clock := signInFixture(t)
	_, secret := operatorAccount(t, f, clock, "opal")
	code, res := signInOver(t, f, "/v1/signin", SignInBody{Account: "opal", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if code != http.StatusOK || res.Token == "" {
		t.Fatalf("operator sign-in = %d %+v", code, res)
	}
	if res.Org.ID != "" || len(res.Orgs) != 0 {
		t.Errorf("platform sign-in org = %+v, orgs %v", res.Org, res.Orgs)
	}
	if d := time.Until(res.ExpiresAt); d < 11*time.Hour || d > 13*time.Hour {
		t.Errorf("expires in %v, want 12h", d)
	}
	a, err := f.srv.Service().Authenticate(context.Background(), res.Token)
	if err != nil || a.Org != "" || a.Access.Member() || !a.Operator {
		t.Fatalf("platform token actor = %+v, %v", a, err)
	}
	for _, p := range []string{"/v1/platform/orgs", "/v1/platform/accounts", "/v1/platform/audit"} {
		if code, msg := postAs(t, f, http.MethodGet, p, res.Token, ""); code != http.StatusOK {
			t.Errorf("platform token GET %s = %d %q", p, code, msg)
		}
	}
	for _, p := range []string{"/v1/apps", "/v1/settings", "/v1/audit", "/v1/tokens", "/v1/org/members", "/v1/info"} {
		if code, msg := postAs(t, f, http.MethodGet, p, res.Token, ""); code != http.StatusForbidden {
			t.Errorf("platform token GET %s = %d %q, want 403", p, code, msg)
		}
	}
	if code, msg := postAs(t, f, http.MethodPost, "/v1/apps/x/deploy", res.Token, `{}`); code != http.StatusForbidden {
		t.Errorf("platform token deploy = %d %q, want 403", code, msg)
	}
	// Turned off as an operator, the token stops working.
	svc := f.srv.Service()
	if _, err := store.Unscoped(svc.st, "test").ExecContext(context.Background(), `UPDATE accounts SET operator=0 WHERE name='opal'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(context.Background(), res.Token); !errors.Is(err, errNoToken) {
		t.Errorf("platform token of a former operator: %v, want errNoToken", err)
	}
}

// Nothing reads an org ” as an organisation: its queries return nothing.
func TestEmptyOrgHoldsNothing(t *testing.T) {
	f, clock := signInFixture(t)
	operatorAccount(t, f, clock, "opal")
	ctx := context.Background()
	svc := f.srv.Service()
	if apps, err := svc.Apps(ctx, Actor{Org: "", Name: "opal", Operator: true}); kindOf(err) != KindForbidden || len(apps) != 0 {
		t.Errorf("Apps as an org-less actor = %v, %v, want KindForbidden", apps, err)
	}
	if _, err := svc.Members(ctx, Actor{Org: "", Name: "opal", Operator: true}); kindOf(err) != KindForbidden {
		t.Errorf("Members as an org-less actor: %v, want KindForbidden", err)
	}
}

// The operator lists organisations: names, members with roles, apps with
// their state and counts; never env, secrets, logs or settings values. A
// non-operator is refused. The call is recorded in the platform log.
func TestOperatorListsOrgs(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	id, _ := operatorAccount(t, f, clock, "opal")
	op := Actor{Name: "opal", Account: id, Operator: true, Source: audit.SourceCLI}
	orgs, err := svc.PlatformOrgs(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(orgs, func(o PlatformOrg) bool { return o.Slug == org })
	if i < 0 {
		t.Fatalf("orgs = %+v, want %s", orgs, org)
	}
	o := orgs[i]
	if !slices.ContainsFunc(o.Members, func(m MemberView) bool { return m.Account == "dana" && m.Role == "deployer" }) {
		t.Errorf("members = %+v, want dana (deployer)", o.Members)
	}
	if len(o.Apps) != 1 || o.Apps[0].Name != "galerie" || o.Apps[0].Status == "" {
		t.Errorf("apps = %+v, want galerie with a status", o.Apps)
	}
	if o.Usage.Apps != 1 || o.Usage.Nodes != 1 {
		t.Errorf("usage = %+v", o.Usage)
	}
	raw, _ := json.Marshal(orgs)
	for _, leak := range []string{sessionSecret, "STORAGE_ROOT", "/data", "SESSION_SECRET", "example.com", "ghcr.io/example"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("PlatformOrgs carries %q: %s", leak, raw)
		}
	}
	if es := platformEntries(t, f, "platform.orgs"); len(es) != 1 || es[0].Actor != "opal" || !strings.Contains(es[0].Data["orgs"].(string), org) {
		t.Errorf("platform.orgs entries = %+v", es)
	}
	owner := Actor{Org: org, Name: "ada", Access: testAccess(org, "", RoleOwner)}
	if _, err := svc.PlatformOrgs(ctx, owner); kindOf(err) != KindForbidden {
		t.Errorf("non-operator PlatformOrgs: %v, want KindForbidden", err)
	}
}

// opActor is account id as an operator acting on the platform.
func opActor(name, id string) Actor {
	return Actor{Name: name, Account: id, Operator: true, Source: audit.SourceCLI}
}

func TestLastOperatorCannotBeRemoved(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	id, _ := operatorAccount(t, f, clock, "opal")
	op := opActor("opal", id)
	if err := svc.SetOperator(ctx, op, "opal", false, reason); kindOf(err) != KindConflict {
		t.Fatalf("removing the last operator: %v, want KindConflict", err)
	}
	danaID, _ := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	if err := svc.SetOperator(ctx, op, "dana", true, reason); err != nil {
		t.Fatalf("making dana an operator: %v", err)
	}
	if err := svc.SetOperator(ctx, op, "opal", false, reason); err != nil {
		t.Fatalf("removing one of two operators: %v", err)
	}
	// opal is no operator now: what it still sends is refused.
	if err := svc.SetOperator(ctx, op, "dana", false, reason); kindOf(err) != KindForbidden {
		t.Errorf("an ex-operator's change: %v, want KindForbidden", err)
	}
	op = opActor("dana", danaID)
	if err := svc.SetOperator(ctx, op, "dana", false, reason); kindOf(err) != KindConflict {
		t.Errorf("removing the last operator again: %v, want KindConflict", err)
	}
	es := platformEntries(t, f, "account.operator")
	if len(es) != 2 || es[0].Data["reason"] != reason || es[0].Target != "dana" || es[1].Target != "opal" {
		t.Errorf("account.operator entries = %+v", es)
	}
	if es := f.auditActions(t); slices.ContainsFunc(es, func(e audit.Entry) bool { return e.Action == "account.operator" }) {
		t.Error("account.operator recorded in the org's log")
	}
	if err := svc.SetOperator(ctx, op, "nobody", true, reason); kindOf(err) != KindNotFound {
		t.Errorf("unknown account: %v, want KindNotFound", err)
	}
	if err := svc.SetOperator(ctx, Actor{Org: org, Name: "ada", Access: testAccess(org, "", RoleOwner)}, "dana", true, reason); kindOf(err) != KindForbidden {
		t.Errorf("non-operator SetOperator: %v, want KindForbidden", err)
	}
}

func TestOperatorNeedsTOTP(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	id, _ := operatorAccount(t, f, clock, "opal")
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "pete", danaPassword, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetOperator(ctx, opActor("opal", id), "pete", true, reason); kindOf(err) != KindConflict {
		t.Errorf("operator without confirmed TOTP: %v, want KindConflict", err)
	}
	acc, err := f.st.AccountByName(ctx, "pete")
	if err != nil || acc.Operator {
		t.Errorf("pete = %+v, %v; want not an operator", acc, err)
	}
}

func TestResetTOTPEndsSessionsAndTokens(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	opID, _ := operatorAccount(t, f, clock, "opal")
	id, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	code, res := signInOver(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if code != http.StatusOK {
		t.Fatalf("sign-in = %d", code)
	}
	clock.Add(30 * time.Second)
	// A token in another org and a UI session.
	if _, err := f.st.EnsureOrg(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, "other").SetMember(ctx, id, string(RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	other := putToken(t, f.st, "other", id, kindPersonal, "laptop", []string{"read"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sessionhash", 1, 1, id); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResetTOTP(ctx, opActor("opal", opID), "dana", reason); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{res.Token, other} {
		if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, errNoToken) {
			t.Errorf("token after reset: %v, want errNoToken", err)
		}
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=?`, id).Scan(&n); err != nil || n != 0 {
		t.Errorf("sessions after reset = %d, %v", n, err)
	}
	acc, err := f.st.Account(ctx, id)
	if err != nil || acc.TOTP != totpNone {
		t.Errorf("account after reset = %+v, %v", acc, err)
	}
	if _, err := svc.totpSecret(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("TOTP seed after reset: %v, want gone", err)
	}
	if es := platformEntries(t, f, "account.totp.reset"); len(es) != 1 || es[0].Data["reason"] != reason || es[0].Target != "dana" {
		t.Errorf("account.totp.reset entries = %+v", es)
	}
	// The old code no longer signs in.
	if code, _ := signInOver(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())}); code != http.StatusUnauthorized {
		t.Errorf("sign-in after reset = %d, want 401", code)
	}
	// The password re-enrols: a new URI, once; a wrong password gets none.
	if code, _ := signInOver(t, f, "/v1/account/totp", SignInBody{Account: "dana", Password: "not dana's password"}); code != http.StatusUnauthorized {
		t.Errorf("enrol with a wrong password = %d, want 401", code)
	}
	code, enrol := signInOver(t, f, "/v1/account/totp", SignInBody{Account: "dana", Password: danaPassword})
	if code != http.StatusOK || enrol.TOTPURI == "" || enrol.Token != "" {
		t.Fatalf("enrol = %d %+v", code, enrol)
	}
	fresh := uriSecret(t, enrol.TOTPURI)
	if bytes.Equal(fresh, secret) {
		t.Error("the new seed is the old one")
	}
	if code, again := signInOver(t, f, "/v1/account/totp", SignInBody{Account: "dana", Password: danaPassword}); code != http.StatusUnauthorized || again.TOTPURI != "" {
		t.Errorf("a second enrol without a code = %d %+v, want 401", code, again)
	}
	code, done := signInOver(t, f, "/v1/account/totp", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(fresh, clock.Now())})
	if code != http.StatusOK || done.Token == "" {
		t.Fatalf("confirm after reset = %d %+v", code, done)
	}
}

// Unlock clears an account's failed sign-ins, so its answers stop waiting,
// and a lock an older release set.
func TestUnlockAccountClearsTheLock(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	opID, _ := operatorAccount(t, f, clock, "opal")
	id, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	for range 6 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong password!", TOTP: "000000", Addr: addrA})
	}
	if err := f.st.LockAccount(ctx, id, clock.Now().Add(loginWindow)); err != nil { // as a release before v0.20.0
		t.Fatal(err)
	}
	views, err := svc.Accounts(ctx, opActor("opal", opID))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(views, func(v AccountView) bool { return v.Name == "dana" })
	if i < 0 || views[i].LockedUntil.IsZero() || !views[i].TOTP || views[i].Operator || !slices.Equal(views[i].Orgs, []string{org}) {
		t.Fatalf("accounts = %+v", views)
	}
	if err := svc.UnlockAccount(ctx, opActor("opal", opID), "dana", reason); err != nil {
		t.Fatal(err)
	}
	acc, _ := f.st.Account(ctx, id)
	if !acc.LockedUntil.IsZero() {
		t.Errorf("locked_until after unlock = %v", acc.LockedUntil)
	}
	f.waits.take()
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong password!", TOTP: "000000", Addr: addrA})
	if w := f.waits.take(); len(w) != 0 {
		t.Errorf("a failure after unlock waited %v", w)
	}
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrB}); err != nil {
		t.Errorf("sign-in after unlock: %v", err)
	}
	if es := platformEntries(t, f, "account.unlock"); len(es) != 1 || es[0].Data["reason"] != reason {
		t.Errorf("account.unlock entries = %+v", es)
	}
}

func TestAccountAdminNeedsReason(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	opID, _ := operatorAccount(t, f, clock, "opal")
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	op := opActor("opal", opID)
	before := len(platformEntries(t, f, ""))
	for _, r := range []string{"", "   ", strings.Repeat("x", 600), "line\x00break"} {
		for name, err := range map[string]error{
			"SetOperator":   svc.SetOperator(ctx, op, "dana", true, r),
			"UnlockAccount": svc.UnlockAccount(ctx, op, "dana", r),
			"ResetTOTP":     svc.ResetTOTP(ctx, op, "dana", r),
		} {
			if kindOf(err) != KindInvalid {
				t.Errorf("%s with reason %q: %v, want KindInvalid", name, r, err)
			}
		}
	}
	acc, _ := f.st.AccountByName(ctx, "dana")
	if acc.Operator || acc.TOTP != totpConfirmed {
		t.Errorf("dana changed: %+v", acc)
	}
	if n := len(platformEntries(t, f, "")) - before; n != 0 {
		t.Errorf("refused writes recorded %d entries", n)
	}
}

// The platform log is the operator's: PlatformAudit reads it, a
// non-operator is refused.
func TestPlatformAudit(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	opID, _ := operatorAccount(t, f, clock, "opal")
	es, err := svc.PlatformAudit(ctx, opActor("opal", opID), AuditQuery{Action: "account.create"})
	if err != nil || len(es) != 1 || es[0].Target != "opal" {
		t.Errorf("PlatformAudit = %+v, %v", es, err)
	}
	if _, err := svc.PlatformAudit(ctx, Actor{Org: org, Name: "ada", Access: testAccess(org, "", RoleOwner)}, AuditQuery{}); kindOf(err) != KindForbidden {
		t.Errorf("non-operator PlatformAudit: %v, want KindForbidden", err)
	}
	if _, err := svc.Accounts(ctx, Actor{Org: org, Name: "ada", Access: testAccess(org, "", RoleOwner)}); kindOf(err) != KindForbidden {
		t.Errorf("non-operator Accounts: %v, want KindForbidden", err)
	}
}

// Over HTTP: the account routes take a reason, and refuse a missing one.
func TestPlatformAccountRoutes(t *testing.T) {
	f, clock := signInFixture(t)
	operatorAccount(t, f, clock, "opal")
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	tok := f.owner.Token
	if code, msg := postAs(t, f, http.MethodPost, "/v1/platform/accounts/dana/unlock", tok, `{}`); code != http.StatusBadRequest {
		t.Errorf("unlock without a reason = %d %q, want 400", code, msg)
	}
	if code, msg := postAs(t, f, http.MethodPost, "/v1/platform/accounts/dana/unlock", tok, `{"reason":"r"}`); code != http.StatusNoContent {
		t.Errorf("unlock = %d %q", code, msg)
	}
	if code, msg := postAs(t, f, http.MethodPut, "/v1/platform/accounts/dana/operator", tok, `{"on":true,"reason":"r"}`); code != http.StatusNoContent {
		t.Errorf("operator on = %d %q", code, msg)
	}
	if code, msg := postAs(t, f, http.MethodPost, "/v1/platform/accounts/dana/reset-totp", tok, `{"reason":"r"}`); code != http.StatusNoContent {
		t.Errorf("reset-totp = %d %q", code, msg)
	}
	// An owner who is not an operator is refused the platform.
	acc := putMember(t, f.st, org, "ada", RoleOwner, false)
	own := putToken(t, f.st, org, acc.ID, kindPersonal, "t", []string{"admin"}, time.Time{})
	for _, p := range []string{"/v1/platform/orgs", "/v1/platform/accounts", "/v1/platform/audit"} {
		if code, msg := postAs(t, f, http.MethodGet, p, own, ""); code != http.StatusForbidden {
			t.Errorf("owner GET %s = %d %q, want 403", p, code, msg)
		}
	}
}

// The last working operator (TOTP confirmed) cannot be removed while the
// other operators are unenrolled; an unenrolled operator can be.
func TestLastWorkingOperatorCountsConfirmedTOTPOnly(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	id, _ := operatorAccount(t, f, clock, "opal")
	pete, err := f.st.CreateAccount(ctx, "pete", "hash", true) // an operator whose TOTP is not set up
	if err != nil {
		t.Fatal(err)
	}
	op := opActor("opal", id)
	if err := svc.SetOperator(ctx, op, "opal", false, reason); kindOf(err) != KindConflict {
		t.Errorf("removing the only working operator beside an unenrolled one: %v, want KindConflict", err)
	}
	if err := svc.SetOperator(ctx, op, "pete", false, reason); err != nil {
		t.Errorf("removing an unenrolled operator: %v", err)
	}
	if acc, _ := f.st.Account(ctx, pete.ID); acc.Operator {
		t.Error("pete is still an operator")
	}
}

// An operator's token has operator powers only with the admin scope: a
// read-scoped token is refused the platform; an admin-scoped one is not.
// An operator's sign-in token as a deployer still carries them.
func TestOperatorPowersNeedTheAdminScope(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	id, secret := operatorAccount(t, f, clock, "opal")
	if err := allApps(f.st, org).SetMember(ctx, id, string(RoleDeployer), ""); err != nil {
		t.Fatal(err)
	}
	read := putToken(t, f.st, org, id, kindPersonal, "ro", []string{"read"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodPost, "/v1/platform/accounts/opal/unlock", read, `{"reason":"r"}`); code != http.StatusForbidden {
		t.Errorf("operator's read-scoped token unlock = %d %q, want 403", code, msg)
	}
	if err := allApps(f.st, org).SetMember(ctx, id, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	admin := putToken(t, f.st, org, id, kindPersonal, "adm", []string{"admin"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodPost, "/v1/platform/accounts/opal/unlock", admin, `{"reason":"r"}`); code != http.StatusNoContent {
		t.Errorf("operator's admin-scoped token unlock = %d %q, want 204", code, msg)
	}
	if err := allApps(f.st, org).SetMember(ctx, id, string(RoleDeployer), ""); err != nil {
		t.Fatal(err)
	}
	code, res := signInOver(t, f, "/v1/signin", SignInBody{Account: "opal", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if code != http.StatusOK {
		t.Fatalf("sign-in = %d", code)
	}
	a, err := f.srv.Service().Authenticate(ctx, res.Token)
	if err != nil || orgSet(a.Access, org) != roleSet(RoleDeployer) || !a.Operator {
		t.Errorf("operator deployer's sign-in token = %+v, %v; want deployer perms and operator", a, err)
	}
}

// Listing accounts and reading the platform log are recorded there.
func TestOperatorReadsAreAudited(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	id, _ := operatorAccount(t, f, clock, "opal")
	if _, err := svc.Accounts(ctx, opActor("opal", id)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PlatformAudit(ctx, opActor("opal", id), AuditQuery{}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"platform.accounts", "platform.audit.read"} {
		if es := platformEntries(t, f, action); len(es) != 1 || es[0].Actor != "opal" {
			t.Errorf("%s entries = %+v", action, es)
		}
	}
}

// Over HTTP, an operator who is not a member of an organisation gets 403
// on its member-only routes (an app's env here), and nothing of the
// content: its platform token acts on no organisation, and a token in an
// organisation needs a membership.
func TestOperatorNonMemberGets403OnAppEnv(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	_, secret := operatorAccount(t, f, clock, "opal")
	code, res := signInOver(t, f, "/v1/signin", SignInBody{Account: "opal", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if code != http.StatusOK || res.Token == "" {
		t.Fatalf("operator sign-in = %d", code)
	}
	code, msg := postAs(t, f, http.MethodGet, "/v1/apps/galerie/env", res.Token, "")
	if code != http.StatusForbidden {
		t.Errorf("operator non-member GET env = %d %q, want 403", code, msg)
	}
	if strings.Contains(msg, sessionSecret) || strings.Contains(msg, "SESSION_SECRET") || strings.Contains(msg, "STORAGE_ROOT") {
		t.Errorf("the refusal carries env content: %q", msg)
	}
	// A personal token of the organisation, without a membership, is no token.
	opal, err := f.st.AccountByName(ctx, "opal")
	if err != nil {
		t.Fatal(err)
	}
	tok := putToken(t, f.st, org, opal.ID, kindPersonal, "t", []string{"admin"}, time.Time{})
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps/galerie/env", tok, ""); code != http.StatusUnauthorized {
		t.Errorf("non-member personal token GET env = %d, want 401", code)
	}
}

// The operator's list shows a member's bindings, never the members.role
// column (written "" since v0.16.0): an app-scoped member shows
// "deployer on shop", a member of two scopes both.
func TestPlatformOrgsShowsBindings(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "shop", "web")
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	newAccount(t, f, clock, "vic", danaPassword, RoleViewer)
	dana, err := f.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	vic, err := f.st.AccountByName(ctx, "vic")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, org).SetBindings(ctx, dana.ID, []store.RoleBinding{
		{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: ids["shop"]}}); err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, org).SetBindings(ctx, vic.ID, []store.RoleBinding{
		{RoleID: string(RoleViewer), ScopeKind: store.ScopeKindOrg},
		{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: ids["web"]},
		{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: ids["shop"]}}); err != nil {
		t.Fatal(err)
	}
	id, _ := operatorAccount(t, f, clock, "opal")
	orgs, err := svc.PlatformOrgs(ctx, Actor{Name: "opal", Account: id, Operator: true, Source: audit.SourceCLI})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(orgs, func(o PlatformOrg) bool { return o.Slug == org })
	if i < 0 {
		t.Fatalf("orgs = %+v, want %s", orgs, org)
	}
	want := map[string]string{"dana": "deployer on shop", "vic": "viewer, admin on shop, deployer on web"}
	for _, m := range orgs[i].Members {
		if w, ok := want[m.Account]; ok {
			if m.Role != w {
				t.Errorf("%s shows %q, want %q", m.Account, m.Role, w)
			}
			delete(want, m.Account)
		}
	}
	if len(want) != 0 {
		t.Errorf("members = %+v; missing %v", orgs[i].Members, want)
	}
}
