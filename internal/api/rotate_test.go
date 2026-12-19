package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// rotateWorld is dana with a confirmed authenticator, signed in twice over
// the API (tokens a and b) with a UI session.
type rotateWorld struct {
	f       *fixture
	clock   *testClock
	svc     *Service
	secret  []byte
	tokenA  string
	tokenB  string
	actorA  Actor // dana by token a
	session string
	actorUI Actor // dana by a UI session
}

func newRotateWorld(t *testing.T) *rotateWorld {
	t.Helper()
	f, clock := signInFixture(t)
	svc := f.srv.Service()
	id, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	w := &rotateWorld{f: f, clock: clock, svc: svc, secret: secret}
	signIn := func() string {
		t.Helper()
		status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, clock.Now())})
		var resp SignInResponse
		if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
			t.Fatalf("sign-in: %d %s", status, raw)
		}
		clock.Add(30 * time.Second)
		return resp.Token
	}
	w.tokenA, w.tokenB = signIn(), signIn()
	var err error
	if w.actorA, err = svc.Authenticate(context.Background(), w.tokenA); err != nil {
		t.Fatal(err)
	}
	w.session = "session-hash-of-dana"
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(),
		`INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, w.session, 1, 1, id); err != nil {
		t.Fatal(err)
	}
	w.actorUI = w.actorA
	w.actorUI.TokenHash, w.actorUI.SessionHash = "", w.session
	return w
}

func (w *rotateWorld) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// next moves to the next 30 s step: a code is good once.
func (w *rotateWorld) next() { w.clock.Add(30 * time.Second) }

func TestRotateTOTPKeepsTheOldSeedUntilConfirmed(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	uri, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	newSecret := uriSecret(t, uri)
	if string(newSecret) == string(w.secret) || !strings.Contains(uri, "SheerGlass:dana") {
		t.Fatalf("new URI %q", uri)
	}
	w.next()
	// The old seed still signs in; the new one does not, yet.
	if _, err := w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(newSecret, w.clock.Now()), Addr: addrA}); err == nil {
		t.Error("the pending seed signed in")
	}
	w.next()
	if _, err := w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, w.clock.Now()), Addr: addrA}); err != nil {
		t.Errorf("the old seed stopped working before confirm: %v", err)
	}
	if len(auditEntries(t, w.f, platformOrg, "account.totp.rotate.start")) != 1 {
		t.Error("no account.totp.rotate.start entry")
	}
	// A restart replaces the pending seed: only the second one confirms.
	w.next()
	uri2, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	second := uriSecret(t, uri2)
	w.next()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(newSecret, w.clock.Now())); err == nil {
		t.Fatal("the replaced pending seed confirmed")
	}
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(second, w.clock.Now())); err != nil {
		t.Fatal(err)
	}
}

func TestRotateTOTPRefusalsAreUniformAndCounted(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	good := totpAt(w.secret, w.clock.Now())
	_, e1 := w.svc.RotateTOTP(ctx, w.actorA, "wrong password here", good)
	w.next()
	_, e2 := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, "000000")
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() || e1 != errRotateRefused {
		t.Fatalf("refusals: %v / %v", e1, e2)
	}
	// Three more failures limit this sign-in's checks (five in all), the
	// right credentials included; sign-in itself is not refused.
	for range 3 {
		_, _ = w.svc.RotateTOTP(ctx, w.actorA, "wrong password here", good)
	}
	w.next()
	if _, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now())); err != errRotateRefused {
		t.Errorf("a limited sign-in rotated: %v", err)
	}
	if _, err := w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, w.clock.Now()), Addr: addrB}); err != nil {
		t.Errorf("sign-in after a sign-in's failed checks: %v", err)
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.totp.rotate.refuse")); n != 6 {
		t.Errorf("%d refusals audited, want 6", n)
	}
}

func TestRotateTOTPNeedsTheAccountsOwnSignIn(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	code := totpAt(w.secret, w.clock.Now())
	for name, a := range map[string]Actor{
		"legacy owner":      OwnerActor(org, audit.SourceCLI),
		"linked old token":  {Org: org, Name: "dana", Account: w.actorA.Account, Access: w.actorA.Access},
		"integration token": {Org: org, Name: "token:ci", Access: authz.Principal{Org: org, Integration: true, Bindings: []authz.Binding{{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}, Limits: []authz.Limit{{Perms: authz.ScopeSet([]string{"read"}, true)}}}},
	} {
		if _, err := w.svc.RotateTOTP(ctx, a, danaPassword, code); kindOf(err) != KindForbidden || err == errRotateRefused {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := w.svc.ConfirmRotateTOTP(ctx, a, code); kindOf(err) != KindForbidden {
			t.Errorf("%s confirm: %v", name, err)
		}
	}
}

func TestConfirmRotateTOTPSwapsTheSeedAndEndsOtherSignIns(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, "123456"); err != errRotateRefused {
		t.Errorf("a confirm with nothing pending: %v", err)
	}
	w.next()
	uri, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	newSecret := uriSecret(t, uri)
	// An integration token of the account's org stays.
	if _, err := w.svc.CreateToken(ctx, OwnerActor(org, audit.SourceCLI), TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}, Integration: true}); err != nil {
		t.Fatal(err)
	}
	integrations := w.count(t, `SELECT COUNT(*) FROM api_tokens WHERE kind='integration'`)
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(w.secret, w.clock.Now())); err != errRotateRefused {
		t.Errorf("a code from the old seed confirmed: %v", err)
	}
	w.next()
	code := totpAt(newSecret, w.clock.Now())
	kept, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, code)
	if err != nil {
		t.Fatal(err)
	}
	if kept != 0 {
		t.Errorf("%d integration tokens kept, want 0 (the one made belongs to the owner)", kept)
	}
	// The caller's token stays; the account's other token and session end.
	if _, err := w.svc.Authenticate(ctx, w.tokenA); err != nil {
		t.Errorf("the caller's token ended: %v", err)
	}
	if _, err := w.svc.Authenticate(ctx, w.tokenB); err == nil {
		t.Error("another sign-in token survived")
	}
	if n := w.count(t, `SELECT COUNT(*) FROM sessions WHERE id_hash=?`, w.session); n != 0 {
		t.Error("a UI session survived")
	}
	if n := w.count(t, `SELECT COUNT(*) FROM api_tokens WHERE kind='integration'`); n != integrations {
		t.Errorf("integration tokens: %d, was %d", n, integrations)
	}
	// The just-used code is spent; the old seed is refused; the new works.
	req := func(c string) SignInRequest {
		return SignInRequest{Account: "dana", Password: danaPassword, TOTP: c, Addr: addrA}
	}
	if _, err := w.svc.SignIn(ctx, req(code)); err == nil {
		t.Error("the confirming code signed in again")
	}
	w.next()
	if _, err := w.svc.SignIn(ctx, req(totpAt(w.secret, w.clock.Now()))); err == nil {
		t.Error("the old seed still signs in")
	}
	w.next()
	if _, err := w.svc.SignIn(ctx, req(totpAt(newSecret, w.clock.Now()))); err != nil {
		t.Errorf("the new seed does not sign in: %v", err)
	}
	// Nothing is left pending.
	w.next()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(newSecret, w.clock.Now())); err != errRotateRefused {
		t.Errorf("a second confirm: %v", err)
	}
	e := auditEntries(t, w.f, platformOrg, "account.totp.rotate.confirm")
	if len(e) != 1 || e[0].Actor != "dana" {
		t.Errorf("confirm entries: %+v", e)
	}
}

// A UI session keeps itself and ends the account's tokens.
func TestConfirmRotateTOTPFromASession(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	uri, err := w.svc.RotateTOTP(ctx, w.actorUI, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	w.next()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorUI, totpAt(uriSecret(t, uri), w.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, `SELECT COUNT(*) FROM sessions WHERE id_hash=?`, w.session); n != 1 {
		t.Error("the caller's session ended")
	}
	for _, tok := range []string{w.tokenA, w.tokenB} {
		if _, err := w.svc.Authenticate(ctx, tok); err == nil {
			t.Error("a sign-in token survived")
		}
	}
}

func TestRotateTOTPNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	w := newRotateWorld(t)
	ctx := context.Background()
	const wrong = "Tr0ub4dor&3-wrong-one"
	oldCode := totpAt(w.secret, w.clock.Now())
	_, _ = w.svc.RotateTOTP(ctx, w.actorA, wrong, oldCode)
	uri, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, oldCode)
	if err != nil {
		t.Fatal(err)
	}
	ns := uriSecret(t, uri)
	w.next()
	newCode := totpAt(ns, w.clock.Now())
	_, _ = w.svc.ConfirmRotateTOTP(ctx, w.actorA, "000000")
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, newCode); err != nil {
		t.Fatal(err)
	}
	secrets := []string{danaPassword, wrong, oldCode, newCode, w.tokenA, hashToken(w.tokenA), w.session,
		uri, string(ns), identitySetupKey(t, uri)}
	for _, o := range []string{platformOrg, org} {
		es, err := w.f.log.List(ctx, allApps(w.f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			b, _ := json.Marshal([]any{e.Actor, e.Target, e.Data})
			for _, s := range secrets {
				if strings.Contains(string(b), s) {
					t.Errorf("audit entry %s carries a secret: %s", e.Action, b)
				}
			}
		}
	}
	for _, s := range append(secrets, "000000") {
		if strings.Contains(buf.String(), s) {
			t.Errorf("server log carries a secret: %q", buf.String())
		}
	}
}

func TestRotateTOTPOverHTTP(t *testing.T) {
	w := newRotateWorld(t)
	cl := NewClient(w.f.http.URL, w.tokenA)
	ctx := context.Background()
	if _, err := cl.RotateTOTP(ctx, "wrong password here", "123456"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("wrong password: %v", err)
	}
	w.next()
	res, err := cl.RotateTOTP(ctx, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil || !strings.HasPrefix(res.TOTPURI, "otpauth://") {
		t.Fatalf("rotate: %+v, %v", res, err)
	}
	w.next()
	if _, err := cl.ConfirmRotateTOTP(ctx, totpAt(uriSecret(t, res.TOTPURI), w.clock.Now())); err != nil {
		t.Fatal(err)
	}
	// The box's old owner token is no sign-in.
	if _, err := w.f.owner.RotateTOTP(ctx, danaPassword, "123456"); err == nil {
		t.Error("the old owner token rotated an authenticator")
	}
}

// identitySetupKey is the key an authenticator app shows for uri.
func identitySetupKey(t *testing.T, uri string) string {
	t.Helper()
	k, err := identity.SetupKey(uri)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pendingWorld starts a rotation from token a and returns the new secret.
func (w *rotateWorld) startRotation(t *testing.T, a Actor) []byte {
	t.Helper()
	uri, err := w.svc.RotateTOTP(context.Background(), a, danaPassword, totpAt(w.secret, w.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	w.next()
	return uriSecret(t, uri)
}

// A pending seed does not outlive a reset of the authenticator it was to
// replace: after a reset and a new enrolment, it confirms nothing.
func TestPendingSeedDiesWithAReset(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	pending := w.startRotation(t, w.actorA)
	op := OwnerActor(org, audit.SourceCLI)
	if err := w.svc.ResetTOTP(ctx, op, "dana", "lost phone"); err != nil {
		t.Fatal(err)
	}
	// The pending seed itself is gone, whoever would confirm it.
	if _, _, _, ok := w.svc.readPending(ctx, w.svc.seeds(w.f.st), w.f.mustAccountID(t, "dana")); ok {
		t.Error("the pending seed outlived the reset")
	}
	res, err := w.svc.ConfirmSignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, Addr: addrA})
	if err != nil || res.TOTPURI == "" {
		t.Fatalf("re-enrol: %+v, %v", res, err)
	}
	fresh := uriSecret(t, res.TOTPURI)
	w.next()
	if _, err := w.svc.ConfirmSignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(fresh, w.clock.Now()), Addr: addrA}); err != nil {
		t.Fatal(err)
	}
	w.next()
	// From a sign-in that passes the check (the reset ended token a): the
	// confirm reaches the pending seed, and finds none.
	status, raw := signInHTTP(t, w.f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(fresh, w.clock.Now())})
	var resp SignInResponse
	if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
		t.Fatalf("sign-in: %d %s", status, raw)
	}
	fresher, err := w.svc.Authenticate(ctx, resp.Token)
	if err != nil {
		t.Fatal(err)
	}
	w.next()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, fresher, totpAt(pending, w.clock.Now())); err != errRotateRefused {
		t.Errorf("the old pending seed confirmed: %v", err)
	}
	if es := auditEntries(t, w.f, platformOrg, "account.totp.rotate.refuse"); len(es) != 1 || es[0].Data["reason"] != "pending" && es[0].Data["reason"] != "code" {
		t.Errorf("refusals %+v, want the confirm refused at the seed", es)
	}
	w.next()
	if _, err := w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(fresh, w.clock.Now()), Addr: addrA}); err != nil {
		t.Errorf("the re-enrolled seed was replaced: %v", err)
	}
}

// Only the credential that started a rotation may confirm it, and only
// within fifteen minutes.
func TestPendingSeedBelongsToItsStarterAndExpires(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	pending := w.startRotation(t, w.actorA)
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorUI, totpAt(pending, w.clock.Now())); err != errRotateRefused {
		t.Errorf("another session confirmed: %v", err)
	}
	other, err := w.svc.Authenticate(ctx, w.tokenB)
	if err != nil {
		t.Fatal(err)
	}
	w.next()
	if _, err := w.svc.ConfirmRotateTOTP(ctx, other, totpAt(pending, w.clock.Now())); err != errRotateRefused {
		t.Errorf("another token confirmed: %v", err)
	}
	w.clock.Add(rotatePendingTTL)
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(pending, w.clock.Now())); err != errRotateRefused {
		t.Errorf("an expired seed confirmed: %v", err)
	}
	// Within the time, the starter confirms.
	w.next()
	pending = w.startRotation(t, w.actorA)
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(pending, w.clock.Now())); err != nil {
		t.Errorf("the starter's confirm: %v", err)
	}
}

// An integration token the account made survives, and the answer counts it.
func TestConfirmRotateCountsIntegrationTokensKept(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	if _, err := allApps(w.f.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken("ci-token"), OrgID: org, Kind: kindIntegration, Name: "ci",
		Scopes: []string{"read"}, CreatedBy: w.actorA.Account}); err != nil {
		t.Fatal(err)
	}
	pending := w.startRotation(t, w.actorA)
	kept, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(pending, w.clock.Now()))
	if err != nil || kept != 1 {
		t.Errorf("kept %d, %v; want 1", kept, err)
	}
	if es := auditEntries(t, w.f, platformOrg, "account.totp.rotate.confirm"); len(es) != 1 || es[0].Data["integration_tokens_kept"] != float64(1) {
		t.Errorf("audit: %+v", es)
	}
	if note := IntegrationKeptNote(2, "x"); !strings.Contains(note, "2 integration tokens") {
		t.Errorf("note %q", note)
	}
}
