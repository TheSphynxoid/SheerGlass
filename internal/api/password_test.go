package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// passwordWorld is dana, an owner of org and a member of acme, with a
// confirmed authenticator and a verified address, signed in twice over the
// API (tokens a and b) and once in the web UI, with a personal token and an
// integration token she made; mails are caught.
type passwordWorld struct {
	f      *fixture
	clock  *testClock
	svc    *Service
	id     string
	secret []byte
	acme   string

	tokenA, tokenB string
	actorA         Actor // dana by token a
	session        string
	actorUI        Actor  // dana by the UI session
	made           string // a personal token from tokens create
	integration    string

	mu    sync.Mutex
	mails []caughtMail
}

const newPassword = "a brand new passphrase for dana"

func newPasswordWorld(t *testing.T) *passwordWorld {
	t.Helper()
	ctx := context.Background()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clock.Now
		c.NotifyResolver = notifyResolver
		c.Settings["smtp.host"] = "mail.example.net"
		c.Settings["smtp.from"] = "sheerglass@example.net"
	})
	w := &passwordWorld{f: f, clock: clock, svc: f.srv.Service()}
	w.svc.notify.mail = func(_ context.Context, _ notify.SMTP, to string, m notify.Message) notify.Outcome {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.mails = append(w.mails, caughtMail{to: to, m: m})
		return notify.Outcome{OK: true}
	}
	w.id, w.secret = newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	w.acme = acme.ID
	if err := allApps(f.st, acme.ID).SetMember(ctx, w.id, string(RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetAccountEmail(ctx, w.id, "dana@example.net"); err != nil {
		t.Fatal(err)
	}
	if err := f.st.MarkEmailVerified(ctx, w.id, clock.Now()); err != nil {
		t.Fatal(err)
	}
	signIn := func() string {
		t.Helper()
		status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, clock.Now()), Org: "default"})
		var resp SignInResponse
		if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
			t.Fatalf("sign-in: %d %s", status, raw)
		}
		clock.Add(30 * time.Second)
		return resp.Token
	}
	w.tokenA, w.tokenB = signIn(), signIn()
	if w.actorA, err = w.svc.Authenticate(ctx, w.tokenA); err != nil {
		t.Fatal(err)
	}
	w.session = "session-hash-of-dana"
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx,
		`INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, w.session, 1, 1, w.id); err != nil {
		t.Fatal(err)
	}
	w.actorUI = w.actorA
	w.actorUI.TokenHash, w.actorUI.SessionHash = "", w.session
	if w.made, err = w.svc.CreateToken(ctx, w.actorA, TokenRequest{Name: "laptop", Scopes: []Scope{ScopeRead}}); err != nil {
		t.Fatal(err)
	}
	if w.integration, err = w.svc.CreateToken(ctx, w.actorA, TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}, Integration: true}); err != nil {
		t.Fatal(err)
	}
	return w
}

// code is dana's authenticator code now; the clock then moves a step on.
func (w *passwordWorld) code() string {
	c := totpAt(w.secret, w.clock.Now())
	w.clock.Add(30 * time.Second)
	return c
}

func (w *passwordWorld) change(a Actor, current, code, next string) (PasswordChanged, error) {
	return w.svc.ChangePassword(context.Background(), a, ChangePasswordBody{Password: current, TOTP: code, NewPassword: next})
}

func (w *passwordWorld) signsIn(t *testing.T, pw string) bool {
	t.Helper()
	_, err := w.svc.SignIn(context.Background(), SignInRequest{Account: "dana", Password: pw, TOTP: w.code(), Addr: addrB})
	return err == nil
}

// A change ends the account's other sessions and sign-in tokens, keeps the
// one used and every token the person made, and says so; the new password
// signs in and the old one no longer does.
func TestChangePasswordEndsOtherSignIns(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	got, err := w.change(w.actorA, danaPassword, w.code(), newPassword)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionsEnded != 1 || got.SignInTokensEnded != 1 || got.TokensKept != 2 {
		t.Errorf("answer %+v, want 1 session and 1 sign-in token ended, 2 tokens kept", got)
	}
	for _, s := range []string{"2 API tokens you created still work", "sheerglass tokens", "sheerglass tokens revoke", "sheerglass grants"} {
		if !strings.Contains(got.Note, s) {
			t.Errorf("note %q does not say %q", got.Note, s)
		}
	}
	if _, err := w.svc.Authenticate(ctx, w.tokenA); err != nil {
		t.Errorf("the token used ended: %v", err)
	}
	if _, err := w.svc.Authenticate(ctx, w.tokenB); err == nil {
		t.Error("another sign-in token survived")
	}
	for name, tok := range map[string]string{"personal": w.made, "integration": w.integration} {
		if _, err := w.svc.Authenticate(ctx, tok); err != nil {
			t.Errorf("the %s token dana made ended: %v", name, err)
		}
	}
	var n int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE id_hash=?`, w.session).Scan(&n); err != nil || n != 0 {
		t.Errorf("the UI session survived (%d, %v)", n, err)
	}
	if w.signsIn(t, danaPassword) {
		t.Error("the old password still signs in")
	}
	if !w.signsIn(t, newPassword) {
		t.Error("the new password does not sign in")
	}
	acc, err := w.f.st.Account(ctx, w.id)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Password == newPassword || !strings.HasPrefix(acc.Password, "$argon2id$") {
		t.Errorf("the stored password is not a hash: %.20q", acc.Password)
	}
}

// From the web UI: the session used stays, and every sign-in token ends.
func TestChangePasswordFromASession(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	got, err := w.change(w.actorUI, danaPassword, w.code(), newPassword)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionsEnded != 0 || got.SignInTokensEnded != 2 {
		t.Errorf("answer %+v, want no session and 2 sign-in tokens ended", got)
	}
	var n int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE id_hash=?`, w.session).Scan(&n); err != nil || n != 1 {
		t.Errorf("the session used ended (%d, %v)", n, err)
	}
	for _, tok := range []string{w.tokenA, w.tokenB} {
		if _, err := w.svc.Authenticate(ctx, tok); err == nil {
			t.Error("a sign-in token survived")
		}
	}
	if _, err := w.svc.Authenticate(ctx, w.made); err != nil {
		t.Errorf("the token dana made ended: %v", err)
	}
}

// A wrong password or code is one refusal, audited and counted per sign-in
// as re-authentication is: five refuse this sign-in's checks for 15
// minutes, the right ones too, and leave the password as it was; sign-in
// itself is not refused.
func TestChangePasswordRefusalsAreUniformAndCounted(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	_, e1 := w.change(w.actorA, "wrong password here", w.code(), newPassword)
	_, e2 := w.change(w.actorA, danaPassword, wrongCode(w.secret, w.clock.Now()), newPassword)
	if e1 == nil || e2 == nil || e1 != errPasswordRefused || e2 != errPasswordRefused {
		t.Fatalf("refusals: %v / %v", e1, e2)
	}
	for range 3 {
		_, _ = w.change(w.actorA, "wrong password here", w.code(), newPassword)
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != errPasswordRefused {
		t.Errorf("a limited sign-in changed the password: %v", err)
	}
	if !w.signsIn(t, danaPassword) {
		t.Error("the password changed, or sign-in was refused, after refused changes")
	}
	es := auditEntries(t, w.f, platformOrg, "account.password_change.refuse")
	if len(es) != 6 {
		t.Errorf("%d refusals audited, want 6", len(es))
	}
	if len(es) > 0 && (es[len(es)-1].Data["reason"] != "limited" || es[0].Target != "dana") {
		t.Errorf("refusal entries: first %+v, last %+v", es[0], es[len(es)-1])
	}
	if len(auditEntries(t, w.f, platformOrg, "account.password_changed")) != 0 {
		t.Error("a refused change was recorded as a change")
	}
	// Another sign-in of the account is not limited.
	actorB, err := w.svc.Authenticate(ctx, w.tokenB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.change(actorB, danaPassword, w.code(), newPassword); err != nil {
		t.Errorf("the other sign-in: %v", err)
	}
}

// Once ten wrong codes followed the right password, the account's code
// checks are refused for 15 minutes, a change's too; after a change the
// count is gone.
func TestChangePasswordUnderTheCodeLimit(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	bad := wrongCode(w.secret, w.clock.Now())
	for i := range codeLimitAfter {
		_, _ = w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: bad, Addr: fmt.Sprintf("192.0.2.%d", i+1)})
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != errPasswordRefused {
		t.Fatalf("a change while the codes are limited: %v", err)
	}
	if es := auditEntries(t, w.f, platformOrg, "account.password_change.refuse"); len(es) != 1 || es[0].Data["reason"] != "codes limited" {
		t.Errorf("refusals %+v, want one for codes limited", es)
	}
	w.clock.Add(loginWindow)
	for range codeLimitAfter - 1 {
		_, _ = w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: wrongCode(w.secret, w.clock.Now()), Addr: addrA})
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Fatal(err)
	}
	if n, err := w.f.st.ReserveLoginAttempt(ctx, codeKey(w.id), w.clock.Now(), loginWindow, 0); err != nil || n != 1 {
		t.Errorf("the code count after a change = %d (%v), want 1 (this probe)", n, err)
	}
}

// The new password follows the rules of sign-in and invites, and differs
// from the current one. Such a refusal counts nothing and changes nothing.
func TestChangePasswordRules(t *testing.T) {
	w := newPasswordWorld(t)
	for name, next := range map[string]string{
		"short":    "short",
		"too long": strings.Repeat("x", maxPasswordLen+1),
		"same":     danaPassword,
	} {
		if _, err := w.change(w.actorA, danaPassword, w.code(), next); kindOf(err) != KindInvalid {
			t.Errorf("%s: %v, want invalid", name, err)
		}
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.password_change.refuse")); n != 0 {
		t.Errorf("%d refusals counted for a new password's form", n)
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Errorf("a good change after refused forms: %v", err)
	}
}

// Only the account's own sign-in may change its password: not the box's
// old owner token, a linked old token, an integration token, nor an agent.
func TestChangePasswordNeedsTheAccountsOwnSignIn(t *testing.T) {
	w := newPasswordWorld(t)
	code := w.code()
	for name, a := range map[string]Actor{
		"legacy owner":      OwnerActor(org, audit.SourceCLI),
		"linked old token":  {Org: org, Name: "dana", Account: w.actorA.Account, Access: w.actorA.Access},
		"integration token": {Org: org, Name: "token:ci", Access: authz.Principal{Org: org, Integration: true, Bindings: []authz.Binding{{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}, Limits: []authz.Limit{{Perms: authz.ScopeSet([]string{"read"}, true)}}}},
		"agent":             agentActor(),
	} {
		if _, err := w.change(a, danaPassword, code, newPassword); kindOf(err) != KindForbidden || err == errPasswordRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !w.signsIn(t, danaPassword) {
		t.Error("the password changed")
	}
}

// A change is recorded in the platform log and in each organisation the
// person is a member of, and mailed to the verified address; none of it
// carries a password, a code or a token.
func TestChangePasswordIsAuditedAndMailed(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	w := newPasswordWorld(t)
	ctx := context.Background()
	const wrong = "Tr0ub4dor&3-wrong-one"
	badCode := wrongCode(w.secret, w.clock.Now())
	_, _ = w.change(w.actorA, wrong, w.code(), newPassword)
	_, _ = w.change(w.actorA, danaPassword, badCode, newPassword)
	good := w.code()
	if _, err := w.change(w.actorA, danaPassword, good, newPassword); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{platformOrg, org, w.acme} {
		es := auditEntries(t, w.f, o, "account.password_changed")
		if len(es) != 1 || es[0].Actor != "dana" || es[0].Target != "dana" {
			t.Errorf("account.password_changed in %s: %+v, want one by dana", o, es)
		}
	}
	w.mu.Lock()
	mails := append([]caughtMail(nil), w.mails...)
	w.mu.Unlock()
	if len(mails) != 1 || mails[0].to != "dana@example.net" || !strings.Contains(mails[0].m.Text, "password") ||
		!strings.Contains(mails[0].m.Subject, "password") {
		t.Fatalf("mails %+v, want one to dana's address about her password", mails)
	}
	secrets := []string{danaPassword, newPassword, wrong, good, badCode, w.tokenA, hashToken(w.tokenA), w.tokenB, w.session}
	for _, o := range []string{platformOrg, org, w.acme} {
		es, err := w.f.log.List(ctx, allApps(w.f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			b, _ := json.Marshal([]any{e.Actor, e.Target, e.Data})
			for _, s := range secrets {
				if strings.Contains(string(b), s) {
					t.Errorf("audit entry %s in %s carries a secret: %s", e.Action, o, b)
				}
			}
		}
	}
	for _, s := range secrets {
		if strings.Contains(buf.String(), s) {
			t.Errorf("server log carries a secret: %q", buf.String())
		}
		if strings.Contains(mails[0].m.Text, s) || strings.Contains(mails[0].m.HTML, s) {
			t.Errorf("the mail carries a secret")
		}
	}
}

// No mail without a verified address; the change goes through.
func TestChangePasswordWithoutAVerifiedAddress(t *testing.T) {
	w := newPasswordWorld(t)
	if err := w.f.st.SetAccountEmail(context.Background(), w.id, "dana@example.net"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.mails) != 0 {
		t.Errorf("mailed an unverified address: %+v", w.mails)
	}
}

// Over HTTP, with the token used kept; a refusal is 403 with the one text.
func TestChangePasswordOverHTTP(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	cl := NewClient(w.f.http.URL, w.tokenA)
	_, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: "wrong password here", TOTP: w.code(), NewPassword: newPassword})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden || !strings.Contains(err.Error(), "refused") {
		t.Errorf("wrong password: %v", err)
	}
	got, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: danaPassword, TOTP: w.code(), NewPassword: newPassword})
	if err != nil {
		t.Fatal(err)
	}
	if got.TokensKept != 2 || got.Note == "" {
		t.Errorf("answer %+v", got)
	}
	if _, err := cl.AccountEmail(ctx); err != nil {
		t.Errorf("the token used no longer works: %v", err)
	}
	// The box's old owner token is no sign-in.
	if _, err := w.f.owner.ChangePassword(ctx, ChangePasswordBody{Password: newPassword, TOTP: w.code(), NewPassword: danaPassword}); err == nil {
		t.Error("the old owner token changed a password")
	}
}

// account.codes_guessed tells the person how to change the known password.
func TestCodesGuessedNamesThePasswordChange(t *testing.T) {
	body := codesGuessedBody("dana", ", the last from 192.0.2.7")
	for _, s := range []string{"sheerglass account password", "Account page", "treat it as known"} {
		if !strings.Contains(body, s) {
			t.Errorf("the event's text %q does not say %q", body, s)
		}
	}
	if strings.Contains(body, "can't change a password") {
		t.Errorf("the event's text still says a password can't be changed: %q", body)
	}
}

// handMade are dana's tokens from tokens create: read-only, and limited to
// one app. Neither is a sign-in.
func (w *passwordWorld) handMade(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	if _, err := allApps(w.f.st, org).EnsureApp(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{"read-only": w.made}
	tok, err := w.svc.CreateToken(ctx, w.actorA, TokenRequest{Name: "one-app", Scopes: []Scope{ScopeRead, ScopeDeploy}, Apps: []string{"web"}})
	if err != nil {
		t.Fatal(err)
	}
	out["app-limited"] = tok
	return out
}

// A token made with tokens create, whatever its scopes, is no sign-in: it
// can change neither the password nor the authenticator, and its tries
// count nothing.
func TestHandMadeTokensChangeNoCredential(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	for name, tok := range w.handMade(t) {
		a, err := w.svc.Authenticate(ctx, tok)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.change(a, danaPassword, w.code(), newPassword); kindOf(err) != KindForbidden || err == errPasswordRefused {
			t.Errorf("%s: change password: %v", name, err)
		}
		if _, err := w.svc.RotateTOTP(ctx, a, danaPassword, w.code()); kindOf(err) != KindForbidden || err == errRotateRefused {
			t.Errorf("%s: rotate: %v", name, err)
		}
		if _, err := w.svc.ConfirmRotateTOTP(ctx, a, w.code()); kindOf(err) != KindForbidden || err == errRotateRefused {
			t.Errorf("%s: confirm rotation: %v", name, err)
		}
		cl := NewClient(w.f.http.URL, tok)
		var ae *Error
		if _, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: danaPassword, TOTP: w.code(), NewPassword: newPassword}); !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
			t.Errorf("%s: POST /v1/account/password: %v", name, err)
		}
		if _, err := cl.RotateTOTP(ctx, danaPassword, w.code()); !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
			t.Errorf("%s: POST /v1/account/totp/rotate: %v", name, err)
		}
	}
	for _, action := range []string{"account.password_change.refuse", "account.totp.rotate.refuse", "account.password_changed", "account.totp.rotate.start"} {
		if es := auditEntries(t, w.f, platformOrg, action); len(es) != 0 {
			t.Errorf("%d %s entries: a hand-made token's try was evaluated", len(es), action)
		}
	}
	if !w.signsIn(t, danaPassword) {
		t.Error("the password changed")
	}
}

// An operator of no organisation changes their password with their
// platform sign-in token.
func TestPlatformSignInChangesItsPassword(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	_, secret := operatorAccount(t, w.f, w.clock, "olga")
	status, raw := signInHTTP(t, w.f, "/v1/signin", SignInBody{Account: "olga", Password: danaPassword, TOTP: totpAt(secret, w.clock.Now())})
	var resp SignInResponse
	if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
		t.Fatalf("sign-in: %d %s", status, raw)
	}
	w.clock.Add(30 * time.Second)
	cl := NewClient(w.f.http.URL, resp.Token)
	if _, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: danaPassword, TOTP: totpAt(secret, w.clock.Now()), NewPassword: newPassword}); err != nil {
		t.Fatalf("an operator's platform sign-in: %v", err)
	}
}
