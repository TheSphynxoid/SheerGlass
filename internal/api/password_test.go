package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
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

// caught is the mails sent so far.
func (w *passwordWorld) caught() []caughtMail {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]caughtMail(nil), w.mails...)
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

// Wrong codes after the right password, from other addresses, never keep
// the person from changing it with their own sign-in; a change clears the
// account's count of wrong codes.
func TestChangePasswordWhileCodesAreGuessed(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	bad := wrongCode(w.secret, w.clock.Now())
	for i := range codeLimitAfter + 2 {
		_, _ = w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: bad, Addr: fmt.Sprintf("192.0.2.%d", i%3+1)})
	}
	if es := auditEntries(t, w.f, platformOrg, "account.codes_limited"); len(es) != 1 {
		t.Errorf("account.codes_limited entries: %+v, want one", es)
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Fatalf("a change while codes are guessed elsewhere: %v", err)
	}
	if n := codeCount(t, w.f, w.id, w.clock.Now()); n != 0 {
		t.Errorf("the code count after a change = %d, want 0", n)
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
	testwait.For(t, "the mail about the change", func() bool { return len(w.caught()) > 0 })
	mails := w.caught()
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
	for _, s := range []string{"sheerglass account password", "Account page", "treat it as known", "still get in from where they signed in before"} {
		if !strings.Contains(body, s) {
			t.Errorf("the event's text %q does not say %q", body, s)
		}
	}
	if strings.Contains(body, "can't change a password") || strings.Contains(body, "Once that wait is over") {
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
		if err := w.svc.SetAccountEmail(ctx, a, EmailRequest{Email: "", Code: w.code()}); kindOf(err) != KindForbidden || errors.Is(err, errEmailRefused) {
			t.Errorf("%s: set email: %v", name, err)
		}
		if err := cl.SetAccountEmail(ctx, EmailRequest{Email: "", Code: w.code()}); !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
			t.Errorf("%s: PUT /v1/account/email: %v", name, err)
		}
	}
	for _, action := range []string{"account.password_change.refuse", "account.totp.rotate.refuse", "account.password_changed", "account.totp.rotate.start",
		"account.email_set.refuse", "account.email_set"} {
		if es := auditEntries(t, w.f, platformOrg, action); len(es) != 0 {
			t.Errorf("%d %s entries: a hand-made token's try was evaluated", len(es), action)
		}
	}
	if !w.signsIn(t, danaPassword) {
		t.Error("the password changed")
	}
	if acc, err := w.f.st.Account(ctx, w.id); err != nil || acc.Email != "dana@example.net" {
		t.Errorf("the address = %q (%v)", acc.Email, err)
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

// An agent's access ends with a change, named in the answer, unless the
// person asks to keep it.
func TestChangePasswordEndsAgentsGrants(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	agent := putAgent(t, w.f.st, org, w.id, []string{"read"}, time.Time{})
	got, err := w.change(w.actorA, danaPassword, w.code(), newPassword)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.GrantsEnded) != 1 || got.GrantsEnded[0] != (EndedGrant{Agent: "Claude Code", Org: "default"}) || got.GrantsKept != 0 {
		t.Errorf("answer %+v, want Claude Code's grant in default ended", got)
	}
	if !strings.Contains(got.Note, "must ask you again") {
		t.Errorf("note %q", got.Note)
	}
	if _, err := w.svc.Authenticate(ctx, agent.Token); err == nil {
		t.Error("the agent's token still works")
	}
	if es := auditEntries(t, w.f, platformOrg, "account.password_changed"); len(es) != 1 || es[0].Data["grants_ended"] != float64(1) {
		t.Errorf("entries %+v, want grants_ended 1", es)
	}

	// Kept, when asked.
	agent = putAgent(t, w.f.st, org, w.id, []string{"read"}, time.Time{})
	got, err = w.svc.ChangePassword(ctx, w.actorA, ChangePasswordBody{Password: newPassword, TOTP: w.code(), NewPassword: danaPassword, KeepGrants: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.GrantsEnded) != 0 || got.GrantsKept != 1 || !strings.Contains(got.Note, "1 agent you granted access keeps it") {
		t.Errorf("answer %+v, want the grant kept", got)
	}
	if _, err := w.svc.Authenticate(ctx, agent.Token); err != nil {
		t.Errorf("a kept agent's token: %v", err)
	}
}

// A token made by hand under a sign-in's name, before that was refused,
// and a linked old owner token are the person's own: kept and counted.
func TestChangePasswordKeepsOldHandMadeTokens(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	sc := allApps(w.f.st, org)
	for _, tk := range []store.APIToken{
		{Hash: hashToken("old-signin-named"), OrgID: org, AccountID: w.id, Kind: kindPersonal, Name: "signin ci", Scopes: []string{"read"}, CreatedBy: w.id},
		{Hash: hashToken("linked-owner"), OrgID: org, AccountID: w.id, Kind: kindLegacyOwner, Name: "owner", Scopes: []string{"admin"}, CreatedBy: "owner"},
	} {
		if _, err := sc.PutAPIToken(ctx, tk); err != nil {
			t.Fatal(err)
		}
	}
	got, err := w.change(w.actorA, danaPassword, w.code(), newPassword)
	if err != nil {
		t.Fatal(err)
	}
	if got.TokensKept != 4 || got.SignInTokensEnded != 1 {
		t.Errorf("answer %+v, want 4 tokens kept (laptop, ci, signin ci, owner) and token b ended", got)
	}
	for _, h := range []string{hashToken("old-signin-named"), hashToken("linked-owner")} {
		if _, err := w.f.st.APIToken(ctx, h); err != nil {
			t.Errorf("a token of dana's own ended: %v", err)
		}
	}
}

// The sign-in used must still be there when the change commits: one that
// ended meanwhile (an authenticator rotation from another sign-in) changes
// nothing.
func TestChangePasswordByASignInThatEnded(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	for name, a := range map[string]Actor{"token": w.actorA, "session": w.actorUI} {
		hook := func() {
			if _, err := store.Unscoped(w.f.st, "test").ExecContext(ctx, `DELETE FROM api_tokens WHERE hash=?`, a.TokenHash); err != nil {
				t.Error(err)
			}
			if _, err := store.Unscoped(w.f.st, "test").ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, a.SessionHash); err != nil {
				t.Error(err)
			}
		}
		w.svc.beforePasswordTx.Store(&hook)
		if _, err := w.change(a, danaPassword, w.code(), newPassword); err != errPasswordRefused {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
	w.svc.beforePasswordTx.Store(nil)
	if es := auditEntries(t, w.f, platformOrg, "account.password_change.refuse"); len(es) != 2 || es[0].Data["reason"] != "sign-in ended" {
		t.Errorf("refusals %+v", es)
	}
	if !w.signsIn(t, danaPassword) {
		t.Error("the password changed")
	}
}

// An account whose authenticator an operator reset is told so, and its
// try counts nothing.
func TestChangePasswordWithoutAnAuthenticator(t *testing.T) {
	w := newPasswordWorld(t)
	if err := w.f.st.SetAccountTOTP(context.Background(), w.id, totpNone); err != nil {
		t.Fatal(err)
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != errPasswordNoAuthenticator {
		t.Errorf("%v, want the authenticator named", err)
	}
	if es := auditEntries(t, w.f, platformOrg, "account.password_change.refuse"); len(es) != 0 {
		t.Errorf("counted: %+v", es)
	}
}

// A code that is not six digits is refused before it counts: a line out
// of place in a script is no guess at the authenticator.
func TestChangePasswordCodeForm(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	for _, c := range []string{"", "12345", "1234567", "abcdef", newPassword, " 123456"} {
		if _, err := w.change(w.actorA, danaPassword, c, newPassword); err != errPasswordCodeForm {
			t.Errorf("code %q: %v", c, err)
		}
	}
	if n, err := w.f.st.ReserveLoginAttempt(ctx, codeKey(w.id), w.clock.Now(), loginWindow, 0); err != nil || n != 1 {
		t.Errorf("the code count = %d (%v), want 1 (this probe)", n, err)
	}
	if es := auditEntries(t, w.f, platformOrg, "account.password_change.refuse"); len(es) != 0 {
		t.Errorf("counted: %+v", es)
	}
}

// The answer does not wait for the mail.
func TestChangePasswordDoesNotWaitForTheMail(t *testing.T) {
	w := newPasswordWorld(t)
	release := make(chan struct{})
	w.svc.notify.mail = func(_ context.Context, _ notify.SMTP, to string, m notify.Message) notify.Outcome {
		<-release
		w.mu.Lock()
		defer w.mu.Unlock()
		w.mails = append(w.mails, caughtMail{to: to, m: m})
		return notify.Outcome{OK: true}
	}
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Fatal(err)
	}
	close(release)
	testwait.For(t, "the mail after the answer", func() bool { return len(w.caught()) == 1 })
}

// A sign-in that checked the old password issues nothing once the change
// committed: it would outlive the change.
func TestSignInUnderwayWhenThePasswordChanges(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	changed := false
	hook := func() {
		if changed {
			return
		}
		changed = true
		if _, err := w.change(w.actorUI, danaPassword, w.code(), newPassword); err != nil {
			t.Error(err)
		}
	}
	w.svc.beforeSignInIssue.Store(&hook)
	var before int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	status, raw := signInHTTP(t, w.f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: w.code()})
	if status != http.StatusUnauthorized {
		t.Fatalf("a sign-in under way: %d %s, want 401", status, raw)
	}
	var after int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE name LIKE 'signin %'`).Scan(&after); err != nil || after != 0 {
		t.Errorf("%d sign-in tokens after the change (%v), want none", after, err)
	}
}

// approvedCode puts a device code and an authorisation code approved for
// dana's agent and not yet redeemed, and returns their hashes.
func (w *passwordWorld) approvedCodes(t *testing.T, tag string) []string {
	t.Helper()
	ctx := context.Background()
	if err := w.f.st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Claude Code"}); err != nil && !errors.Is(err, store.ErrExists) {
		t.Fatal(err)
	}
	dev, code := "dev-"+tag, "code-"+tag
	if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: dev, Kind: "device", UserCodeHash: "u-" + tag, ClientID: "client-1",
		Scopes: []string{"read"}, State: "pending", ExpiresAt: time.Now().Add(deviceTTL)}); err != nil {
		t.Fatal(err)
	}
	if err := w.f.st.ApproveCode(ctx, dev, org, w.id, []string{"read"}, nil, 3600); err != nil {
		t.Fatal(err)
	}
	if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: code, Kind: "code", ClientID: "client-1", OrgID: org, AccountID: w.id,
		Scopes: []string{"read"}, State: "approved", LifetimeS: 3600, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	return []string{dev, code}
}

// A code the person approved and the agent has not redeemed yet is no
// grant: a password change, an authenticator replacement or an operator's
// reset denies it, so that it can't become one after.
func TestApprovedCodesDieWithTheChange(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	state := func(h string) string {
		c, err := w.f.st.CodeByHash(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		return c.State
	}
	codes := w.approvedCodes(t, "a")
	if _, err := w.change(w.actorA, danaPassword, w.code(), newPassword); err != nil {
		t.Fatal(err)
	}
	for _, h := range codes {
		if s := state(h); s != "denied" {
			t.Errorf("password change: code %s is %s, want denied", h, s)
		}
	}
	// Kept, with the grants, when asked.
	kept := w.approvedCodes(t, "k")
	if _, err := w.svc.ChangePassword(ctx, w.actorA, ChangePasswordBody{Password: newPassword, TOTP: w.code(), NewPassword: danaPassword, KeepGrants: true}); err != nil {
		t.Fatal(err)
	}
	for _, h := range kept {
		if s := state(h); s != "approved" {
			t.Errorf("keep_grants: code %s is %s, want approved", h, s)
		}
	}
	// An authenticator replacement denies them too.
	rotated := w.approvedCodes(t, "r")
	uri, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, w.code())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(uriSecret(t, uri), w.clock.Now())); err != nil {
		t.Fatal(err)
	}
	for _, h := range rotated {
		if s := state(h); s != "denied" {
			t.Errorf("rotation: code %s is %s, want denied", h, s)
		}
	}
	// So does an operator's reset of the authenticator; a code still pending
	// and another account's approved code stay as they are.
	reset := w.approvedCodes(t, "o")
	opID, _ := operatorAccount(t, w.f, w.clock, "olga")
	if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: "pending", Kind: "device", UserCodeHash: "u-pending", ClientID: "client-1",
		Scopes: []string{"read"}, State: "pending", ExpiresAt: time.Now().Add(deviceTTL)}); err != nil {
		t.Fatal(err)
	}
	if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: "olgas", Kind: "code", ClientID: "client-1", OrgID: org, AccountID: opID,
		Scopes: []string{"read"}, State: "approved", LifetimeS: 3600, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.ResetTOTP(ctx, opActor("olga", opID), "dana", "lost phone"); err != nil {
		t.Fatal(err)
	}
	for _, h := range reset {
		if s := state(h); s != "denied" {
			t.Errorf("operator's reset: code %s is %s, want denied", h, s)
		}
	}
	if s := state("pending"); s != "pending" {
		t.Errorf("a pending code is %s after the reset, want pending", s)
	}
	if s := state("olgas"); s != "approved" {
		t.Errorf("another account's approved code is %s after the reset, want approved", s)
	}
}

// A code turns into a grant only while it is still approved: one denied
// after the agent's redemption read it (a password change, an authenticator
// replaced or reset) makes none.
func TestDeniedCodeMakesNoGrant(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	for _, h := range w.approvedCodes(t, "d") {
		c, err := w.f.st.CodeByHash(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.f.st.DenyApprovedCodes(ctx, w.id); err != nil {
			t.Fatal(err)
		}
		if _, err := w.svc.grantFromCode(ctx, c, w.clock.Now()); err == nil {
			t.Errorf("code %s: a grant from a denied code", h)
		}
		if got, err := w.f.st.CodeByHash(ctx, h); err != nil || got.State != "denied" || got.GrantID != "" {
			t.Errorf("code %s is %q with grant %q (%v), want denied with none", h, got.State, got.GrantID, err)
		}
	}
	if grants, err := w.f.st.AccountGrants(ctx, w.id); err != nil || len(grants) != 0 {
		t.Errorf("grants of dana: %v (%v), want none", grants, err)
	}
}

// A consent whose session ended while it was checked (a password change, an
// authenticator replaced or reset, "sign out everywhere") approves nothing:
// no code of the authorisation flow is made, and the device code stays
// pending.
func TestConsentFromAnEndedSessionApprovesNothing(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	if err := w.f.st.PutOAuthClient(ctx, store.OAuthClient{ID: "mcp-client", Name: "An MCP client",
		RedirectURIs: []string{"http://127.0.0.1/cb"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.f.st.PutCode(ctx, store.OAuthCode{Hash: "dev-e", Kind: "device", UserCodeHash: userCodeHash("BCDFGHJK"),
		ClientID: "mcp-client", Scopes: []string{"read"}, State: "pending", ExpiresAt: time.Now().Add(deviceTTL)}); err != nil {
		t.Fatal(err)
	}
	pub := WithClientAddr(WithPublic(ctx), netip.MustParseAddr("203.0.113.9"))
	a := w.actorUI
	a.Access = testAccess(org, w.id, RoleOwner)
	if _, err := w.f.st.RevokeAccountSessions(ctx, w.id); err != nil {
		t.Fatal(err)
	}
	consent := Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour, Approve: true}
	if err := w.svc.ConsentDevice(pub, a, "BCDFGHJK", consent); err == nil {
		t.Error("a device consent from an ended session was accepted")
	}
	if c, err := w.f.st.CodeByHash(ctx, "dev-e"); err != nil || c.State != "pending" {
		t.Errorf("the device code is %q (%v), want pending", c.State, err)
	}
	req := AuthorizeRequest{Issuer: testIssuer, ResponseType: "code", ClientID: "mcp-client", RedirectURI: "http://127.0.0.1/cb",
		Scope: "read", State: "st", CodeChallenge: s256(testVerifier), CodeChallengeMethod: "S256"}
	if to, err := w.svc.ConsentCode(ctx, a, req, consent); err == nil {
		t.Errorf("an authorisation consent from an ended session = %q, want refused", to)
	}
	var n int
	if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_codes WHERE kind='code'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d codes (%v), want none", n, err)
	}
}

// A sign-in that passed its checks issues nothing once something ended
// every session of the account meanwhile: an operator's reset of the
// authenticator, or "sign out everywhere".
func TestSignInUnderwayWhenEverySessionEnds(t *testing.T) {
	for _, end := range []string{"reset", "sign out everywhere"} {
		t.Run(end, func(t *testing.T) {
			w := newPasswordWorld(t)
			ctx := context.Background()
			opID, _ := operatorAccount(t, w.f, w.clock, "olga")
			done := false
			hook := func() {
				if done {
					return
				}
				done = true
				var err error
				if end == "reset" {
					err = w.svc.ResetTOTP(ctx, opActor("olga", opID), "dana", reason)
				} else {
					err = w.f.st.DeleteAccountSessions(ctx, w.id)
				}
				if err != nil {
					t.Error(err)
				}
			}
			w.svc.beforeSignInIssue.Store(&hook)
			status, raw := signInHTTP(t, w.f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: w.code()})
			if status != http.StatusUnauthorized {
				t.Fatalf("a sign-in under way: %d %s, want 401", status, raw)
			}
			var n int
			if err := store.Unscoped(w.f.st, "test").QueryRowContext(ctx,
				`SELECT COUNT(*) FROM api_tokens WHERE name LIKE 'signin %' AND account_id=?`, w.id).Scan(&n); err != nil || n != 2-map[string]int{"reset": 2, "sign out everywhere": 0}[end] {
				t.Errorf("%d sign-in tokens of dana after the %s (%v)", n, end, err)
			}
		})
	}
}

// Wrong codes given to re-enter a code before approving count toward the
// account's wrong codes as a sign-in's do: spread over several sessions,
// each under its own limit, they add up to the account's alert. Each
// session is still refused on its own after its five failures.
func TestReauthWrongCodesAddUpToTheAccountsAlert(t *testing.T) {
	w := newPasswordWorld(t)
	ctx := context.Background()
	bad := wrongCode(w.secret, w.clock.Now())
	var actors []Actor
	for i := range 3 {
		h := fmt.Sprintf("session-hash-%d", i)
		if _, err := store.Unscoped(w.f.st, "test").ExecContext(ctx,
			`INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`, org, h, 1, 1, w.id); err != nil {
			t.Fatal(err)
		}
		a := w.actorUI
		a.SessionHash = h
		actors = append(actors, a)
	}
	for _, a := range actors {
		for range credentialLimitAfter - 1 {
			if err := w.svc.Reauthenticate(ctx, a, a.SessionHash, bad); err == nil {
				t.Fatal("a wrong code was taken")
			}
		}
	}
	if n := codeCount(t, w.f, w.id, w.clock.Now()); n != 3*(credentialLimitAfter-1) {
		t.Errorf("the account's wrong codes = %d, want %d", n, 3*(credentialLimitAfter-1))
	}
	if es := auditEntries(t, w.f, platformOrg, "account.codes_limited"); len(es) != 1 {
		t.Errorf("account.codes_limited entries: %+v, want one", es)
	}
	var n int
	if err := store.Unscoped(w.f.st, "test: the event raised").QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notify_events WHERE kind='account.codes_guessed' AND box=1 AND subject='dana'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d account.codes_guessed events (%v), want 1", n, err)
	}
	// One session's fifth failure still refuses that session's codes.
	_ = w.svc.Reauthenticate(ctx, actors[0], actors[0].SessionHash, bad)
	if err := w.svc.Reauthenticate(ctx, actors[0], actors[0].SessionHash, w.code()); !errors.Is(err, errReauthLocked) {
		t.Errorf("the limited session's right code: %v, want %v", err, errReauthLocked)
	}
	if err := w.svc.Reauthenticate(ctx, actors[1], actors[1].SessionHash, w.code()); err != nil {
		t.Errorf("another session's right code: %v", err)
	}
}
