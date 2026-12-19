package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
)

// emailWorld is dana with a confirmed authenticator, signed in over the
// API, on a box whose default organisation has an SMTP server; the
// verification mails are caught, not sent.
type emailWorld struct {
	f      *fixture
	clock  *testClock
	svc    *Service
	id     string
	secret []byte
	dana   Actor

	mu     sync.Mutex
	mails  []caughtMail
	failAs *notify.Outcome // when set, the send fails with it
}

type caughtMail struct {
	to string
	m  notify.Message
}

var (
	mailCodeRe  = regexp.MustCompile(`code is (\d{6})\.`)
	mailTokenRe = regexp.MustCompile(`\?token=([A-Za-z0-9_-]+)`)
)

func newEmailWorld(t *testing.T, opt func(*fixtureConf)) *emailWorld {
	t.Helper()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clock.Now
		c.NotifyResolver = notifyResolver
		c.Settings["smtp.host"] = "mail.example.net"
		c.Settings["smtp.from"] = "sheerglass@example.net"
		if opt != nil {
			opt(c)
		}
	})
	w := &emailWorld{f: f, clock: clock, svc: f.srv.Service()}
	w.svc.notify.mail = func(_ context.Context, _ notify.SMTP, to string, m notify.Message) notify.Outcome {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.failAs != nil {
			return *w.failAs
		}
		w.mails = append(w.mails, caughtMail{to: to, m: m})
		return notify.Outcome{OK: true}
	}
	w.id, w.secret = newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, clock.Now())})
	var resp SignInResponse
	if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
		t.Fatalf("sign-in: %d %s", status, raw)
	}
	clock.Add(30 * time.Second)
	var err error
	if w.dana, err = w.svc.Authenticate(context.Background(), resp.Token); err != nil {
		t.Fatal(err)
	}
	return w
}

// code is dana's authenticator code now; the clock then moves a step on,
// so the next is a new code.
func (w *emailWorld) code() string {
	c := totpAt(w.secret, w.clock.Now())
	w.clock.Add(30 * time.Second)
	return c
}

// set sets dana's address with a good code and returns the mailed code and
// token ("" without a link).
func (w *emailWorld) set(t *testing.T, addr string) (code, token string) {
	t.Helper()
	if err := w.svc.SetAccountEmail(context.Background(), w.dana, EmailRequest{Email: addr, Code: w.code()}); err != nil {
		t.Fatalf("set %s: %v", addr, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.mails) == 0 {
		t.Fatal("no mail sent")
	}
	m := w.mails[len(w.mails)-1]
	if m.to != addr {
		t.Fatalf("mailed %q, want %q", m.to, addr)
	}
	cm := mailCodeRe.FindStringSubmatch(m.m.Text)
	if cm == nil {
		t.Fatalf("no code in the mail: %q", m.m.Text)
	}
	if tm := mailTokenRe.FindStringSubmatch(m.m.Text); tm != nil {
		token = tm[1]
	}
	return cm[1], token
}

// codeCount is how many wrong codes of account id are counted in the
// window at now (codeKey), without counting one more.
func codeCount(t *testing.T, f *fixture, id string, now time.Time) int {
	t.Helper()
	n, err := f.st.ReserveLoginAttempt(context.Background(), codeKey(id), now, loginWindow, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.ReleaseLoginAttempt(context.Background(), codeKey(id)); err != nil {
		t.Fatal(err)
	}
	return n - 1
}

func (w *emailWorld) view(t *testing.T) EmailView {
	t.Helper()
	v, err := w.svc.AccountEmail(context.Background(), w.dana)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A change needs a current authenticator code; a wrong one is refused and
// counts toward the sign-in limits, as RotateTOTP's does.
func TestSetEmailNeedsCode(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	err := w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana@example.net", Code: "000000"})
	if !errors.Is(err, errEmailRefused) {
		t.Fatalf("wrong code: %v", err)
	}
	if v := w.view(t); v.Email != "" || len(w.mails) != 0 {
		t.Fatalf("after a refusal: %+v, %d mails", v, len(w.mails))
	}
	// The wrong code counts among the account's wrong codes, as a
	// sign-in's after the right password does.
	if n := codeCount(t, w.f, w.id, w.clock.Now()); n != 1 {
		t.Errorf("the account's wrong codes after one through the email = %d, want 1", n)
	}
	// A code is good once.
	good := w.code()
	if err := w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana@example.net", Code: good}); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana2@example.net", Code: good}); !errors.Is(err, errEmailRefused) {
		t.Errorf("a used code: %v", err)
	}
	// Five failures limit this sign-in: then even a good code is refused.
	for range 4 {
		_ = w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana2@example.net", Code: "000000"})
	}
	if err := w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana2@example.net", Code: w.code()}); !errors.Is(err, errEmailRefused) {
		t.Errorf("a good code from a limited sign-in: %v", err)
	}
	if v := w.view(t); v.Email != "dana@example.net" {
		t.Errorf("the address = %q", v.Email)
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.email_set.refuse")); n != 7 {
		t.Errorf("%d refusals audited, want 7", n)
	}
}

// Only a bare address is taken, and without a box SMTP server nothing is,
// before the code is used.
func TestSetEmailRefusals(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	for _, bad := range []string{"Dana <dana@example.net>", "dana", "dana@", strings.Repeat("a", 250) + "@example.net"} {
		wantKind(t, bad, w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: bad, Code: w.code()}), KindInvalid)
	}
	noSMTP := newEmailWorld(t, func(c *fixtureConf) { delete(c.Settings, "smtp.host") })
	code := noSMTP.code()
	err := noSMTP.svc.SetAccountEmail(ctx, noSMTP.dana, EmailRequest{Email: "dana@example.net", Code: code})
	if !errors.Is(err, errEmailNoSMTP) || err.Error() != "the box has no SMTP server yet; an operator sets smtp.host in the default organisation's settings" {
		t.Errorf("no SMTP: %v", err)
	}
	wantKind(t, "no SMTP", err, KindConflict)
	// The code was not used: it still works (once the server is set).
	acc, _ := noSMTP.f.st.Account(ctx, noSMTP.id)
	if ok, err := noSMTP.svc.useCode(ctx, acc, code, noSMTP.clock.Now().Add(-30*time.Second)); err != nil || !ok {
		t.Errorf("the code was spent by a refused change: %v %v", ok, err)
	}
	// A mail that cannot be sent changes nothing: the old address stays,
	// verified, and no check is left behind.
	code, _ = w.set(t, "dana@example.net")
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); err != nil {
		t.Fatal(err)
	}
	before := len(auditEntries(t, w.f, platformOrg, "account.email_set"))
	w.failAs = &notify.Outcome{Class: notify.FailTransient, Detail: "the mail server is down"}
	err = w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "dana.new@example.net", Code: w.code()})
	wantKind(t, "unsent", err, KindUnavailable)
	if err != nil && strings.Contains(err.Error(), "is down") {
		t.Errorf("the answer carries what the mail server said: %v", err)
	}
	if v := w.view(t); v != (EmailView{Email: "dana@example.net", Verified: true}) {
		t.Errorf("after an unsent mail: %+v", v)
	}
	if _, err := w.f.st.EmailVerificationOf(ctx, w.id); err == nil {
		t.Error("an unsent mail left its check")
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.email_set")); n != before {
		t.Errorf("an unsent mail was audited as a change: %d entries, were %d", n, before)
	}
}

// Both the code and the link's token verify; each is used once, expires
// after 24 hours, and the fifth wrong code voids the check.
func TestVerifyByCodeAndToken(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	code, token := w.set(t, "dana@example.net")
	if token != "" {
		t.Errorf("a link without the public entry: %q", w.mails[0].m.Text)
	}
	if v := w.view(t); v != (EmailView{Email: "dana@example.net", Pending: true}) {
		t.Errorf("pending = %+v", v)
	}
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); err != nil {
		t.Fatal(err)
	}
	if v := w.view(t); v != (EmailView{Email: "dana@example.net", Verified: true}) {
		t.Errorf("verified = %+v", v)
	}
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); !errors.Is(err, errEmailNoCheck) {
		t.Errorf("a used code: %v", err)
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.email_verified")); n != 1 {
		t.Errorf("%d account.email_verified entries", n)
	}

	// A new address is unverified until its own code.
	code, _ = w.set(t, "dana2@example.net")
	if v := w.view(t); v.Verified || !v.Pending || v.Email != "dana2@example.net" {
		t.Errorf("a new address = %+v", v)
	}
	// After 24 hours the code is void.
	w.clock.Add(24*time.Hour + time.Second)
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); !errors.Is(err, errEmailExpired) ||
		err.Error() != "the code has expired; set the email again" {
		t.Errorf("an expired code: %v", err)
	}

	// Five wrong codes void the check: the sixth try, the right code, fails.
	code, _ = w.set(t, "dana3@example.net")
	wrong := "000000"
	if wrong == code {
		wrong = "000001"
	}
	for i := 1; i <= emailMaxWrong; i++ {
		err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: wrong})
		want := errEmailWrong
		if i == emailMaxWrong {
			want = errEmailTooMany
		}
		if !errors.Is(err, want) {
			t.Errorf("wrong code %d: %v, want %v", i, err, want)
		}
	}
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); err == nil {
		t.Error("the right code after five wrong ones verified")
	}
	if v := w.view(t); v.Verified || v.Pending {
		t.Errorf("after a void check = %+v", v)
	}
	wantKind(t, "neither", w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{}), KindInvalid)
	wantKind(t, "both", w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: "1", Token: "2"}), KindInvalid)

	// With the public entry on, the mail carries a link, whose token
	// verifies once.
	pub := newEmailWorld(t, func(c *fixtureConf) {
		c.Settings["public.mode"] = "direct"
		c.Settings["public.hostname"] = "sg.example.net"
	})
	_, token = pub.set(t, "dana@example.net")
	if token == "" || !strings.Contains(pub.mails[0].m.Text, "https://sg.example.net/account/email/verify?token=") {
		t.Fatalf("no link: %q", pub.mails[0].m.Text)
	}
	if !strings.Contains(pub.mails[0].m.Text, "It expires in 24 hours.") {
		t.Errorf("mail text: %q", pub.mails[0].m.Text)
	}
	if err := pub.svc.VerifyAccountEmail(ctx, pub.dana, EmailVerifyRequest{Token: token + "x"}); !errors.Is(err, errEmailWrong) {
		t.Errorf("a wrong token: %v", err)
	}
	if err := pub.svc.VerifyAccountEmail(ctx, pub.dana, EmailVerifyRequest{Token: token}); err != nil {
		t.Fatal(err)
	}
	if v := pub.view(t); !v.Verified {
		t.Errorf("after the link: %+v", v)
	}
	if err := pub.svc.VerifyAccountEmail(ctx, pub.dana, EmailVerifyRequest{Token: token}); !errors.Is(err, errEmailNoCheck) {
		t.Errorf("a used token: %v", err)
	}
}

// The address is answered to its own account and to operators: never to
// another member, in the member list or in an audit entry.
func TestEmailOnlyToOwnerAndOperators(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	code, _ := w.set(t, "dana@example.net")
	if err := w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}); err != nil {
		t.Fatal(err)
	}
	// erin, another member, reads her own (none), never dana's.
	_, erinSecret := newAccount(t, w.f, w.clock, "erin", danaPassword, RoleOwner)
	status, raw := signInHTTP(t, w.f, "/v1/signin", SignInBody{Account: "erin", Password: danaPassword, TOTP: totpAt(erinSecret, w.clock.Now())})
	var resp SignInResponse
	if status != http.StatusOK || json.Unmarshal(raw, &resp) != nil {
		t.Fatalf("sign-in: %d %s", status, raw)
	}
	erin, err := w.svc.Authenticate(ctx, resp.Token)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := w.svc.AccountEmail(ctx, erin); err != nil || v.Email != "" {
		t.Errorf("erin's view = %+v, %v", v, err)
	}
	// Over HTTP too: the route answers the token's own account.
	code2, _, body := w.f.call(t, resp.Token, http.MethodGet, "/v1/account/email", "", nil)
	if code2 != http.StatusOK || strings.Contains(body, "dana@") {
		t.Errorf("GET /v1/account/email as erin: %d %s", code2, body)
	}
	ms, err := w.svc.Members(ctx, erin)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(ms); strings.Contains(string(b), "dana@") {
		t.Errorf("the member list carries the address: %s", b)
	}
	// Operators see it, with whether it is verified.
	as, err := w.svc.Accounts(ctx, OwnerActor(org, audit.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range as {
		if a.Name == "dana" {
			found = a.Email == "dana@example.net" && a.EmailVerified
		} else if a.Email != "" {
			t.Errorf("%s has an address: %+v", a.Name, a)
		}
	}
	if !found {
		t.Errorf("the operator's list = %+v", as)
	}
	if _, err := w.svc.Accounts(ctx, erin); err == nil {
		t.Error("a non-operator listed the accounts")
	}
	for _, o := range []string{platformOrg, org} {
		if got := allAudit(t, w.f, o); strings.Contains(got, "dana@") {
			t.Errorf("the audit of %s carries the address: %s", o, got)
		}
	}
}

// The address, the code and the token reach no log line, error or audit
// entry, whatever happens: refusals, wrong codes, a failed mail, success.
func TestEmailNeverLogged(t *testing.T) {
	logs := captureLog(t)
	w := newEmailWorld(t, func(c *fixtureConf) {
		c.Settings["public.mode"] = "direct"
		c.Settings["public.hostname"] = "sg.example.net"
	})
	ctx := context.Background()
	const addr = "dana.secret-addr@example.net"
	var errs []error
	errs = append(errs, w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: addr, Code: "000000"}))
	errs = append(errs, w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: "Dana <" + addr + ">", Code: w.code()}))
	w.failAs = &notify.Outcome{Class: notify.FailConfig, Detail: "550 refused"}
	errs = append(errs, w.svc.SetAccountEmail(ctx, w.dana, EmailRequest{Email: addr, Code: w.code()}))
	w.failAs = nil
	code, token := w.set(t, addr)
	errs = append(errs, w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: "000000"}))
	errs = append(errs, w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Token: "bad-token"}))
	errs = append(errs, w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Token: token}))
	errs = append(errs, w.svc.VerifyAccountEmail(ctx, w.dana, EmailVerifyRequest{Code: code}))
	var all strings.Builder
	all.WriteString(logs.String())
	for _, e := range errs {
		if e != nil {
			all.WriteString(e.Error() + "\n")
		}
	}
	for _, o := range []string{platformOrg, org} {
		all.WriteString(allAudit(t, w.f, o))
	}
	got := all.String()
	for _, s := range []string{addr, "secret-addr", code, token} {
		if strings.Contains(got, s) {
			t.Errorf("a log line, error or audit entry carries %q:\n%s", s, got)
		}
	}
	if n := len(auditEntries(t, w.f, platformOrg, "account.email_set")); n != 1 {
		t.Errorf("%d account.email_set entries, want 1 (the unsent one changed nothing)", n)
	}
}

// An agent never sets or verifies an address, whatever its grant.
func TestAgentCannotSetEmail(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	agent := w.dana
	agent.GrantID, agent.ClientID, agent.ClientName = "g1", "c1", "Claude Code"
	wantKind(t, "set", w.svc.SetAccountEmail(ctx, agent, EmailRequest{Email: "dana@example.net", Code: w.code()}), KindForbidden)
	code, _ := w.set(t, "dana@example.net")
	wantKind(t, "verify", w.svc.VerifyAccountEmail(ctx, agent, EmailVerifyRequest{Code: code}), KindForbidden)
	if v := w.view(t); v.Verified || v.Email != "dana@example.net" {
		t.Errorf("after the agent's calls = %+v", v)
	}

	// A real OAuth agent token of dana's: its kind is agent, never
	// personal, so it carries no sign-in credential, and every email
	// method refuses it, reads included.
	cred := putAgent(t, w.f.st, org, w.id, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	tokActor, err := w.svc.Authenticate(ctx, cred.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !tokActor.IsAgent() || tokActor.TokenHash != "" {
		t.Fatalf("the agent token's actor: agent %v, personal credential %v", tokActor.IsAgent(), tokActor.TokenHash != "")
	}
	if _, err := w.svc.AccountEmail(ctx, tokActor); err == nil {
		t.Error("AccountEmail answered an agent token")
	} else {
		wantKind(t, "AccountEmail", err, KindForbidden)
	}
	wantKind(t, "DismissEmailPrompt", w.svc.DismissEmailPrompt(ctx, tokActor), KindForbidden)
	if a, _ := w.f.st.Account(ctx, w.id); a.EmailPromptDismissed {
		t.Error("an agent dismissed the prompt")
	}
	// Built by hand with a personal credential too, the actor is refused.
	if _, err := w.svc.AccountEmail(ctx, agent); err == nil {
		t.Error("AccountEmail answered an agent actor carrying a token hash")
	}
	for _, rt := range []struct{ method, path, body string }{{"GET", "/v1/account/email", ""},
		{"PUT", "/v1/account/email", `{"email":"x@example.net","code":"123456"}`}, {"POST", "/v1/account/email/verify", `{"code":"123456"}`}} {
		if c, _, out := w.f.call(t, cred.Token, rt.method, rt.path, rt.body, nil); c != http.StatusForbidden && c != http.StatusUnauthorized {
			t.Errorf("%s %s as an agent = %d %s", rt.method, rt.path, c, out)
		} else if strings.Contains(out, "dana@") {
			t.Errorf("%s %s as an agent carries the address: %s", rt.method, rt.path, out)
		}
	}
}

// The router queues no email for an address that is set but not verified;
// a verified peer's goes, and the owner's goes once verified.
func TestUnverifiedGetsNoMail(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	owner, admin := r.people["o1-owner"], r.people["o1-admin"]
	if err := r.st.SetAccountEmail(ctx, owner.ID, "owner@example.net"); err != nil {
		t.Fatal(err)
	}
	r.verify(t, admin, "admin@example.net")
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.route(t, r.t0)
	if got := r.pending(t, r.o1); !eq(got, []string{"email:o1-admin"}) {
		t.Errorf("deliveries = %v, want the admin's email alone", got)
	}
	if err := r.st.MarkEmailVerified(ctx, owner.ID, r.t0); err != nil {
		t.Fatal(err)
	}
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a2", ""))
	r.route(t, r.t0)
	if got := r.pending(t, r.o1); len(got) != 3 {
		t.Errorf("deliveries once verified = %v", got)
	}
}
