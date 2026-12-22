package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// testClock is a settable clock for Options.Now.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// signInFixture is a fixture whose service reads clock.
func signInFixture(t *testing.T) (*fixture, *testClock) {
	t.Helper()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)} // tokens expire by the real clock
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Now = clock.Now })
	return f, clock
}

// totpAt is the RFC 6238 code of secret at now.
func totpAt(secret []byte, now time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

// uriSecret is the secret of an otpauth URI.
func uriSecret(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(s) == 0 {
		t.Fatalf("uri %q: no secret (%v)", uri, err)
	}
	return s
}

// newAccount invites name to org with role (by the legacy owner), accepts
// the invite with password and confirms TOTP at the clock's time. It
// returns the account id and its TOTP secret.
func newAccount(t *testing.T, f *fixture, clock *testClock, name, password string, role Role) (string, []byte) {
	t.Helper()
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := svc.AcceptInvite(ctx, code, name, password, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, uri)
	if err := svc.confirmTOTP(ctx, id, totpAt(secret, clock.Now())); err != nil {
		t.Fatalf("confirm TOTP: %v", err)
	}
	clock.Add(30 * time.Second) // the next code is a new step
	return id, secret
}

const (
	danaPassword = "correct horse battery staple"
	addrA        = "203.0.113.9"
	addrB        = "198.51.100.7"
)

// Failures of an account make its answers wait, never refuse: the right
// password and code get in from the same address after five failures, and
// a success clears the counts.
func TestSignInFailuresNeverLock(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	id, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	for i := range 6 {
		_, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: fmt.Sprintf("wrong password %d", i),
			TOTP: totpAt(secret, clock.Now()), Addr: addrA})
		if !errors.Is(err, errNoToken) {
			t.Fatalf("bad password %d: err = %v, want errNoToken", i, err)
		}
	}
	if w := f.waits.take(); len(w) == 0 {
		t.Error("six failures made no answer wait")
	}
	res, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrA})
	if err != nil {
		t.Fatalf("right password after six failures: %v", err)
	}
	if res.AccountID != id || len(res.Orgs) != 1 || res.Orgs[0].ID != org {
		t.Errorf("result = %+v", res)
	}
	// The success cleared the counts: the next failure waits for nothing.
	f.waits.take()
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong again", TOTP: "000000", Addr: addrA})
	if w := f.waits.take(); len(w) != 0 {
		t.Errorf("a failure after a success waited %v", w)
	}
}

func TestSignInAddressLimit(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleViewer)
	// Twenty failures from one address, over names that do not exist.
	for i := range 20 {
		_, err := svc.SignIn(ctx, SignInRequest{Account: fmt.Sprintf("nobody%d", i), Password: "whatever it is", TOTP: "123456", Addr: addrA})
		if !errors.Is(err, errNoToken) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	good := func(addr string) error {
		_, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addr})
		return err
	}
	if err := good(addrA); !errors.Is(err, errNoToken) {
		t.Fatalf("limited address: err = %v, want errNoToken", err)
	}
	if err := good(addrB); err != nil {
		t.Fatalf("another address: %v", err)
	}
	clock.Add(15 * time.Minute)
	if err := good(addrA); err != nil {
		t.Fatalf("limited address after 15 min: %v", err)
	}
}

// signInHTTP posts body to path and returns the status and the raw body.
func signInHTTP(t *testing.T, f *fixture, path string, body any) (int, []byte) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(f.http.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, raw
}

func TestSignInRefusalIsUniform(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	newAccount(t, f, clock, "lena", danaPassword, RoleDeployer)
	for range 6 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "lena", Password: "not lena's password", TOTP: "000000", Addr: addrB})
	}
	// An account whose TOTP is not confirmed yet.
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	_, pendingURI, err := svc.AcceptInvite(ctx, code, "pete", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now()
	cases := map[string]SignInBody{
		"wrong password": {Account: "dana", Password: "not the password", TOTP: totpAt(secret, now)},
		"wrong code":     {Account: "dana", Password: danaPassword, TOTP: "000000"},
		"unknown":        {Account: "nobody", Password: danaPassword, TOTP: totpAt(secret, now)},
		"slowed":         {Account: "lena", Password: danaPassword, TOTP: "000000"},
		"totp pending":   {Account: "pete", Password: danaPassword, TOTP: totpAt(uriSecret(t, pendingURI), now)},
		"empty":          {},
	}
	var first []byte
	firstName := ""
	for name, body := range cases {
		status, raw := signInHTTP(t, f, "/v1/signin", body)
		if status != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401: %s", name, status, raw)
		}
		if first == nil {
			first, firstName = raw, name
		} else if !bytes.Equal(raw, first) {
			t.Errorf("%s answers %q, %s answers %q", name, raw, firstName, first)
		}
	}
	// The right answer is a token.
	status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, now)})
	if status != http.StatusOK {
		t.Fatalf("good sign-in: %d %s", status, raw)
	}
	// A limited address answers the same, even with the right password and
	// code. The test's requests come from 127.0.0.1.
	for i := range 20 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: fmt.Sprintf("nobody%d", i), Password: "x", Addr: "127.0.0.1"})
	}
	clock.Add(30 * time.Second)
	status, raw = signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if status != http.StatusUnauthorized || !bytes.Equal(raw, first) {
		t.Errorf("limited address: %d %q, want 401 %q", status, raw, first)
	}
}

func TestSignInNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	const wrongPassword = "Tr0ub4dor&3-wrong-one"
	goodCode := totpAt(secret, clock.Now())
	badCode := "987654"
	if goodCode == badCode {
		badCode = "987655"
	}
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: wrongPassword, TOTP: goodCode, Addr: addrA})
	// From another address: refusals of one address, name and reason are
	// written once a window.
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: badCode, Addr: addrB})
	status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "dana", Password: danaPassword, TOTP: goodCode})
	if status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", status, raw)
	}
	var resp SignInResponse
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Token == "" {
		t.Fatalf("response %s: %v", raw, err)
	}
	// A change of the password, refused then made, by the token just
	// issued: neither password nor code reaches a log.
	const newPassword = "Tr0ub4dor&3-the-new-one"
	cl := NewClient(f.http.URL, resp.Token)
	clock.Add(30 * time.Second)
	changeCode := totpAt(secret, clock.Now())
	if _, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: wrongPassword, TOTP: changeCode, NewPassword: newPassword}); err == nil {
		t.Fatal("a change with a wrong password went through")
	}
	if _, err := cl.ChangePassword(ctx, ChangePasswordBody{Password: danaPassword, TOTP: changeCode, NewPassword: newPassword}); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if len(auditEntries(t, f, platformOrg, "account.password_changed")) != 1 {
		t.Fatal("the change was not recorded")
	}
	refused := auditEntries(t, f, platformOrg, "signin.refuse")
	ok := auditEntries(t, f, platformOrg, "signin")
	if len(refused) != 2 || len(ok) != 1 {
		t.Fatalf("platform log: %d refusals, %d sign-ins; want 2 and 1", len(refused), len(ok))
	}
	if ok[0].Actor != "dana" || refused[0].Target != "dana" || refused[0].Data["addr"] != addrA {
		t.Errorf("entries: %+v / %+v", ok[0], refused[0])
	}
	for _, o := range []string{platformOrg, org} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			b, _ := json.Marshal([]any{e.Actor, e.Target, e.Data})
			for _, s := range []string{danaPassword, wrongPassword, newPassword, goodCode, badCode, changeCode, resp.Token, hashToken(resp.Token)} {
				if strings.Contains(string(b), s) {
					t.Errorf("audit entry %s in %s carries a secret: %s", e.Action, o, b)
				}
			}
		}
	}
	for _, s := range []string{danaPassword, wrongPassword, newPassword, goodCode, badCode, changeCode, resp.Token} {
		if strings.Contains(buf.String(), s) {
			t.Errorf("server log carries a secret: %q", buf.String())
		}
	}
}

func TestAcceptInviteThenTOTP(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, audit.SourceCLI)
	code, err := svc.CreateInvite(ctx, owner, InviteRequest{Role: RoleDeployer})
	if err != nil {
		t.Fatal(err)
	}
	// Refused names and passwords leave the invite unused.
	for _, name := range []string{"owner", "sheerglass", "system", "operator", "root", "Dana", "9lives", ""} {
		if _, _, err := svc.AcceptInvite(ctx, code, name, danaPassword, ""); kindOf(err) != KindInvalid {
			t.Errorf("name %q: err = %v, want invalid", name, err)
		}
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "dana", "short", ""); kindOf(err) != KindInvalid {
		t.Errorf("short password: err = %v, want invalid", err)
	}
	if _, _, err := svc.AcceptInvite(ctx, "not-a-code", "dana", danaPassword, ""); err == nil {
		t.Error("unknown invite accepted")
	}
	id, uri, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/SheerGlass:dana?") {
		t.Errorf("uri = %q", uri)
	}
	secret := uriSecret(t, uri)
	if _, _, err := svc.AcceptInvite(ctx, code, "dora", danaPassword, ""); err == nil {
		t.Error("invite used twice")
	}
	acc, err := f.st.Account(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Name != "dana" || acc.TOTP != 1 || acc.Operator || acc.Password == danaPassword {
		t.Errorf("account = %+v", acc)
	}
	if got := bindingsIn(t, f.st, org, id); !slices.Equal(got, []string{"deployer@org"}) {
		t.Errorf("membership = %v", got)
	}
	// The seed is in the vault, under the account's id.
	stored, err := f.vault.Resolve(ctx, allApps(f.st, platformOrg), "_accounts", "TOTP_"+strings.ToUpper(id))
	if err != nil || stored == "" {
		t.Fatalf("vault seed: %v", err)
	}
	// Pending: sign-in is refused until the code is confirmed.
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())}); !errors.Is(err, errNoToken) {
		t.Fatalf("pending sign-in: %v", err)
	}
	if err := svc.confirmTOTP(ctx, id, "000000"); !errors.Is(err, errNoToken) {
		t.Fatalf("wrong confirm code: %v", err)
	}
	now := clock.Now()
	if err := svc.confirmTOTP(ctx, id, totpAt(secret, now)); err != nil {
		t.Fatal(err)
	}
	if acc, _ := f.st.Account(ctx, id); acc.TOTP != 2 {
		t.Errorf("totp state = %d after confirm", acc.TOTP)
	}
	// The confirming code is not accepted again.
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, now)}); !errors.Is(err, errNoToken) {
		t.Fatalf("replayed code: %v", err)
	}
	clock.Add(30 * time.Second)
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())}); err != nil {
		t.Fatal(err)
	}
	if es := auditEntries(t, f, platformOrg, "account.create"); len(es) != 1 || es[0].Target != "dana" {
		t.Errorf("account.create entries: %+v", es)
	}
}

// Over HTTP: accept an invite, confirm the code (which signs in), and use
// the 12-hour token, which carries the role's perms and no more.
func TestAcceptInviteAndConfirmOverHTTP(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	inv, err := f.owner.CreateInvite(ctx, InviteRequest{Role: RoleDeployer})
	if err != nil {
		t.Fatal(err)
	}
	cl := NewClient(f.http.URL, "")
	acc, err := cl.AcceptInvite(ctx, inv.Code, "dana", danaPassword)
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, acc.TOTPURI)
	if _, err := cl.ConfirmTOTP(ctx, SignInBody{Account: "dana", Password: "wrong password!", TOTP: totpAt(secret, clock.Now())}); err == nil {
		t.Fatal("confirm with a wrong password accepted")
	}
	res, err := cl.ConfirmTOTP(ctx, SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if res.Token == "" || res.Org.ID != org || !res.ExpiresAt.Equal(clock.Now().Add(12*time.Hour)) {
		t.Errorf("response = %+v", res)
	}
	a, err := f.srv.Service().Authenticate(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "dana" || a.Org != org || orgSet(a.Access, org) != roleSet(RoleDeployer) || a.Operator {
		t.Errorf("actor = %+v, want dana with deployer perms", a)
	}
	tv, err := f.st.APIToken(ctx, hashToken(res.Token))
	if err != nil {
		t.Fatal(err)
	}
	if tv.Kind != kindPersonal || !strings.HasPrefix(tv.Name, "signin ") || tv.AccountID != acc.AccountID {
		t.Errorf("token = %+v", tv)
	}
	// Confirming twice is refused; a sign-in for an organisation the
	// account is not in is refused with a clear message.
	clock.Add(30 * time.Second)
	if _, err := cl.ConfirmTOTP(ctx, SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())}); err == nil {
		t.Error("confirmed twice")
	}
	signins := len(auditEntries(t, f, platformOrg, "signin"))
	_, err = cl.SignIn(ctx, SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Org: "elsewhere"})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
		t.Errorf("other org: %v", err)
	}
	// No token was issued, so no sign-in is recorded.
	if n := len(auditEntries(t, f, platformOrg, "signin")); n != signins {
		t.Errorf("signin entries %d -> %d after a refused token", signins, n)
	}
}

// A platform invite makes an operator with no membership; it cannot sign
// in to an organisation until one invites it.
func TestPlatformInviteMakesOperator(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := svc.CreatePlatformInvite(ctx, OwnerActor(org, audit.SourceCLI), "r")
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := svc.AcceptInvite(ctx, code, "opal", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	acc, err := f.st.Account(ctx, id)
	if err != nil || !acc.Operator {
		t.Fatalf("account = %+v, %v", acc, err)
	}
	if ms, err := f.st.Memberships(ctx, id); err != nil || len(ms) != 0 {
		t.Errorf("memberships = %+v, %v", ms, err)
	}
	if err := svc.confirmTOTP(ctx, id, totpAt(uriSecret(t, uri), clock.Now())); err != nil {
		t.Fatal(err)
	}
	clock.Add(30 * time.Second)
	status, raw := signInHTTP(t, f, "/v1/signin", SignInBody{Account: "opal", Password: danaPassword, TOTP: totpAt(uriSecret(t, uri), clock.Now())})
	// An operator of no organisation gets a platform token (R17).
	if status != http.StatusOK || !strings.Contains(string(raw), `"org":{"id":""`) {
		t.Errorf("operator without org: %d %s", status, raw)
	}
}

func TestPublicHostnameReady(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if ok, missing := svc.PublicHostnameReady(ctx); !ok || len(missing) != 0 {
		t.Errorf("no accounts: %v %v", ok, missing)
	}
	newAccount(t, f, clock, "olive", danaPassword, RoleOwner)
	putMember(t, f.st, org, "adam", RoleAdmin, false)                        // no TOTP
	putMember(t, f.st, org, "dee", RoleDeployer, false)                      // no TOTP, but a deployer
	if _, err := f.st.CreateAccount(ctx, "opal", "hash", true); err != nil { // an operator without TOTP
		t.Fatal(err)
	}
	// ari is admin on app x alone (members.role is ''), with no TOTP.
	ari, err := f.st.CreateAccount(ctx, "ari", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, org).SetBindings(ctx, ari.ID, []store.RoleBinding{appBinding(RoleAdmin, scopeApps(t, f.st, "x")["x"])}); err != nil {
		t.Fatal(err)
	}
	ok, missing := svc.PublicHostnameReady(ctx)
	if ok || strings.Join(missing, ",") != "adam,ari,opal" {
		t.Errorf("ready = %v, missing %v; want adam, ari and opal", ok, missing)
	}
}

// The check fails closed: when the bindings cannot be read, it is not
// ready.
func TestPublicHostnameReadyFailsClosed(t *testing.T) {
	f, _ := signInFixture(t)
	ctx := context.Background()
	putMember(t, f.st, org, "adam", RoleAdmin, false) // no TOTP
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DROP TABLE role_bindings`); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.srv.Service().PublicHostnameReady(ctx); ok {
		t.Error("ready with unreadable bindings, want not ready")
	}
}

// Concurrent attempts are reserved before they are evaluated: thirty at
// once from one address evaluate at most twenty passwords, and the
// address is then refused.
func TestSignInConcurrentAttemptsAreBounded(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	before := svc.pwEvaluated.Load()
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: fmt.Sprintf("wrong password %d", i),
				TOTP: "000000", Addr: addrA})
			if !errors.Is(err, errNoToken) {
				t.Errorf("attempt %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if n := svc.pwEvaluated.Load() - before; n > addressLimitAfter {
		t.Errorf("%d passwords evaluated, want at most %d", n, addressLimitAfter)
	}
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrA}); !errors.Is(err, errNoToken) {
		t.Fatalf("right password from the limited address: %v, want refused", err)
	}
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrB}); err != nil {
		t.Fatalf("right password from another address after the burst: %v", err)
	}
}

// A burst of bad invite codes from one address is limited, and a bad code
// costs no password hash.
func TestAcceptInviteBadCodesLimited(t *testing.T) {
	f, _ := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	var first error
	for i := range addressLimitAfter {
		_, _, err := svc.AcceptInvite(ctx, fmt.Sprintf("bad-code-%d", i), "dana", danaPassword, addrA)
		if kindOf(err) != KindInvalid {
			t.Fatalf("bad code %d: %v", i, err)
		}
		if first == nil {
			first = err
		} else if err.Error() != first.Error() {
			t.Errorf("refusals differ: %q, %q", err, first)
		}
	}
	if n := svc.pwHashes.Load(); n != 0 {
		t.Errorf("%d password hashes for bad codes, want 0", n)
	}
	// Limited: even the right code is refused from that address, the same way.
	if _, _, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, addrA); err == nil || err.Error() != first.Error() {
		t.Fatalf("right code from a limited address: %v", err)
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, addrB); err != nil {
		t.Fatalf("right code from another address: %v", err)
	}
}

// Waiting for the password-hashing slots respects the request's context.
func TestPasswordHashingIsBounded(t *testing.T) {
	f, _ := signInFixture(t)
	svc := f.srv.Service()
	if cap(svc.hashSem) != maxConcurrentHashes || maxConcurrentHashes != 4 {
		t.Fatalf("hash slots = %d, want 4", cap(svc.hashSem))
	}
	for range cap(svc.hashSem) {
		svc.hashSem <- struct{}{}
	}
	t.Cleanup(func() {
		for range cap(svc.hashSem) {
			<-svc.hashSem
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := svc.SignIn(ctx, SignInRequest{Account: "nobody", Password: "whatever it is", Addr: addrA})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("sign-in with every slot taken: %v, want the context's error", err)
	}
}

func TestDummyHashIsWellFormed(t *testing.T) {
	if ok, err := identity.CheckPassword(dummyHash, "x"); err != nil || ok {
		t.Errorf("CheckPassword(dummyHash) = %v, %v; want false, nil", ok, err)
	}
}

// A refusal records the typed name only when it is a valid name.
func TestSignInRefusalTarget(t *testing.T) {
	f, _ := signInFixture(t)
	svc := f.srv.Service()
	for _, name := range []string{"nobody", "Not A Name!"} {
		_, _ = svc.SignIn(context.Background(), SignInRequest{Account: name, Password: "whatever it is", Addr: addrA})
	}
	es := auditEntries(t, f, platformOrg, "signin.refuse")
	if len(es) != 2 || es[0].Target != "nobody" || es[1].Target != "(invalid name)" {
		t.Errorf("targets: %+v", es)
	}
}

// After failures, an account and a name no account has each cost one
// password check, so the time of a refusal does not tell whether the
// account exists.
func TestSlowedAccountCostsAPasswordCheck(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	for _, name := range []string{"dana", "nobody"} {
		for range accountSlowAfter {
			_, _ = svc.SignIn(ctx, SignInRequest{Account: name, Password: "wrong password", Addr: addrA})
		}
	}
	for _, name := range []string{"dana", "nobody"} {
		before := svc.pwChecks.Load()
		if _, err := svc.SignIn(ctx, SignInRequest{Account: name, Password: "wrong password", Addr: addrB}); !errors.Is(err, errNoToken) {
			t.Fatalf("%s: %v", name, err)
		}
		if n := svc.pwChecks.Load() - before; n != 1 {
			t.Errorf("%s: %d password checks, want 1", name, n)
		}
	}
}

// A valid invite code whose transaction fails (a taken name) keeps its
// attempt against the address: it cannot be replayed for free hashes.
func TestAcceptInviteFailedTxCountsAgainstAddress(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	for i := range addressLimitAfter {
		if _, _, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, addrA); kindOf(err) != KindConflict {
			t.Fatalf("taken name %d: %v", i, err)
		}
	}
	hashes := svc.pwHashes.Load()
	if _, _, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, addrA); !errors.Is(err, errBadInvite) {
		t.Fatalf("after %d failed transactions: %v, want the address limited", addressLimitAfter, err)
	}
	if svc.pwHashes.Load() != hashes {
		t.Error("a limited address hashed a password")
	}
	// A committed acceptance does not count.
	if _, _, err := svc.AcceptInvite(ctx, code, "dora", danaPassword, addrB); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.st.ReserveLoginAttempt(ctx, "addr:"+addrB, clock.Now(), loginWindow, addressLimitAfter); n != 1 {
		t.Errorf("address count after a success = %d, want 1 (this probe)", n)
	}
}
