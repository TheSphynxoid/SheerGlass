package cli

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// fakeClock is the server's clock in the sign-in tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// totpCode is the RFC 6238 code of secret at now.
func totpCode(secret []byte, now time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// uriSecret is the secret of an otpauth URI.
func uriSecret(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(strings.TrimSpace(uri))
	if err != nil {
		t.Fatal(err)
	}
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(s) == 0 {
		t.Fatalf("uri %q: no secret (%v)", uri, err)
	}
	return s
}

// signInServer is a real API server with a vault and a fake clock (and
// what opts change of its options), and a CLI configured for it whose
// token file does not exist yet.
type signInServer struct {
	srv   *api.Server
	h     *harness
	svc   *api.Service
	st    *store.Store
	log   *audit.Log
	clock *fakeClock
}

func newSignInServer(t *testing.T, opts ...func(*api.Options)) *signInServer {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	clock := &fakeClock{t: time.Now().UTC().Truncate(time.Second)} // tokens expire by the real clock
	o := api.Options{Store: st, Audit: log, Vault: secrets.New(log), Now: clock.Now}
	for _, opt := range opts {
		opt(&o)
	}
	srv := api.New(o)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	if _, err := st.EnsureOrg(ctx, api.DefaultOrg); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	cfg := filepath.Join(dir, "cli.yaml")
	if err := os.WriteFile(cfg, []byte("server: "+hs.URL+"\ntoken_file: "+tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &harness{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, runner: &fakeRunner{}, url: hs.URL, tokenFile: tokenFile}
	h.cli = &CLI{Stdin: strings.NewReader(""), Stdout: h.stdout, Stderr: h.stderr, Runner: h.runner, ConfigPath: cfg, PollInterval: time.Millisecond}
	return &signInServer{srv: srv, h: h, svc: srv.Service(), st: st, log: log, clock: clock}
}

const loginPassword = "correct horse battery staple"

// account makes name a member of the default org with role, its TOTP
// confirmed, and returns its secret. The clock then moves to the next
// step.
func (s *signInServer) account(t *testing.T, name string, role api.Role) []byte {
	t.Helper()
	ctx := context.Background()
	code, err := s.svc.CreateInvite(ctx, api.OwnerActor(api.DefaultOrg, audit.SourceCLI), api.InviteRequest{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	_, uri, err := s.svc.AcceptInvite(ctx, code, name, loginPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, uri)
	if _, err := s.svc.ConfirmSignIn(ctx, api.SignInRequest{Account: name, Password: loginPassword, TOTP: totpCode(secret, s.clock.Now())}); err != nil {
		t.Fatal(err)
	}
	s.clock.Add(30 * time.Second)
	return secret
}

// tokenOrg is the organisation of the token in the token file.
func (s *signInServer) tokenOrg(t *testing.T) api.Actor {
	t.Helper()
	b, err := os.ReadFile(s.h.tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.svc.Authenticate(context.Background(), strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("the token file's token: %v", err)
	}
	return a
}

// checkTokenFile fails unless the token file is private (on systems with
// Unix modes).
func checkTokenFile(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestLoginWritesToken(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	if err := os.WriteFile(s.h.tokenFile, []byte("an older token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A wrong password changes nothing.
	s.h.cli.Stdin = strings.NewReader("dana\nnot the password\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code == 0 {
		t.Fatal("login with a wrong password succeeded")
	}
	if !strings.Contains(s.h.stderr.String(), "sign-in refused") {
		t.Errorf("stderr = %q", s.h.stderr)
	}
	if b, _ := os.ReadFile(s.h.tokenFile); string(b) != "an older token\n" {
		t.Errorf("token file changed by a refused login: %q", b)
	}
	s.h.stderr.Reset()
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.h.stderr)
	}
	checkTokenFile(t, s.h.tokenFile)
	a := s.tokenOrg(t)
	if a.Name != "dana" || a.Org != api.DefaultOrg || !holdsRole(a, api.RoleDeployer) {
		t.Errorf("token acts as %+v", a)
	}
	tok, _ := os.ReadFile(s.h.tokenFile)
	all := s.h.stdout.String() + s.h.stderr.String()
	for _, secret := range []string{loginPassword, strings.TrimSpace(string(tok))} {
		if strings.Contains(all, secret) {
			t.Errorf("output carries a secret: %q", all)
		}
	}
	if !strings.Contains(s.h.stdout.String(), "signed in as dana") {
		t.Errorf("stdout = %q", s.h.stdout)
	}
	// The token works for the other commands.
	s.h.stdout.Reset()
	if code := s.h.run("members"); code != 0 || !strings.Contains(s.h.stdout.String(), "dana") {
		t.Errorf("members: exit %d, %s %s", code, s.h.stdout, s.h.stderr)
	}
}

func TestOrgUseSignsInToAnotherOrg(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	secret := s.account(t, "dana", api.RoleDeployer)
	acc, err := s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	acme, err := s.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(s.st, acme.ID).SetMember(ctx, acc.ID, string(api.RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("org", "use", "acme"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.h.stderr)
	}
	if a := s.tokenOrg(t); a.Org != acme.ID || !holdsRole(a, api.RoleAdmin) {
		t.Errorf("token acts as %+v, want an admin of acme", a)
	}
	s.clock.Add(30 * time.Second)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login", "--org", "nowhere"); code == 0 || !strings.Contains(s.h.stderr.String(), "nowhere") {
		t.Errorf("login --org nowhere: exit %d, %s", code, s.h.stderr)
	}
	if code := s.h.run("org", "use"); code == 0 {
		t.Error("org use without a slug accepted")
	}
}

// uriWatcher is a stdout that hands the first otpauth URI written to it
// to a channel.
type uriWatcher struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	uris chan string
	sent bool
}

func (w *uriWatcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if !w.sent {
		for _, line := range strings.Split(w.buf.String(), "\n") {
			if l := strings.TrimSpace(line); strings.HasPrefix(l, "otpauth://") {
				w.uris <- l
				w.sent = true
				break
			}
		}
	}
	return len(p), nil
}

func (w *uriWatcher) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestAcceptInviteCommand(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	code, err := s.svc.CreateInvite(ctx, api.OwnerActor(api.DefaultOrg, audit.SourceCLI), api.InviteRequest{Role: api.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	// Passwords that differ are refused before anything is sent.
	s.h.cli.Stdin = strings.NewReader("vic\n" + loginPassword + "\nsomething else entirely\n")
	if c := s.h.run("accept-invite", code); c == 0 || !strings.Contains(s.h.stderr.String(), "do not match") {
		t.Fatalf("mismatched passwords: exit %d, %s", c, s.h.stderr)
	}
	pr, pw := io.Pipe()
	out := &uriWatcher{uris: make(chan string, 1)}
	s.h.cli.Stdin, s.h.cli.Stdout = pr, out
	s.h.stderr.Reset()
	go func() {
		fmt.Fprint(pw, "vic\n"+loginPassword+"\n"+loginPassword+"\n")
		uri := <-out.uris
		fmt.Fprint(pw, "000000\n") // a wrong code first: asked again
		fmt.Fprint(pw, totpCode(uriSecret(t, uri), s.clock.Now())+"\n")
		pw.Close()
	}()
	if c := s.h.run("accept-invite", code); c != 0 {
		t.Fatalf("exit %d: %s", c, s.h.stderr)
	}
	stdout := out.String()
	if strings.Count(stdout, "otpauth://totp/SheerGlass:vic?") != 1 || !strings.Contains(stdout, "will not be shown again") {
		t.Errorf("stdout = %q", stdout)
	}
	checkTokenFile(t, s.h.tokenFile)
	if a := s.tokenOrg(t); a.Name != "vic" || !holdsRole(a, api.RoleViewer) {
		t.Errorf("token acts as %+v", a)
	}
	if strings.Contains(stdout+s.h.stderr.String(), loginPassword) {
		t.Error("output carries the password")
	}
	acc, err := s.st.AccountByName(ctx, "vic")
	if err != nil || acc.TOTP != 2 {
		t.Errorf("account = %+v, %v", acc, err)
	}
}

// After an operator resets an account's TOTP, login --confirm with the
// password prints a new URI once, and a code from it signs in.
func TestLoginConfirmAfterTOTPReset(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	s.account(t, "dana", api.RoleDeployer)
	if err := s.svc.ResetTOTP(ctx, api.OwnerActor(api.DefaultOrg, audit.SourceCLI), "dana", "lost phone"); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	out := &uriWatcher{uris: make(chan string, 1)}
	s.h.cli.Stdin, s.h.cli.Stdout = pr, out
	go func() {
		fmt.Fprint(pw, "dana\n"+loginPassword+"\n\n")
		uri := <-out.uris
		fmt.Fprint(pw, totpCode(uriSecret(t, uri), s.clock.Now())+"\n")
		pw.Close()
	}()
	if c := s.h.run("login", "--confirm"); c != 0 {
		t.Fatalf("exit %d: %s", c, s.h.stderr)
	}
	stdout := out.String()
	if strings.Count(stdout, "otpauth://totp/SheerGlass:dana?") != 1 || !strings.Contains(stdout, "signed in as dana") {
		t.Errorf("stdout = %q", stdout)
	}
	if a := s.tokenOrg(t); a.Name != "dana" || a.Org != api.DefaultOrg {
		t.Errorf("token acts as %+v", a)
	}
}

// lazyStdin answers its first Read with first and later ones with next(),
// so a prompt can depend on what the command printed meanwhile.
type lazyStdin struct {
	first string
	next  func() string
	n     int
}

func (l *lazyStdin) Read(p []byte) (int, error) {
	l.n++
	s := l.first
	if l.n > 1 {
		s = l.next()
	}
	return copy(p, s), nil
}

func TestAccountRotateTOTP(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	s.h.stdout.Reset()
	s.clock.Add(30 * time.Second)
	in := &lazyStdin{first: loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n"}
	in.next = func() string {
		s.clock.Add(30 * time.Second)
		out := s.h.stdout.String()
		_, uri, _ := strings.Cut(out, "    otpauth://")
		uri, _, _ = strings.Cut(uri, "\n")
		return totpCode(uriSecret(t, "otpauth://"+uri), s.clock.Now()) + "\n"
	}
	s.h.cli.Stdin = in
	if code := s.h.run("account", "rotate-totp"); code != 0 {
		t.Fatalf("rotate-totp: exit %d: %s", code, s.h.stderr)
	}
	out := s.h.stdout.String()
	for _, want := range []string{"█", "Setup key: ", "Issuer: SheerGlass", "Google Authenticator", "was replaced"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+s.h.stderr.String(), loginPassword) {
		t.Error("output carries the password")
	}
	// The caller's token still works.
	if a := s.tokenOrg(t); a.Name != "dana" {
		t.Errorf("token acts as %+v", a)
	}
	// A wrong password changes nothing and says so.
	s.h.stdout.Reset()
	s.h.cli.Stdin = strings.NewReader("wrong password here\n123456\n")
	if code := s.h.run("account", "rotate-totp"); code == 0 || !strings.Contains(s.h.stderr.String(), "refused") {
		t.Errorf("a wrong password: exit %d, stderr %q", code, s.h.stderr)
	}
}

// holdsRole reports whether a holds exactly role r's permissions in its
// organisation, at organisation scope.
func holdsRole(a api.Actor, r api.Role) bool {
	want, _ := authz.BuiltinRole(r)
	for _, p := range authz.All() {
		if a.Holds(p) != want.Has(p) {
			return false
		}
	}
	return true
}

// Signed in, accept-invite joins the invite's organisation with the
// account's own token: nothing is asked, no account is made, the token
// file is unchanged, and the account is a member of both. The used code
// is then refused.
func TestAcceptInviteJoinsWhenSignedIn(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	secret := s.account(t, "dana", api.RoleDeployer)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if c := s.h.run("login"); c != 0 {
		t.Fatalf("login: exit %d: %s", c, s.h.stderr)
	}
	before, err := os.ReadFile(s.h.tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	acme, err := s.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	code, err := s.svc.CreateInvite(ctx, api.OwnerActor(acme.ID, audit.SourceCLI), api.InviteRequest{Role: api.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("")
	s.h.stdout.Reset()
	if c := s.h.run("accept-invite", code); c != 0 {
		t.Fatalf("join: exit %d: %s", c, s.h.stderr)
	}
	if out := s.h.stdout.String(); !strings.Contains(out, "You joined Acme (acme)") || !strings.Contains(out, "org use acme") || strings.Contains(out, code) {
		t.Errorf("stdout = %q", out)
	}
	if after, _ := os.ReadFile(s.h.tokenFile); string(after) != string(before) {
		t.Error("the join changed the token file")
	}
	acc, err := s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	if ms, err := s.st.Memberships(ctx, acc.ID); err != nil || len(ms) != 2 {
		t.Errorf("memberships = %+v, %v", ms, err)
	}
	s.h.stderr.Reset()
	if c := s.h.run("accept-invite", code); c == 0 || !strings.Contains(s.h.stderr.String(), "invalid invite") || strings.Contains(s.h.stderr.String(), code) {
		t.Errorf("second join: exit %d, %s", c, s.h.stderr)
	}
}

// A member whose roles are all on apps signs in with the CLI: the token
// carries the scopes of its roles and acts within its bindings alone. It
// reaches its app, answers another app exactly as one that does not
// exist, and is refused at organisation scope. A member with no binding
// at all gets no token.
func TestLoginAppScopedMember(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	for _, app := range []string{"x", "y"} {
		if _, err := allApps(s.st, api.DefaultOrg).EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	secret := s.account(t, "pat", api.RoleViewer)
	owner := api.OwnerActor(api.DefaultOrg, audit.SourceCLI)
	for _, app := range []string{"x", "y"} {
		if _, err := s.svc.SetSecret(ctx, owner, app, "KEY", "value-of-"+app); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.svc.SetMemberAccess(ctx, owner, "pat", api.AccessRequest{Role: api.RoleDeployer, Apps: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.RemoveMemberAccess(ctx, owner, "pat", ""); err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("pat\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login of an app-scoped member: exit %d: %s", code, s.h.stderr)
	}
	a := s.tokenOrg(t)
	deploy := api.Check{Perm: authz.Deploy, Kind: api.CheckApp}
	if err := s.svc.Admit(ctx, a, deploy, "x"); err != nil {
		t.Errorf("deploying x: %v", err)
	}
	for _, app := range []string{"y", "nosuch"} {
		if err := s.svc.Admit(ctx, a, deploy, app); err == nil || err.Error() != `app "`+app+`" not found` {
			t.Errorf("deploying %s: %v, want %s not found", app, err, app)
		}
	}
	// Through the CLI and the API: x is served, y answers as nosuch does,
	// and the organisation's settings are refused at organisation scope.
	run := func(args ...string) (int, string) {
		s.h.stdout.Reset()
		s.h.stderr.Reset()
		code := s.h.run(args...)
		return code, s.h.stdout.String() + s.h.stderr.String()
	}
	if code, out := run("secret", "list", "x"); code != 0 {
		t.Errorf("secret list x: exit %d: %s", code, out)
	}
	_, outY := run("secret", "list", "y")
	_, outN := run("secret", "list", "nosuch")
	if !strings.Contains(outY, `app "y" not found`) || strings.ReplaceAll(outY, `"y"`, `"nosuch"`) != outN {
		t.Errorf("secret list y = %q, nosuch = %q: want the same not found", outY, outN)
	}
	if code, out := run("settings", "list"); code == 0 || !strings.Contains(out, "403") || !strings.Contains(out, "at organisation scope") {
		t.Errorf("settings list: exit %d: %s, want 403 at organisation scope", code, out)
	}
	if code, out := run("roles"); code != 0 {
		t.Errorf("roles: exit %d: %s", code, out)
	}

	// No binding at all (a members row alone): no token.
	nosecret := s.account(t, "nob", api.RoleViewer)
	nob, err := s.st.AccountByName(ctx, "nob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(s.st, "test").ExecContext(ctx, `DELETE FROM role_bindings WHERE principal_id=?`, nob.ID); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.h.tokenFile)
	s.h.cli.Stdin = strings.NewReader("nob\n" + loginPassword + "\n" + totpCode(nosecret, s.clock.Now()) + "\n")
	if code, out := run("login"); code == 0 || !strings.Contains(out, "allows no token") {
		t.Errorf("login with no binding: exit %d: %s, want allows no token", code, out)
	}
	if after, _ := os.ReadFile(s.h.tokenFile); string(after) != string(before) {
		t.Error("a refused login changed the token file")
	}
}

// account password --stdin reads the current password, a code and the new
// password on three lines; the token used keeps working, the new password
// signs in, and nothing typed is printed. Without --stdin it reads only a
// terminal.
func TestAccountPassword(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	const next = "a brand new passphrase for dana"
	s.clock.Add(30 * time.Second)
	s.h.stdout.Reset()
	s.h.cli.Stdin = strings.NewReader(loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n")
	if code := s.h.run("account", "password"); code == 0 || !strings.Contains(s.h.stderr.String(), "--stdin") {
		t.Errorf("off a terminal without --stdin: exit %d, stderr %q", code, s.h.stderr)
	}
	// At a terminal it asks for the new password twice.
	old := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = old })
	stdinIsTerminal = func(io.Reader) bool { return true }
	s.h.stderr.Reset()
	s.h.cli.Stdin = strings.NewReader(loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n" + next + "x\n")
	if code := s.h.run("account", "password"); code == 0 || !strings.Contains(s.h.stderr.String(), "differ; nothing was changed") ||
		!strings.Contains(s.h.stderr.String(), "new password again: ") {
		t.Errorf("two new passwords that differ: exit %d, stderr %q", code, s.h.stderr)
	}
	stdinIsTerminal = old
	s.h.stderr.Reset()
	s.h.cli.Stdin = strings.NewReader("wrong password here\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n")
	if code := s.h.run("account", "password", "--stdin"); code == 0 || !strings.Contains(s.h.stderr.String(), "refused") ||
		!strings.Contains(s.h.stderr.String(), "nothing was changed") {
		t.Errorf("a wrong password: exit %d, stderr %q", code, s.h.stderr)
	}
	s.h.stderr.Reset()
	s.clock.Add(30 * time.Second)
	s.h.cli.Stdin = strings.NewReader(loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n")
	if code := s.h.run("account", "password", "--stdin"); code != 0 {
		t.Fatalf("account password: exit %d: %s", code, s.h.stderr)
	}
	out := s.h.stdout.String()
	for _, want := range []string{"Your password was changed", "this token stays", "sheerglass tokens revoke"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+s.h.stderr.String(), loginPassword) || strings.Contains(out+s.h.stderr.String(), next) {
		t.Error("output carries a password")
	}
	if a := s.tokenOrg(t); a.Name != "dana" {
		t.Errorf("token acts as %+v", a)
	}
	s.clock.Add(30 * time.Second)
	if _, err := s.svc.SignIn(context.Background(), api.SignInRequest{Account: "dana", Password: next, TOTP: totpCode(secret, s.clock.Now())}); err != nil {
		t.Errorf("the new password does not sign in: %v", err)
	}
}

// The sign-in refusal names the password change, for a password whose
// codes were guessed.
func TestSignInRefusalNamesThePasswordChange(t *testing.T) {
	if !strings.Contains(errSignInRefused.Error(), "sheerglass account password") {
		t.Errorf("errSignInRefused = %q", errSignInRefused)
	}
}

// account password --stdin takes exactly three lines, the second a 6-digit
// code: lines out of place are refused before anything is sent, so they
// count as no wrong code. --keep-grants keeps the agents' access; without
// it the output names the agents whose access ended.
func TestAccountPasswordInputAndGrants(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	const next = "a brand new passphrase for dana"
	s.clock.Add(30 * time.Second)
	for name, in := range map[string]string{
		"new password where the code goes": loginPassword + "\n" + next + "\n" + next + "\n",
		"a fourth line":                    loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n" + next + "\n",
	} {
		s.h.stderr.Reset()
		s.h.cli.Stdin = strings.NewReader(in)
		if code := s.h.run("account", "password", "--stdin"); code == 0 || !strings.Contains(s.h.stderr.String(), "nothing was sent") {
			t.Errorf("%s: exit %d, stderr %q", name, code, s.h.stderr)
		}
	}
	s.h.stdout.Reset()
	s.h.cli.Stdin = strings.NewReader(loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n" + next + "\n")
	if code := s.h.run("account", "password", "--stdin", "--keep-grants"); code != 0 {
		t.Fatalf("account password --keep-grants: exit %d: %s", code, s.h.stderr)
	}
	if out := s.h.stdout.String(); !strings.Contains(out, "Agents you granted access keep it (0 grants).") {
		t.Errorf("output %q does not say the agents' access was kept", out)
	}
	// Without the flag, it says which agents' access ended: none here.
	s.clock.Add(30 * time.Second)
	s.h.stdout.Reset()
	s.h.cli.Stdin = strings.NewReader(next + "\n" + totpCode(secret, s.clock.Now()) + "\n" + loginPassword + "\n")
	if code := s.h.run("account", "password", "--stdin"); code != 0 {
		t.Fatalf("account password: exit %d: %s", code, s.h.stderr)
	}
	if out := s.h.stdout.String(); !strings.Contains(out, "No agent had access to end.") {
		t.Errorf("output %q does not say what became of the agents", out)
	}
}
