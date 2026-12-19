package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// attemptWaits is a sign-in attempt's clock for tests: Sleep records how
// long the attempt would wait and returns at once.
type attemptWaits struct {
	clock.Clock // unused: only Sleep is called
	mu          sync.Mutex
	slept       []time.Duration
}

func (w *attemptWaits) Sleep(ctx context.Context, d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.slept = append(w.slept, d)
	return ctx.Err()
}

// take returns the waits recorded since the last take, and forgets them.
func (w *attemptWaits) take() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	got := w.slept
	w.slept = nil
	return got
}

// A stranger who fails an account's sign-ins from one address, or from
// many, never keeps its owner out: the right password and code get in
// from another address, at once after the stranger's failures and without
// a wait longer than the account's bound.
func TestStrangerCannotKeepAnAccountOut(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	for round := range 3 {
		// One address up to its limit, then nine more twice each.
		for range addressLimitAfter + 2 {
			_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "not dana's password", TOTP: "000000", Addr: addrA})
		}
		for i := range 9 {
			for range 2 {
				_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "not dana's password", TOTP: "000000",
					Addr: fmt.Sprintf("192.0.2.%d", i+1)})
			}
		}
		f.waits.take()
		res, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrB})
		if err != nil || res.AccountID == "" {
			t.Fatalf("round %d: the owner's right password and code: %v", round, err)
		}
		for _, d := range f.waits.take() {
			if d > accountDelayMax {
				t.Errorf("round %d: the owner waited %v, want at most %v", round, d, accountDelayMax)
			}
		}
		clock.Add(30 * time.Second) // a new code
	}
}

// One address's failures on one account make its next answers wait longer
// each time, up to a bound; another account from that address, or that
// account from another address, waits no more for them.
func TestPairFailuresWaitLonger(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	newAccount(t, f, clock, "erin", danaPassword, RoleDeployer)
	f.waits.take()
	var waits []time.Duration
	for range 12 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong password", Addr: addrA})
		got := f.waits.take()
		w := time.Duration(0)
		if len(got) > 0 {
			w = got[0]
		}
		waits = append(waits, w)
	}
	for i := range waits {
		if want := max(pairDelay(i), accountDelay(i)); waits[i] != want {
			t.Errorf("attempt %d waited %v, want %v (all: %v)", i+1, waits[i], want, waits)
		}
		if i > 0 && waits[i] < waits[i-1] {
			t.Errorf("attempt %d waited less than the one before: %v", i+1, waits)
		}
	}
	if waits[0] != 0 || waits[len(waits)-1] != pairDelayMax {
		t.Errorf("waits %v: want none at first and %v at the end", waits, pairDelayMax)
	}
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "erin", Password: "wrong password", Addr: addrA})
	if got := f.waits.take(); len(got) != 0 {
		t.Errorf("another account from the same address waited %v", got)
	}
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong password", Addr: addrB})
	if got := f.waits.take(); len(got) != 1 || got[0] > accountDelayMax {
		t.Errorf("the account from another address waited %v, want at most %v", got, accountDelayMax)
	}
	// The window ends: no more waiting.
	clock.Add(loginWindow)
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "wrong password", Addr: addrA})
	if got := f.waits.take(); len(got) != 0 {
		t.Errorf("after the window: waited %v", got)
	}
}

// A name no account has is counted and slowed as an account is: the same
// failures answer the same and wait as long.
func TestUnknownNameWaitsAsAnAccount(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	run := func(name string) ([]time.Duration, []string) {
		f.waits.take()
		var waits []time.Duration
		var errs []string
		for i := range 10 {
			addr := addrA
			if i%2 == 1 {
				addr = fmt.Sprintf("192.0.2.%d", i)
			}
			_, err := svc.SignIn(ctx, SignInRequest{Account: name, Password: "wrong password", TOTP: "000000", Addr: addr})
			errs = append(errs, fmt.Sprint(err))
			w := time.Duration(0)
			if got := f.waits.take(); len(got) > 0 {
				w = got[0]
			}
			waits = append(waits, w)
		}
		return waits, errs
	}
	dw, de := run("dana")
	clock.Add(loginWindow) // addrA's own count starts again
	nw, ne := run("nobody")
	if !slices.Equal(dw, nw) || !slices.Equal(de, ne) {
		t.Errorf("dana: %v %v\nnobody: %v %v", dw, de, nw, ne)
	}
	if !slices.ContainsFunc(dw, func(d time.Duration) bool { return d > 0 }) {
		t.Errorf("no wait at all: %v", dw)
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT count(*) FROM login_attempts WHERE instr(key, 'nobody') > 0`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a typed name is in login_attempts: %d, %v", n, err)
	}
}

// A signed-in check (here, the rotation's password and code) that fails
// five times refuses that credential's checks for the window; the account
// still signs in, and its other sign-in still rotates.
func TestSignedInChecksLimitTheCredentialOnly(t *testing.T) {
	w := newRotateWorld(t)
	ctx := context.Background()
	for range credentialLimitAfter {
		_, _ = w.svc.RotateTOTP(ctx, w.actorA, "wrong password here", "000000")
	}
	if _, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now())); !errors.Is(err, errRotateRefused) {
		t.Fatalf("the limited credential: %v, want refused", err)
	}
	if _, err := w.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(w.secret, w.clock.Now()), Addr: addrB}); err != nil {
		t.Fatalf("sign-in after a credential's failures: %v", err)
	}
	w.next()
	actorB, err := w.svc.Authenticate(ctx, w.tokenB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.RotateTOTP(ctx, actorB, danaPassword, totpAt(w.secret, w.clock.Now())); err != nil {
		t.Fatalf("the other sign-in: %v", err)
	}
}

// wrongCode is a six-digit code that is not secret's at now, nor at the
// steps beside it.
func wrongCode(secret []byte, now time.Time) string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if c != totpAt(secret, now) && c != totpAt(secret, now.Add(-30*time.Second)) && c != totpAt(secret, now.Add(30*time.Second)) {
			return c
		}
	}
	panic("no wrong code")
}

// Someone who knows the password and sends wrong codes keeps nobody out.
// Each address is refused once ten of its codes were wrong, unevaluated,
// for 15 minutes from the tenth; other addresses' codes are still checked,
// and the account's answers only wait, up to their bound. The operators and
// the account are told once, when the account's wrong codes reach ten, and
// the owner's right password and code get in at once from anywhere else.
func TestCodeGuessesRefuseOnlyTheirAddress(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	bad := wrongCode(secret, clock.Now())
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: bad, Addr: fmt.Sprintf("192.0.2.%d", i+1)})
		}()
	}
	wg.Wait()
	for range codeLimitAfter + 2 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: bad, Addr: addrA})
	}
	reasons := map[string]int{}
	for _, e := range auditEntries(t, f, platformOrg, "signin.refuse") {
		reasons[fmt.Sprint(e.Data["reason"])]++
	}
	if reasons["credentials"] != 40+codeLimitAfter || reasons["codes limited"] != 2 {
		t.Errorf("refusals by reason %v, want %d codes checked and 2 refused unchecked", reasons, 40+codeLimitAfter)
	}
	f.waits.take()
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrB}); err != nil {
		t.Fatalf("the owner's right password and code from another address: %v", err)
	}
	for _, d := range f.waits.take() {
		if d > accountDelayMax {
			t.Errorf("the owner waited %v, want at most %v", d, accountDelayMax)
		}
	}
	clock.Add(30 * time.Second) // a new code
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrA}); !errors.Is(err, errNoToken) {
		t.Errorf("the right code from the limited address: %v, want refused", err)
	}
	if es := auditEntries(t, f, platformOrg, "account.codes_limited"); len(es) != 1 || es[0].Target != "dana" {
		t.Errorf("account.codes_limited entries: %+v, want one for dana", es)
	}
	var n int
	if err := store.Unscoped(f.st, "test: the event raised").QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notify_events WHERE kind='account.codes_guessed' AND box=1 AND subject='dana'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d account.codes_guessed events (%v), want 1", n, err)
	}
	clock.Add(loginWindow)
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrA}); err != nil {
		t.Fatalf("the right password and code from that address after the window: %v", err)
	}
}

// The operators' list of accounts counts the wrong codes that followed an
// account's right password in the window, and unlock clears them, the
// limited addresses' too.
func TestAccountsCountWrongCodesAndUnlockClearsThem(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	opID, _ := operatorAccount(t, f, clock, "opal")
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	bad := wrongCode(secret, clock.Now())
	for range codeLimitAfter + 1 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: bad, Addr: addrA})
	}
	wrong := func() int {
		t.Helper()
		views, err := svc.Accounts(ctx, opActor("opal", opID))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(views, func(v AccountView) bool { return v.Name == "dana" })
		if i < 0 {
			t.Fatalf("no dana in %+v", views)
		}
		return views[i].WrongCodes
	}
	if n := wrong(); n != codeLimitAfter {
		t.Errorf("wrong codes = %d, want %d", n, codeLimitAfter)
	}
	if err := svc.UnlockAccount(ctx, opActor("opal", opID), "dana", reason); err != nil {
		t.Fatal(err)
	}
	if n := wrong(); n != 0 {
		t.Errorf("wrong codes after unlock = %d", n)
	}
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrA}); err != nil {
		t.Errorf("the right code from the address after unlock: %v", err)
	}
	clock.Add(30 * time.Second)
	for range 3 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: wrongCode(secret, clock.Now()), Addr: addrA})
	}
	if n := wrong(); n != 3 {
		t.Errorf("wrong codes = %d, want 3", n)
	}
	clock.Add(loginWindow)
	if n := wrong(); n != 0 {
		t.Errorf("wrong codes after the window = %d", n)
	}
	// A reset of the authenticator clears them too.
	for range 3 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: wrongCode(secret, clock.Now()), Addr: addrA})
	}
	if err := svc.ResetTOTP(ctx, opActor("opal", opID), "dana", reason); err != nil {
		t.Fatal(err)
	}
	if n := wrong(); n != 0 {
		t.Errorf("wrong codes after a reset = %d", n)
	}
}

// Without the password nobody moves the count of wrong codes: a stranger's
// failures with any code leave the right password and code working at once.
func TestStrangerCannotLimitTheCodes(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	bad := wrongCode(secret, clock.Now())
	for i := range 3 * codeLimitAfter {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: "dana", Password: "not dana's password", TOTP: bad, Addr: fmt.Sprintf("192.0.2.%d", i%15+1)})
	}
	if n, err := f.st.ReserveLoginAttempt(ctx, codeKey(f.mustAccountID(t, "dana")), clock.Now(), loginWindow, 0); err != nil || n != 1 {
		t.Errorf("the code count after a stranger's failures = %d (%v), want 1 (this probe)", n, err)
	}
	if err := f.st.ClearLoginFailures(ctx, codeKey(f.mustAccountID(t, "dana"))); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: addrB}); err != nil {
		t.Fatalf("the owner after a stranger's failures: %v", err)
	}
	if es := auditEntries(t, f, platformOrg, "account.codes_limited"); len(es) != 0 {
		t.Errorf("a stranger limited the codes: %+v", es)
	}
}

func (f *fixture) mustAccountID(t *testing.T, name string) string {
	t.Helper()
	acc, err := f.st.AccountByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return acc.ID
}

// account.codes_guessed goes to the operators (box inbox and email) and, by
// email, to the account it is about; to no other account.
func TestCodesGuessedReachesTheAccountAndOperators(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	op, err := r.st.CreateAccount(ctx, "olga", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.SetAccountTOTP(ctx, op.ID, totpConfirmed); err != nil {
		t.Fatal(err)
	}
	r.verify(t, op, "olga@example.net")
	dana, err := r.st.CreateAccount(ctx, "dana", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	r.verify(t, dana, "dana@example.net")
	erin, err := r.st.CreateAccount(ctx, "erin", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	r.verify(t, erin, "erin@example.net")
	r.svc.codesGuessed(ctx, dana, "192.0.2.7")
	routeAt(t, r.svc, r.t0)
	got := r.pending(t, org)
	slices.Sort(got)
	want := []string{"email:" + dana.ID, "email:" + op.ID}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("deliveries %v, want %v", got, want)
	}
	if got := r.inbox(t, org, op.ID, true); !slices.Equal(got, []string{"account.codes_guessed:dana"}) {
		t.Errorf("the operator's box inbox = %v", got)
	}
	if got := r.inbox(t, org, dana.ID, true); len(got) != 0 {
		t.Errorf("dana's box inbox = %v (the box's inbox is the operators')", got)
	}
}
