package api

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Refused sign-ins write the platform log once per address, name, reason and
// window; the next window's first entry counts the rest. A limited address
// writes once a window, whatever it sends.
func TestRefusedSignInsAreCounted(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	for i := range 300 {
		_, _ = svc.SignIn(ctx, SignInRequest{Account: fmt.Sprintf("name%d", i%3), Password: "wrong password", Addr: addrA})
		f.waits.take()
	}
	es := auditEntries(t, f, platformOrg, "signin.refuse")
	// Three names until the address is limited, then one limited key.
	if len(es) != 4 {
		t.Fatalf("300 refusals wrote %d entries, want 4", len(es))
	}
	clock.Add(loginWindow)
	_, _ = svc.SignIn(ctx, SignInRequest{Account: "name0", Password: "wrong password", Addr: addrA})
	es = auditEntries(t, f, platformOrg, "signin.refuse")
	if len(es) != 5 {
		t.Fatalf("the next window wrote %d entries, want 5", len(es))
	}
	// name0 was refused for its credentials 7 times before the limit: the
	// first was written, 6 counted.
	if got, want := es[len(es)-1].Data["counted"], (addressLimitAfter+2)/3-1; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the next window's entry counts %v, want %d", got, want)
	}
	// And the window's whole count, also of the keys that came no more.
	sum := auditEntries(t, f, platformOrg, "signin.refuse.counted")
	if len(sum) != 1 || fmt.Sprint(sum[0].Data["counted"]) != "296" {
		t.Errorf("the window's count: %+v, want one entry of 296", sum)
	}
}

// A tally that holds all the keys it may still writes the first refusal of
// each network and reason, and counts the rest.
func TestRefusalTallyFullStillWrites(t *testing.T) {
	var r refusalTally
	now := time.Now()
	coarse := func(net string) refusalKey { return refusalKey{log: "l", addr: net, reason: "credentials"} }
	for i := range maxRefusalKeys {
		r.take(now, refusalKey{log: "l", addr: fmt.Sprintf("2001:db8:1:%x::1", i), name: "n", reason: "credentials"}, coarse("2001:db8:1::/48"))
	}
	if w, _, _ := r.take(now, refusalKey{log: "l", addr: "198.51.100.4", name: "admin", reason: "credentials"}, coarse("198.51.100.4")); !w {
		t.Error("a guess from another network, past the tally's keys, was not written")
	}
	if w, _, _ := r.take(now, refusalKey{log: "l", addr: "198.51.100.4", name: "root", reason: "credentials"}, coarse("198.51.100.4")); w {
		t.Error("the network's second refusal past the tally's keys was written")
	}
	for i := range maxRefusalCoarse + 10 {
		r.take(now, refusalKey{log: "l", addr: fmt.Sprint(i)}, coarse(fmt.Sprint("net", i)))
	}
	if len(r.now) > maxRefusalKeys+maxRefusalCoarse {
		t.Errorf("the tally holds %d keys", len(r.now))
	}
	_, _, sum := r.take(now.Add(loginWindow), refusalKey{log: "l", addr: "x"}, coarse("x"))
	// root's, and the 11 networks past the coarse keys (one was taken).
	if sum != 1+11 {
		t.Errorf("the window's count: %d, want 12", sum)
	}
}

// The counts of attempts whose window ended long ago are deleted, those still
// counting are kept.
func TestOldAttemptCountsArePruned(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	if _, err := f.st.ReserveLoginAttempt(ctx, "addr:192.0.2.1", clock.Now(), loginWindow, addressLimitAfter); err != nil {
		t.Fatal(err)
	}
	clock.Add(attemptsKept + time.Hour)
	if _, err := f.st.ReserveLoginAttempt(ctx, "addr:192.0.2.2", clock.Now(), loginWindow, addressLimitAfter); err != nil {
		t.Fatal(err)
	}
	_, _ = f.srv.Service().SignIn(ctx, SignInRequest{Account: "nobody", Password: "wrong password", Addr: addrA})
	if n, _ := f.st.LoginFailures(ctx, "addr:192.0.2.2", clock.Now(), loginWindow); n != 1 {
		t.Errorf("a count still counting: %d", n)
	}
	// Read with a window wide enough to see any row of it.
	if n, err := f.st.LoginFailures(ctx, "addr:192.0.2.1", clock.Now(), 1000*24*time.Hour); err != nil || n != 0 {
		t.Errorf("the old count was left: %d, %v", n, err)
	}
}
