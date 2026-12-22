package api

import (
	"context"
	"fmt"
	"testing"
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
}
