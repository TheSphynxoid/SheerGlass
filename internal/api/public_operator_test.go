package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Operator powers stay on the private listener: an operator who signs in on
// the public entry cannot change a box secret there, by the platform route
// (absent publicly) or by the apps route that reaches SetPlatformSecret.
func TestPublicOperatorCannotSetBoxSecret(t *testing.T) {
	f, clock := signInFixture(t)
	id, secret := newAccount(t, f, clock, "opal", danaPassword, RoleOwner)
	if err := f.st.SetAccountOperator(t.Context(), id, true); err != nil {
		t.Fatal(err)
	}
	hs := publicAPI(t, f)
	b, _ := json.Marshal(SignInBody{Account: "opal", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	r, _ := http.NewRequest(http.MethodPost, hs.URL+"/v1/signin", bytes.NewReader(b))
	r.Header.Set("X-Forwarded-For", addrA)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	var out SignInResponse
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.Token == "" {
		t.Fatalf("public sign-in: %d %v", res.StatusCode, err)
	}
	res.Body.Close()
	for _, path := range []string{"/v1/platform/secrets/TUNNEL_TOKEN", "/v1/apps/_platform/secrets/TUNNEL_TOKEN"} {
		r, _ := http.NewRequest(http.MethodPut, hs.URL+path, bytes.NewReader([]byte(`{"value":"another-tunnel-token"}`)))
		r.Header.Set("X-Forwarded-For", addrA)
		r.Header.Set("Authorization", "Bearer "+out.Token)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("public PUT %s = %d", path, res.StatusCode)
		}
	}
	if vaultHas(t, f, org, "TUNNEL_TOKEN") {
		t.Error("a box secret was set through the public entry")
	}
}

// No actor built for a public request carries the operator flag, whatever
// its credential: a token's principal, a UI session of an organisation, and
// an operator's session of no organisation (not valid there at all). The
// service's own operator check refuses a public request too.
func TestPublicActorsNeverOperators(t *testing.T) {
	f, clock := signInFixture(t)
	id, _ := newAccount(t, f, clock, "opal", danaPassword, RoleOwner)
	if err := f.st.SetAccountOperator(t.Context(), id, true); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	pub := WithPublic(context.Background())
	priv := context.Background()

	if a, err := svc.SessionActor(priv, id, org); err != nil || !a.Operator {
		t.Fatalf("private session: %+v %v", a, err)
	}
	if a, err := svc.SessionActor(pub, id, org); err != nil || a.Operator {
		t.Errorf("public session: operator=%v err=%v", a.Operator, err)
	}
	if _, err := svc.SessionActor(pub, id, PlatformSessionOrg); !IsUnauthenticated(err) {
		t.Errorf("public platform session: err = %v", err)
	}
	p := principal{org: org, name: "opal", accountID: id, operator: true}
	if !p.as(priv).Operator || p.as(pub).Operator {
		t.Errorf("principal.as: private %v, public %v", p.as(priv).Operator, p.as(pub).Operator)
	}
	op := Actor{Org: org, Name: "opal", Account: id, Operator: true}
	if _, err := svc.SetPlatformSecret(pub, op, "TUNNEL_TOKEN", "another-tunnel-token"); err == nil {
		t.Error("SetPlatformSecret took a public request")
	}
	if vaultHas(t, f, org, "TUNNEL_TOKEN") {
		t.Error("a box secret was set on a public request")
	}
}
