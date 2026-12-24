package ui

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// An operator signed in on the public UI cannot set a box secret: the
// public session never acts as an operator.
func TestPublicUIOperatorCannotSetBoxSecret(t *testing.T) {
	p := newPublicFixture(t)
	res := p.signInPublic(t)
	var cookie string
	for _, c := range res.Cookies() {
		if c.Name == session.PublicCookieName {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatalf("no public session (status %d)", res.StatusCode)
	}
	p.do(t, http.MethodPost, "/secrets/_platform", p.origin(), "", url.Values{
		"csrf": {session.CSRFToken(cookie, fixtureOrg)}, "name": {"TUNNEL_TOKEN"}, "value": {"another-tunnel-token"}})
	req, _ := http.NewRequest(http.MethodGet, p.hs.URL+"/v1/apps/_platform/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+p.owner)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	b, _ := io.ReadAll(r2.Body)
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("private GET = %d %s", r2.StatusCode, b)
	}
	if strings.Contains(string(b), "TUNNEL_TOKEN") {
		t.Errorf("a box secret was set through the public UI: %s", b)
	}
}
