package ui

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// An action is judged once its form is in: a session ended while the form
// was coming does nothing.
func TestActionJudgedWhenItsFormIsIn(t *testing.T) {
	ctx := context.Background()
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	f.signIn(t)
	form := url.Values{"name": {"late"}, "scope": {"read"}, "expires": {"3600"}, "csrf": {f.csrf()}}.Encode()
	u, _ := url.Parse(f.hs.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /tokens HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s=%s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
		u.Host, f.origin(), session.CookieName, f.cookie, len(form))
	br := bufio.NewReader(c)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "100") {
		t.Fatalf("the server did not ask for the form: %q, %v", line, err)
	}
	for l := ""; l != "\r\n"; {
		if l, err = br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.st.RevokeSessions(ctx, fixtureOrg, dana.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(form)); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == http.StatusOK {
		t.Errorf("the action went through: %d", res.StatusCode)
	}
	ts, err := allApps(f.st, fixtureOrg).APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ts {
		if tk.Name == "late" {
			t.Error("the token was made")
		}
	}
}
